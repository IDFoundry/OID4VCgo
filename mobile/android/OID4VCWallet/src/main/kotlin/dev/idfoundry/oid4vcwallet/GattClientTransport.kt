package dev.idfoundry.oid4vcwallet

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.os.Build
import android.os.ParcelUuid
import android.util.Log
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.channels.ClosedReceiveChannelException
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
import java.io.IOException
import java.util.UUID
import kotlin.time.Duration
import kotlin.time.TimeSource

/**
 * The GATT client's side of a session: scans for [serviceUUID],
 * connects, subscribes and starts the session. The reader in mdoc
 * peripheral server mode, and the holder in mdoc central client mode,
 * where it first reads the reader's Ident characteristic and
 * disconnects unless it's [ident] (§8.3.3.1.1.4), passing over that
 * device for a while ([IgnoredDevices]), as it does one that has no
 * Ident (or no mdoc service to hold one). Any other failure, such as a
 * GATT error, a dropped link, or an Ident read that fails or isn't
 * answered, is one failed attempt, retried. Bluetooth permissions are
 * the caller's to have checked.
 *
 * Neither the service UUID nor the Ident keeps out a device that never
 * saw the engagement: the UUID is in the clear in adverts, and anyone
 * can read the reader's Ident and serve it. Only Go can tell the peer
 * apart, once its message decrypts: [reject] passes over a device whose
 * message it rejected, and the next [connect], or [receive], connects
 * to another.
 *
 * Android's own failures are worked around as Multipaz does: a scan
 * that reports nothing for [SCAN_RESTART_MS] is restarted (Android
 * silently stops reporting to an app it thinks scans too often), and a
 * connection that fails — GATT error 133 among others — is retried up
 * to [CONNECT_ATTEMPTS] times.
 */
@SuppressLint("MissingPermission")
internal class GattClientTransport(
    private val context: Context,
    private val serviceUUID: UUID,
    private val characteristics: GattCharacteristics,
    private val ident: ByteArray? = null,
) : ProximityTransport {
    private val manager = context.getSystemService(BluetoothManager::class.java)
        ?: throw ProximityTransportException("this device has no Bluetooth", bluetoothUnavailable = true)

    /** This attempt's connection; written under this object's lock or before callbacks can come. */
    @Volatile private var gatt: BluetoothGatt? = null
    /** The pending characteristic read's value, null when it failed. */
    private val reads = Channel<ByteArray?>(Channel.CONFLATED)
    private var state: BluetoothGattCharacteristic? = null
    private var client2Server: BluetoothGattCharacteristic? = null

    /** The pending GATT operation's result, one at a time. */
    private val results = Channel<Int>(Channel.CONFLATED)
    /**
     * This connection attempt's messages, and its chunks so far: a failed
     * attempt closes its channel for good, so each attempt starts anew.
     */
    @Volatile private var incoming = Channel<ByteArray>(INCOMING_MESSAGE_CAPACITY)
    private val sending = Mutex()
    private val writer = GattClientWrites(
        paceMs = if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) GattClientWrites.PRE_TIRAMISU_PACE_MS else 0L,
    )
    @Volatile private var reassembler = BleChunks.Reassembler()

    @Volatile private var connection: CompletableDeferred<Int>? = null
    @Volatile private var mtu = BleChunks.DEFAULT_MTU
    @Volatile private var sessionStarted = false
    @Volatile private var closed = false
    /** [reject] passed over the device: [receive] connects to another first. */
    @Volatile private var passedOver = false
    /**
     * Bluetooth turned off: unlike one device's failure, which [connect]
     * retries past, it ends the session.
     */
    @Volatile private var bluetoothOffFailure: ProximityTransportException? = null
    private val bluetoothOff = BluetoothOffWatch { bluetoothTurnedOff(it) }
    /** The running scan's result, until it has one. */
    private var scanning: CompletableDeferred<BluetoothDevice>? = null
    private var activeScan: Pair<BluetoothLeScanner, ScanCallback>? = null
    /** Devices, by address, whose Ident wasn't this session's reader's, or that had none: passed over for a while. */
    private val ignored = IgnoredDevices<String>()

    private val callback = object : BluetoothGattCallback() {
        override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
            Log.d(TAG, "connection state $newState (status $status)")
            if (stale(gatt)) return
            val pending = connection
            when {
                newState == BluetoothProfile.STATE_CONNECTED && status == BluetoothGatt.GATT_SUCCESS -> pending?.complete(status)
                newState == BluetoothProfile.STATE_DISCONNECTED -> {
                    val e = disconnectionFailure(manager)
                    if (e.bluetoothUnavailable) {
                        bluetoothTurnedOff(e)
                    } else if (pending != null && !pending.isCompleted) {
                        pending.complete(if (status == BluetoothGatt.GATT_SUCCESS) BluetoothGatt.GATT_FAILURE else status)
                    } else {
                        fail(e)
                    }
                }
            }
        }

        override fun onMtuChanged(gatt: BluetoothGatt, mtu: Int, status: Int) {
            if (stale(gatt)) return
            if (status == BluetoothGatt.GATT_SUCCESS) this@GattClientTransport.mtu = mtu
            results.trySend(status)
        }

        override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
            if (!stale(gatt)) results.trySend(status)
        }

        override fun onDescriptorWrite(gatt: BluetoothGatt, descriptor: BluetoothGattDescriptor, status: Int) {
            if (!stale(gatt)) results.trySend(status)
        }

        override fun onCharacteristicWrite(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic, status: Int) {
            if (!stale(gatt)) results.trySend(status)
        }

        override fun onCharacteristicRead(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic, value: ByteArray, status: Int) {
            if (!stale(gatt)) reads.trySend(if (status == BluetoothGatt.GATT_SUCCESS) value else null)
        }

        @Deprecated("Before Android 13")
        override fun onCharacteristicRead(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic, status: Int) {
            @Suppress("DEPRECATION")
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU && !stale(gatt)) {
                reads.trySend(if (status == BluetoothGatt.GATT_SUCCESS) characteristic.value else null)
            }
        }

        override fun onCharacteristicChanged(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic, value: ByteArray) {
            if (!stale(gatt)) changed(characteristic.uuid, value)
        }

        @Deprecated("Before Android 13")
        override fun onCharacteristicChanged(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic) {
            @Suppress("DEPRECATION")
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU && !stale(gatt)) changed(characteristic.uuid, characteristic.value ?: return)
        }
    }

    /**
     * Whether [g] isn't this attempt's connection: one an earlier attempt
     * gave up on, whose late callbacks are ignored, including between
     * attempts, when there is none. A callback that comes while
     * connectGatt is returning waits for its connection to be recorded,
     * under the lock, so this attempt's first callbacks still count.
     */
    private fun stale(g: BluetoothGatt): Boolean = synchronized(this) { g !== gatt }

    private fun changed(uuid: UUID, value: ByteArray) {
        when (uuid) {
            characteristics.state -> if (value.contentEquals(byteArrayOf(GattCharacteristics.STATE_END))) {
                fail(ProximityTransportException("the other device ended the session", peerEnded = true))
            }
            characteristics.server2Client -> try {
                reassembler.add(value)?.let { message ->
                    val sent = incoming.trySend(message)
                    if (sent.isFailure && !sent.isClosed) fail(ProximityTransportException(TOO_MANY_MESSAGES))
                }
            } catch (e: IOException) {
                fail(ProximityTransportException("a malformed chunk: ${e.message}", cause = e))
            }
        }
    }

    /** Scans, connects and starts the session; after [reject], with the next device advertising the service. */
    override suspend fun connect() = connectFinding(null)

    /**
     * [connect], giving up when a scan finds no device advertising the
     * service within [findWithin]: the reader's holder, passed over a
     * device, either still advertises, not having connected, or has gone.
     * Each scan has the whole time, so a failed attempt's retry finds the
     * same device again.
     */
    override suspend fun connect(findWithin: Duration) = connectFinding(findWithin)

    private suspend fun connectFinding(findWithin: Duration?) {
        // Watching first: Bluetooth turning off just after the check
        // below is caught too. Starting again does nothing.
        bluetoothOff.start(context)
        if (manager.adapter?.isEnabled != true) {
            // Nothing started: leave nothing registered.
            bluetoothOff.stop()
            throw ProximityTransportException(BLUETOOTH_OFF, bluetoothUnavailable = true)
        }
        var lastStatus = 0
        var attempt = 0
        while (attempt < CONNECT_ATTEMPTS) {
            if (closed) throw ProximityTransportException(SESSION_ENDED)
            bluetoothOffFailure?.let { throw it }
            // A device that failed before (disconnecting mid-setup,
            // leaving half a message) mustn't spoil this attempt.
            incoming = Channel(INCOMING_MESSAGE_CAPACITY)
            reassembler = BleChunks.Reassembler()
            val status = tryDevice(scan(findWithin))
            if (status == BluetoothGatt.GATT_SUCCESS) {
                passedOver = false
                return
            }
            // Another session's reader: keep looking for this one's, until
            // the caller's connect timeout, without spending an attempt.
            if (status == WRONG_READER) continue
            lastStatus = status
            attempt++
            Log.i(TAG, "connecting failed with status $status (attempt $attempt of $CONNECT_ATTEMPTS)")
            gatt?.close()
            gatt = null
            delay(RETRY_DELAY_MS)
        }
        throw ProximityTransportException("couldn't connect to the other device (status $lastStatus)")
    }

    /**
     * Connects to [device] and starts the session: GATT_SUCCESS once it's
     * started, [WRONG_READER] for a device whose Ident was read and isn't
     * this session's reader's, or that has none (now passed over for a
     * while), else the failure's GATT status. A device that disconnects
     * or stops answering mid-setup, its Ident read included, is one
     * failed attempt, as any other: a transient failure, or a device
     * claiming the reader's address, mustn't lose the reader. A closed
     * session throws.
     */
    private suspend fun tryDevice(device: BluetoothDevice): Int {
        val status = attemptConnection(device)
        if (status != BluetoothGatt.GATT_SUCCESS) return status
        try {
            start()
            return BluetoothGatt.GATT_SUCCESS
        } catch (e: ProximityTransportException) {
            if (closed) throw e
            bluetoothOffFailure?.let { throw it }
            gatt?.disconnect()
            if (!e.wrongReader) {
                Log.i(TAG, "starting the session failed: ${e.message}")
                return BluetoothGatt.GATT_FAILURE
            }
            Log.i(TAG, "passing over a device that isn't this session's reader")
            ignored.ignore(device.address)
            gatt?.close()
            gatt = null
            return WRONG_READER
        }
    }

    /**
     * Scans until a device advertising [serviceUUID] is found, or, with
     * [findWithin], throws once none is found in that time, counted from
     * when Android will run the scan ([ScanStarts]).
     */
    private suspend fun scan(findWithin: Duration?): BluetoothDevice {
        val scanner = manager.adapter?.bluetoothLeScanner ?: throw ProximityTransportException(BLUETOOTH_OFF, bluetoothUnavailable = true)
        var giveUp: TimeSource.Monotonic.ValueTimeMark? = null
        while (true) {
            // Android runs no scan an app starts too often, or fails it:
            // wait until it will, rather than scan and find nothing.
            scanStarts.blockedFor().takeIf { it > 0 }?.let {
                Log.i(TAG, "waiting ${it / 1000} s for Android to allow another scan")
                delay(it)
            }
            if (giveUp == null) giveUp = findWithin?.let { TimeSource.Monotonic.markNow() + it }
            val wait = giveUp?.let { -it.elapsedNow() }?.inWholeMilliseconds?.coerceAtMost(SCAN_RESTART_MS) ?: SCAN_RESTART_MS
            if (wait <= 0) throw ProximityTransportException(NOTHING_ADVERTISING)
            val found = CompletableDeferred<BluetoothDevice>()
            val scanCallback = object : ScanCallback() {
                override fun onScanResult(callbackType: Int, result: ScanResult) {
                    if (result.device.address !in ignored) found.complete(result.device)
                }

                override fun onScanFailed(errorCode: Int) {
                    found.completeExceptionally(ProximityTransportException("BLE scanning failed ($errorCode)"))
                }
            }
            synchronized(this) {
                if (closed) throw ProximityTransportException(SESSION_ENDED)
                bluetoothOffFailure?.let { throw it }
                scanning = found
                activeScan = scanner to scanCallback
                scanStarts.record()
                scanner.startScan(
                listOf(ScanFilter.Builder().setServiceUuid(ParcelUuid(serviceUUID)).build()),
                ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build(),
                scanCallback,
            )
            }
            try {
                withTimeoutOrNull(wait) { found.await() }?.let { return it }
                if (giveUp?.hasPassedNow() != true) Log.i(TAG, "nothing found in ${SCAN_RESTART_MS / 1000} s: restarting the scan")
            } finally {
                runCatching { scanner.stopScan(scanCallback) }
                synchronized(this) {
                    if (activeScan?.second === scanCallback) activeScan = null
                    if (scanning === found) scanning = null
                }
            }
        }
    }

    /** Connects to [device], returning the GATT status. */
    private suspend fun attemptConnection(device: BluetoothDevice): Int {
        val pending = CompletableDeferred<Int>()
        synchronized(this) {
            if (closed) throw ProximityTransportException(SESSION_ENDED)
            bluetoothOffFailure?.let { throw it }
            connection = pending
            gatt = device.connectGatt(context, false, callback, BluetoothDevice.TRANSPORT_LE)
                ?: return BluetoothGatt.GATT_FAILURE
        }
        return withTimeoutOrNull(CONNECT_TIMEOUT_MS) { pending.await() } ?: BluetoothGatt.GATT_FAILURE
    }

    /** Negotiates the MTU, finds the service, subscribes, and writes 0x01 to State. */
    private suspend fun start() {
        val g = gatt ?: throw ProximityTransportException("not connected")
        drain()
        if (g.requestMtu(REQUESTED_MTU)) {
            // An MTU exchange the other side never answers keeps the default.
            withTimeoutOrNull(OPERATION_TIMEOUT_MS) { results.receive() }
        }
        drain()
        if (!g.discoverServices()) throw ProximityTransportException("couldn't discover the other device's services")
        expectSuccess("discovering services")
        // In central client mode, a device without the service or its
        // characteristics has no Ident to show: not this session's reader.
        val service = g.getService(serviceUUID) ?: throw ProximityTransportException("the other device lacks the mdoc service", wrongReader = ident != null)
        val st = service.getCharacteristic(characteristics.state)
        val c2s = service.getCharacteristic(characteristics.client2Server)
        val s2c = service.getCharacteristic(characteristics.server2Client)
        if (st == null || c2s == null || s2c == null) throw ProximityTransportException("the mdoc service lacks a characteristic", wrongReader = ident != null)
        if (ident != null) checkIdent(g, service.getCharacteristic(characteristics.ident ?: error("no Ident in this mode")), ident)
        state = st
        client2Server = c2s
        subscribe(g, s2c)
        subscribe(g, st)
        g.requestConnectionPriority(BluetoothGatt.CONNECTION_PRIORITY_HIGH)
        write(st, byteArrayOf(GattCharacteristics.STATE_START))
        sessionStarted = true
    }

    /**
     * Reads the reader's Ident: a device advertising the service UUID
     * whose Ident differs, or that has no Ident to read, is refused,
     * [ProximityTransportException.wrongReader]; a read that fails, or
     * isn't answered, is a failed attempt ([checkReaderIdent]).
     */
    private suspend fun checkIdent(g: BluetoothGatt, characteristic: BluetoothGattCharacteristic?, want: ByteArray) {
        characteristic ?: throw ProximityTransportException("the reader's service lacks Ident", wrongReader = true)
        while (reads.tryReceive().isSuccess) Unit
        @Suppress("DEPRECATION")
        if (!g.readCharacteristic(characteristic)) throw ProximityTransportException("couldn't read the reader's Ident")
        checkReaderIdent(withTimeoutOrNull(OPERATION_TIMEOUT_MS) { reads.receive() }, want)
    }

    private suspend fun subscribe(g: BluetoothGatt, characteristic: BluetoothGattCharacteristic) {
        if (!g.setCharacteristicNotification(characteristic, true)) throw ProximityTransportException("couldn't subscribe")
        val descriptor = characteristic.getDescriptor(GattCharacteristics.clientConfiguration)
            ?: throw ProximityTransportException("a characteristic lacks its configuration descriptor")
        drain()
        val queued = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            g.writeDescriptor(descriptor, BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE) == BluetoothStatusCodes.SUCCESS
        } else {
            @Suppress("DEPRECATION")
            descriptor.value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
            @Suppress("DEPRECATION")
            g.writeDescriptor(descriptor)
        }
        if (!queued) throw ProximityTransportException("couldn't subscribe")
        expectSuccess("subscribing")
    }

    /** Writes [value] to [characteristic], without response, and waits until it's sent. */
    private suspend fun write(characteristic: BluetoothGattCharacteristic, value: ByteArray) {
        writer.writeOne(
            value = value,
            checkReady = ::checkWriteReady,
            enqueue = { chunk -> enqueueWrite(characteristic, chunk) },
            awaitStatus = { withTimeoutOrNull(OPERATION_TIMEOUT_MS) { results.receive() } },
        )
    }

    private fun checkWriteReady() {
        bluetoothOffFailure?.let { throw it }
        if (closed || gatt == null) throw ProximityTransportException(SESSION_ENDED)
    }

    private fun enqueueWrite(characteristic: BluetoothGattCharacteristic, value: ByteArray): GattWriteEnqueue {
        val g = gatt ?: throw ProximityTransportException(SESSION_ENDED)
        drain()
        val type = BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            when (g.writeCharacteristic(characteristic, value, type)) {
                BluetoothStatusCodes.SUCCESS -> GattWriteEnqueue.Queued
                BluetoothStatusCodes.ERROR_GATT_WRITE_REQUEST_BUSY -> GattWriteEnqueue.Busy
                else -> GattWriteEnqueue.Failed
            }
        } else {
            @Suppress("DEPRECATION")
            characteristic.writeType = type
            @Suppress("DEPRECATION")
            characteristic.value = value
            @Suppress("DEPRECATION")
            if (g.writeCharacteristic(characteristic)) GattWriteEnqueue.Queued else GattWriteEnqueue.Busy
        }
    }

    private fun drain() {
        while (results.tryReceive().isSuccess) Unit
    }

    private suspend fun expectSuccess(what: String) {
        // Not withTimeout: its TimeoutCancellationException is a
        // cancellation, which a caller takes as its own and lets pass.
        val status = withTimeoutOrNull(OPERATION_TIMEOUT_MS) { results.receive() }
            ?: throw bluetoothOffFailure ?: ProximityTransportException("$what wasn't confirmed")
        if (status != BluetoothGatt.GATT_SUCCESS) throw bluetoothOffFailure ?: ProximityTransportException("$what failed ($status)")
    }

    override suspend fun send(message: ByteArray): Unit = sending.withLock {
        val c2s = client2Server ?: throw ProximityTransportException("the session hasn't started")
        writer.sendChunks(
            chunks = BleChunks.split(message, BleChunks.characteristicSize(mtu)),
            checkReady = ::checkWriteReady,
            enqueue = { chunk -> enqueueWrite(c2s, chunk) },
            awaitStatus = { withTimeoutOrNull(OPERATION_TIMEOUT_MS) { results.receive() } },
        )
    }

    override suspend fun receive(): ByteArray {
        if (passedOver) connect()
        return try {
            incoming.receive()
        } catch (e: ClosedReceiveChannelException) {
            throw ProximityTransportException(SESSION_ENDED, peerEnded = true, cause = e)
        }
    }

    /**
     * The device whose message [receive] returned last isn't this
     * session's peer (Go rejected its message), or, for a reader, lost
     * its link before answering: disconnect, and pass over it for a while
     * ([IgnoredDevices]). The next [connect], or [receive], scans for and
     * connects to another device advertising the service, within the
     * caller's own time for it, as the GATT server transport goes on
     * listening for others.
     */
    override fun reject() {
        val g = synchronized(this) {
            if (closed) return
            val g = gatt
            gatt = null
            state = null
            client2Server = null
            sessionStarted = false
            passedOver = true
            g
        }
        g?.device?.address?.let { ignored.ignore(it) }
        runCatching { g?.disconnect() }
        runCatching { g?.close() }
        incoming.close(ProximityTransportException("the device was passed over"))
    }

    private fun fail(e: ProximityTransportException) {
        incoming.close(e)
        // A device that disconnects during the Ident read or an
        // operation: fail them now rather than at their timeouts.
        reads.trySend(null)
        results.trySend(BluetoothGatt.GATT_FAILURE)
    }

    /**
     * Ends the session with [e], once: the scan or connection under way
     * fails, [connect] retries no more, and [send] and [receive] throw it.
     */
    private fun bluetoothTurnedOff(e: ProximityTransportException) {
        val (scan, pending) = synchronized(this) {
            if (closed || bluetoothOffFailure != null) return
            bluetoothOffFailure = e
            scanning to connection
        }
        scan?.completeExceptionally(e)
        pending?.completeExceptionally(e)
        fail(e)
    }

    @Synchronized override fun close() {
        if (closed) return
        closed = true
        bluetoothOff.stop()
        activeScan?.let { (scanner, callback) -> runCatching { scanner.stopScan(callback) } }
        activeScan = null
        connection?.cancel()
        val g = gatt
        val st = state
        if (g != null && st != null && sessionStarted) {
            // Best effort, without waiting: the other side may be gone.
            runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    g.writeCharacteristic(st, byteArrayOf(GattCharacteristics.STATE_END), BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE)
                } else {
                    @Suppress("DEPRECATION")
                    st.value = byteArrayOf(GattCharacteristics.STATE_END)
                    @Suppress("DEPRECATION")
                    g.writeCharacteristic(st)
                }
            }
        }
        runCatching { g?.disconnect() }
        runCatching { g?.close() }
        incoming.close()
    }

    private companion object {
        const val TAG = "OID4VCProximity"
        /** [tryDevice]'s answer for another session's reader: no GATT status is negative. */
        const val WRONG_READER = -1
        const val SESSION_ENDED = "the session ended"
        const val NOTHING_ADVERTISING = "no other device advertises the service"
        const val SCAN_RESTART_MS = 10_000L
        const val CONNECT_ATTEMPTS = 10
        const val CONNECT_TIMEOUT_MS = 10_000L
        const val RETRY_DELAY_MS = 500L
        const val OPERATION_TIMEOUT_MS = 5_000L
        const val REQUESTED_MTU = 517
        /** Android's limit on starting scans is per app: so is this. */
        val scanStarts = ScanStarts()
    }
}

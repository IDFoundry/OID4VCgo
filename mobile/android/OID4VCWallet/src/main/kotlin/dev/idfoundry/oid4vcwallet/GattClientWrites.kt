package dev.idfoundry.oid4vcwallet

import android.bluetooth.BluetoothGatt
import kotlinx.coroutines.delay

/** Result of queuing a single GATT characteristic write with the Android stack. */
internal enum class GattWriteEnqueue {
    Queued,
    Busy,
    Failed,
}

/**
 * Sends `WRITE_TYPE_NO_RESPONSE` chunks over a GATT client connection
 * with congestion backoff and pre-Android 13 pacing.
 *
 * Before Android 13 (API < 33), `onCharacteristicWrite` for
 * `WRITE_TYPE_NO_RESPONSE` can fire as soon as the host queues the packet
 * locally rather than when the controller transmits it over the air.
 * Writing chunks back-to-back then saturates Bluedroid's L2CAP queue
 * (`GATT_CONGESTED` / 143), after which some stacks drop the write
 * callback and leave `BluetoothGatt` busy for the rest of the connection.
 * Pacing consecutive chunks by [paceMs] when [paceMs] > 0 keeps the queue
 * below congestion without slowing Android 13+ (where [paceMs] is 0).
 */
internal class GattClientWrites(
    private val paceMs: Long,
    private val retryDelayMs: (attempt: Int) -> Long = { attempt -> RETRY_BASE_DELAY_MS * attempt },
    private val maxAttempts: Int = MAX_ATTEMPTS,
    private val now: () -> Long = { System.nanoTime() / 1_000_000 },
    private val pause: suspend (Long) -> Unit = { delay(it) },
) {
    /**
     * Writes every chunk in [chunks] in order: [checkReady] throws if
     * the session has ended or Bluetooth turned off, [enqueue] queues one
     * chunk with the stack, and [awaitStatus] waits for its callback
     * status (null on timeout).
     */
    suspend fun sendChunks(
        chunks: List<ByteArray>,
        checkReady: () -> Unit,
        enqueue: (ByteArray) -> GattWriteEnqueue,
        awaitStatus: suspend () -> Int?,
    ) {
        var lastWriteStartMs: Long? = null
        for ((index, chunk) in chunks.withIndex()) {
            if (index > 0 && paceMs > 0) {
                val elapsed = now() - (lastWriteStartMs ?: 0L)
                val remaining = paceMs - elapsed
                if (remaining > 0) pause(remaining)
            }
            lastWriteStartMs = writeChunk(chunk, checkReady, enqueue, awaitStatus)
        }
    }

    /** Writes a single [value], retrying transient busy or congested outcomes up to [maxAttempts]. */
    suspend fun writeOne(
        value: ByteArray,
        checkReady: () -> Unit,
        enqueue: (ByteArray) -> GattWriteEnqueue,
        awaitStatus: suspend () -> Int?,
    ) {
        writeChunk(value, checkReady, enqueue, awaitStatus)
    }

    private suspend fun writeChunk(
        value: ByteArray,
        checkReady: () -> Unit,
        enqueue: (ByteArray) -> GattWriteEnqueue,
        awaitStatus: suspend () -> Int?,
    ): Long {
        for (attempt in 1..maxAttempts) {
            checkReady()
            val startedAt = now()
            when (enqueue(value)) {
                GattWriteEnqueue.Queued -> {
                    val status = awaitStatus()
                    if (status == null) {
                        checkReady()
                        throw ProximityTransportException("writing wasn't confirmed")
                    }
                    if (status == BluetoothGatt.GATT_SUCCESS) return startedAt
                    if (status != BluetoothGatt.GATT_CONNECTION_CONGESTED || attempt == maxAttempts) {
                        checkReady()
                        throw ProximityTransportException("writing failed ($status)")
                    }
                }
                GattWriteEnqueue.Busy -> if (attempt == maxAttempts) {
                    checkReady()
                    throw ProximityTransportException("a write couldn't be sent")
                }
                GattWriteEnqueue.Failed -> {
                    checkReady()
                    throw ProximityTransportException("a write couldn't be sent")
                }
            }
            checkReady()
            pause(retryDelayMs(attempt))
        }
        error("unreachable")
    }

    companion object {
        /** Minimum interval between consecutive pre-Android 13 `WRITE_TYPE_NO_RESPONSE` chunks. */
        const val PRE_TIRAMISU_PACE_MS: Long = 15L
        const val RETRY_BASE_DELAY_MS: Long = 25L
        const val MAX_ATTEMPTS: Int = 6
    }
}

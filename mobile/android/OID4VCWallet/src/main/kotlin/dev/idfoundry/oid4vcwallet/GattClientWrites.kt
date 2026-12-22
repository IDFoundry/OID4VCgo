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
 *
 * A write whose callback reports `GATT_CONNECTION_CONGESTED` (143) has
 * been sent: Bluedroid reports it when L2CAP accepted the Write Command
 * and the channel congested on it (a write refused while congested fails
 * with `GATT_INTERNAL_ERROR`, 129, instead). The chunks of one message
 * carry no sequence numbers (ISO/IEC 18013-5 §8.3.3.1.1.6, [BleChunks]),
 * so sending that chunk again would corrupt the message on the other
 * side. It counts as sent, and the next chunk waits [congestionBackoffMs]
 * for the channel to drain. Only a write the stack refused to queue
 * ([GattWriteEnqueue.Busy]) is tried again.
 */
internal class GattClientWrites(
    private val paceMs: Long,
    private val retryDelayMs: (attempt: Int) -> Long = { attempt -> RETRY_BASE_DELAY_MS * attempt },
    private val maxAttempts: Int = MAX_ATTEMPTS,
    private val congestionBackoffMs: Long = CONGESTION_BACKOFF_MS,
    private val now: () -> Long = { System.nanoTime() / 1_000_000 },
    private val pause: suspend (Long) -> Unit = { delay(it) },
) {
    /** A confirmed write: when it was queued, and whether its callback reported the channel congested. */
    private class Written(val startedAtMs: Long, val congested: Boolean)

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
        var previous: Written? = null
        for (chunk in chunks) {
            previous?.let { last ->
                if (last.congested) {
                    // The channel congested on the last chunk: let it drain, unless the session is already over.
                    checkReady()
                    pause(congestionBackoffMs)
                } else if (paceMs > 0) {
                    val remaining = paceMs - (now() - last.startedAtMs)
                    if (remaining > 0) pause(remaining)
                }
            }
            previous = writeChunk(chunk, checkReady, enqueue, awaitStatus)
        }
    }

    /** Writes a single [value], trying again, up to [maxAttempts] times, while the stack is busy. */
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
    ): Written {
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
                    if (status == BluetoothGatt.GATT_SUCCESS) return Written(startedAt, congested = false)
                    // Sent, from a channel now congested: never written again (see the class comment).
                    if (status == BluetoothGatt.GATT_CONNECTION_CONGESTED) return Written(startedAt, congested = true)
                    checkReady()
                    throw ProximityTransportException("writing failed ($status)")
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
            // Busy: nothing was queued, so the same value can go again.
            checkReady()
            pause(retryDelayMs(attempt))
        }
        error("unreachable")
    }

    companion object {
        /** Minimum interval between consecutive pre-Android 13 `WRITE_TYPE_NO_RESPONSE` chunks. */
        const val PRE_TIRAMISU_PACE_MS: Long = 15L

        /** Base of the linear backoff between attempts to queue a write the stack reported busy. */
        const val RETRY_BASE_DELAY_MS: Long = 25L
        const val MAX_ATTEMPTS: Int = 6

        /** How long the next chunk waits after one whose callback reported the channel congested. */
        const val CONGESTION_BACKOFF_MS: Long = 50L
    }
}

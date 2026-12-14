package dev.idfoundry.oid4vcwallet

import java.io.IOException

/** Routes GATT callbacks before and after a session commits to one peer. */
internal class GattServerDispatch<ID : Any, C>(private val state: C, private val data: C) {
    private val reassembler = BleChunks.Reassembler()

    fun write(
        peer: ID?, from: ID, characteristic: C, value: ByteArray,
        candidate: () -> Unit, message: (ByteArray) -> Unit, fail: (ProximityTransportException) -> Unit,
    ) {
        if (peer == null) {
            candidate()
        } else if (from == peer) {
            when (characteristic) {
                state -> if (value.contentEquals(byteArrayOf(GattCharacteristics.STATE_END))) {
                    fail(ProximityTransportException("the other device ended the session", peerEnded = true))
                }
                data -> try {
                    reassembler.add(value)?.let(message)
                } catch (e: IOException) {
                    fail(ProximityTransportException("a malformed chunk: ${e.message}", cause = e))
                }
            }
        }
    }

    fun disconnect(peer: ID?, from: ID, candidate: () -> Unit, committed: () -> Unit) {
        if (peer == null) candidate() else if (peer == from) committed()
    }
}

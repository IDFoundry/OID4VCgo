package dev.idfoundry.oid4vcwallet

import org.junit.Assert.assertEquals
import org.junit.Test

class GattServerDispatchTest {
    @Test fun twoPeersShareTheServer() {
        val dispatch = GattServerDispatch<Int, String>("state", "data")
        var peer: Int? = null
        val candidates = mutableListOf<Int>()
        val messages = mutableListOf<List<Byte>>()
        var ends = 0
        fun write(from: Int, characteristic: String, vararg bytes: Byte) =
            dispatch.write(peer, from, characteristic, bytes, { candidates += from }, { messages += it.toList() }, { ends++ })
        fun disconnect(from: Int) = dispatch.disconnect(peer, from, { candidates.remove(from) }, { ends++ })

        write(1, "state", 1)
        write(2, "state", 1)
        assertEquals(listOf(1, 2), candidates)
        disconnect(2)
        assertEquals(listOf(1), candidates)
        peer = 1
        write(1, "data", 1, 10)
        write(2, "data", 0, 90)
        write(2, "state", 2)
        disconnect(2)
        write(1, "data", 0, 11)
        assertEquals(listOf(listOf<Byte>(10, 11)), messages)
        assertEquals(0, ends)
        write(1, "state", 2)
        assertEquals(1, ends)
        disconnect(1)
        assertEquals(2, ends)
    }
}

package dev.idfoundry.oid4vcwallet

import android.bluetooth.BluetoothGatt
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class GattClientWritesTest {
    @Test
    fun noPacingOnModernAndroid() = runTest {
        var clock = 1_000L
        val pauses = mutableListOf<Long>()
        val sent = mutableListOf<ByteArray>()
        val writer = GattClientWrites(
            paceMs = 0L,
            now = { clock },
            pause = { pauses += it; clock += it },
        )

        val chunks = listOf(byteArrayOf(1, 2), byteArrayOf(1, 3), byteArrayOf(0, 4))
        writer.sendChunks(
            chunks = chunks,
            checkReady = {},
            enqueue = { sent += it; GattWriteEnqueue.Queued },
            awaitStatus = { BluetoothGatt.GATT_SUCCESS },
        )

        assertTrue("API 33+ writes should not be paced", pauses.isEmpty())
        assertEquals(chunks.size, sent.size)
        chunks.forEachIndexed { i, expected -> assertArrayEquals(expected, sent[i]) }
    }

    @Test
    fun pacesConsecutiveChunksBeforeTiramisu() = runTest {
        var clock = 1_000L
        val pauses = mutableListOf<Long>()
        val writeTimes = mutableListOf<Long>()
        val writer = GattClientWrites(
            paceMs = 15L,
            now = { clock },
            pause = { pauses += it; clock += it },
        )

        writer.sendChunks(
            chunks = listOf(byteArrayOf(1, 1), byteArrayOf(1, 2), byteArrayOf(0, 3)),
            checkReady = {},
            enqueue = {
                writeTimes += clock
                GattWriteEnqueue.Queued
            },
            awaitStatus = {
                // Immediate local callback, as Bluedroid delivers for WRITE_TYPE_NO_RESPONSE.
                clock += 1L
                BluetoothGatt.GATT_SUCCESS
            },
        )

        assertEquals(listOf(14L, 14L), pauses)
        assertEquals(listOf(1_000L, 1_015L, 1_030L), writeTimes)
    }

    @Test
    fun skipsPacingPauseWhenCallbackAlreadyTookLongerThanPace() = runTest {
        var clock = 1_000L
        val pauses = mutableListOf<Long>()
        val writer = GattClientWrites(
            paceMs = 15L,
            now = { clock },
            pause = { pauses += it; clock += it },
        )

        writer.sendChunks(
            chunks = listOf(byteArrayOf(1, 1), byteArrayOf(0, 2)),
            checkReady = {},
            enqueue = { GattWriteEnqueue.Queued },
            awaitStatus = {
                clock += 20L
                BluetoothGatt.GATT_SUCCESS
            },
        )

        assertTrue(pauses.isEmpty())
    }

    @Test
    fun takesCongestedChunkAsSentAndBacksOffBeforeTheNext() = runTest {
        var clock = 1_000L
        val pauses = mutableListOf<Long>()
        val sent = mutableListOf<ByteArray>()
        val statuses = ArrayDeque(listOf(BluetoothGatt.GATT_CONNECTION_CONGESTED, BluetoothGatt.GATT_SUCCESS))
        val writer = GattClientWrites(
            paceMs = 15L,
            now = { clock },
            pause = { pauses += it; clock += it },
        )

        writer.sendChunks(
            chunks = listOf(byteArrayOf(1, 10), byteArrayOf(0, 20)),
            checkReady = {},
            enqueue = { sent += it; GattWriteEnqueue.Queued },
            awaitStatus = {
                clock += 1L
                statuses.removeFirst()
            },
        )

        // Chunk 0 went out once: 143 means L2CAP took it and congested. The
        // congestion backoff, not the 14 ms pacing remainder, precedes chunk 1.
        assertEquals(listOf(10, 20), sent.map { it[1].toInt() })
        assertEquals(listOf(GattClientWrites.CONGESTION_BACKOFF_MS), pauses)
        assertTrue(statuses.isEmpty())
    }

    @Test
    fun backsOffAfterCongestionOnModernAndroidToo() = runTest {
        var clock = 1_000L
        val pauses = mutableListOf<Long>()
        val sent = mutableListOf<ByteArray>()
        val statuses = ArrayDeque(
            listOf(BluetoothGatt.GATT_CONNECTION_CONGESTED, BluetoothGatt.GATT_SUCCESS, BluetoothGatt.GATT_SUCCESS),
        )
        val writer = GattClientWrites(
            paceMs = 0L,
            now = { clock },
            pause = { pauses += it; clock += it },
        )

        writer.sendChunks(
            chunks = listOf(byteArrayOf(1, 1), byteArrayOf(1, 2), byteArrayOf(0, 3)),
            checkReady = {},
            enqueue = { sent += it; GattWriteEnqueue.Queued },
            awaitStatus = { statuses.removeFirst() },
        )

        // One backoff after the congested chunk; the unpaced chunks after it run back-to-back.
        assertEquals(listOf(1, 2, 3), sent.map { it[1].toInt() })
        assertEquals(listOf(GattClientWrites.CONGESTION_BACKOFF_MS), pauses)
    }

    @Test
    fun doesNotRepeatASingleWriteReportedCongested() = runTest {
        val pauses = mutableListOf<Long>()
        var attempts = 0
        val writer = GattClientWrites(
            paceMs = 0L,
            pause = { pauses += it },
        )

        writer.writeOne(
            value = byteArrayOf(GattCharacteristics.STATE_START),
            checkReady = {},
            enqueue = {
                attempts++
                GattWriteEnqueue.Queued
            },
            awaitStatus = { BluetoothGatt.GATT_CONNECTION_CONGESTED },
        )

        // A second State 0x01 would be a second message to the server.
        assertEquals(1, attempts)
        assertTrue(pauses.isEmpty())
    }

    @Test
    fun retriesOnTransientBusyAndSucceeds() = runTest {
        var clock = 0L
        val pauses = mutableListOf<Long>()
        val results = ArrayDeque(listOf(GattWriteEnqueue.Busy, GattWriteEnqueue.Busy, GattWriteEnqueue.Queued))
        val writer = GattClientWrites(
            paceMs = 0L,
            now = { clock },
            pause = { pauses += it; clock += it },
        )

        writer.writeOne(
            value = byteArrayOf(GattCharacteristics.STATE_START),
            checkReady = {},
            enqueue = { results.removeFirst() },
            awaitStatus = { BluetoothGatt.GATT_SUCCESS },
        )

        assertEquals(listOf(25L, 50L), pauses)
        assertTrue(results.isEmpty())
    }

    @Test
    fun failsImmediatelyOnNonTransientFailure() = runTest {
        val pauses = mutableListOf<Long>()
        var attempts = 0
        val writer = GattClientWrites(
            paceMs = 15L,
            pause = { pauses += it },
        )

        try {
            writer.writeOne(
                value = byteArrayOf(1),
                checkReady = {},
                enqueue = {
                    attempts++
                    GattWriteEnqueue.Failed
                },
                awaitStatus = { BluetoothGatt.GATT_SUCCESS },
            )
            fail("expected failure")
        } catch (e: ProximityTransportException) {
            assertEquals("a write couldn't be sent", e.message)
        }
        assertEquals(1, attempts)
        assertTrue(pauses.isEmpty())

        attempts = 0
        try {
            writer.writeOne(
                value = byteArrayOf(1),
                checkReady = {},
                enqueue = {
                    attempts++
                    GattWriteEnqueue.Queued
                },
                awaitStatus = { BluetoothGatt.GATT_FAILURE },
            )
            fail("expected failure")
        } catch (e: ProximityTransportException) {
            assertEquals("writing failed (${BluetoothGatt.GATT_FAILURE})", e.message)
        }
        assertEquals(1, attempts)
        assertTrue(pauses.isEmpty())
    }

    @Test
    fun failsWithoutRetryWhenConfirmationTimesOut() = runTest {
        val pauses = mutableListOf<Long>()
        var attempts = 0
        val writer = GattClientWrites(
            paceMs = 15L,
            pause = { pauses += it },
        )

        try {
            writer.writeOne(
                value = byteArrayOf(1),
                checkReady = {},
                enqueue = {
                    attempts++
                    GattWriteEnqueue.Queued
                },
                awaitStatus = { null },
            )
            fail("expected timeout failure")
        } catch (e: ProximityTransportException) {
            assertEquals("writing wasn't confirmed", e.message)
        }
        assertEquals(1, attempts)
        assertTrue(pauses.isEmpty())
    }

    @Test
    fun throwsAfterExhaustingBusyRetries() = runTest {
        val pauses = mutableListOf<Long>()
        var attempts = 0
        val writer = GattClientWrites(
            paceMs = 0L,
            maxAttempts = 3,
            pause = { pauses += it },
        )

        try {
            writer.writeOne(
                value = byteArrayOf(1),
                checkReady = {},
                enqueue = {
                    attempts++
                    GattWriteEnqueue.Busy
                },
                awaitStatus = { BluetoothGatt.GATT_SUCCESS },
            )
            fail("expected busy failure")
        } catch (e: ProximityTransportException) {
            assertEquals("a write couldn't be sent", e.message)
        }
        assertEquals(3, attempts)
        assertEquals(listOf(25L, 50L), pauses)
    }

    @Test
    fun stopsBeforeBackingOffWhenBluetoothTurnsOffOnACongestedChunk() = runTest {
        val pauses = mutableListOf<Long>()
        val sent = mutableListOf<ByteArray>()
        var bluetoothOff = false
        val writer = GattClientWrites(
            paceMs = 15L,
            pause = { pauses += it },
        )

        try {
            writer.sendChunks(
                chunks = listOf(byteArrayOf(1, 1), byteArrayOf(0, 2)),
                checkReady = {
                    if (bluetoothOff) throw ProximityTransportException(BLUETOOTH_OFF, bluetoothUnavailable = true)
                },
                enqueue = { sent += it; GattWriteEnqueue.Queued },
                awaitStatus = {
                    bluetoothOff = true
                    BluetoothGatt.GATT_CONNECTION_CONGESTED
                },
            )
            fail("expected Bluetooth off failure")
        } catch (e: ProximityTransportException) {
            assertTrue(e.bluetoothUnavailable)
        }
        assertEquals(1, sent.size)
        assertTrue(pauses.isEmpty())
    }
}

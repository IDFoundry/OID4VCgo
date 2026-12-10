package dev.idfoundry.oid4vcwallet

import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyProperties
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.util.UUID

private const val RECORD_A = """{"id":"a"}"""
private const val RECORD_A2 = """{"id":"a","v":2}"""
private const val RECORD_B = """{"id":"b"}"""

@RunWith(AndroidJUnit4::class)
class FileCredentialStoreTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val dirs = mutableListOf<File>()
    private val alias = "org.idfoundry.oid4vcgo.test.store.${System.nanoTime()}"

    private fun store(dir: File = File(context.cacheDir, "store-${UUID.randomUUID()}").also { dirs += it }) =
        FileCredentialStore(dir, FileCredentialStore.Options(keyAlias = alias))

    @After
    fun cleanUp() {
        FileCredentialStore.keystoreFault = null
        dirs.forEach { it.deleteRecursively() }
        java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(alias)
    }

    /** By default the store's key is made on first use, in the TEE: StrongBox is slow. */
    @Test
    fun keyInTheTEEByDefault() {
        val s = store()
        assertNull("no key before first use", s.keySecurityLevel())
        s.put("a", RECORD_A.toByteArray())
        val emulator = Build.FINGERPRINT.contains("generic") || Build.HARDWARE.contains("ranchu") || Build.HARDWARE.contains("goldfish")
        if (!emulator) assertEquals(KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT, s.keySecurityLevel())
        assertArrayEquals(RECORD_A.toByteArray(), s.record("a"))
    }

    @Test
    fun keyUnlockPolicy() {
        for (protection in FileCredentialStore.Protection.entries) {
            val dir = File(context.cacheDir, "store-${UUID.randomUUID()}").also { dirs += it }
            val keyAlias = "$alias-${protection.name}"
            val s = FileCredentialStore(dir, FileCredentialStore.Options(keyAlias = keyAlias, protection = protection))
            val keys = java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            try {
                val expected = protection == FileCredentialStore.Protection.WHEN_UNLOCKED
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    assertEquals(expected, s.keySpec(null).isUnlockedDeviceRequired)
                }
                // The floor emulator must generate and use both configurations
                // after first unlock, without calling the API 28 methods.
                s.put("a", RECORD_A.toByteArray())
                assertArrayEquals(RECORD_A.toByteArray(), s.record("a"))
                if (Build.VERSION.SDK_INT >= 36 && Build.VERSION.SDK_INT_FULL >= Build.VERSION_CODES_FULL.BAKLAVA_1) {
                    val key = keys.getKey(keyAlias, null)
                    val info = javax.crypto.SecretKeyFactory.getInstance(key.algorithm, "AndroidKeyStore")
                        .getKeySpec(key as javax.crypto.SecretKey, android.security.keystore.KeyInfo::class.java) as android.security.keystore.KeyInfo
                    assertEquals(expected, info.isUnlockedDeviceRequired)
                }
            } finally {
                keys.deleteEntry(keyAlias)
            }
        }
    }

    /** PREFERRED makes the key in StrongBox where the device has it, else the TEE. */
    @Test
    fun keyInStrongBoxWherePresent() {
        val dir = File(context.cacheDir, "store-${UUID.randomUUID()}").also { dirs += it }
        val s = FileCredentialStore(dir, FileCredentialStore.Options(keyAlias = alias, strongBox = AndroidKeystoreKeyStore.StrongBox.PREFERRED))
        assertNull("no key before first use", s.keySecurityLevel())
        s.put("a", RECORD_A.toByteArray())
        val level = s.keySecurityLevel()
        val strongBox = context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        val emulator = Build.FINGERPRINT.contains("generic") || Build.HARDWARE.contains("ranchu") || Build.HARDWARE.contains("goldfish")
        val expected = when {
            // Android 11 and below report secure hardware, not which.
            strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> KeyProperties.SECURITY_LEVEL_STRONGBOX
            emulator -> level // an emulator's Keystore may be software
            else -> KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
        }
        assertEquals("StrongBox present: $strongBox", expected, level)
        assertArrayEquals(RECORD_A.toByteArray(), s.record("a"))
    }

    /** StrongBox is required only where the device has it; elsewhere the store can't make its key, and says so as a StoreException. */
    @Test
    fun keyStrongBoxRequired() {
        val dir = File(context.cacheDir, "store-${UUID.randomUUID()}").also { dirs += it }
        val s = FileCredentialStore(dir, FileCredentialStore.Options(keyAlias = alias, strongBox = AndroidKeystoreKeyStore.StrongBox.REQUIRED))
        val strongBox = context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        val result = runCatching { s.put("a", RECORD_A.toByteArray()) }
        assertEquals("StrongBox present: $strongBox", strongBox, result.isSuccess)
        if (!strongBox) {
            assertTrue("a StoreException, not ${result.exceptionOrNull()}", result.exceptionOrNull() is StoreException)
            assertNull("no key left behind", s.keySecurityLevel())
        }
    }

    /** OFF, the default, makes the key in the TEE (software on an emulator). */
    @Test
    fun keyStrongBoxOff() {
        val dir = File(context.cacheDir, "store-${UUID.randomUUID()}").also { dirs += it }
        val s = FileCredentialStore(dir, FileCredentialStore.Options(keyAlias = alias, strongBox = AndroidKeystoreKeyStore.StrongBox.OFF))
        s.put("a", RECORD_A.toByteArray())
        assertTrue(s.keySecurityLevel() != KeyProperties.SECURITY_LEVEL_STRONGBOX)
    }

    @Test
    fun records() {
        val s = store()
        assertTrue(s.records().isEmpty())
        assertNull(s.record("a"))
        s.put("a", RECORD_A.toByteArray())
        s.put("b-2_c", RECORD_B.toByteArray())
        s.put("a", RECORD_A2.toByteArray())
        assertArrayEquals(RECORD_A2.toByteArray(), s.record("a"))
        assertEquals(2, s.records().size)
        s.delete("a")
        s.delete("a")
        assertNull(s.record("a"))
    }

    @Test
    fun compareAndSwap() {
        val s = store()
        val a = RECORD_A.toByteArray()
        val b = RECORD_A2.toByteArray()
        assertNull("swapped into nothing", s.compareAndSwap("a", a, b))
        assertNull(s.record("a"))
        assertNull(s.compareAndSwap("a", null, a))
        assertArrayEquals(a, s.record("a"))
        assertArrayEquals("swapped over another record", a, s.compareAndSwap("a", b, "{}".toByteArray()))
        assertArrayEquals(a, s.record("a"))
        assertArrayEquals(a, s.compareAndSwap("a", a, b))
        assertArrayEquals(b, s.record("a"))
        assertArrayEquals(b, s.compareAndSwap("a", b, null))
        assertNull(s.record("a"))
        assertTrue(s.records().isEmpty())
    }

    /**
     * Stores open on one directory swap atomically between them: of
     * concurrent read-and-swap loops, none loses another's write.
     */
    @Test
    fun compareAndSwapAcrossStores() {
        val dir = File(context.cacheDir, "store-${UUID.randomUUID()}").also { dirs += it }
        val stores = List(4) { store(dir) }
        stores[0].put("counter", "0".toByteArray())
        val rounds = 25
        val threads = List(stores.size * 2) { i ->
            Thread {
                val s = stores[i % stores.size]
                repeat(rounds) {
                    while (true) {
                        val current = s.record("counter")!!
                        val next = (current.decodeToString().toInt() + 1).toString().toByteArray()
                        if (s.compareAndSwap("counter", current, next).contentEquals(current)) break
                    }
                }
            }.apply { start() }
        }
        threads.forEach { it.join() }
        assertEquals((threads.size * rounds).toString(), stores[1].record("counter")!!.decodeToString())
        assertEquals("only the record is listed, not the lock file", 1, stores[1].records().size)
    }

    /** IDs name files: anything that could leave the directory is refused. */
    @Test
    fun refusesMalformedIDs() {
        val s = store()
        for (id in listOf("", "../x", "a/b", "a.json", "é")) {
            try {
                s.put(id, "{}".toByteArray())
                fail("accepted $id")
            } catch (e: StoreException) {
                // As expected.
            }
        }
    }

    /** On disk a record is ciphertext, bound to its ID: altered or moved, it doesn't decrypt. */
    @Test
    fun encryptedAtRest() {
        val s = store()
        val secret = """{"family_name":"Doe"}"""
        s.put("a", secret.toByteArray())
        val file = File(s.directory, "a.rec")
        assertFalse("the claims are in the clear", file.readBytes().decodeToString().contains("Doe"))

        file.copyTo(File(s.directory, "b.rec"))
        expectStoreFailure { s.record("b") }

        val bytes = file.readBytes()
        bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 1).toByte()
        file.writeBytes(bytes)
        expectStoreFailure { s.record("a") }

        // One record that doesn't decrypt doesn't hide the others.
        s.put("c", """{"id":"c"}""".toByteArray())
        assertEquals(listOf("""{"id":"c"}"""), s.records().map { it.decodeToString() })
    }

    /**
     * Records past 64 KB, as an mdoc with a portrait is, round-trip:
     * API 28's Keymaster 3 (the LG G6's) gets a single AES-GCM operation
     * of 80 KB wrong. Run on such a device as well as a recent one.
     */
    @Test
    fun largeRecords() {
        val s = store()
        val sizes = listOf(1024, 65536, 65537, 81919, 81920, 81921, 204800)
        for (size in sizes) {
            val record = ByteArray(size) { (it * 31 + size).toByte() }
            val id = "r$size"
            s.put(id, record)
            val file = File(s.directory, "$id.rec")
            // Version, the wrapped key (IV, key, tag), the record's IV, the ciphertext and its tag: 89 + n.
            assertEquals("record $size's file", 1 + 12 + 32 + 16 + 12 + size + 16, file.length().toInt())
            assertEquals("record $size's version", 2, file.readBytes()[0].toInt())
            assertArrayEquals("record $size", record, s.record(id))
        }
        assertEquals(sizes.size, s.records().size)
        assertTrue(s.unreadableRecordIDs().isEmpty())
    }

    /** A record that doesn't decrypt is reported by its ID, so the app can have its credential received again. */
    @Test
    fun reportsUnreadableRecords() {
        val s = store()
        s.put("a", RECORD_A.toByteArray())
        s.put("b", RECORD_B.toByteArray())
        val file = File(s.directory, "a.rec")
        val bytes = file.readBytes()
        bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 1).toByte()
        file.writeBytes(bytes)

        try {
            s.record("a")
            fail("read a record that isn't intact")
        } catch (e: UnreadableRecordException) {
            assertEquals("a", e.id)
        }
        assertEquals(listOf("a"), s.unreadableRecordIDs())
        assertEquals(listOf(RECORD_B), s.records().map { it.decodeToString() })
        s.delete("a")
        assertTrue(s.unreadableRecordIDs().isEmpty())
    }

    /**
     * A record written as 0.19.0 wrote it, in a single doFinal, either
     * reads back intact or is reported unreadable: never as other bytes.
     */
    @Test
    fun recordsWrittenInOneOperation() {
        val s = store()
        s.put("k", "{}".toByteArray()) // makes the store's key
        val key = java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.getKey(alias, null) as javax.crypto.SecretKey
        for (size in listOf(1024, 65536, 65537, 81920, 81921, 204800)) {
            val record = ByteArray(size) { (it * 7 + size).toByte() }
            val id = "old$size"
            val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, key)
            cipher.updateAAD(id.toByteArray())
            File(s.directory, "$id.rec").writeBytes(byteArrayOf(1) + cipher.iv + cipher.doFinal(record))
            val read = try {
                s.record(id)
            } catch (e: UnreadableRecordException) {
                null
            }
            android.util.Log.i("FileCredentialStoreTest", "a $size-byte record written in one operation: ${if (read == null) "unreadable" else "readable"}")
            if (read != null) assertArrayEquals("record $size", record, read)
            assertEquals(read == null, id in s.unreadableRecordIDs())
        }
    }

    /**
     * A record the Keystore key encrypted itself, in pieces as the Keymaster
     * gets right, reads back; replaced, it's written in the current form.
     */
    @Test
    fun readsRecordsTheKeystoreKeyEncrypted() {
        val s = store()
        val record = ByteArray(204800) { (it * 13).toByte() }
        val file = writeVersion1(s, "old", record)

        assertArrayEquals(record, s.record("old"))
        s.put("old", s.record("old")!!)
        assertEquals(2, file.readBytes()[0].toInt())
        assertArrayEquals(record, s.record("old"))
    }

    /**
     * A record in a format newer than this library reads isn't damaged:
     * it's kept and listed apart, never as one to delete. A malformed one
     * of a known format is damaged.
     */
    @Test
    fun keepsRecordsInNewerFormats() {
        val s = store()
        s.put("a", RECORD_A.toByteArray())
        val newer = File(s.directory, "newer.rec").apply { writeBytes(byteArrayOf(3) + ByteArray(120) { it.toByte() }) }
        val newerBytes = newer.readBytes()
        File(s.directory, "short.rec").writeBytes(byteArrayOf(2, 1, 2, 3))

        try {
            s.record("newer")
            fail("read a record in a newer format")
        } catch (e: UnsupportedRecordFormatException) {
            assertEquals("newer", e.id)
            assertEquals(3, e.version)
        }
        assertEquals(listOf(RECORD_A), s.records().map { it.decodeToString() })
        assertEquals(listOf("newer"), s.unsupportedRecordIDs())
        assertEquals(listOf("short"), s.unreadableRecordIDs())
        assertArrayEquals("the newer record was changed", newerBytes, newer.readBytes())
    }

    /**
     * A Keystore decryption that comes back too short — as the LG G6's
     * returns 64 KB of an 80 KB record, its tag verified — is refused, not
     * returned, and the record isn't reported as damaged: it may be intact.
     */
    @Test
    fun refusesKeystoreReadsCutShort() {
        val s = store()
        val old = ByteArray(1024) { it.toByte() }
        writeVersion1(s, "old", old)
        s.put("new", """{"id":"new"}""".toByteArray())
        val files = listOf("old", "new").associateWith { File(s.directory, "$it.rec").readBytes() }

        FileCredentialStore.keystoreFault = { it.copyOf(it.size - 1) }
        for (id in listOf("old", "new")) {
            try {
                s.record(id)
                fail("returned a record $id cut short")
            } catch (e: UnreadableRecordException) {
                fail("reported record $id as damaged")
            } catch (e: StoreException) {
                // As expected.
            }
        }
        assertTrue(s.records().isEmpty())
        assertTrue(s.unreadableRecordIDs().isEmpty())

        FileCredentialStore.keystoreFault = null
        for ((id, bytes) in files) assertArrayEquals("record $id was changed", bytes, File(s.directory, "$id.rec").readBytes())
        assertArrayEquals(old, s.record("old"))
    }

    /** A record the device can't read just now — its Keystore key refused, as while locked — isn't reported as damaged. */
    @Test
    fun aLockedKeystoreIsntDamage() {
        val s = store()
        s.put("a", RECORD_A.toByteArray())
        FileCredentialStore.keystoreFault = { throw android.security.keystore.UserNotAuthenticatedException("locked") }
        for (read in listOf<() -> Any?>({ s.record("a") }, { s.records() }, { s.unreadableRecordIDs() })) {
            try {
                read()
                fail("read while the Keystore refused its key")
            } catch (e: android.security.keystore.UserNotAuthenticatedException) {
                // As expected: not a StoreException, so not a damaged record.
            }
        }
        FileCredentialStore.keystoreFault = null
        assertArrayEquals(RECORD_A.toByteArray(), s.record("a"))
    }

    /** A replacement that doesn't read back fails, and the record it would replace stays. */
    @Test
    fun aFailedReplacementKeepsTheRecord() {
        val s = store()
        val old = """{"id":"a","v":1}""".toByteArray()
        val new = RECORD_A2.toByteArray()
        s.put("a", old)
        val file = File(s.directory, "a.rec")
        val bytes = file.readBytes()

        // The record's key, unwrapped wrong: the new record doesn't decrypt.
        FileCredentialStore.keystoreFault = { it.copyOf().also { k -> k[0] = (k[0].toInt() xor 1).toByte() } }
        for (replace in listOf({ s.put("a", new) }, { s.compareAndSwap("a", old, new) })) {
            try {
                replace()
                fail("replaced a record with one that doesn't read back")
            } catch (e: StoreException) {
                // As expected.
            }
        }
        FileCredentialStore.keystoreFault = null
        assertArrayEquals(bytes, file.readBytes())
        assertArrayEquals(old, s.record("a"))
    }

    /** Counts the Keystore decryptions [body] makes: one per record key unwrapped. */
    private fun unwraps(body: () -> Unit): Int {
        var n = 0
        FileCredentialStore.keystoreFault = { n++; it }
        try {
            body()
        } finally {
            FileCredentialStore.keystoreFault = null
        }
        return n
    }

    /** Listing by ID reads and decrypts only the records whose IDs it accepts. */
    @Test
    fun recordsByIDOpenOnlyThose() {
        val s = store()
        s.put("a", RECORD_A.toByteArray())
        s.put("b", RECORD_B.toByteArray())
        s.put("deferred-x", """{"kind":"deferred"}""".toByteArray())
        var got: List<String> = emptyList()
        assertEquals(1, unwraps { got = s.records { it.startsWith("deferred-") }.map { r -> r.decodeToString() } })
        assertEquals(listOf("""{"kind":"deferred"}"""), got)
        assertEquals(2, unwraps { got = s.records { !it.startsWith("deferred-") }.map { r -> r.decodeToString() } })
        assertEquals(listOf(RECORD_A, RECORD_B), got)
        assertEquals(3, unwraps { s.records() })
    }

    /**
     * Under WHEN_UNLOCKED every read asks the Keystore: no record key is
     * held, so none opens a record while the Keystore key refuses.
     */
    @Test
    fun whenUnlockedHoldsNoRecordKey() {
        val s = store()
        s.put("a", RECORD_A.toByteArray())
        s.put("b", RECORD_B.toByteArray())
        assertEquals(2, unwraps { s.records() })
        assertEquals(2, unwraps { s.records() })
    }

    /**
     * Under AFTER_FIRST_UNLOCK the store holds the record keys it has
     * unwrapped: a record read again, or just written and read back,
     * needs no Keystore call; one rewritten by another store has another
     * wrapped key, so is unwrapped afresh; a deleted one's key is dropped.
     */
    @Test
    fun afterFirstUnlockHoldsRecordKeys() {
        val dir = File(context.cacheDir, "store-${UUID.randomUUID()}").also { dirs += it }
        val options = FileCredentialStore.Options(protection = FileCredentialStore.Protection.AFTER_FIRST_UNLOCK, keyAlias = alias)
        val s = FileCredentialStore(dir, options)
        s.put("a", RECORD_A.toByteArray())
        s.put("b", RECORD_B.toByteArray())
        assertEquals("read back on put, so held", 0, unwraps { s.records() })
        assertEquals(0, unwraps { assertArrayEquals(RECORD_A.toByteArray(), s.record("a")) })

        FileCredentialStore(dir, options).put("a", RECORD_A2.toByteArray())
        assertEquals(1, unwraps { assertArrayEquals(RECORD_A2.toByteArray(), s.record("a")) })
        assertEquals(0, unwraps { s.records() })

        s.delete("b")
        s.compareAndSwap("a", RECORD_A2.toByteArray(), null)
        assertTrue(s.records().isEmpty())
    }

    /** A lock signal the test locks and unlocks. */
    private class TestLockSignal(private val watches: Boolean = true) : LockSignal {
        @Volatile var unlocked = true
        var onLock: (() -> Unit)? = null
        override val isUnlocked: Boolean get() = unlocked
        override fun watch(onLock: () -> Unit): Boolean {
            if (watches) this.onLock = onLock
            return watches
        }

        fun lock() {
            unlocked = false
            onLock?.invoke()
        }
    }

    private fun storeWith(signal: LockSignal): FileCredentialStore =
        FileCredentialStore(
            File(context.cacheDir, "store-${UUID.randomUUID()}").also { dirs += it },
            FileCredentialStore.Options(keyAlias = alias, lockSignal = signal),
        )

    /**
     * Under WHEN_UNLOCKED with a lock signal the store holds the record
     * keys it unwraps while the device is unlocked, drops them when it
     * locks, holds none while it's locked, and holds them again once it's
     * unlocked.
     */
    @Test
    fun whenUnlockedWithALockSignalHoldsRecordKeysUntilLocked() {
        val signal = TestLockSignal()
        val s = storeWith(signal)
        s.put("a", RECORD_A.toByteArray())
        s.put("b", RECORD_B.toByteArray())
        assertEquals("read back on put, so held", 0, unwraps { s.records() })

        signal.lock()
        assertEquals("dropped on locking", 2, unwraps { s.records() })
        assertEquals("none held while locked", 2, unwraps { s.records() })

        signal.unlocked = true
        assertEquals(2, unwraps { s.records() })
        assertEquals(0, unwraps { assertArrayEquals(RECORD_A.toByteArray(), s.record("a")) })
    }

    /** A device the signal reports locked uses no key held, though it never said it locked. */
    @Test
    fun whenUnlockedUsesNoHeldKeyWhileLocked() {
        val signal = TestLockSignal()
        val s = storeWith(signal)
        s.put("a", RECORD_A.toByteArray())
        signal.unlocked = false
        assertEquals(1, unwraps { s.record("a") })
        signal.unlocked = true
        assertEquals("the held key was dropped", 1, unwraps { s.record("a") })
        assertEquals(0, unwraps { s.record("a") })
    }

    /** A signal that can't watch for the device locking leaves the store holding no record key. */
    @Test
    fun whenUnlockedWithASignalThatCantWatchHoldsNone() {
        val s = storeWith(TestLockSignal(watches = false))
        s.put("a", RECORD_A.toByteArray())
        assertEquals(1, unwraps { s.records() })
        assertEquals(1, unwraps { s.records() })
    }

    /** A key unwrapped while the device locks isn't held after the drop. */
    @Test
    fun aKeyUnwrappedAsTheDeviceLocksIsntHeld() {
        val signal = TestLockSignal()
        val s = storeWith(signal)
        s.put("a", RECORD_A.toByteArray())
        signal.lock()
        signal.unlocked = true
        FileCredentialStore.keystoreFault = { signal.onLock?.invoke(); it }
        assertArrayEquals(RECORD_A.toByteArray(), s.record("a"))
        FileCredentialStore.keystoreFault = null
        assertEquals(1, unwraps { s.record("a") })
        assertEquals(0, unwraps { s.record("a") })
    }

    /** The device's lock signal is one per process, and watches. */
    @Test
    fun theDevicesLockSignal() {
        val signal = LockSignal.of(context)
        assertTrue(signal === LockSignal.of(context.applicationContext))
        assertTrue(signal.watch {})
    }

    /** A store whose key another store made again since it looked it up reads that store's records. */
    @Test
    fun keyMadeAgainElsewhere() {
        val dir = File(context.cacheDir, "store-${UUID.randomUUID()}").also { dirs += it }
        val s = FileCredentialStore(dir, FileCredentialStore.Options(keyAlias = alias))
        s.put("a", RECORD_A.toByteArray())
        java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(alias)
        FileCredentialStore(dir, FileCredentialStore.Options(keyAlias = alias)).put("b", RECORD_B.toByteArray())
        assertArrayEquals(RECORD_B.toByteArray(), s.record("b"))
    }

    /** A version 1 record: [record] encrypted by the store's Keystore key itself, in 4 KB pieces. */
    private fun writeVersion1(s: FileCredentialStore, id: String, record: ByteArray): File {
        s.put("k", "{}".toByteArray()) // makes the store's key
        val key = java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.getKey(alias, null) as javax.crypto.SecretKey
        val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, key)
        cipher.updateAAD(id.toByteArray())
        val out = java.io.ByteArrayOutputStream()
        var at = 0
        while (record.size - at > 4096) {
            cipher.update(record, at, 4096)?.let(out::write)
            at += 4096
        }
        out.write(cipher.doFinal(record, at, record.size - at))
        s.delete("k")
        return File(s.directory, "$id.rec").apply { writeBytes(byteArrayOf(1) + cipher.iv + out.toByteArray()) }
    }

    /** Credentials survive a new Wallet over the same directory; another key store's wallet sees their keys gone. */
    @Test
    fun acrossWallets(): Unit = runBlocking {
        TestEnv().use { env ->
            val dir = File(context.cacheDir, "store-${UUID.randomUUID()}").also { dirs += it }
            val prefix = "org.idfoundry.oid4vcgo.filestore.${System.nanoTime()}."
            val keys = AndroidKeystoreKeyStore(AndroidKeystoreKeyStore.Options(holderUserAuthentication = false, aliasPrefix = prefix))
            try {
                val first = Wallet(env.configuration, keys, store(dir), ProviderOf(env))
                val s = first.startIssuance(env.env.authorizationCodeOffer())
                s.completeAuthorization(env.approve(s.beginAuthorization()))
                val received = s.requestCredentials()
                s.close()

                val second = Wallet(env.configuration, keys, store(dir), null)
                val held = second.credentials()
                assertEquals(received.credentials.map { it.id }.toSet(), held.map { it.id }.toSet())
                assertTrue(held.all { it.holderKeyPresent == true })

                val otherKeys = AndroidKeystoreKeyStore(AndroidKeystoreKeyStore.Options(holderUserAuthentication = false, aliasPrefix = "$prefix.none."))
                val other = Wallet(env.configuration, otherKeys, store(dir), null)
                assertTrue("another key store holds none of the keys", other.credentials().all { it.holderKeyPresent == false })
            } finally {
                keys.deleteKeys(emptySet())
            }
        }
    }

    private fun expectStoreFailure(body: () -> Unit) {
        try {
            body()
            fail("read a record that isn't intact")
        } catch (e: StoreException) {
            // As expected.
        }
    }
}

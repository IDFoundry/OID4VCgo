package dev.idfoundry.oid4vcwallet

import android.annotation.SuppressLint
import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.util.Log
import androidx.annotation.VisibleForTesting
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileNotFoundException
import java.io.FileOutputStream
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.GeneralSecurityException
import java.security.KeyStore as JavaKeyStore
import java.security.MessageDigest
import java.security.ProviderException
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.locks.ReentrantLock
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.concurrent.withLock

/**
 * A credential store of files: one per credential record, in a
 * directory of the app's (`noBackupFilesDir/credentials`, by default,
 * which no backup or device transfer copies). Each record is encrypted
 * (AES-256-GCM, its ID as associated data) under a key of its own,
 * wrapped by an Android Keystore key — in the TEE, or StrongBox where
 * [Options.strongBox] asks for it —
 * that, by default, requires an unlocked device on API 28 and later — iOS's
 * complete file protection. A credential is useless without its holder
 * key, which is in this device's Keystore and can't be restored
 * elsewhere; so is a record without the store's key.
 *
 * A [directory] of your own should be one no backup copies too
 * (`noBackupFilesDir`, or excluded in the app's backup rules): a
 * restored record can't be read without the key, which isn't restored.
 * [records] skips a record it can't read, logging its ID, rather than
 * make every other credential unreadable; [record] reports why:
 * - [UnreadableRecordException]: the record is damaged (it doesn't
 *   decrypt, or is malformed), and its credential is lost.
 *   [unreadableRecordIDs] lists these: delete each and receive its
 *   credential again.
 * - [UnsupportedRecordFormatException]: the record is in a format newer
 *   than this library reads, written by a later version of the app. It's
 *   kept, never listed as damaged; [unsupportedRecordIDs] lists these.
 * - Another [StoreException]: the device read an intact record wrong
 *   (its Keystore returned too little). It's kept, and isn't listed.
 * - Any other exception, such as the Keystore refusing its key while the
 *   device is locked, comes from [records] and the lists too: nothing can
 *   be told about the records until the key works again.
 *
 * Every write takes an exclusive lock on a lock file in the directory —
 * a [java.nio.channels.FileChannel] lock, which excludes other
 * processes, inside a lock per directory, which excludes this one's
 * other threads and stores — so [compareAndSwap] is atomic across every
 * process and store using the directory. Reads take none: each record
 * is written whole and moved into place, so a reader never sees part of
 * one.
 */
public class FileCredentialStore(
    /** The directory the records are kept in. */
    public val directory: File,
    /** How the records are encrypted. */
    public val options: Options = Options(),
) : CredentialStore {
    /** When records can be read and written. */
    public enum class Protection {
        /** Unlock-bound on API 28 and later. On API 26–27 the key can work after first unlock. The default. */
        WHEN_UNLOCKED,

        /**
         * Whenever the device has been unlocked once since it started:
         * file-based encryption's credential-encrypted storage alone, as
         * iOS's "until first user authentication". For an app that must
         * read credentials while locked. The store also holds the record
         * keys it has unwrapped, in memory, so a record read again needs
         * no Keystore call: under [WHEN_UNLOCKED] it holds them only with
         * an [Options.lockSignal], as one held past the device locking
         * would open a record the Keystore key refuses to.
         */
        AFTER_FIRST_UNLOCK,
    }

    /**
     * How a [FileCredentialStore] encrypts its records: by default under a key that works only
     * while the device is unlocked on API 28 and later. API 26–27 permits use after first unlock.
     */
    public data class Options(
        /** When records can be read and written. */
        val protection: Protection = Protection.WHEN_UNLOCKED,
        /**
         * The Keystore alias of the key the records are encrypted under.
         * Deleting it makes every record unreadable. The key is made with
         * [protection] on first use, and keeps it: a store with another
         * protection needs another alias.
         */
        val keyAlias: String = FileCredentialStore.DEFAULT_KEY_ALIAS,
        /**
         * Where the key is made: by default ([AndroidKeystoreKeyStore.StrongBox.OFF])
         * the TEE. [AndroidKeystoreKeyStore.StrongBox.PREFERRED] and
         * [AndroidKeystoreKeyStore.StrongBox.REQUIRED] make it in StrongBox,
         * with the fallbacks the wallet's keys have
         * ([AndroidKeystoreKeyStore.Options.strongBox]). StrongBox is slow, and
         * the key unwraps a record's own key on every read and wraps one on
         * every write (twice per [put], which reads the record back). On a
         * Pixel 8a, listing 26 records took about 1.1 s in StrongBox and
         * 0.3 s in the TEE; on a Xiaomi 14, each StrongBox operation took
         * about 0.9 s.
         * It applies when the key is made: an existing key stays where it is
         * ([keySecurityLevel] says where). OFF by default where the wallet's
         * keys are PREFERRED, on purpose: a holder key is used once per
         * presentation, this key on every record.
         */
        val strongBox: AndroidKeystoreKeyStore.StrongBox = AndroidKeystoreKeyStore.StrongBox.OFF,
        /**
         * Under [Protection.WHEN_UNLOCKED], what tells the store the device
         * has locked ([LockSignal.of] for the device's): with it, the store
         * holds the record keys it unwraps, as under
         * [Protection.AFTER_FIRST_UNLOCK], while the device is unlocked,
         * and drops them, zeroed, when it may have locked; a record read
         * again then needs no Keystore call. Each read asks the signal
         * first, and drops the keys held rather than use them, or hold
         * one, when it says the device is locked. Without it (the
         * default), or when it can't watch, every read asks the Keystore.
         * [LockSignal.of] says how soon after locking the device's drops
         * them, and when it can't. Ignored under
         * [Protection.AFTER_FIRST_UNLOCK].
         */
        val lockSignal: LockSignal? = null,
    )

    /** This process's lock on the directory, shared by every store on it. */
    private val directoryLock: ReentrantLock

    init {
        if (!directory.isDirectory && !directory.mkdirs()) throw StoreException("can't create the store's directory")
        directoryLock = directoryLocks.computeIfAbsent(directory.canonicalPath) { ReentrantLock() }
    }

    /** Records are files: they survive the app quitting. */
    override val isDurable: Boolean get() = true

    override fun put(id: String, record: ByteArray) {
        val target = file(id)
        val sealed = sealChecked(id, record)
        withStoreLock { write(id, target, sealed) }
    }

    override fun record(id: String): ByteArray? {
        val sealed = read(file(id)) ?: return null
        return open(id, sealed)
    }

    override fun records(): List<ByteArray> = records { true }

    /** The records whose IDs [idFilter] accepts, as [records]: the others aren't read or decrypted. */
    override fun records(idFilter: (String) -> Boolean): List<ByteArray> =
        sealedRecords(idFilter).mapNotNull { (id, sealed) ->
            try {
                open(id, sealed)
            } catch (e: StoreException) {
                Log.w(TAG, "skipping credential record $id: ${e.message}")
                null
            }
        }

    /**
     * The IDs of the damaged records, which [records] skips: they don't
     * decrypt, or are malformed, and their credentials are lost. Delete
     * each and receive its credential again. A record an earlier version
     * wrote on a device whose Keystore got it wrong is one: on the LG G6
     * (API 28, Keymaster 3), a version 1 record over 80 KB was written cut
     * short. A record in a newer format isn't listed ([unsupportedRecordIDs]).
     * Throws, as [records] does, while the Keystore key can't be used.
     */
    public fun unreadableRecordIDs(): List<String> = idsFailingWith<UnreadableRecordException>()

    /**
     * The IDs of the records in a format newer than this library reads,
     * which [records] skips: a later version of the app wrote them. They're
     * kept, not damaged: a version that reads their format reads them.
     */
    public fun unsupportedRecordIDs(): List<String> = idsFailingWith<UnsupportedRecordFormatException>()

    private inline fun <reified E : StoreException> idsFailingWith(): List<String> =
        sealedRecords().mapNotNull { (id, sealed) ->
            try {
                open(id, sealed)
                null
            } catch (e: StoreException) {
                if (e is E) id else null
            }
        }

    private fun sealedRecords(idFilter: (String) -> Boolean = { true }): List<Pair<String, ByteArray>> =
        directory.listFiles { f -> f.isFile && f.name.endsWith(SUFFIX) && !f.name.startsWith(".") && idFilter(f.name.removeSuffix(SUFFIX)) }.orEmpty()
            .sortedBy { it.name }
            .mapNotNull { f -> read(f)?.let { f.name.removeSuffix(SUFFIX) to it } } // one deleted meanwhile isn't listed

    override fun delete(id: String) {
        val f = file(id)
        withStoreLock { remove(id, f) }
        forgetRecordKey(id)
    }

    override fun compareAndSwap(id: String, expected: ByteArray?, record: ByteArray?): ByteArray? {
        val target = file(id)
        // Sealed, and the key made if need be, before the lock: making
        // the key takes it too.
        val sealed = record?.let { sealChecked(id, it) } ?: run { key(); null }
        return withStoreLock {
            val current = read(target)?.let { open(id, it) }
            if (current.contentEquals(expected)) {
                if (sealed == null) {
                    remove(id, target)
                    forgetRecordKey(id)
                } else {
                    write(id, target, sealed)
                }
            }
            current
        }
    }

    /**
     * Runs [body] holding the store's exclusive lock: this process's lock
     * on the directory, then a [java.nio.channels.FileChannel] lock on its
     * lock file, which other processes take too. (A FileChannel lock is
     * held per process, so it can't exclude this one's other threads.)
     */
    private fun <T> withStoreLock(body: () -> T): T = directoryLock.withLock {
        val file = try {
            RandomAccessFile(File(directory, LOCK_FILE), "rw")
        } catch (e: IOException) {
            throw StoreException("can't open the credential store's lock file")
        }
        file.use {
            val held = try {
                it.channel.lock()
            } catch (e: IOException) {
                throw StoreException("can't lock the credential store")
            }
            try {
                body()
            } finally {
                held.release()
            }
        }
    }

    /** Writes [sealed] whole to a new file, then moves it over [target]: a reader never sees half a record. */
    private fun write(id: String, target: File, sealed: ByteArray) {
        var temp: File? = null
        try {
            temp = File.createTempFile(".$id.", ".tmp", directory)
            // Synced before the move, so a crash can't leave a renamed
            // but empty record.
            FileOutputStream(temp).use { out ->
                out.write(sealed)
                out.fd.sync()
            }
            Files.move(temp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
        } catch (e: IOException) {
            temp?.let { Files.deleteIfExists(it.toPath()) }
            throw StoreException("can't write credential record $id")
        }
    }

    private fun remove(id: String, f: File) {
        try {
            Files.deleteIfExists(f.toPath())
        } catch (e: IOException) {
            throw StoreException("can't delete credential record $id")
        }
    }

    /** [f]'s contents, or null when there's no such file. */
    private fun read(f: File): ByteArray? = try {
        f.readBytes()
    } catch (e: FileNotFoundException) {
        null
    }

    private fun file(id: String): File {
        if (id.isEmpty() || !id.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '-' || it == '_' }) {
            throw StoreException("malformed credential ID")
        }
        return File(directory, id + SUFFIX)
    }

    /**
     * version (2) || the record's key, wrapped (12-byte IV || 32-byte key
     * and tag) || 12-byte IV || ciphertext and tag. Each record has an
     * AES-256 key of its own, which the store's Keystore key wraps; the
     * record is encrypted under it in the app. Both are AES-256-GCM with
     * the record's ID as associated data. So the Keystore handles 32
     * bytes, however long the record: its secure hardware is slow, and
     * API 28's Keymaster 3 (the LG G6's) gets a single operation of 80 KB
     * wrong, both ways. A record can still be read only while the
     * Keystore key works, which on API 26–27 can include periods after relocking.
     */
    private fun seal(id: String, record: ByteArray): ByteArray {
        val recordKey = ByteArray(KEY_BYTES).also { random.nextBytes(it) }
        try {
            val wrap = Cipher.getInstance(TRANSFORMATION)
            wrap.initWithKey(Cipher.ENCRYPT_MODE, null)
            wrap.updateAAD(id.toByteArray())
            val wrapped = wrap.iv + wrap.doFinal(recordKey)
            val iv = ByteArray(IV_BYTES).also { random.nextBytes(it) }
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(recordKey, "AES"), GCMParameterSpec(TAG_BYTES * 8, iv))
            cipher.updateAAD(id.toByteArray())
            return byteArrayOf(VERSION) + wrapped + iv + cipher.doFinal(record)
        } finally {
            recordKey.fill(0)
        }
    }

    /**
     * [record] sealed, and opened again to check it: a Keystore that
     * encrypts it wrong fails the write, and the record it would replace
     * stays.
     */
    private fun sealChecked(id: String, record: ByteArray): ByteArray {
        val sealed = seal(id, record)
        val opened = try {
            open(id, sealed)
        } catch (e: UnreadableRecordException) {
            null
        }
        if (opened == null || !MessageDigest.isEqual(opened, record)) throw StoreException("credential record $id doesn't read back")
        return sealed
    }

    private fun open(id: String, sealed: ByteArray): ByteArray {
        val version = sealed.firstOrNull()?.toInt()?.and(0xff)
        return when {
            version == VERSION.toInt() -> openWrapped(id, sealed)
            version == VERSION_KEYSTORE.toInt() -> openKeystore(id, sealed)
            version != null && version > VERSION -> throw UnsupportedRecordFormatException(
                id,
                version,
                "credential record $id is in format version $version, which this version of the library can't read: it's kept for one that can",
            )
            else -> throw UnreadableRecordException(id, "credential record $id is malformed")
        }
    }

    /**
     * [opened], what the Keystore decrypted, when it's as long as its
     * ciphertext says. A GCM tag can't catch a Keystore that returns too
     * little: on the LG G6, a single decryption of an 80 KB record returns
     * its first 64 KB, the tag verified. The record itself may be intact,
     * so it isn't reported as damaged.
     */
    private fun checkedLength(id: String, opened: ByteArray, expected: Int): ByteArray {
        if (opened.size == expected) return opened
        opened.fill(0)
        throw StoreException("credential record $id decrypted to ${opened.size} bytes, not $expected: the device's Keystore read it wrong; it's kept")
    }

    private fun openWrapped(id: String, sealed: ByteArray): ByteArray {
        val at = 1 + WRAPPED_BYTES
        if (sealed.size < at + IV_BYTES + TAG_BYTES) throw UnreadableRecordException(id, "credential record $id is malformed")
        val wrapped = sealed.copyOfRange(1, at)
        val drops = lockDropsNow()
        val recordKey = recordKeyHeld(id, wrapped) ?: run {
            val unwrap = Cipher.getInstance(TRANSFORMATION)
            unwrap.initWithKey(Cipher.DECRYPT_MODE, GCMParameterSpec(TAG_BYTES * 8, sealed, 1, IV_BYTES))
            unwrap.updateAAD(id.toByteArray())
            val unwrapped = try {
                unwrap.doFinal(sealed, 1 + IV_BYTES, KEY_BYTES + TAG_BYTES)
            } catch (e: javax.crypto.AEADBadTagException) {
                throw UnreadableRecordException(id, "credential record $id doesn't decrypt")
            }
            checkedLength(id, keystoreFault?.invoke(unwrapped) ?: unwrapped, KEY_BYTES)
        }
        try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(recordKey, "AES"), GCMParameterSpec(TAG_BYTES * 8, sealed, at, IV_BYTES))
            cipher.updateAAD(id.toByteArray())
            val opened = try {
                cipher.doFinal(sealed, at + IV_BYTES, sealed.size - at - IV_BYTES)
            } catch (e: javax.crypto.AEADBadTagException) {
                throw UnreadableRecordException(id, "credential record $id doesn't decrypt")
            }
            val record = checkedLength(id, opened, sealed.size - at - IV_BYTES - TAG_BYTES)
            holdRecordKey(id, wrapped, recordKey, drops)
            return record
        } finally {
            recordKey.fill(0)
        }
    }

    /**
     * The record keys this store has unwrapped, by record ID, each with
     * the wrapped key it came from, when [holdsRecordKeys]: a record read
     * again is opened without asking the Keystore, and one rewritten (by
     * any process) has another wrapped key, so isn't. Under
     * [Protection.WHEN_UNLOCKED], only while the [Options.lockSignal] says
     * the device is unlocked: a key held past it locking would open a
     * record the Keystore key refuses to. At most [HELD_RECORD_KEYS], the
     * least recently used dropped; each is zeroed when dropped.
     */
    private val heldRecordKeys = object : LinkedHashMap<String, Pair<ByteArray, ByteArray>>(16, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Pair<ByteArray, ByteArray>>): Boolean =
            (size > HELD_RECORD_KEYS).also { if (it) eldest.value.second.fill(0) }
    }

    /**
     * How many times the held record keys have been dropped for the device
     * locking, under [heldRecordKeys]' lock: a key unwrapped before a drop
     * isn't held after it.
     */
    private var lockDrops = 0L

    /**
     * What the [Options.lockSignal] calls: kept by the store, for a signal
     * holding it weakly ([LockSignal.of]'s), and holding the store weakly,
     * for one holding it strongly, so neither keeps the store alive.
     */
    private val onLock: () -> Unit = java.lang.ref.WeakReference(this).let { store -> { store.get()?.dropRecordKeys() } }

    /**
     * Whether the store holds record keys: always under
     * [Protection.AFTER_FIRST_UNLOCK]; under [Protection.WHEN_UNLOCKED],
     * only when its [Options.lockSignal] watches for the device locking.
     */
    private val holdsRecordKeys: Boolean = when (options.protection) {
        Protection.AFTER_FIRST_UNLOCK -> true
        Protection.WHEN_UNLOCKED -> options.lockSignal?.let { signal ->
            runCatching { signal.watch(onLock) }.getOrDefault(false)
        } ?: false
    }

    /** Whether a held record key may be used, or one unwrapped held, now. */
    private fun mayUseHeldKeys(): Boolean =
        options.protection == Protection.AFTER_FIRST_UNLOCK ||
            runCatching { options.lockSignal?.isUnlocked == true }.getOrDefault(false)

    /** [lockDrops] now: taken before a record key is unwrapped, for [holdRecordKey]. */
    private fun lockDropsNow(): Long = synchronized(heldRecordKeys) { lockDrops }

    /** A copy of [id]'s record key, held for the record wrapped as [wrapped]; null when none is. */
    private fun recordKeyHeld(id: String, wrapped: ByteArray): ByteArray? {
        if (!holdsRecordKeys) return null
        if (!mayUseHeldKeys()) {
            dropRecordKeys()
            return null
        }
        synchronized(heldRecordKeys) {
            val (w, key) = heldRecordKeys[id] ?: return null
            return if (MessageDigest.isEqual(w, wrapped)) key.copyOf() else null
        }
    }

    /** Holds [recordKey] for [id], unless the keys were dropped since [drops] was taken, or the device is locked. */
    private fun holdRecordKey(id: String, wrapped: ByteArray, recordKey: ByteArray, drops: Long) {
        if (!holdsRecordKeys) return
        synchronized(heldRecordKeys) {
            if (drops != lockDrops || !mayUseHeldKeys()) return
            heldRecordKeys.put(id, wrapped to recordKey.copyOf())?.second?.fill(0)
        }
    }

    /** Drops every held record key, zeroed: the device may have locked. */
    private fun dropRecordKeys() {
        synchronized(heldRecordKeys) {
            lockDrops++
            heldRecordKeys.values.forEach { it.second.fill(0) }
            heldRecordKeys.clear()
        }
    }

    private fun forgetRecordKey(id: String) {
        synchronized(heldRecordKeys) { heldRecordKeys.remove(id)?.second?.fill(0) }
    }

    /**
     * A record written before the store wrapped a key per record: version
     * (1) || 12-byte IV || ciphertext and tag, encrypted by the Keystore
     * key itself. Still read, so the records an earlier version wrote
     * aren't lost; they're written again in the current form when replaced.
     */
    private fun openKeystore(id: String, sealed: ByteArray): ByteArray {
        if (sealed.size < 1 + IV_BYTES + TAG_BYTES) throw UnreadableRecordException(id, "credential record $id is malformed")
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.initWithKey(Cipher.DECRYPT_MODE, GCMParameterSpec(TAG_BYTES * 8, sealed, 1, IV_BYTES))
        cipher.updateAAD(id.toByteArray())
        val opened = try {
            cipher.inChunks(sealed, 1 + IV_BYTES, sealed.size - 1 - IV_BYTES)
        } catch (e: javax.crypto.AEADBadTagException) {
            throw UnreadableRecordException(id, "credential record $id doesn't decrypt")
        }
        return checkedLength(id, keystoreFault?.invoke(opened) ?: opened, sealed.size - 1 - IV_BYTES - TAG_BYTES)
    }

    /**
     * [length] bytes of [input] through the cipher, [CHUNK_BYTES] per
     * update: API 28's Keymaster 3 (the LG G6's) gets a single AES-GCM
     * operation of 80 KB wrong, both ways, but not one fed in chunks.
     * Decrypting, the Keystore may return nothing until doFinal.
     */
    private fun Cipher.inChunks(input: ByteArray, offset: Int, length: Int): ByteArray {
        val out = ByteArrayOutputStream(length + TAG_BYTES)
        var at = offset
        val end = offset + length
        while (end - at > CHUNK_BYTES) {
            update(input, at, CHUNK_BYTES)?.let(out::write)
            at += CHUNK_BYTES
        }
        out.write(doFinal(input, at, end - at))
        return out.toByteArray()
    }

    /** The store's key, made on first use — by one process: made under the store's lock. */
    private fun key(): SecretKey =
        heldKey ?: (existingKey() ?: withStoreLock { existingKey() ?: newKey() }).also { heldKey = it }

    /**
     * The store's key, once looked up: looking it up is a Keystore call
     * of its own, which every record read made. Holding it changes
     * nothing about when it works — each use is still the Keystore's, and
     * refused while the device is locked under [Protection.WHEN_UNLOCKED].
     */
    @Volatile
    private var heldKey: SecretKey? = null

    /**
     * Initialises this cipher under the store's key — looked up again, once,
     * if the key held fails: another store or process may have made the
     * key again since.
     */
    private fun Cipher.initWithKey(mode: Int, spec: GCMParameterSpec?) {
        val held = heldKey
        try {
            if (spec == null) init(mode, key()) else init(mode, key(), spec)
        } catch (e: GeneralSecurityException) {
            if (held == null) throw e
            heldKey = null
            if (spec == null) init(mode, key()) else init(mode, key(), spec)
        } catch (e: ProviderException) {
            if (held == null) throw e
            heldKey = null
            if (spec == null) init(mode, key()) else init(mode, key(), spec)
        }
    }

    private fun existingKey(): SecretKey? =
        JavaKeyStore.getInstance(PROVIDER).apply { load(null) }.getKey(options.keyAlias, null) as? SecretKey

    /**
     * Makes the store's key where [Options.strongBox] says, as
     * [AndroidKeystoreKeyStore] makes the wallet's: StrongBox, then the
     * TEE; any failure in one storage turns to the next, each generation
     * retried where Keystore reports its failure transient, and a key
     * that isn't really there, or doesn't encrypt and decrypt, counts as
     * failing. When every storage fails, the last failure is the cause of
     * a [StoreException].
     */
    private fun newKey(): SecretKey {
        if (options.strongBox == AndroidKeystoreKeyStore.StrongBox.REQUIRED && Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            throw StoreException("StrongBox needs API 28")
        }
        if (directory.listFiles { f -> f.name.endsWith(SUFFIX) }.orEmpty().isNotEmpty()) {
            // Restored files, or a deleted key: they're unreadable now.
            Log.w(TAG, "the store's key is missing: making a new one, so its existing records can't be read")
        }
        val storages = keyStorages(options.strongBox, Build.VERSION.SDK_INT)
        var failure: Exception? = null
        for (storage in storages) {
            if (storage == false && failure != null) {
                Log.w(TAG, "StrongBox couldn't make the store's key (${failure.javaClass.simpleName}): making it in the TEE")
            }
            try {
                val key = retryingTransient { generator(storage).generateKey() }
                checkGenerated()
                // A key that's made but can't be used would make every write
                // fail: tried once, here, where the TEE may be left to try.
                probe(key)
                return key
            } catch (e: GeneralSecurityException) {
                runCatching { deleteKey() } // so its own failure doesn't hide e
                failure = e
            } catch (e: ProviderException) {
                runCatching { deleteKey() }
                failure = e
            }
        }
        throw StoreException("couldn't make the store's key" + (failure?.let { ": ${it.javaClass.simpleName}: ${it.message}" } ?: ": no key storage to try"), failure)
    }

    private fun generator(strongBox: Boolean?): KeyGenerator {
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER).apply { init(keySpec(strongBox)) }
    }

    @VisibleForTesting
    internal fun keySpec(strongBox: Boolean?): KeyGenParameterSpec =
        KeyGenParameterSpec.Builder(options.keyAlias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            // API 28's: below it, WHEN_UNLOCKED holds only until the
            // first unlock since boot, as AFTER_FIRST_UNLOCK does.
            .apply { if (AndroidKeystoreKeyStore.supportsUnlockedDeviceRequired) setUnlockedDeviceRequired(options.protection == Protection.WHEN_UNLOCKED) }
            .apply { if (strongBox != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) setIsStrongBoxBacked(strongBox) }
            .build()

    /**
     * Fails unless the store's key is in Keystore as a key it generated:
     * some devices report success for a key that then isn't there.
     */
    private fun checkGenerated() {
        val key = existingKey() ?: throw ProviderException("Keystore reported generating the store's key, but it isn't there")
        if (keyInfo(key).origin != KeyProperties.ORIGIN_GENERATED) throw ProviderException("the store's key wasn't generated in Keystore")
    }

    /** Wraps and unwraps a key's worth of bytes under [key], as [seal] and [open] will. */
    private fun probe(key: SecretKey) {
        val bytes = ByteArray(KEY_BYTES).also { random.nextBytes(it) }
        val wrap = Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, key) }
        val wrapped = wrap.doFinal(bytes)
        val unwrap = Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BYTES * 8, wrap.iv)) }
        if (!MessageDigest.isEqual(unwrap.doFinal(wrapped), bytes)) throw ProviderException("the store's new key doesn't decrypt what it encrypts")
    }

    private fun deleteKey() {
        JavaKeyStore.getInstance(PROVIDER).apply { load(null) }.deleteEntry(options.keyAlias)
    }

    private fun keyInfo(key: SecretKey): KeyInfo =
        SecretKeyFactory.getInstance(key.algorithm, PROVIDER).getKeySpec(key, KeyInfo::class.java) as KeyInfo

    /**
     * Where the store's key lives, as a KeyProperties.SECURITY_LEVEL_
     * value: StrongBox, the TEE, or software; null before the store makes
     * it, on first use. Android 11 and below can't tell StrongBox from the
     * TEE: there, a key in secure hardware is the TEE's.
     */
    @SuppressLint("InlinedApi")
    public fun keySecurityLevel(): Int? {
        val info = keyInfo(existingKey() ?: return null)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) return info.securityLevel
        @Suppress("DEPRECATION")
        return if (info.isInsideSecureHardware) KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT else KeyProperties.SECURITY_LEVEL_SOFTWARE
    }

    /** Stores in the app's standard places. */
    public companion object {
        /** The default store key's alias, which no key store's sweep may reach. */
        internal const val DEFAULT_KEY_ALIAS = "org.idfoundry.oid4vcgo.store.credentials"
        private const val TAG = "OID4VCWallet"
        private const val PROVIDER = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val SUFFIX = ".rec"

        /** The file every write locks: hidden, so never a record. */
        private const val LOCK_FILE = ".lock"
        private const val VERSION: Byte = 2

        /** Records encrypted by the Keystore key itself, before [VERSION] 2: read, never written. */
        private const val VERSION_KEYSTORE: Byte = 1
        private const val IV_BYTES = 12
        private const val TAG_BYTES = 16
        private const val KEY_BYTES = 32

        /** A record's key as the Keystore key wraps it: IV, key, tag. */
        private const val WRAPPED_BYTES = IV_BYTES + KEY_BYTES + TAG_BYTES
        private val random = SecureRandom()
        private const val CHUNK_BYTES = 4096

        /** The most record keys a store holds unwrapped. */
        private const val HELD_RECORD_KEYS = 512

        /**
         * Tests only: run on what each Keystore decryption returns, to
         * act as a faulty or locked Keystore does, which no test device
         * can be made to. Null otherwise; internal, so no app can set it.
         */
        @VisibleForTesting
        @Volatile
        internal var keystoreFault: ((ByteArray) -> ByteArray)? = null

        /** Each directory's lock in this process, by canonical path: every store on it shares one. */
        private val directoryLocks = ConcurrentHashMap<String, ReentrantLock>()

        /** A store in `noBackupFilesDir/credentials`, which no backup or device transfer copies. */
        public fun standard(context: Context, options: Options = Options()): FileCredentialStore =
            FileCredentialStore(File(context.noBackupFilesDir, "credentials"), options)
    }
}

/**
 * A damaged credential record: it doesn't decrypt or is malformed —
 * altered, moved to another ID, restored without the store's key, or
 * written wrong by the device's Keystore (see
 * [FileCredentialStore.unreadableRecordIDs]). It can't be recovered:
 * delete it and receive the credential again.
 */
public class UnreadableRecordException(
    /** The record's ID. */
    public val id: String,
    message: String,
) : StoreException(message)

/**
 * A credential record in a format newer than this library reads: a later
 * version of the app wrote it, and this one is older. It isn't damaged:
 * the store keeps it, and an app version that reads its format reads it.
 * Don't delete it as lost (see [FileCredentialStore.unsupportedRecordIDs]).
 */
public class UnsupportedRecordFormatException(
    /** The record's ID. */
    public val id: String,
    /** The record's format version. */
    public val version: Int,
    message: String,
) : StoreException(message)

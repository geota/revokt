// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.engine.store

import dev.revokt.CrliteChannel
import dev.revokt.Dataset
import dev.revokt.GenerationFiles
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLimits
import okio.ByteString
import okio.ByteString.Companion.toByteString

/**
 * A store file read three ways, so a caller can count a corrupt file as a store failure (spec §6.5, `storeFailures`)
 * rather than take it for an empty store.
 */
internal sealed interface StoreRead<out T> {
    /** No file has the key. */
    data object Absent : StoreRead<Nothing>

    /** The file is there but does not decode, or does not belong where it is. */
    data object Malformed : StoreRead<Nothing>

    data class Found<out T>(
        val value: T,
    ) : StoreRead<T>
}

/** What [StoreLayout.blob] found under a blob key. */
internal enum class BlobState { ABSENT, MATCH, MISMATCH }

/**
 * A blob a signed record names: its [sha256], the blob's key, and its signed [size]. Bytes stand for it only when they
 * have both (spec §7.4 "Attachments", §5.1: a body's size and SHA-256 are both checked against the signed record).
 */
internal class SignedBlob(
    val sha256: ByteString,
    val size: Long,
) {
    override fun toString(): String = "SignedBlob(${sha256.hex()}, $size bytes)"
}

/** What [StoreLayout.putBlob] did: wrote a new key, reused a matching blob, or rewrote a mismatching one. */
internal enum class BlobWrite { WRITTEN, REUSED, REWRITTEN }

/**
 * Spec §6.5's content-addressed layout over a [StorageBackend] for one [dataset] and [channel], under the key prefix
 * `<dataset>/<channel>/`, both lowercase enum names with `-` for `_`, the channel `all` for a dataset with none ([channel]
 * null: `onecrl/all/`, `intermediates/all/`, `ct-logs/all/`, spec §7.1 "Datasets in one sync"):
 * - `blobs/<sha256>`: every attachment, full or delta, under the SHA-256 its signed record gives;
 * - `generations/<sha256>`: one [GenerationFile] per generation, under the SHA-256 of its own bytes;
 * - `current`: the [Pointer], the one write that makes a generation live;
 * - `updater.json`: the [UpdaterRecord].
 *
 * Every key but `current` and `updater.json` is named by the hash of its bytes, and every read of one re-hashes it, so
 * a write there only ever writes the bytes its name promises. [maxJsonBytes] is the configured cap (§4 `limits { }`),
 * from which the generation file's cap derives ([generationCap]); [maxChangesetRecords] caps a stored generation's
 * records as a sync caps a changeset's.
 *
 * This class reads and writes keys. What a generation is (its records placed, its blobs, its index: Load, §6.5) and
 * what prune keeps are `dev.revokt.engine.update`'s, beside the install.
 */
internal class StoreLayout(
    /** The backend this layout reads and writes through ([over] wraps it). */
    internal val storage: StorageBackend,
    val dataset: Dataset,
    val channel: CrliteChannel?,
    val maxJsonBytes: Long = RevoktLimits.MAX_JSON_BYTES,
    val maxChangesetRecords: Int = RevoktLimits.MAX_CHANGESET_RECORDS,
    /**
     * Load's step 2 for a dataset other than `CRLITE` (store.md): whether a generation file's records pass the dataset's
     * own checks, its handler's callback (onecrl.md §2, intermediates.md); every file passes by default.
     */
    val places: (GenerationFile) -> Boolean = { true },
    /**
     * The blobs a generation file of a dataset other than `CRLITE` names, by their signed SHA-256, read only once
     * [places] passed it: an `INTERMEDIATES` generation's attachments (intermediates.md "Attachments"), each with its
     * signed size, which Load's step 3 re-hashes and re-measures and prune keeps; none by default (a `ONECRL` generation
     * has no blob, store.md).
     */
    val blobsOf: (GenerationFile) -> List<SignedBlob> = { emptyList() },
) {
    init {
        require((dataset == Dataset.CRLITE) == (channel != null)) { "only CRLITE has a channel, and it always has one" }
    }

    /** The key prefix of this dataset and channel: `<dataset>/<channel>`, or `<dataset>/all`. */
    val root: String = dataset.name.lowercase().replace('_', '-') + "/" + (channel?.name?.lowercase() ?: NO_CHANNEL)

    /** The CRLite channel of a `CRLITE` layout, which always has one. */
    val crliteChannel: CrliteChannel get() = checkNotNull(channel) { "$root has no CRLite channel" }

    /** The size cap of a generation file here: [maxJsonBytes] plus 64 KiB (spec §6.5). */
    val generationCap: Long = GenerationFileJson.cap(maxJsonBytes)

    private val currentKey = "$root/current"
    private val updaterKey = "$root/updater.json"
    private val blobPrefix = "$root/$BLOBS/"
    private val generationPrefix = "$root/$GENERATIONS/"

    fun blobKey(sha256: ByteString): String {
        require(sha256.size == SHA256_BYTES) { "a blob key is a SHA-256" }
        return blobPrefix + sha256.hex()
    }

    /** The key of the generation file [name], 64 lowercase hex characters. */
    fun generationKey(name: String): String {
        require(GenerationNames.isSha256Hex(name)) { "'$name' is not a generation file name" }
        return generationPrefix + name
    }

    /** Whether the blob [signed] names is stored: of its signed size, which caps the read, and re-hashed to its key. */
    fun blob(signed: SignedBlob): BlobState {
        val stored = storage.read(blobKey(signed.sha256), signed.size) ?: return BlobState.ABSENT
        val matches = stored.size.toLong() == signed.size && stored.toByteString().sha256() == signed.sha256
        return if (matches) BlobState.MATCH else BlobState.MISMATCH
    }

    /** The blob [signed] names, of its signed size and re-hashed against its key: its bytes, or null. */
    fun readBlob(signed: SignedBlob): ByteArray? = checkedBlob(signed)?.bytes

    /**
     * Load's step 3 (spec §6.5) for one blob: the blob [signed] names, of its signed size and re-hashed against its key,
     * as the [GenerationFiles.Checked] value that holds the immutable copy hashed, which Load hands to the engine
     * without copying or hashing it again; null when it is absent or mismatches. The size is checked because a capped
     * read of a longer file may itself re-hash.
     */
    fun checkedBlob(signed: SignedBlob): GenerationFiles.Checked? =
        storage
            .read(blobKey(signed.sha256), signed.size)
            ?.takeIf { it.size.toLong() == signed.size }
            ?.let { GenerationFiles.Checked.check(it, signed.sha256) }

    /**
     * Stores [bytes] under the key of their SHA-256, unless that key already holds them: an existing blob is re-hashed
     * and reused on a match and rewritten on a mismatch, which the caller counts (`storeFailures++`).
     */
    fun putBlob(bytes: ByteArray): BlobWrite {
        val sha256 = bytes.toByteString().sha256()
        val state = blob(SignedBlob(sha256, bytes.size.toLong()))
        if (state == BlobState.MATCH) return BlobWrite.REUSED
        storage.write(blobKey(sha256), bytes)
        return if (state == BlobState.ABSENT) BlobWrite.WRITTEN else BlobWrite.REWRITTEN
    }

    /** The SHA-256s (lowercase hex) of every key under `blobs/` with a 64-hex name. */
    fun blobNames(): Set<String> = namesUnder(blobPrefix)

    /** The names of every key under `generations/` with a 64-hex name: the adopt scan's and prune's list (§6.5). */
    fun generationNames(): Set<String> = namesUnder(generationPrefix)

    /**
     * Stores the generation file [bytes] under its name, which it returns, unless that key already holds a file that
     * re-hashes to it (an install retried over the same changeset writes nothing new). [bytes] must fit [generationCap]:
     * the install checks it first, so it never writes a file its own load-back would refuse.
     */
    fun putGeneration(bytes: ByteArray): String {
        require(bytes.size <= generationCap) { "a generation file of ${bytes.size} bytes is over $generationCap" }
        val name = GenerationFileJson.name(bytes)
        val key = generationKey(name)
        val stored = storage.read(key, generationCap)
        if (stored == null || GenerationFileJson.name(stored) != name) storage.write(key, bytes)
        return name
    }

    /**
     * Load's step 1 (spec §6.5) for the generation file [name]: read it, check [generationCap], re-hash it against
     * [name] and parse it strictly, with this dataset and channel and a `generationVersion` this binary reads.
     * [StoreRead.Absent] when no file has the key; [StoreRead.Malformed] for any other failure. Never throws for a file's
     * content; a storage read that fails throws.
     */
    fun readGeneration(name: String): StoreRead<GenerationFile> {
        val bytes = storage.read(generationKey(name), generationCap) ?: return StoreRead.Absent
        val file =
            GenerationFileJson
                .read(bytes, name, generationCap)
                ?.takeIf { it.dataset == dataset && it.channel == channel }
                ?: return StoreRead.Malformed
        return StoreRead.Found(file)
    }

    /** Deletes the generation file [name]; prune's alone. */
    fun deleteGeneration(name: String) {
        storage.delete(generationKey(name))
    }

    /** Deletes the blob of [sha256Hex]; prune's alone, after every generation file it deletes. */
    fun deleteBlob(sha256Hex: String) {
        require(GenerationNames.isSha256Hex(sha256Hex)) { "'$sha256Hex' is not a blob name" }
        storage.delete(blobPrefix + sha256Hex)
    }

    /** The `current` pointer. */
    fun pointer(): StoreRead<Pointer> = read(currentKey, PointerJson::read)

    /** Flips the pointer to [pointer]: the caller has loaded its `live` back and qualified its `previous`. */
    fun point(pointer: Pointer) {
        storage.write(currentKey, PointerJson.write(pointer))
    }

    /** The updater record, its backoffs clamped against [nowMillis], with the ids of any dropped source entries. */
    fun updater(nowMillis: Long): StoreRead<UpdaterRead> = read(updaterKey) { UpdaterJson.read(it, nowMillis) }

    fun writeUpdater(
        record: UpdaterRecord,
        nowMillis: Long,
    ) {
        storage.write(updaterKey, UpdaterJson.write(record, nowMillis))
    }

    /** The 64-hex last segments of the keys directly under [prefix]. */
    private fun namesUnder(prefix: String): Set<String> =
        storage
            .names()
            .mapNotNullTo(LinkedHashSet()) { key ->
                key.removePrefix(prefix).takeIf { key.startsWith(prefix) && GenerationNames.isSha256Hex(it) }
            }

    /** [key]'s file through [decode], whose null means malformed, as it is for one over the cap they share. */
    private fun <T> read(
        key: String,
        decode: (ByteArray) -> T?,
    ): StoreRead<T> {
        val bytes = storage.read(key, RevoktLimits.MAX_JSON_BYTES) ?: return StoreRead.Absent
        return decode(bytes)?.let { StoreRead.Found(it) } ?: StoreRead.Malformed
    }

    companion object {
        /** The name of a generation's `index.bin` in its [dev.revokt.GenerationFiles]; it is never stored (§6.5). */
        const val INDEX: String = "index.bin"

        /** The channel segment of a dataset that has no channel (spec §7.1, store.md). */
        const val NO_CHANNEL: String = "all"

        private const val BLOBS = "blobs"
        private const val GENERATIONS = "generations"
    }
}

internal const val SHA256_BYTES: Int = 32

/** This layout over [wrap] of its storage (an admitting one, `resetStoredData()`'s OneCRL part), all else the same. */
internal fun StoreLayout.over(wrap: (StorageBackend) -> StorageBackend): StoreLayout =
    StoreLayout(wrap(storage), dataset, channel, maxJsonBytes, maxChangesetRecords, places, blobsOf)

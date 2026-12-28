// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.crlset

import dev.revokt.ChromeCrlSet
import dev.revokt.RevoktLimits
import dev.revokt.SignatureVerifier
import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.store.GenerationNames
import dev.revokt.engine.store.Pointer
import dev.revokt.engine.store.PointerJson
import dev.revokt.engine.store.StorageBackend
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.store.UpdaterJson
import dev.revokt.engine.store.UpdaterRead
import dev.revokt.engine.store.UpdaterRecord
import dev.revokt.engine.walker.PathMatchCertificate
import okio.ByteString.Companion.toByteString

/**
 * One loaded CRLSet generation (crlset.md "Install, rollback and the store"): the generation file [name] (the verified
 * CRX's SHA-256), its manifest [version], which the next update check sends, and its parsed [file]. It is the `CRLSET`
 * dataset's [PathEvidence] as published, so a republication that keeps the generation keeps its version too.
 */
internal class CrlSetGeneration(
    val name: String,
    val version: String,
    val file: CrlSetFile,
) : PathEvidence {
    /** The `Sequence`: the watermark's and the rollback floor's value. */
    val sequence: Long get() = file.sequence

    /** `DataState.generationId`: the decimal `Sequence`. */
    val generationId: String get() = file.sequence.toString()

    override fun hits(
        path: List<PathMatchCertificate?>,
        index: Int,
    ): List<String?> = file.hits(path, index)

    override fun hitsWithoutPath(
        cert: PathMatchCertificate,
        anyIssuer: ((PathMatchCertificate) -> Boolean) -> Boolean,
    ): List<String?> = file.hitsWithoutPath(cert, anyIssuer)

    override fun toString(): String = "CrlSetGeneration(Sequence $sequence, version $version in $name)"
}

/**
 * The CRLSet store of one cohort (crlset.md "Install, rollback and the store"): store.md's layout under
 * `crlset/<cohort>/`, with no blobs. `generations/<sha256>` is a verified CRX as fetched, re-hashed against its name on
 * every read; `current` and `updater.json` keep their store.md encodings. A cohort change reads another prefix. [load]
 * is Load: the size cap ([maxCrxBytes]), the re-hash, then [CrlSetCrx.read] under [source]'s pins again; any failure is
 * [StoreRead.Malformed], and a storage read that fails throws.
 */
internal class CrlSetStore(
    private val storage: StorageBackend,
    private val source: ChromeCrlSet,
    private val verifier: SignatureVerifier,
    val maxCrxBytes: Long,
) {
    /** The key prefix of this cohort, `crlset/<cohort>`. */
    val root: String = "crlset/" + source.cohort.segment

    private val currentKey = "$root/current"
    private val updaterKey = "$root/updater.json"
    private val generationPrefix = "$root/generations/"

    /** The key of the generation file [name], 64 lowercase hex characters. */
    fun generationKey(name: String): String {
        require(GenerationNames.isSha256Hex(name)) { "'$name' is not a generation file name" }
        return generationPrefix + name
    }

    /**
     * Stores the verified CRX [bytes] under the SHA-256 of its bytes, which it returns, unless that key already holds a
     * file that re-hashes to it. [bytes] must fit [maxCrxBytes]: the fetch capped it. [admit] is read after the
     * preparatory read, immediately before the write: false writes nothing and returns null (a cancelled install).
     */
    fun putGeneration(
        bytes: ByteArray,
        admit: () -> Boolean = { true },
    ): String? {
        require(bytes.size <= maxCrxBytes) { "a CRX of ${bytes.size} bytes is over $maxCrxBytes" }
        val name = sha256Hex(bytes)
        val key = generationKey(name)
        val stored = storage.read(key, maxCrxBytes)
        if (stored == null || sha256Hex(stored) != name) {
            if (!admit()) return null
            storage.write(key, bytes)
        }
        return name
    }

    /**
     * Load for the generation file [name]: [StoreRead.Absent] when no file has the key, [StoreRead.Malformed] when it is
     * over [maxCrxBytes], does not re-hash to [name], or does not verify and parse as a CRLSet CRX.
     */
    fun load(name: String): StoreRead<CrlSetGeneration> {
        val bytes = storage.read(generationKey(name), maxCrxBytes) ?: return StoreRead.Absent
        if (bytes.size > maxCrxBytes || sha256Hex(bytes) != name) return StoreRead.Malformed
        return when (val read = read(bytes)) {
            is CrlSetRead.Read -> StoreRead.Found(CrlSetGeneration(name, read.version, read.file))
            is CrlSetRead.Failed -> StoreRead.Malformed
        }
    }

    /** [bytes] verified and parsed as a CRLSet CRX under [source]'s pins, as a sync and a load both read it. */
    fun read(bytes: ByteArray): CrlSetRead =
        CrlSetCrx.read(
            bytes,
            source.crlSetKeySha256.toByteArray(),
            source.publisherKeySha256.toByteArray(),
            verifier,
            maxCrxBytes,
        )

    /** The names of every key under `generations/` with a 64-hex name: prune's list. */
    fun generationNames(): Set<String> =
        storage
            .names()
            .mapNotNullTo(LinkedHashSet()) { key ->
                key.removePrefix(generationPrefix).takeIf {
                    key.startsWith(generationPrefix) && GenerationNames.isSha256Hex(it)
                }
            }

    /** Deletes the generation file [name]; prune's alone. */
    fun deleteGeneration(name: String) {
        storage.delete(generationKey(name))
    }

    /** The `current` pointer. */
    fun pointer(): StoreRead<Pointer> = read(currentKey, PointerJson::read)

    /** Flips the pointer to [pointer]: the caller has loaded its `live` back and qualified its `previous`. */
    fun point(pointer: Pointer) {
        storage.write(currentKey, PointerJson.write(pointer))
    }

    /** The updater record, its backoffs clamped against [nowMillis]. */
    fun updater(nowMillis: Long): StoreRead<UpdaterRead> = read(updaterKey) { UpdaterJson.read(it, nowMillis) }

    fun writeUpdater(
        record: UpdaterRecord,
        nowMillis: Long,
    ) {
        storage.write(updaterKey, UpdaterJson.write(record, nowMillis))
    }

    private fun <T> read(
        key: String,
        decode: (ByteArray) -> T?,
    ): StoreRead<T> {
        val bytes = storage.read(key, RevoktLimits.MAX_JSON_BYTES) ?: return StoreRead.Absent
        return decode(bytes)?.let { StoreRead.Found(it) } ?: StoreRead.Malformed
    }

    private fun sha256Hex(bytes: ByteArray): String = bytes.toByteString().sha256().hex()
}

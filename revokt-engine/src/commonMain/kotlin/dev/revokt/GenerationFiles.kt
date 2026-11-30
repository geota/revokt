// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import dev.revokt.engine.c2sp.C2spIndex
import dev.revokt.engine.c2sp.IndexFormatException
import okio.ByteString
import okio.ByteString.Companion.toByteString

/**
 * One data generation as a C2SP directory image (spec §3.2): `index.bin` plus exactly the filter files it names, so
 * any C2SP reader accepts it. A `RevocationEngine` receives it whatever its source; [format] is the only
 * engine-specific property. Construction validates the image: `index.bin` must parse and must not name itself, and
 * the names must be exactly `index.bin` and the filters it names. The constructor is internal; tests and fakes build
 * one with the internal [Builder], or from disk with `JvmGenerationFiles.fromDirectory`. Each of those copies every file
 * and hashes it; only the store's Load ([ofChecked]) hands over filters it has just hashed, as [Checked] values.
 */
@RevoktInternalApi
public class GenerationFiles private constructor(
    public val generationId: String,
    public val dataset: Dataset,
    public val format: FilterFormat,
    /** Owned: every array is a copy made here or a [Checked] one handed over, and nothing else holds it. */
    private val files: Map<String, ByteArray>,
    /** The SHA-256 of each file in [files] that was hashed as a [Checked] value, by name; never `index.bin`'s. */
    checked: Map<String, ByteString>,
    public val sourceTimestampMillis: Long,
) {
    /** A generation over copies of [files], every one hashed here. */
    internal constructor(
        generationId: String,
        dataset: Dataset,
        format: FilterFormat,
        files: Map<String, ByteArray>,
        sourceTimestampMillis: Long,
    ) : this(generationId, dataset, format, files.mapValues { it.value.copyOf() }, emptyMap(), sourceTimestampMillis)

    init {
        require(generationId.isNotEmpty()) { "generationId is empty" }
        val index = requireNotNull(this.files[INDEX]) { "the generation has no $INDEX" }
        val named = filenamesIn(index)
        require(INDEX !in named) { "$INDEX names itself as a filter" }
        val missing = named - this.files.keys
        val extra = this.files.keys - named - INDEX
        require(missing.isEmpty()) { "$INDEX names ${missing.sorted()}, which the generation does not hold" }
        require(extra.isEmpty()) { "the generation holds ${extra.sorted()}, which $INDEX does not name" }
    }

    /**
     * The SHA-256 of each file's content, computed once, after the image is validated: a [Checked] file's is the hash it
     * was checked against, which its bytes were just hashed to; every other file, `index.bin` always, is hashed here.
     */
    private val hashes: Map<String, ByteString> =
        this.files.mapValues { (name, bytes) -> checked[name] ?: bytes.toByteString().sha256() }

    /** `index.bin` and the filter files it names; read-only. */
    public val names: Set<String> = buildSet { addAll(this@GenerationFiles.files.keys) }

    /** A fresh copy of [name]'s content. */
    public fun bytes(name: String): ByteArray =
        requireNotNull(files[name]) { "the generation holds no file named $name" }.copyOf()

    /** The SHA-256 of [name]'s content, as a fresh array. */
    public fun sha256(name: String): ByteArray =
        requireNotNull(hashes[name]) { "the generation holds no file named $name" }.toByteArray()

    /** A builder holding this generation's values. */
    internal fun newBuilder(): Builder =
        Builder()
            .generationId(generationId)
            .dataset(dataset)
            .format(format)
            .sourceTimestampMillis(sourceTimestampMillis)
            .also { b -> files.forEach { (name, bytes) -> b.file(name, bytes) } }

    /** Equal when every field is and every file's content is, compared by SHA-256. */
    override fun equals(other: Any?): Boolean =
        other is GenerationFiles &&
            generationId == other.generationId &&
            dataset == other.dataset &&
            format == other.format &&
            sourceTimestampMillis == other.sourceTimestampMillis &&
            hashes == other.hashes

    override fun hashCode(): Int = listOf(generationId, dataset, format, sourceTimestampMillis, hashes).hashCode()

    override fun toString(): String =
        "GenerationFiles(generationId=$generationId, dataset=$dataset, format=$format, " +
            "files=${names.sorted().map { "$it:${hashes.getValue(it).hex().take(HASH_PREFIX)}" }}, " +
            "sourceTimestampMillis=$sourceTimestampMillis)"

    /** Builds a [GenerationFiles] for tests and fakes; [build] validates the image as the constructor does. */
    internal class Builder {
        private var generationId: String? = null
        private var dataset: Dataset = Dataset.CRLITE
        private var format: FilterFormat? = null
        private var sourceTimestampMillis: Long? = null
        private val files = LinkedHashMap<String, ByteArray>()

        public fun generationId(id: String): Builder = apply { generationId = id }

        public fun dataset(dataset: Dataset): Builder = apply { this.dataset = dataset }

        public fun format(format: FilterFormat): Builder = apply { this.format = format }

        public fun sourceTimestampMillis(millis: Long): Builder = apply { sourceTimestampMillis = millis }

        /** Adds or replaces the file [name] with a copy of [bytes]. */
        public fun file(
            name: String,
            bytes: ByteArray,
        ): Builder = apply { files[name] = bytes.copyOf() }

        public fun build(): GenerationFiles =
            GenerationFiles(
                generationId = requireNotNull(generationId) { "generationId is not set" },
                dataset = dataset,
                format = requireNotNull(format) { "format is not set" },
                files = files,
                sourceTimestampMillis = requireNotNull(sourceTimestampMillis) { "sourceTimestampMillis is not set" },
            )
    }

    /**
     * A file's [bytes] together with the SHA-256 they hash to, made only by [check], which hashes them: Load's step 3
     * (spec §6.5) for one blob. The array is handed over: whoever checks it keeps no other reference that could write
     * to it, and the only code that reads it before [ofChecked] takes it is step 4's index build, which never writes.
     */
    internal class Checked private constructor(
        val bytes: ByteArray,
        val sha256: ByteString,
    ) {
        internal companion object {
            /** [bytes] as a [Checked] value when they hash to [sha256]; null when they do not. */
            fun check(
                bytes: ByteArray,
                sha256: ByteString,
            ): Checked? = if (bytes.toByteString().sha256() == sha256) Checked(bytes, sha256) else null
        }
    }

    internal companion object {
        private const val INDEX = "index.bin"
        private const val HASH_PREFIX = 12

        /**
         * Load's step 4 (spec §6.5): the image of [index], copied and hashed here, and the [filters] by name, each taken
         * as it was checked, with no copy and no second hash. Validated as the constructor validates every image.
         */
        fun ofChecked(
            generationId: String,
            dataset: Dataset,
            format: FilterFormat,
            index: ByteArray,
            filters: Map<String, Checked>,
            sourceTimestampMillis: Long,
        ): GenerationFiles {
            require(INDEX !in filters) { "$INDEX is built, never a checked filter" }
            val files = LinkedHashMap<String, ByteArray>(filters.size + 1)
            files[INDEX] = index.copyOf()
            for ((name, file) in filters) files[name] = file.bytes
            return GenerationFiles(
                generationId,
                dataset,
                format,
                files,
                filters.mapValues { it.value.sha256 },
                sourceTimestampMillis,
            )
        }

        /** The filter names [index] lists; a malformed index is an [IllegalArgumentException]. */
        fun filenamesIn(index: ByteArray): Set<String> =
            try {
                C2spIndex.read(index).filenames.toSet()
            } catch (e: IndexFormatException) {
                throw IllegalArgumentException("malformed $INDEX: ${e.message}", e)
            }
    }
}

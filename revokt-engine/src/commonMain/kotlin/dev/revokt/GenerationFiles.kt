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
 * and hashes the copy; only the store's Load ([ofChecked]) hands over filters it has just hashed, as [Checked] values.
 * Either way the image holds exactly the immutable bytes that were hashed.
 */
@RevoktInternalApi
public class GenerationFiles private constructor(
    public val generationId: String,
    public val dataset: Dataset,
    public val format: FilterFormat,
    /** Immutable: a copy made here, or the copy a [Checked] value hashed. */
    private val files: Map<String, ByteString>,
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
    ) : this(
        generationId,
        dataset,
        format,
        files.mapValues { it.value.toByteString() },
        emptyMap(),
        sourceTimestampMillis,
    )

    init {
        require(generationId.isNotEmpty()) { "generationId is empty" }
        val index = requireNotNull(this.files[INDEX]) { "the generation has no $INDEX" }
        val named = filenamesIn(index.toByteArray())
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
        this.files.mapValues { (name, content) -> checked[name] ?: content.sha256() }

    /** `index.bin` and the filter files it names; read-only. */
    public val names: Set<String> = buildSet { addAll(this@GenerationFiles.files.keys) }

    /** A fresh copy of [name]'s content. */
    public fun bytes(name: String): ByteArray =
        requireNotNull(files[name]) { "the generation holds no file named $name" }.toByteArray()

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
            .also { b -> files.forEach { (name, content) -> b.file(name, content.toByteArray()) } }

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
        private val files = LinkedHashMap<String, ByteString>()

        public fun generationId(id: String): Builder = apply { generationId = id }

        public fun dataset(dataset: Dataset): Builder = apply { this.dataset = dataset }

        public fun format(format: FilterFormat): Builder = apply { this.format = format }

        public fun sourceTimestampMillis(millis: Long): Builder = apply { sourceTimestampMillis = millis }

        /** Adds or replaces the file [name] with a copy of [bytes]. */
        public fun file(
            name: String,
            bytes: ByteArray,
        ): Builder = apply { files[name] = bytes.toByteString() }

        public fun build(): GenerationFiles =
            GenerationFiles(
                generationId = requireNotNull(generationId) { "generationId is not set" },
                dataset = dataset,
                format = requireNotNull(format) { "format is not set" },
                files = LinkedHashMap(files),
                checked = emptyMap(),
                sourceTimestampMillis = requireNotNull(sourceTimestampMillis) { "sourceTimestampMillis is not set" },
            )
    }

    /**
     * Load's step 3 (spec §6.5) for one blob, made only by [check]: [content], an immutable copy of the bytes read, which
     * hashes to [sha256], and [bytes], the array it was copied from, which step 4's index build may go on reading.
     * [ofChecked] keeps [content] alone, so the image holds exactly the bytes that were hashed, whatever later happens to
     * [bytes].
     */
    internal class Checked private constructor(
        val bytes: ByteArray,
        val content: ByteString,
        val sha256: ByteString,
    ) {
        internal companion object {
            /** [bytes] as a [Checked] value when a copy of them hashes to [sha256]; null when it does not. */
            fun check(
                bytes: ByteArray,
                sha256: ByteString,
            ): Checked? {
                val content = bytes.toByteString()
                return if (content.sha256() == sha256) Checked(bytes, content, sha256) else null
            }
        }
    }

    internal companion object {
        private const val INDEX = "index.bin"
        private const val HASH_PREFIX = 12

        /**
         * Load's step 4 (spec §6.5): the image of [index], copied and hashed here, and the [filters] by name, each the
         * [Checked.content] that was hashed, with no copy and no second hash. Validated as the constructor validates
         * every image.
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
            val files = LinkedHashMap<String, ByteString>(filters.size + 1)
            files[INDEX] = index.toByteString()
            for ((name, file) in filters) files[name] = file.content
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

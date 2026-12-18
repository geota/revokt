// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.preload

import dev.revokt.canonicalSubject
import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser
import dev.revokt.engine.parse.StrictDer
import dev.revokt.engine.parse.X5uPem
import dev.revokt.engine.parse.X5uPemRead
import dev.revokt.engine.walker.PreloadCandidates
import okio.ByteString
import okio.ByteString.Companion.toByteString

/**
 * One `INTERMEDIATES` generation's preload set (spec §7.4 "The preload set"), built by Load's step 4 from the blobs
 * step 3 re-hashed, one per record, and immutable once built: the [certificates] kept, as DER in record order, and the
 * **preload keys**, `SHA-256(rawSpki)` of each ([keys]). [leftOut] counts the records whose body gave no certificate
 * ([certificate]), which the loader logs once per generation at `WARN`. [generationId] is the generation's, `"<ts>"`.
 *
 * It travels on the published generation ([dev.revokt.engine.generation.DatasetGeneration.preload]), so an install
 * replacing the generation replaces the set; a trust manager's `CandidateIndex` takes [candidates] as its preload.
 */
internal class PreloadSet private constructor(
    val generationId: String,
    kept: List<Kept>,
    val leftOut: Int,
    canonicaliser: (ByteArray) -> String?,
) {
    /** The kept certificates' DER, in record order; the arrays are never written after the build. */
    val certificates: List<ByteArray> = kept.map { it.der }

    /**
     * The kept certificates as candidates (spec §7.4 "The walk"), parsed under the binding's canonicaliser as every
     * candidate index reads its anchors: built here, at Load's step 4, so a set whose candidates do not build is a
     * failed load and nothing of it is published; shared by every index that holds the set.
     */
    val candidates: PreloadCandidates = PreloadCandidates(certificates, canonicaliser)

    /** `SHA-256(rawSpki)` of every kept certificate. */
    val keys: Set<ByteString> = kept.mapTo(LinkedHashSet()) { it.key }

    /** One certificate kept: its DER and its preload key. */
    private class Kept(
        val der: ByteArray,
        val key: ByteString,
    )

    override fun toString(): String = "PreloadSet($generationId: ${certificates.size} certificates, $leftOut left out)"

    /**
     * Builds the set of the generation [generationId] one body at a time ([add], in record order), each read by
     * [certificate] under [maxBodyBytes] and dropped: only the kept certificates, their keys and the count left out are
     * held, never the bodies (spec §5.1, §6.5: one body at a time). [build] gives the set once every body was added.
     */
    class Builder(
        private val generationId: String,
        private val maxBodyBytes: Long,
        private val canonicaliser: (ByteArray) -> String? = ::canonicalSubject,
    ) {
        private val kept = ArrayList<Kept>()
        private var leftOut = 0

        fun add(body: ByteArray): Builder =
            apply {
                val one = read(body, maxBodyBytes)
                if (one == null) leftOut++ else kept += one
            }

        fun build(): PreloadSet = PreloadSet(generationId, kept, leftOut, canonicaliser)
    }

    companion object {
        /** The set of the generation [generationId] from its records' [bodies], in record order ([Builder]). */
        fun build(
            generationId: String,
            bodies: List<ByteArray>,
            maxBodyBytes: Long,
            canonicaliser: (ByteArray) -> String? = ::canonicalSubject,
        ): PreloadSet =
            bodies.fold(Builder(generationId, maxBodyBytes, canonicaliser)) { b, body -> b.add(body) }.build()

        /**
         * The one certificate of a record's [body], or null when the record is left out (spec §7.4): the body is read
         * with the x5u body reader ([X5uPem], under [maxBodyBytes]) and must hold exactly one `CERTIFICATE` block, whose
         * DER is read as a presented candidate is: at most `MAX_CERT_BYTES`, parsed by revokt's parser and §9.2 strict
         * DER. Any other number of blocks, a body the reader refuses, or a certificate over the cap, unparseable or not
         * strict DER, gives null. Never throws for any input.
         */
        fun certificate(
            body: ByteArray,
            maxBodyBytes: Long,
        ): ByteArray? = read(body, maxBodyBytes)?.der

        private fun read(
            body: ByteArray,
            maxBodyBytes: Long,
        ): Kept? {
            val blocks = (X5uPem.read(body, maxBodyBytes) as? X5uPemRead.Certificates)?.ders ?: return null
            val der = blocks.singleOrNull() ?: return null
            val parsed = (CertificateParser.parse(der) as? CertificateParse.Parsed)?.certificate ?: return null
            if (StrictDer.firstViolation(parsed) != null) return null
            return Kept(der, parsed.rawSpki().toByteString().sha256())
        }
    }
}

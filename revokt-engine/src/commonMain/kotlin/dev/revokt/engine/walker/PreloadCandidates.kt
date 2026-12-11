// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser
import okio.ByteString

/**
 * The preload certificates as candidates (spec §7.4 "The walk"): [ders] parsed under [canonicaliser], those that are
 * not strict DER (§9.2) or do not parse left out, each exact-byte duplicate after the first removed, in the order
 * given, and indexed by raw subject, canonical subject and SKI as the anchors are. Immutable once built, and shared by
 * every [CandidateIndex] that holds the same preload set (§7.4 "The preload set"), so one set is parsed and held once.
 * An index drops from it, when read, a certificate whose bytes are one of its anchors.
 */
internal class PreloadCandidates(
    ders: List<ByteArray>,
    canonicaliser: (ByteArray) -> String?,
) {
    /** The certificates kept, in the order given. */
    val certs: List<Cert>

    /** The bytes hashes of [certs]. */
    val bytes: Set<ByteString>

    val groups: CandidateIndex.Groups

    init {
        val kept = LinkedHashMap<ByteString, Cert>()
        for (der in ders) {
            val parsed = CertificateParser.parse(der) as? CertificateParse.Parsed ?: continue
            val c = Cert.of(parsed.certificate, canonicaliser)
            if (c.strictDer) kept.getOrPut(c.bytesHash) { c }
        }
        certs = kept.values.toList()
        bytes = kept.keys
        groups = CandidateIndex.Groups(certs)
    }
}

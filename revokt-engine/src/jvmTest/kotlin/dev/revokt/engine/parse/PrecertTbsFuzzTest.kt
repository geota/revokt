// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.revokt.RevoktLimits
import okio.ByteString.Companion.toByteString

/**
 * Spec §9.1 target "the precertificate TBS" (§5.6): for any certificate [CertificateParser] reads, [SctReader.embedded] and
 * [SctSignedData] answer and never throw. The TBS reads as the TBS of a certificate with the same fields and the same
 * extensions in the same order, but for the one SCT list, and has none itself. With `JAZZER_FUZZ` unset JUnit replays
 * `PrecertTbsFuzzTestInputs/`; the nightly job runs it with `-max_len=262145`.
 */
class PrecertTbsFuzzTest {
    @FuzzTest(maxDuration = "60s")
    fun build(data: ByteArray) {
        fuzzerTestOneInput(data)
    }

    companion object {
        /** The static entry point a standalone Jazzer driver calls (CONTRIBUTING §6). */
        @JvmStatic
        fun fuzzerTestOneInput(data: ByteArray) {
            val leaf = (CertificateParser.parse(data) as? CertificateParse.Parsed)?.certificate ?: return
            val lists = leaf.tbs.extensions.count { isList(leaf, it) }
            val precert = PrecertTbs.of(leaf)
            check((precert != null) == (lists == 1 && leaf.ignoredElements.isEmpty())) { "$lists lists, $precert" }
            val scts = SctReader.embedded(leaf)
            if (precert == null) {
                check(scts == null) { "SCTs without a TBS" }
                return
            }
            sameButForTheList(leaf, precert.tbs)
            for (sct in scts?.items.orEmpty().mapNotNull { it.sct }) {
                val tls = SctSignedData.tls(sct, leaf)
                check(tls.size == 17 + data.size + sct.extensions.size) { "a TLS entry of ${tls.size} bytes" }
                val embedded = SctSignedData.embedded(sct, HASH, precert.tbs)
                check(
                    embedded.size == 49 + precert.tbs.size + sct.extensions.size,
                ) { "an entry of ${embedded.size} bytes" }
            }
        }

        private val HASH = ByteArray(32).toByteString()

        private fun isList(
            c: ParsedCertificate,
            e: Extension,
        ) = Oid.matches(c.tbsBytes, e.oid, Oid.SCT_LIST_CONTENT)

        private fun sameButForTheList(
            leaf: ParsedCertificate,
            tbs: ByteArray,
        ) {
            val der =
                TestDer.seq(
                    tbs,
                    leaf.envelope.signatureAlgorithm.bytes(leaf.der),
                    TestDer.tlv(0x03, TestDer.bytes(0, 0)),
                )
            // The parser's size cap can refuse the certificate built around the TBS: the leaf may have been at it.
            val parse = CertificateParser.parse(der) as? CertificateParse.Parsed
            val c = parse?.certificate ?: return check(der.size > RevoktLimits.MAX_CERT_BYTES) { "no TBS" }
            check(c.ignoredElements.isEmpty() && c.tbsBytes.contentEquals(tbs)) { "not a TBS in minimal form" }
            check(
                c.rawSerial().contentEquals(leaf.rawSerial()) && c.rawIssuer().contentEquals(leaf.rawIssuer()) &&
                    c.rawSubject().contentEquals(leaf.rawSubject()) && c.rawSpki().contentEquals(leaf.rawSpki()),
            ) { "another field" }
            val kept =
                leaf.tbs.extensions
                    .filterNot {
                        isList(
                            leaf,
                            it,
                        )
                    }.map { it.tlv.bytes(leaf.tbsBytes).toByteString() }
            check(c.tbs.extensions.map { it.tlv.bytes(tbs).toByteString() } == kept) { "other extensions" }
            check((c.tbs.tail.wrapper == null) == kept.isEmpty()) { "an empty [3]" }
        }
    }
}

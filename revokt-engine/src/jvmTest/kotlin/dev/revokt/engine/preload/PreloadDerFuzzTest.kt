// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.preload

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.revokt.RevoktLimits
import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser
import dev.revokt.engine.parse.StrictDer
import dev.revokt.engine.parse.X5uPem
import dev.revokt.engine.parse.X5uPemRead
import okio.ByteString.Companion.toByteString
import java.util.Base64

/**
 * Spec §9.1 target "preload DER" (§7.4 "The preload set"): over any bytes as an intermediates record's body, the preload
 * reader ([PreloadSet.certificate]) never throws and gives a certificate exactly when the x5u body reader finds exactly
 * one `CERTIFICATE` block whose DER parses, is at most `MAX_CERT_BYTES` and is strict DER, and then that block's bytes;
 * a second read agrees, and [PreloadSet.build] over the body keeps it or counts it left out, its key the SHA-256 of the
 * certificate's raw SPKI. The input is also read as a DER wrapped in one PEM block, which is kept exactly when it parses
 * strict. With `JAZZER_FUZZ` unset JUnit replays `PreloadDerFuzzTestInputs/`; the nightly job runs it with
 * `-max_len=65537`, `MAX_X5U_BYTES` + 1, so the body cap is reached.
 */
class PreloadDerFuzzTest {
    @FuzzTest(maxDuration = "60s")
    fun read(data: ByteArray) {
        fuzzerTestOneInput(data)
    }

    companion object {
        private val CAP = RevoktLimits.MAX_X5U_BYTES

        /** The static entry point a standalone Jazzer driver calls (CONTRIBUTING §6). */
        @JvmStatic
        fun fuzzerTestOneInput(data: ByteArray) {
            check(data, expected(data))
            val pem =
                (
                    "-----BEGIN CERTIFICATE-----\n" +
                        Base64
                            .getMimeEncoder(
                                64,
                                "\n".toByteArray(),
                            ).encodeToString(data) +
                        "\n-----END CERTIFICATE-----\n"
                ).encodeToByteArray()
            val wrapped = expected(pem)
            check(wrapped == null || wrapped.contentEquals(data)) { "the one block reads as other bytes" }
            check(pem, wrapped)
        }

        /** [body] through the reader: [expected] or null, the same twice, and as [PreloadSet.build] counts it. */
        private fun check(
            body: ByteArray,
            expected: ByteArray?,
        ) {
            val first = PreloadSet.certificate(body, CAP)
            val second = PreloadSet.certificate(body, CAP)
            check((first == null) == (expected == null)) { "kept ${first != null}, expected ${expected != null}" }
            check(first == null || first.contentEquals(expected)) { "kept other bytes than the block's" }
            check(second == null || second.contentEquals(first)) { "a second read differs" }
            val set = PreloadSet.build("0", listOf(body), CAP)
            check(set.certificates.size + set.leftOut == 1) { "$set" }
            if (expected != null) {
                val parsed = (CertificateParser.parse(expected) as CertificateParse.Parsed).certificate
                check(set.keys == setOf(parsed.rawSpki().toByteString().sha256())) { "the key is not SHA-256(rawSpki)" }
            }
        }

        /** What the reader must keep of [body]: the one `CERTIFICATE` block's DER when it parses strict, else null. */
        private fun expected(body: ByteArray): ByteArray? {
            if (body.size > CAP) return null
            val ders = (X5uPem.read(body, CAP) as? X5uPemRead.Certificates)?.ders ?: return null
            val der = ders.singleOrNull() ?: return null
            if (der.size > RevoktLimits.MAX_CERT_BYTES) return null
            val parsed = (CertificateParser.parse(der) as? CertificateParse.Parsed)?.certificate ?: return null
            return der.takeIf { StrictDer.firstViolation(parsed) == null }
        }
    }
}

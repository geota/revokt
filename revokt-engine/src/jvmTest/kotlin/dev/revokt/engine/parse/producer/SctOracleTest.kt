// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse.producer

import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser
import dev.revokt.engine.parse.DerNode
import dev.revokt.engine.parse.Oid
import dev.revokt.engine.parse.ParsedCertificate
import dev.revokt.engine.parse.SctReader
import dev.revokt.engine.parse.SctSignedData
import dev.revokt.engine.parse.StrictDer
import dev.revokt.engine.parse.TestDer.seq
import dev.revokt.engine.parse.TestDer.tlv
import okio.ByteString.Companion.toByteString
import java.io.File
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Spec §5.6 against certificate-transparency-go, whose answers `native/producer-oracle/record-sct-goldens.sh` records in
 * `producer/sct.tsv`: every committed replay input with an SCT-list extension, and the certificate of [PrecertTbsTest].
 * The two agree on the precertificate TBS, on which items decode and on what is signed for each SCT, but for three classes:
 * - revokt ignores the SCTs of a leaf with bytes its parse skipped, which ct-go drops from the TBS or refuses;
 * - ct-go refuses certificates that are not strict DER, which revokt reads;
 * - when the SCT list is the only extension, ct-go leaves an empty `[3]`, which X.509 does not allow. revokt removes it, as Firefox does.
 */
class SctOracleTest {
    private class Row(
        val name: String,
        val certificate: ParsedCertificate,
    ) {
        val sha256 = sha(certificate.der)

        /** revokt's answer in the oracle's form, with ct-go's empty `[3]`, or null where it ignores the SCTs. */
        fun answer(): String? =
            SctReader.embedded(certificate)?.let { scts ->
                val tbs =
                    if (certificate.tbs.extensions.size ==
                        1
                    ) {
                        withEmptyExtensions(scts.precertTbs)
                    } else {
                        scts.precertTbs
                    }
                val hash = certificate.der.toByteString().sha256()
                val items =
                    scts.items.joinToString(",") { item ->
                        item.sct?.let {
                            sha(SctSignedData.embedded(it, hash, tbs)) + "/" + sha(SctSignedData.tls(it, certificate))
                        } ?: "-"
                    }
                "OK ${sha(tbs)} $items"
            }
    }

    private val rows: List<Row> by lazy {
        val committed = ProducerCorpus.inputs.filter { ProducerCorpus.origin(it) == "c" }.map { it.name to it.der }
        (committed + ("sct/certificate" to ProducerCorpus.resource("certs/sct/certificate.der")))
            .mapNotNull { (name, der) ->
                (CertificateParser.parse(der) as? CertificateParse.Parsed)?.let { Row(name, it.certificate) }
            }.filter { it.certificate.extensions(Oid.SCT_LIST).isNotEmpty() }
            .distinctBy { it.sha256 }
    }

    @Test
    fun `revokt and certificate-transparency-go agree on every SCT list`() {
        val path = System.getProperty("revokt.writeSctInputs")
        if (path != null) {
            val lines = rows.map { "${it.sha256}\t${Base64.getEncoder().encodeToString(it.certificate.der)}" }
            return File(path).writeText(lines.joinToString("\n", postfix = "\n"))
        }
        val goldens =
            String(
                ProducerCorpus.resource("producer/sct.tsv"),
            ).lines().filter { it.isNotEmpty() && it[0] != '#' }.associate {
                it.substringBefore('\t') to it.substringAfter('\t')
            }
        assertEquals(rows.map { it.sha256 }.toSet(), goldens.keys, "run native/producer-oracle/record-sct-goldens.sh")
        var agreed = 0
        for (row in rows) {
            val golden = goldens.getValue(row.sha256)
            val answer = row.answer()
            when {
                row.certificate.ignoredElements.isNotEmpty() -> {
                    assertNull(answer, row.name)
                }

                golden.startsWith("OK ") -> {
                    assertEquals(golden, answer, row.name)
                    agreed++
                }

                answer != null -> {
                    assertNotNull(StrictDer.firstViolation(row.certificate), "${row.name}: $golden")
                }
            }
        }
        assertTrue(agreed > 100, "only $agreed inputs with the same answer")
    }

    private companion object {
        fun withEmptyExtensions(tbs: ByteArray): ByteArray =
            DerNode.parse(tbs).let { seq(it.content, tlv(0xa3, seq())) }

        fun sha(b: ByteArray): String = b.toByteString().sha256().hex()
    }
}

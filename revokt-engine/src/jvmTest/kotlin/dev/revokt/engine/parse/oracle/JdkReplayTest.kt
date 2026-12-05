// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse.oracle

import dev.revokt.DerClause
import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser
import dev.revokt.engine.parse.TestDer.ascii
import dev.revokt.engine.parse.TestDer.bytes
import dev.revokt.engine.parse.TestDer.oid
import dev.revokt.engine.parse.TestDer.seq
import dev.revokt.engine.parse.TestDer.tlv
import dev.revokt.engine.parse.TestDer.tlvWithLength
import dev.revokt.engine.parse.producer.ProducerCorpus
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * The replay against oracle 1, the test JDK's `SUN` factory: run it on every matrix JDK with `-Prevokt.testJdk`. It adds
 * what only oracle 1 has: the read fallback of spec §9.2 revision 39, and the SPKI re-encoding rule's own cases.
 */
class JdkReplayTest : PlatformReplayTest(PlatformReplay.jdk, d1Floor = 100, d2Floor = 120, d6Floor = 100) {
    private val accepted get() = PlatformReplay.jdk.accepted

    /**
     * The read fallback (spec §9.2) never takes bytes that are not strict DER: the nine indefinite-TBS inputs, which it
     * once read through their platform canon, are read as presented on every matrix JDK, and are `NOT_DER`. No canon
     * read of the committed corpus parses any more.
     */
    @Test
    fun `the read fallback reads the nine indefinite-TBS inputs as presented, which are not strict DER`() {
        val canon = accepted.filter { it.platformCanon }
        assertEquals(emptyList(), canon.filter { it.certificate != null }.map { it.name }, "parsed through the canon")
        assertTrue(canon.all { it.strictDer }, "a re-read getEncoded() that is not strict DER")
        val indefinite = accepted.filter { it.name in INDEFINITE_TBS }
        assertEquals(INDEFINITE_TBS, indefinite.map { it.name }.toSet())
        for (a in indefinite) assertEquals(DerClause.HEADER, a.notDer, a.name)
    }

    @Test
    fun `the SPKI re-encoding rule allows only a minimal re-encoding of the same key`() {
        val keys =
            listOf("letsencrypt.org-1", "www.mozilla.org-1").map {
                val c =
                    (
                        CertificateParser.parse(
                            ProducerCorpus.resource("certs/$it.der"),
                        ) as CertificateParse.Parsed
                    ).certificate
                c.rawSpki()
            }
        assertTrue(PlatformReplay.reencodesSpki(keys[0], keys[0]), "the same minimal SPKI")
        assertEquals(false, PlatformReplay.reencodesSpki(keys[0], keys[1]), "another key")
        assertEquals(false, PlatformReplay.reencodesSpki(keys[1], keys[0]), "another key, RSA against EC")
    }

    @Test
    fun `the first re-encoding rule makes the headers outside the BIT STRING minimal, never the key inside it`() {
        fun spki(name: String) =
            (
                CertificateParser.parse(
                    ProducerCorpus.inputs.first { it.name == name }.der,
                ) as CertificateParse.Parsed
            ).certificate.rawSpki()
        // www.mozilla.org-1's RSA key under a non-minimal RSAPublicKey header: the allowance for re-encoding it (B90) is
        // gone, since such a key is not strict DER (§9.2 KEY) and D2 compares strict-DER inputs only.
        val nonMinimalKey = spki("boundary/reject-rsa-key-header-non-minimal")
        assertEquals(false, PlatformReplay.reencodesSpki(nonMinimalKey, spki("certs/www.mozilla.org-1")), "the key")
        val nonMinimalOuter = seq(tlvWithLength(0x30, bytes(0x81, 0x05), oid("1.3.101.112")), tlv(0x03, bytes(0, 1)))
        assertTrue(
            PlatformReplay.reencodesSpki(nonMinimalOuter, seq(seq(oid("1.3.101.112")), tlv(0x03, bytes(0, 1)))),
            "an outer header made minimal",
        )
    }

    @Test
    fun `the second re-encoding rule allows only NULL parameters added to an AlgorithmIdentifier that has none`() {
        fun spki(
            alg: ByteArray,
            bits: ByteArray,
        ) = seq(alg, tlv(0x03, bytes(0), bits))
        val mlDsa = oid("2.16.840.1.101.3.4.3.17")
        val raw = spki(seq(mlDsa), bytes(1, 2, 3))
        assertTrue(PlatformReplay.addsNullParameters(raw, spki(seq(mlDsa, tlv(0x05)), bytes(1, 2, 3))), "NULL added")
        assertEquals(false, PlatformReplay.addsNullParameters(raw, raw), "the same bytes are no re-encoding")
        assertEquals(
            false,
            PlatformReplay.addsNullParameters(raw, spki(seq(oid("1.3.101.112"), tlv(0x05)), bytes(1, 2, 3))),
            "another OID",
        )
        assertEquals(
            false,
            PlatformReplay.addsNullParameters(raw, spki(seq(mlDsa, tlv(0x05)), bytes(1, 2, 4))),
            "other key bits",
        )
        assertEquals(
            false,
            PlatformReplay.addsNullParameters(raw, spki(seq(mlDsa, tlv(0x06, bytes(1))), bytes(1, 2, 3))),
            "parameters other than NULL",
        )
        val withParams = spki(seq(mlDsa, tlv(0x05)), bytes(1, 2, 3))
        assertEquals(false, PlatformReplay.addsNullParameters(withParams, withParams), "parameters already present")
        // The bytes JDK 17.0.20.1 returns for x509-limbo's rfc9881::ml-dsa-44 leaf (spec Appendix A, revision 41 probes).
        val real = ProducerCorpus.resource("oracle/ml-dsa-44-spki.der")
        val jdk17020 = ProducerCorpus.resource("oracle/ml-dsa-44-spki-jdk-17.0.20.1.der")
        assertTrue(PlatformReplay.addsNullParameters(real, jdk17020), "JDK 17.0.20.1's generic key")
        assertEquals(false, PlatformReplay.reencodesSpki(real, jdk17020), "not the first rule's minimal re-encoding")
    }

    @Test
    fun `a time divergence is only a dropped UTCTime differential where revokt equals the JDK`() {
        val hour = 3_600_000L
        val utc = { s: String -> tlv(0x17, ascii(s)) }
        val revokt = 1_792_673_130_000 // 2026-10-22T12:45:30Z, 261022134530+0100 as the JDK reads it
        assertTrue(PlatformReplay.droppedDifferential(utc("261022134530+0100"), revokt, revokt + hour, revokt))
        // 2610221345-0130: local 13:45 is 15:15Z as the JDK reads it, 13:45Z with the differential dropped.
        val negative = 1_792_682_100_000
        assertTrue(
            PlatformReplay.droppedDifferential(utc("2610221345-0130"), negative, negative - 90 * 60_000L, negative),
        )
        assertEquals(
            false,
            PlatformReplay.droppedDifferential(utc("261022134530+0100"), revokt, revokt + 2 * hour, revokt),
        )
        assertEquals(
            false,
            PlatformReplay.droppedDifferential(
                utc("261022134530+0100"),
                revokt,
                revokt + hour,
                revokt + 1,
            ),
        )
        assertEquals(false, PlatformReplay.droppedDifferential(utc("261022134530Z"), revokt, revokt + hour, revokt))
        assertEquals(
            false,
            PlatformReplay.droppedDifferential(tlv(0x18, ascii("20261022134530+0100")), revokt, revokt + hour, revokt),
            "a GeneralizedTime",
        )
    }

    @Test
    fun `a Julian time divergence is only the hybrid calendar's reading of a pre-reform time`() {
        val gen = { t: String -> tlv(0x18, ascii(t)) }
        // 0001-01-01T00:00:00Z: proleptic Gregorian, as the JDK and revokt read it, and the hybrid calendar's reading.
        val proleptic = -62_135_596_800_000
        val julian = -62_135_769_600_000
        assertTrue(PlatformReplay.julianReading(gen("00010101000000Z"), proleptic, julian, proleptic))
        assertEquals(
            false,
            PlatformReplay.julianReading(gen("00010101000000Z"), proleptic, julian, proleptic + 1),
            "revokt is not the JDK",
        )
        assertEquals(
            false,
            PlatformReplay.julianReading(gen("00010101000000Z"), proleptic, julian - 1, proleptic),
            "another value",
        )
        val modern = 1_792_673_130_000 // 2026-10-22T12:45:30Z, the same in both calendars
        assertEquals(
            false,
            PlatformReplay.julianReading(gen("20261022124530Z"), modern, modern + 1, modern),
            "after the reform",
        )
        assertEquals(
            false,
            PlatformReplay.julianReading(gen("20261022124530Z"), modern + 1, modern, modern + 1),
            "revokt and the JDK agreeing on another reading after the reform",
        )
        assertEquals(
            false,
            PlatformReplay.julianReading(gen("00010101000000Z"), proleptic + 1, julian, proleptic + 1),
            "revokt not the proleptic reading",
        )
        assertEquals(
            false,
            PlatformReplay.julianReading(tlv(0x17, ascii("500101000000Z")), -631_152_000_000, 0, -631_152_000_000),
            "a UTCTime",
        )
    }

    private companion object {
        /** The JDK-accepted inputs with an indefinite TBS, once read through the platform canon (spec §9.2). */
        val INDEFINITE_TBS: Set<String> =
            ProducerCorpus.envelopeLeaves
                .flatMap { (leaf, _) ->
                    listOf("serial-81", "serial-84", "spki-83").map { "envelope/$leaf/tbs-indefinite-$it" }
                }.toSet()
    }
}

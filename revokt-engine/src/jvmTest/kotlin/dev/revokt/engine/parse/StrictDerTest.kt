// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktTestingApi::class)

package dev.revokt.engine.parse

import dev.revokt.DerClause
import dev.revokt.PathStatus
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.engine.evaluate.Run
import dev.revokt.engine.parse.TestDer.bytes
import dev.revokt.engine.parse.TestDer.oid
import dev.revokt.engine.parse.TestDer.seq
import dev.revokt.engine.parse.TestDer.tlv
import dev.revokt.engine.parse.TestDer.tlvWithLength
import dev.revokt.engine.parse.producer.ProducerCorpus
import dev.revokt.engine.walker.ExpectedWalk
import dev.revokt.engine.walker.WalkerFixture
import dev.revokt.engine.walker.derViolation
import dev.revokt.testing.Honest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/**
 * Spec §9.2 "Strict DER" and §5.1 decision step 3: each class of encoding that is not strict DER, as webpki and
 * mozilla::pkix reject it, is `NOT_DER` with its clause, and a leaf so encoded is rejected under `DEFAULT` and
 * `STRICT` alike. The certificates are [TestCert]'s with one part changed; the control is [TestCert] itself.
 */
class StrictDerTest {
    private val h = Honest()

    /** [der] presented alone, decided as on every trust-manager path, under [policy]. */
    private fun verdict(
        der: ByteArray,
        policy: RevoktPolicy,
    ): Verdict {
        val f =
            WalkerFixture(
                "strict-der",
                "",
                listOf(der),
                listOf(h.root.der),
                h.w.ok,
                ExpectedWalk(ExpectedWalk.Kind.NOT_FOUND),
            )
        return Run.of(f, policy).evaluate().verdict
    }

    private fun rejectedNotDer(
        der: ByteArray,
        at: String,
    ) {
        for (policy in listOf(RevoktPolicy.DEFAULT, RevoktPolicy.STRICT)) {
            val v = verdict(der, policy)
            assertEquals(PathStatus.NOT_DER, v.path.status, at)
            assertEquals(Rule.NOT_DER, assertIs<Verdict.Rejected>(v, at).rejectingRule, at)
            assertEquals(setOf(Rule.NOT_DER), v.firedRules - Rule.NO_DATA, at)
        }
    }

    /** [tlv] with its header rewritten in the long form with one more length octet than it needs: same content. */
    private fun longForm(tlv: ByteArray): ByteArray {
        val first = tlv[1].toInt() and 0xff
        val headerSize = if (first < 0x80) 2 else 2 + (first and 0x7f)
        val content = tlv.copyOfRange(headerSize, tlv.size)
        val n = content.size
        return byteArrayOf(tlv[0]) + bytes(0x83, n ushr 16, (n ushr 8) and 0xff, n and 0xff) + content
    }

    /** [tlv] in the indefinite form: `80`, its content, then end-of-contents. */
    private fun indefinite(tlv: ByteArray): ByteArray {
        val first = tlv[1].toInt() and 0xff
        val headerSize = if (first < 0x80) 2 else 2 + (first and 0x7f)
        return byteArrayOf(tlv[0], 0x80.toByte()) + tlv.copyOfRange(headerSize, tlv.size) + bytes(0, 0)
    }

    private fun rsaSpki(key: ByteArray): ByteArray =
        seq(seq(oid("1.2.840.113549.1.1.1"), tlv(0x05)), tlv(0x03, bytes(0) + key))

    private val rsaKey = seq(tlv(0x02, bytes(0x00, 0xc1, 0x02, 0x03)), tlv(0x02, bytes(1, 0, 1)))

    private val keyUsage = { content: ByteArray -> TestDer.extension("2.5.29.15", tlv(0x03, content), true) }

    /** One case per encoding class and form, with the clause it fails. */
    private val cases: List<Triple<String, ByteArray, DerClause>> by lazy {
        val c = TestCert()
        listOf(
            // Lengths: non-minimal (webpki der.rs, mozilla::pkix pkixder.cpp ReadTagAndGetValue) and indefinite.
            Triple("a non-minimal length in the TBS", TestCert(serial = longForm(c.serial)).der, DerClause.HEADER),
            Triple(
                "a non-minimal length on the tbsCertificate header, which the signature does not cover",
                seq(longForm(c.tbs), c.outerAlgorithm, c.signature),
                DerClause.HEADER,
            ),
            Triple(
                "a non-minimal length on signatureValue",
                seq(c.tbs, c.outerAlgorithm, longForm(c.signature)),
                DerClause.HEADER,
            ),
            Triple(
                "an indefinite tbsCertificate",
                seq(indefinite(c.tbs), c.outerAlgorithm, c.signature),
                DerClause.HEADER,
            ),
            Triple(
                "an indefinite length under a definite TBS, which revokt does not parse",
                TestCert(issuer = indefinite(c.issuer)).der,
                DerClause.HEADER,
            ),
            // Tags: high-tag-number form, end-of-contents, a constructed string.
            Triple(
                "a high-tag-number form in a name",
                TestCert(subject = seq(tlv(0x31, seq(oid("2.5.4.3"), bytes(0x1f, 0x20, 0x01, 0x41))))).der,
                DerClause.HEADER,
            ),
            Triple(
                "an end-of-contents tag in a name",
                TestCert(subject = seq(tlv(0x31, seq(oid("2.5.4.3"), bytes(0x00, 0x00))))).der,
                DerClause.HEADER,
            ),
            Triple(
                "a constructed UTF8String in a name",
                TestCert(subject = seq(tlv(0x31, seq(oid("2.5.4.3"), tlv(0x2c, tlv(0x0c, bytes(0x41))))))).der,
                DerClause.HEADER,
            ),
            // BOOLEAN: one octet of 00 or FF (an explicit FALSE is allowed, as both references allow it).
            Triple(
                "a critical flag of 01",
                TestCert(extensions = listOf(seq(oid("2.5.29.19"), tlv(0x01, bytes(0x01)), tlv(0x04, seq())))).der,
                DerClause.BOOLEAN,
            ),
            Triple(
                "a basicConstraints cA of 01, inside a walked extension value",
                TestCert(extensions = listOf(TestDer.extension("2.5.29.19", seq(tlv(0x01, bytes(0x01))), true))).der,
                DerClause.BOOLEAN,
            ),
            // INTEGER: non-empty, no redundant leading 00 or FF (mozilla::pkix IntegralBytes).
            Triple(
                "a serial with a redundant leading 00",
                TestCert(serial = tlv(0x02, bytes(0x00, 0x01))).der,
                DerClause.INTEGER,
            ),
            Triple(
                "a serial with a redundant leading FF",
                TestCert(serial = tlv(0x02, bytes(0xff, 0x80))).der,
                DerClause.INTEGER,
            ),
            Triple("an empty serial", TestCert(serial = tlv(0x02)).der, DerClause.INTEGER),
            // BIT STRING: the signature's and the key's with no unused bits; a flag string with zero padding.
            Triple(
                "a signatureValue with an unused bit",
                TestCert(signature = tlv(0x03, bytes(0x01, 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02))).der,
                DerClause.BIT_STRING,
            ),
            Triple(
                "an SPKI BIT STRING with unused bits",
                TestCert(
                    spki =
                        seq(
                            seq(oid("1.2.840.10045.2.1"), oid("1.2.840.10045.3.1.7")),
                            tlv(0x03, bytes(0x01, 0x04, 0x01, 0x02, 0x02)),
                        ),
                ).der,
                DerClause.BIT_STRING,
            ),
            Triple(
                "a keyUsage whose padding bit is set",
                TestCert(extensions = listOf(keyUsage(bytes(0x01, 0x87)))).der,
                DerClause.BIT_STRING,
            ),
            Triple(
                "a keyUsage with 8 unused bits",
                TestCert(extensions = listOf(keyUsage(bytes(0x08, 0x04)))).der,
                DerClause.BIT_STRING,
            ),
            // Shape: bytes the JDK tolerates and DER X.509 has no place for.
            Triple("a NULL after the SPKI", TestCert(tbsTrailing = tlv(0x05)).der, DerClause.SHAPE),
            Triple(
                "a constructed issuerUniqueID",
                TestCert(uniqueIds = tlv(0xa1, tlv(0x03, bytes(0)))).der,
                DerClause.SHAPE,
            ),
            // Bytes after Certificate: the parser rejects them, and strict DER names them (webpki TrailingData,
            // mozilla::pkix der::End), so the leaf is NOT_DER, never PARSE_FAILED.
            Triple("a NULL after Certificate", TestCert(outerTrailing = tlv(0x05)).der, DerClause.SHAPE),
            Triple("one byte after Certificate", TestCert().der + bytes(0x00), DerClause.SHAPE),
            // Elements Certificate and [0] have no place for, which the parser rejects and the JDK reads past: webpki
            // (read_all, TrailingData) and mozilla::pkix (der::End) reject them.
            Triple("a fourth element in Certificate", TestCert(certificateTrailing = tlv(0x05)).der, DerClause.SHAPE),
            Triple(
                "an element after the version INTEGER in [0]",
                TestCert(version = tlv(0xa0, tlv(0x02, bytes(2)), tlv(0x05))).der,
                DerClause.SHAPE,
            ),
            // An element of Extensions that is not a SEQUENCE, and an extnValue that is not an OCTET STRING: the JDK
            // reads both, and webpki (nested_of_mut, expect_tag) and mozilla::pkix (NestedOf, ExpectTagAndGetValue)
            // reject them.
            Triple(
                "an Extension tagged SET",
                TestCert(extensions = listOf(tlv(0x31, TestDer.oid("1.2.3.4"), tlv(0x04)))).der,
                DerClause.SHAPE,
            ),
            Triple(
                "an extnValue tagged [4] constructed",
                TestCert(extensions = listOf(seq(TestDer.oid("1.2.3.4"), tlv(0xa4, tlv(0x04))))).der,
                DerClause.SHAPE,
            ),
            Triple(
                "an extnValue tagged [APPLICATION 4] after critical",
                TestCert(
                    extensions = listOf(seq(TestDer.oid("1.2.3.4"), tlv(0x01, bytes(0xff)), tlv(0x64, tlv(0x04)))),
                ).der,
                DerClause.SHAPE,
            ),
            Triple(
                "a SET-tagged Extension after a good one, and a unique id",
                TestCert(
                    uniqueIds = tlv(0x81, bytes(0)),
                    extensions =
                        listOf(
                            TestDer.extension("1.2.3.5", tlv(0x05)),
                            tlv(0x31, TestDer.oid("1.2.3.4"), tlv(0x04)),
                        ),
                ).der,
                DerClause.SHAPE,
            ),
            // Times: YYMMDDHHMMSSZ or YYYYMMDDHHMMSSZ, a valid date, from 1970 (webpki time.rs, pkixder.cpp TimeChoice).
            Triple(
                "a UTCTime without seconds",
                TestCert(validity = validity(tlv(0x17, TestDer.ascii("2610221345Z")))).der,
                DerClause.TIME,
            ),
            Triple(
                "a GeneralizedTime with a fraction",
                TestCert(validity = validity(tlv(0x18, TestDer.ascii("20261022134530.5Z")))).der,
                DerClause.TIME,
            ),
            Triple(
                "a time offset",
                TestCert(validity = validity(tlv(0x17, TestDer.ascii("261022134530+0100")))).der,
                DerClause.TIME,
            ),
            Triple(
                "a 31st of February",
                TestCert(validity = validity(tlv(0x17, TestDer.ascii("260231000000Z")))).der,
                DerClause.TIME,
            ),
            Triple(
                "a year before 1970",
                TestCert(validity = validity(tlv(0x17, TestDer.ascii("691231235959Z")))).der,
                DerClause.TIME,
            ),
            // The outer signatureAlgorithm byte for byte the TBS one (webpki cert.rs; stricter than pkix's parsed compare).
            Triple(
                "NULL parameters in the outer signatureAlgorithm only",
                TestCert(outerAlgorithm = seq(oid("1.2.840.10045.4.3.2"), tlv(0x05))).der,
                DerClause.ALGORITHM,
            ),
            Triple(
                "another OID in the outer signatureAlgorithm",
                TestCert(outerAlgorithm = seq(oid("1.2.840.10045.4.3.3"))).der,
                DerClause.ALGORITHM,
            ),
            // The encapsulated key: a DER RSAPublicKey (pkixcheck.cpp CheckSubjectPublicKeyInfo; aws-lc, ring).
            Triple(
                "an RSAPublicKey header in long form",
                TestCert(spki = rsaSpki(longForm(rsaKey))).der,
                DerClause.KEY,
            ),
            Triple(
                "an RSAPublicKey modulus with a redundant leading 00",
                TestCert(spki = rsaSpki(seq(tlv(0x02, bytes(0x00, 0x41, 0x02)), tlv(0x02, bytes(1, 0, 1))))).der,
                DerClause.KEY,
            ),
            Triple(
                "an RSAPublicKey with a third element",
                TestCert(spki = rsaSpki(seq(tlv(0x02, bytes(0x41)), tlv(0x02, bytes(3)), tlv(0x05)))).der,
                DerClause.KEY,
            ),
        )
    }

    private fun validity(notBefore: ByteArray): ByteArray = seq(notBefore, tlv(0x18, TestDer.ascii("20500101000000Z")))

    @Test
    fun `strict DER the control certificate and an RSA key in DER are strict DER and not rejected for it`() {
        for ((name, der) in listOf("ECDSA" to TestCert().der, "RSA" to TestCert(spki = rsaSpki(rsaKey)).der)) {
            assertEquals(null, derViolation(der), name)
            for (policy in listOf(RevoktPolicy.DEFAULT, RevoktPolicy.STRICT)) {
                assertNotEquals(PathStatus.NOT_DER, verdict(der, policy).path.status, name)
            }
        }
        // Both references allow an explicit FALSE for compatibility (webpki der.rs, pkixder.h OptionalBoolean).
        val explicitFalse = TestCert(extensions = listOf(TestDer.extension("2.5.29.19", seq(), critical = false))).der
        assertEquals(null, derViolation(explicitFalse))
        assertEquals(null, derViolation(TestCert(extensions = listOf(keyUsage(bytes(0x01, 0x86)))).der))
    }

    @Test
    fun `strict DER each class that is not strict DER is NOT_DER with its clause, rejected in DEFAULT and STRICT`() {
        for ((name, der, clause) in cases) {
            assertEquals(clause, derViolation(der), name)
            rejectedNotDer(der, name)
        }
    }

    @Test
    fun `strict DER the edges each clause draws`() {
        val strict =
            listOf(
                "an unknown extension's value, opaque however it is encoded" to
                    TestCert(extensions = listOf(TestDer.extension("1.2.3.4", bytes(0x30, 0x81, 0x01, 0x00)))).der,
                "a UTCTime in 1970" to TestCert(validity = validity(tlv(0x17, TestDer.ascii("700101000000Z")))).der,
                "a UTCTime in 2049" to TestCert(validity = validity(tlv(0x17, TestDer.ascii("491231235959Z")))).der,
                "a GeneralizedTime in 1970" to
                    TestCert(validity = validity(tlv(0x18, TestDer.ascii("19700101000000Z")))).der,
                "a signatureValue of no octets but its unused-bits octet" to
                    TestCert(signature = tlv(0x03, bytes(0))).der,
            )
        for ((name, der) in strict) assertEquals(null, derViolation(der), name)
        val notStrict =
            listOf(
                Triple(
                    "a UTCTime in 1950",
                    TestCert(validity = validity(tlv(0x17, TestDer.ascii("500101000000Z")))).der,
                    DerClause.TIME,
                ),
                Triple(
                    "a GeneralizedTime in 1969",
                    TestCert(validity = validity(tlv(0x18, TestDer.ascii("19691231235959Z")))).der,
                    DerClause.TIME,
                ),
                Triple("bytes after the RSAPublicKey", TestCert(spki = rsaSpki(rsaKey + tlv(0x05))).der, DerClause.KEY),
            )
        for ((name, der, clause) in notStrict) assertEquals(clause, derViolation(der), name)
        // Bytes the parser rejects: an end-of-contents tag is not DER; a primitive element is not walked into.
        assertEquals(DerClause.HEADER, StrictDer.encodingViolation(bytes(0x00, 0x00)))
        assertEquals(null, StrictDer.encodingViolation(bytes(0x04, 0x01, 0xff)))
    }

    @Test
    fun `strict DER DER-clean bytes that are not a Certificate stay PARSE_FAILED(STRUCTURE), and no bytes too`() {
        for ((name, der) in listOf(
            "a Certificate nested in a SEQUENCE" to seq(TestCert().der),
            "a SEQUENCE holding a NULL" to seq(tlv(0x05)),
            "no bytes" to ByteArray(0),
        )) {
            assertEquals(null, derViolation(der), name)
            assertEquals(PathStatus.PARSE_FAILED, verdict(der, RevoktPolicy.DEFAULT).path.status, name)
            assertIs<Verdict.Accepted>(verdict(der, RevoktPolicy.DEFAULT), "$name: PARSE_FAILED allows under DEFAULT")
        }
    }

    @Test
    fun `strict DER every committed corpus input that is not strict DER is rejected in DEFAULT and STRICT`() {
        var notDer = 0
        for (input in ProducerCorpus.inputs) {
            if (derViolation(input.der) == null) continue
            notDer++
            rejectedNotDer(input.der, input.name)
        }
        assertTrue(notDer > 1000, "only $notDer committed inputs are not strict DER")
    }

    @Test
    fun `strict DER the operator may allow NOT_DER with rule(NOT_DER, ALLOW)`() {
        val der = TestCert(serial = tlv(0x02, bytes(0x00, 0x01))).der
        val allowing =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .rule(Rule.NOT_DER, dev.revokt.Outcome.ALLOW)
                .build()
        val v = verdict(der, allowing)
        assertEquals(PathStatus.NOT_DER, v.path.status)
        assertTrue(Rule.NOT_DER in v.firedRules)
        assertIs<Verdict.Accepted>(v)
    }
}

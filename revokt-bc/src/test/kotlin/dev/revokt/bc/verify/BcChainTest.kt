// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.bc.verify

import dev.revokt.VerifyResult
import dev.revokt.VerifyResult.INVALID
import dev.revokt.VerifyResult.UNSUPPORTED
import dev.revokt.VerifyResult.VERIFIED
import dev.revokt.bc.verify.BcFixtures.BC
import dev.revokt.bc.verify.BcFixtures.COMPOSITE
import dev.revokt.bc.verify.BcFixtures.algId
import dev.revokt.bc.verify.BcFixtures.bytes
import dev.revokt.bc.verify.BcFixtures.seq
import dev.revokt.bc.verify.BcFixtures.tlv
import dev.revokt.verify.JcaSignatureVerifier
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Timeout
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PublicKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.X509EncodedKeySpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Test-plan §9's PQ chain matrix under BouncyCastle (`revokt-bc`, #394): chains of ML-DSA, SLH-DSA, composite and
 * brainpool links, each certificate really signed, verified as the walker calls the verifier (the child's TBS
 * `signature` field, the issuer's SPKI, the TBS, the signature value) and each link checked against the JDK's
 * `X509Certificate.verify` with BouncyCastle as its signature provider.
 */
@Timeout(60)
class BcChainTest {
    private val verifier = BcSignatureVerifier()
    private val jdk = JcaSignatureVerifier()

    /** One signing key: its pair, the signature OID it signs under and BouncyCastle's JCA name for that. */
    private class Signer(
        val pair: KeyPair,
        val oid: String,
        val jcaName: String,
    )

    /** A certificate's parts as the walker passes them, with its DER. */
    private class Cert(
        val der: ByteArray,
        val tbs: ByteArray,
        val sigAlg: ByteArray,
        val spki: ByteArray,
        val signature: ByteArray,
    )

    private fun ml(set: Int) =
        Signer(
            BcFixtures.pair("ML-DSA-$set"),
            mapOf(
                44 to BcFixtures.ML_DSA_44,
                65 to BcFixtures.ML_DSA_65,
                87 to BcFixtures.ML_DSA_87,
            ).getValue(set),
            "ML-DSA-$set",
        )

    private fun slh(name: String) =
        Signer(
            BcFixtures.pair(name),
            BcFixtures.SLH_DSA
                .first {
                    it.second == name
                }.first,
            name,
        )

    private fun composite(oid: String) = Signer(BcFixtures.composite(oid), oid, oid)

    private fun brainpool(
        curve: String,
        oid: String,
        name: String,
    ) = Signer(BcFixtures.ec(curve), oid, name)

    private var serial = 1L

    /** A v3 certificate for [subject]'s key named [subjectName], issued by [issuer] under [issuerName]. */
    private fun issue(
        subjectName: String,
        subject: Signer,
        issuerName: String,
        issuer: Signer,
        provider: java.security.Provider = BC,
    ): Cert {
        val sigAlg = algId(issuer.oid)
        val spki = subject.pair.public.encoded
        val validity = seq(time("260101000000Z"), time("360101000000Z"))
        val tbs =
            seq(
                tlv(0xa0, BcFixtures.integer(BigInteger.TWO)),
                BcFixtures.integer(BigInteger.valueOf(serial++)),
                sigAlg,
                name(issuerName),
                validity,
                name(subjectName),
                spki,
            )
        val signature = BcFixtures.sign(issuer.jcaName, issuer.pair.private, tbs, provider = provider)
        val der = seq(tbs, sigAlg, tlv(0x03, bytes(0x00), signature))
        return Cert(der, tbs, sigAlg, spki, signature)
    }

    private fun name(cn: String): ByteArray =
        seq(tlv(0x31, seq(BcFixtures.oid("2.5.4.3"), tlv(0x0c, cn.encodeToByteArray()))))

    private fun time(utc: String): ByteArray = tlv(0x17, utc.encodeToByteArray())

    private fun dev.revokt.SignatureVerifier.link(
        child: Cert,
        issuer: Cert,
    ): VerifyResult = verify(child.sigAlg, issuer.spki, child.tbs, child.signature)

    /** The JDK's own certificate check of [child] under [issuer]'s key, BouncyCastle verifying the signature. */
    private fun jdkLink(
        child: Cert,
        issuer: Cert,
        keyAlgorithm: String,
    ): Boolean {
        val certificate =
            CertificateFactory
                .getInstance(
                    "X.509",
                ).generateCertificate(child.der.inputStream()) as X509Certificate
        val key: PublicKey = KeyFactory.getInstance(keyAlgorithm, BC).generatePublic(X509EncodedKeySpec(issuer.spki))
        return runCatching { certificate.verify(key, BC) }.isSuccess
    }

    /**
     * A three-certificate chain root → intermediate → leaf: every link `VERIFIED` and the JDK agreeing, the leaf
     * under the root `INVALID` (another key), and under the JDK's own providers each link [jdkResult] (`UNSUPPORTED`
     * where they lack the algorithm).
     */
    private fun chain(
        root: Pair<Signer, String>,
        intermediate: Pair<Signer, String>,
        leaf: Pair<Signer, String>,
        jdkResult: (Signer) -> VerifyResult,
    ) {
        val (r, rKey) = root
        val (i, iKey) = intermediate
        val (l, _) = leaf
        val rootCert = issue("BC Root", r, "BC Root", r)
        val intermediateCert = issue("BC Intermediate", i, "BC Root", r)
        val leafCert = issue("bc.example", l, "BC Intermediate", i)
        for ((child, issuer, signed) in listOf(
            Triple(leafCert, intermediateCert, i to iKey),
            Triple(intermediateCert, rootCert, r to rKey),
            Triple(rootCert, rootCert, r to rKey),
        )) {
            val (signer, key) = signed
            assertTrue(jdkLink(child, issuer, key), "${signer.jcaName}: the JDK verifies the link")
            assertEquals(VERIFIED, verifier.link(child, issuer), signer.jcaName)
            assertEquals(jdkResult(signer), jdk.link(child, issuer), "${signer.jcaName} under the JDK's providers")
        }
        assertEquals(INVALID, verifier.link(leafCert, rootCert), "the leaf under the root")
        assertFalse(jdkLink(leafCert, rootCert, rKey), "the JDK refuses the leaf under the root")
        val tampered =
            Cert(leafCert.der, BcFixtures.flip(leafCert.tbs), leafCert.sigAlg, leafCert.spki, leafCert.signature)
        assertEquals(INVALID, verifier.link(tampered, intermediateCert), "a tampered TBS")
    }

    private val jdkHasMlDsa: Boolean = runCatching { KeyPairGenerator.getInstance("ML-DSA-44") }.isSuccess

    @Test
    fun `verifier PQ chain matrix ML-DSA-87 to 65 to 44 under BouncyCastle`() {
        chain(ml(87) to "ML-DSA", ml(65) to "ML-DSA", ml(44) to "ML-DSA") { if (jdkHasMlDsa) VERIFIED else UNSUPPORTED }
    }

    @Test
    fun `verifier PQ chain matrix of SLH-DSA sets under BouncyCastle`() {
        chain(
            slh("SLH-DSA-SHA2-128s") to "SLH-DSA",
            slh("SLH-DSA-SHAKE-192f") to "SLH-DSA",
            slh("SLH-DSA-SHA2-128f") to "SLH-DSA",
        ) { UNSUPPORTED }
    }

    @Test
    fun `verifier PQ chain matrix of composite ML-DSA links under BouncyCastle`() {
        chain(
            composite(COMPOSITE[17]) to COMPOSITE[17],
            composite(COMPOSITE[8]) to COMPOSITE[8],
            composite(COMPOSITE[2]) to COMPOSITE[2],
        ) {
            UNSUPPORTED
        }
    }

    @Test
    fun `verifier PQ chain matrix with a brainpool root over ML-DSA and SLH-DSA under BouncyCastle`() {
        // brainpoolP384r1 root (ECDSA with SHA-384) → ML-DSA-65 intermediate → SLH-DSA-SHA2-128f leaf: the root's
        // link is BC-only on the JDK (SunEC has no brainpool), the intermediate's is ML-DSA.
        val root = brainpool("brainpoolP384r1", BcFixtures.ECDSA_SHA384, "SHA384withECDSA")
        chain(root to "EC", ml(65) to "ML-DSA", slh("SLH-DSA-SHA2-128f") to "SLH-DSA") { signer ->
            when {
                signer === root -> UNSUPPORTED
                jdkHasMlDsa -> VERIFIED
                else -> UNSUPPORTED
            }
        }
    }

    @Test
    fun `verifier a JDK-made ML-DSA chain verifies under BouncyCastle`() {
        assumeTrue(jdkHasMlDsa, "the test JDK has no ML-DSA")
        // Keys and signatures from the JDK's own ML-DSA (JDK 24, backported in 17.0.21 and 21.0.13; spec Appendix A).
        val jdkSigner = { set: Int ->
            val pair = KeyPairGenerator.getInstance("ML-DSA-$set").generateKeyPair()
            Signer(pair, ml(set).oid, "ML-DSA-$set")
        }
        val root = jdkSigner(87)
        val leaf = jdkSigner(44)
        val provider =
            java.security.Signature
                .getInstance("ML-DSA-87")
                .provider
        val rootCert = issue("JDK Root", root, "JDK Root", root, provider)
        val leafCert = issue("jdk.example", leaf, "JDK Root", root, provider)
        assertEquals(VERIFIED, verifier.link(leafCert, rootCert))
        assertEquals(VERIFIED, verifier.link(rootCert, rootCert))
        assertEquals(VERIFIED, jdk.link(leafCert, rootCert))
    }
}

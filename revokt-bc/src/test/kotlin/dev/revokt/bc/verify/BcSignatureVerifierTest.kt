// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.bc.verify

import dev.revokt.VerifyResult.INVALID
import dev.revokt.VerifyResult.UNSUPPORTED
import dev.revokt.VerifyResult.VERIFIED
import dev.revokt.bc.verify.BcFixtures.BC
import dev.revokt.bc.verify.BcFixtures.COMPOSITE
import dev.revokt.bc.verify.BcFixtures.MESSAGE
import dev.revokt.bc.verify.BcFixtures.NULL
import dev.revokt.bc.verify.BcFixtures.algId
import dev.revokt.bc.verify.BcFixtures.flip
import dev.revokt.bc.verify.BcFixtures.sign
import dev.revokt.verify.JcaSignatureVerifier
import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.bouncycastle.asn1.x9.X962Parameters
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import org.bouncycastle.jcajce.provider.config.ConfigurableProvider
import org.junit.jupiter.api.TestInstance
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.Arguments
import org.junit.jupiter.params.provider.MethodSource
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Security
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Spec §3 "Verifier contract" and §9's verifier row under BouncyCastle (`revokt-bc`, #394): [BcSignatureVerifier] runs
 * `JcaSignatureVerifier`'s tables, probe and classification over bcprov. Every key and signature is made by a real
 * provider (BouncyCastle, or the JDK's where the row compares the two); none is constructed to pass.
 */
@Timeout(60)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class BcSignatureVerifierTest {
    private val verifier = BcSignatureVerifier()

    /** One signature OID with the key that signs under it and BouncyCastle's JCA name for it. */
    private class Case(
        val oid: String,
        val jcaName: String,
        val pair: KeyPair,
        val parameters: ByteArray? = null,
    )

    private val rsa = BcFixtures.rsa()

    private val classical: List<Case> =
        listOf(
            Case("${BcFixtures.PKCS1}.14", "SHA224withRSA", rsa, NULL),
            Case("${BcFixtures.PKCS1}.11", "SHA256withRSA", rsa, NULL),
            Case("${BcFixtures.PKCS1}.12", "SHA384withRSA", rsa, NULL),
            Case("${BcFixtures.PKCS1}.13", "SHA512withRSA", rsa, NULL),
            Case("${BcFixtures.PKCS1}.11", "SHA256withRSA", rsa),
            Case("1.2.840.10045.4.3.1", "SHA224withECDSA", BcFixtures.ec("secp224r1")),
            Case(BcFixtures.ECDSA_SHA256, "SHA256withECDSA", BcFixtures.ec("secp256r1")),
            Case(BcFixtures.ECDSA_SHA384, "SHA384withECDSA", BcFixtures.ec("secp384r1")),
            Case(BcFixtures.ECDSA_SHA512, "SHA512withECDSA", BcFixtures.ec("secp521r1")),
            Case(BcFixtures.ECDSA_SHA256, "SHA256withECDSA", BcFixtures.ec("brainpoolP256r1")),
            Case(BcFixtures.ECDSA_SHA384, "SHA384withECDSA", BcFixtures.ec("brainpoolP384r1")),
            Case(BcFixtures.ECDSA_SHA512, "SHA512withECDSA", BcFixtures.ec("brainpoolP512r1")),
            Case(BcFixtures.ED25519, "Ed25519", BcFixtures.pair("Ed25519")),
            Case(BcFixtures.ED448, "Ed448", BcFixtures.pair("Ed448")),
        )

    private val mlDsa: List<Case> =
        listOf(
            Case(BcFixtures.ML_DSA_44, "ML-DSA-44", BcFixtures.pair("ML-DSA-44")),
            Case(BcFixtures.ML_DSA_65, "ML-DSA-65", BcFixtures.pair("ML-DSA-65")),
            Case(BcFixtures.ML_DSA_87, "ML-DSA-87", BcFixtures.pair("ML-DSA-87")),
        )

    fun slhDsa(): List<Arguments> = BcFixtures.SLH_DSA.map { (oid, name) -> Arguments.of(oid, name) }

    fun composite(): List<String> = COMPOSITE.toList()

    private fun Case.verify(
        message: ByteArray = MESSAGE,
        signature: ByteArray = sign(jcaName, pair.private),
        key: ByteArray = pair.public.encoded,
        with: dev.revokt.SignatureVerifier = verifier,
    ) = with.verify(algId(oid, parameters), key, message, signature)

    @Test
    fun `verifier probe under BouncyCastle 1_87 lists only the SHA-512 truncated RSA names`() {
        // bcprov registers SHA-512/224 and SHA-512/256 with RSA as SHA512(224)WITHRSA and SHA512(256)WITHRSA, not
        // under the standard names the table looks up (spec §3 "From OID to JCA service"). Everything else in the
        // tables, the brainpool curves, ML-DSA, the 12 SLH-DSA sets and the 18 composites included, is supported.
        assertEquals(setOf(BcFixtures.SHA512_224_RSA, BcFixtures.SHA512_256_RSA), verifier.unsupportedOids())
    }

    @Test
    fun `verifier the SHA-512 truncated RSA signatures are UNSUPPORTED under BouncyCastle`() {
        val sunRsaSign = Security.getProvider("SunRsaSign")
        for ((oid, name) in listOf(
            BcFixtures.SHA512_224_RSA to "SHA512/224withRSA",
            BcFixtures.SHA512_256_RSA to "SHA512/256withRSA",
        )) {
            val case = Case(oid, name, rsa, NULL)
            val signature = sign(name, rsa.private, provider = sunRsaSign)
            assertEquals(VERIFIED, case.verify(signature = signature, with = JcaSignatureVerifier()), "$name, the JDK")
            assertEquals(UNSUPPORTED, case.verify(signature = signature), name)
        }
    }

    @Test
    fun `verifier every listed classical algorithm verifies BouncyCastle's signature`() {
        for (case in classical) {
            assertEquals(VERIFIED, case.verify(), case.jcaName)
            assertEquals(INVALID, case.verify(signature = flip(sign(case.jcaName, case.pair.private))), case.jcaName)
            assertEquals(INVALID, case.verify(message = flip(MESSAGE)), "${case.jcaName}, another message")
        }
    }

    @Test
    fun `verifier BouncyCastle agrees with the JDK's providers on the JDK's own signatures`() {
        // Keys and signatures from SunRsaSign and SunEC on the curves the JDK still signs on.
        val jdk = JcaSignatureVerifier()
        val pairs =
            listOf(
                Triple(BcFixtures.SHA256_RSA, "SHA256withRSA", jdkPair("RSA") { initialize(2048) }),
                Triple(
                    BcFixtures.ECDSA_SHA256,
                    "SHA256withECDSA",
                    jdkPair("EC") { initialize(ECGenParameterSpec("secp256r1")) },
                ),
                Triple(
                    BcFixtures.ECDSA_SHA384,
                    "SHA384withECDSA",
                    jdkPair("EC") { initialize(ECGenParameterSpec("secp384r1")) },
                ),
                Triple(BcFixtures.ED25519, "Ed25519", jdkPair("Ed25519") {}),
                Triple(BcFixtures.ED448, "Ed448", jdkPair("Ed448") {}),
            )
        for ((oid, name, pair) in pairs) {
            val parameters = if (oid == BcFixtures.SHA256_RSA) NULL else null
            val jdkSignature = sign(name, pair.private, provider = jdkProvider(name))
            val case = Case(oid, name, pair, parameters)
            assertEquals(VERIFIED, case.verify(signature = jdkSignature), "$name, the JDK's signature under BC")
            assertEquals(VERIFIED, case.verify(with = jdk), "$name, BC's signature under the JDK")
            assertEquals(INVALID, case.verify(signature = flip(jdkSignature)), name)
        }
    }

    private fun jdkPair(
        algorithm: String,
        init: KeyPairGenerator.() -> Unit,
    ): KeyPair = KeyPairGenerator.getInstance(algorithm).apply(init).generateKeyPair()

    /** The JDK's provider for [name]: the first installed one, which is never BouncyCastle (it is not installed). */
    private fun jdkProvider(name: String) =
        java.security.Signature
            .getInstance(name)
            .provider

    @Test
    fun `verifier ML-DSA-44, 65 and 87 verify BouncyCastle's signatures`() {
        for (case in mlDsa) {
            assertEquals(case.oid, oidOf(case.pair.public.encoded), "${case.jcaName}: the SPKI names RFC 9881's OID")
            assertEquals(VERIFIED, case.verify(), case.jcaName)
            assertEquals(INVALID, case.verify(signature = flip(sign(case.jcaName, case.pair.private))), case.jcaName)
            assertEquals(INVALID, case.verify(message = flip(MESSAGE)), case.jcaName)
        }
        // A key of one parameter set cannot have made another's signature, whatever the bytes.
        val (l44, l65) = mlDsa
        assertEquals(
            INVALID,
            l65.verify(signature = sign("ML-DSA-44", l44.pair.private), key = l44.pair.public.encoded),
        )
    }

    // A set a test, and an OID a test below: the time limit is for one key and one signature, which take seconds.
    @ParameterizedTest(name = "{1}")
    @MethodSource("slhDsa")
    fun `verifier the 12 SLH-DSA sets verify BouncyCastle's signatures`(
        oid: String,
        name: String,
    ) {
        val case = Case(oid, name, BcFixtures.pair(name))
        assertEquals(case.oid, oidOf(case.pair.public.encoded), "${case.jcaName}: the SPKI names its OID")
        val signature = sign(case.jcaName, case.pair.private)
        assertEquals(VERIFIED, case.verify(signature = signature), case.jcaName)
        assertEquals(INVALID, case.verify(signature = flip(signature)), case.jcaName)
        assertEquals(INVALID, case.verify(message = flip(MESSAGE), signature = signature), case.jcaName)
        // Unsupported under the JDK's providers (spec Appendix A: no JDK registers SLH-DSA).
        assertEquals(UNSUPPORTED, case.verify(signature = signature, with = JcaSignatureVerifier()), case.jcaName)
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("composite")
    fun `verifier the 18 composite ML-DSA OIDs verify BouncyCastle's signatures`(oid: String) {
        val case = Case(oid, oid, BcFixtures.composite(oid))
        assertEquals(case.oid, oidOf(case.pair.public.encoded), "${case.oid}: the SPKI names the composite OID")
        val signature = sign(case.jcaName, case.pair.private)
        assertEquals(VERIFIED, case.verify(signature = signature), case.oid)
        // The last byte falls in the traditional component, the first in the ML-DSA one: both must verify.
        assertEquals(INVALID, case.verify(signature = flip(signature)), "${case.oid}, traditional part")
        assertEquals(INVALID, case.verify(signature = flip(signature, 0)), "${case.oid}, ML-DSA part")
        assertEquals(INVALID, case.verify(message = flip(MESSAGE), signature = signature), case.oid)
        assertEquals(UNSUPPORTED, case.verify(signature = signature, with = JcaSignatureVerifier()), case.oid)
    }

    @Test
    fun `verifier signature OIDs outside the table are INVALID even when BouncyCastle would verify them`() {
        // sha1WithRSAEncryption and ecdsa-with-SHA1: BouncyCastle verifies both, the tables have neither (spec §3).
        val ec = BcFixtures.ec("brainpoolP256r1")
        val cases =
            listOf(
                Case(BcFixtures.SHA1_RSA, "SHA1withRSA", rsa, NULL),
                Case(BcFixtures.ECDSA_SHA1, "SHA1withECDSA", ec),
            )
        for (case in cases) {
            val signature = sign(case.jcaName, case.pair.private)
            assertTrue(verifies(case.jcaName, case.pair, signature), "${case.jcaName}: BouncyCastle verifies it")
            assertEquals(INVALID, case.verify(signature = signature), case.jcaName)
            assertTrue(case.oid !in verifier.unsupportedOids(), case.oid)
        }
    }

    @Test
    fun `verifier key-OID gaps are INVALID although BouncyCastle verifies them`() {
        // Spec §3's tables name the curves; an id-ecPublicKey SPKI on any other curve, or with no named curve, is
        // INVALID. BouncyCastle decodes and verifies the first three itself, so the verifier's own key check decides.
        val k1 = BcFixtures.ec("secp256k1")
        val p256 = BcFixtures.ec("secp256r1")
        val point = SubjectPublicKeyInfo.getInstance(p256.public.encoded).publicKeyData.bytes
        val explicit = X962Parameters(ECNamedCurveTable.getByName("secp256r1"))
        val ecKey = X9ObjectIdentifiers.id_ecPublicKey
        val p256Signature = sign("SHA256withECDSA", p256.private)
        val cases =
            listOf(
                Triple("secp256k1", k1.public.encoded, sign("SHA256withECDSA", k1.private)),
                Triple(
                    "P-256 as explicit ECParameters",
                    spki(AlgorithmIdentifier(ecKey, explicit), point),
                    p256Signature,
                ),
                Triple("NULL parameters", spki(AlgorithmIdentifier(ecKey, DERNull.INSTANCE), point), p256Signature),
            )
        // NULL parameters (implicitlyCA, RFC 3279 §2.3.5) decode under BouncyCastle only with an implicit curve
        // configured, process-wide or per thread; this thread's is set to P-256 for the loop and cleared after it.
        val config = BC as ConfigurableProvider
        config.setParameter(ConfigurableProvider.THREAD_LOCAL_EC_IMPLICITLY_CA, (p256.public as ECPublicKey).params)
        try {
            for ((what, key, signature) in cases) {
                assertTrue(rawBcVerifies(key, signature), "$what: BouncyCastle verifies it")
                assertEquals(INVALID, verifier.verify(algId(BcFixtures.ECDSA_SHA256), key, MESSAGE, signature), what)
            }
        } finally {
            config.setParameter(ConfigurableProvider.THREAD_LOCAL_EC_IMPLICITLY_CA, null)
        }
        val nullKey = cases.last().second
        assertFalse(
            runCatching { rawBcVerifies(nullKey, p256Signature) }.getOrDefault(false),
            "NULL, no implicit curve",
        )
        assertEquals(INVALID, verifier.verify(algId(BcFixtures.ECDSA_SHA256), nullKey, MESSAGE, p256Signature), "NULL")
        // Absent parameters: BouncyCastle refuses the key itself (no X962Parameters), so the result is INVALID either way.
        val absent = spki(AlgorithmIdentifier(ecKey), point)
        assertFalse(
            runCatching { rawBcVerifies(absent, p256Signature) }.getOrDefault(false),
            "absent: BouncyCastle refuses it",
        )
        assertEquals(INVALID, verifier.verify(algId(BcFixtures.ECDSA_SHA256), absent, MESSAGE, p256Signature), "absent")
        // The named P-256 key with the same point and signature verifies.
        assertEquals(
            VERIFIED,
            verifier.verify(algId(BcFixtures.ECDSA_SHA256), p256.public.encoded, MESSAGE, p256Signature),
        )
    }

    private fun spki(
        algorithm: AlgorithmIdentifier,
        point: ByteArray,
    ): ByteArray = SubjectPublicKeyInfo(algorithm, point).encoded

    /** Whether BouncyCastle alone decodes [spki] and verifies [signature] over [MESSAGE] with SHA-256 ECDSA. */
    private fun rawBcVerifies(
        spki: ByteArray,
        signature: ByteArray,
    ): Boolean {
        val key =
            java.security.KeyFactory
                .getInstance(
                    "EC",
                    BC,
                ).generatePublic(java.security.spec.X509EncodedKeySpec(spki))
        val s = java.security.Signature.getInstance("SHA256withECDSA", BC)
        s.initVerify(key)
        s.update(MESSAGE)
        return s.verify(signature)
    }

    @Test
    fun `verifier a key that cannot have made the signature is INVALID`() {
        val ec = BcFixtures.ec("brainpoolP256r1")
        val ed = BcFixtures.pair("Ed25519")
        val mlDsa44 = BcFixtures.pair("ML-DSA-44")
        val pssKey = BcFixtures.pair("RSASSA-PSS", size = 2048)
        assertEquals(BcFixtures.PSS, oidOf(pssKey.public.encoded), "BouncyCastle's RSASSA-PSS key names id-RSASSA-PSS")
        val cases =
            listOf(
                // An EC key under an RSA OID, and an RSA key under an ECDSA OID.
                Triple(Case(BcFixtures.SHA256_RSA, "SHA256withRSA", rsa, NULL), ec, "EC key, RSA OID"),
                Triple(Case(BcFixtures.ECDSA_SHA256, "SHA256withECDSA", ec), rsa, "RSA key, ECDSA OID"),
                // An id-RSASSA-PSS key is outside the key table (spec §3, #158), under PKCS#1 and PSS alike.
                Triple(Case(BcFixtures.SHA256_RSA, "SHA256withRSA", pssKey, NULL), pssKey, "PSS key, PKCS#1 OID"),
                // EdDSA and ML-DSA: the key OID is the signature OID.
                Triple(Case(BcFixtures.ED25519, "Ed25519", ed), BcFixtures.pair("Ed448"), "Ed448 key, Ed25519 OID"),
                Triple(Case(BcFixtures.ML_DSA_65, "ML-DSA-44", mlDsa44), mlDsa44, "ML-DSA-44 key, ML-DSA-65 OID"),
                Triple(Case(COMPOSITE[2], "ML-DSA-44", mlDsa44), mlDsa44, "ML-DSA-44 key, composite OID"),
            )
        for ((case, keyPair, what) in cases) {
            val signature = runCatching { sign(case.jcaName, case.pair.private) }.getOrDefault(ByteArray(64) { 1 })
            assertEquals(INVALID, case.verify(signature = signature, key = keyPair.public.encoded), what)
        }
    }

    @Test
    fun `verifier parameters other than absent or NULL outside PSS are INVALID`() {
        val ec = BcFixtures.ec("brainpoolP256r1")
        val signature = sign("SHA256withECDSA", ec.private)
        val ecdsa = Case(BcFixtures.ECDSA_SHA256, "SHA256withECDSA", ec)
        assertEquals(VERIFIED, ecdsa.verify(signature = signature))
        assertEquals(VERIFIED, Case(ecdsa.oid, ecdsa.jcaName, ec, NULL).verify(signature = signature), "NULL")
        for (parameters in listOf(
            BcFixtures.oid(BcFixtures.BRAINPOOL_P256),
            BcFixtures.integer(java.math.BigInteger.ONE),
        )) {
            assertEquals(INVALID, Case(ecdsa.oid, ecdsa.jcaName, ec, parameters).verify(signature = signature))
        }
        val ml = mlDsa.first()
        val mlSignature = sign(ml.jcaName, ml.pair.private)
        assertEquals(INVALID, Case(ml.oid, ml.jcaName, ml.pair, BcFixtures.oid(ml.oid)).verify(signature = mlSignature))
    }

    @Test
    fun `verifier PSS under BouncyCastle accepts only the three encodings`() {
        val exact = {
            hash: String,
            salt: Int,
            ->
            Case(BcFixtures.PSS, "RSASSA-PSS", rsa, BcFixtures.exactParams(hash, salt))
        }
        val sha = mapOf(BcFixtures.SHA256 to "SHA-256", BcFixtures.SHA384 to "SHA-384", BcFixtures.SHA512 to "SHA-512")
        // SHA-256, SHA-384 and SHA-512, MGF1 on the same hash, salt of the hash length (spec §3, #158): VERIFIED.
        for ((oid, name) in sha) {
            val salt = name.substringAfter('-').toInt() / 8
            val signature = sign("RSASSA-PSS", rsa.private, params = BcFixtures.pssSpec(name, name, salt))
            assertEquals(VERIFIED, exact(oid, salt).verify(signature = signature), name)
            assertEquals(INVALID, exact(oid, salt).verify(signature = flip(signature)), name)
        }
        // Each INVALID whatever the provider would answer, each signature really made under the parameters it names:
        // BouncyCastle signs most, and SunRsaSign the two under MGF1 on another hash, a mix BouncyCastle refuses to
        // sign but the JDK verifies (spec §9's row).
        val pss = { params: ByteArray -> Case(BcFixtures.PSS, "RSASSA-PSS", rsa, params) }
        val sunRsaSign = Security.getProvider("SunRsaSign")
        val cases =
            listOf(
                Triple(
                    pss(BcFixtures.pssParams(BcFixtures.SHA1, BcFixtures.SHA1, 20)),
                    BcFixtures.pssSpec("SHA-1", "SHA-1", 20) to BC,
                    "SHA-1",
                ),
                Triple(
                    pss(BcFixtures.pssParams()),
                    BcFixtures.pssSpec("SHA-1", "SHA-1", 20) to BC,
                    "the all-default parameters (SHA-1)",
                ),
                Triple(
                    pss(BcFixtures.exactParams(BcFixtures.SHA256, 32, BcFixtures.SHA1)),
                    BcFixtures.pssSpec("SHA-256", "SHA-1", 32) to sunRsaSign,
                    "SHA-256 under MGF1 with SHA-1",
                ),
                Triple(
                    pss(BcFixtures.exactParams(BcFixtures.SHA256, 32, BcFixtures.SHA384)),
                    BcFixtures.pssSpec("SHA-256", "SHA-384", 32) to sunRsaSign,
                    "SHA-256 under MGF1 with SHA-384",
                ),
                Triple(
                    pss(BcFixtures.exactParams(BcFixtures.SHA256, 20)),
                    BcFixtures.pssSpec("SHA-256", "SHA-256", 20) to BC,
                    "salt 20",
                ),
                Triple(
                    pss(BcFixtures.pssParams(BcFixtures.SHA256, BcFixtures.SHA256, 32)),
                    BcFixtures.pssSpec("SHA-256", "SHA-256", 32) to BC,
                    "hash parameters absent",
                ),
                Triple(
                    pss(BcFixtures.pssParams(BcFixtures.SHA256, BcFixtures.SHA256, 32, trailer = 1)),
                    BcFixtures.pssSpec("SHA-256", "SHA-256", 32) to BC,
                    "trailerField 1, written out",
                ),
            )
        for ((case, made, what) in cases) {
            val (spec, provider) = made
            val signature = sign("RSASSA-PSS", rsa.private, params = spec, provider = provider)
            assertTrue(verifies("RSASSA-PSS", rsa, signature, spec, provider), "$what: ${provider.name} verifies it")
            assertEquals(INVALID, case.verify(signature = signature), what)
        }
        val sha256 = sign("RSASSA-PSS", rsa.private, params = BcFixtures.pssSpec("SHA-256", "SHA-256", 32))
        val otherMgf =
            pss(BcFixtures.pssParams(BcFixtures.SHA256, BcFixtures.SHA256, 32, mgf = "${BcFixtures.PKCS1}.9"))
        assertEquals(INVALID, otherMgf.verify(signature = sha256), "a mask generation function other than id-mgf1")
        assertEquals(INVALID, Case(BcFixtures.PSS, "RSASSA-PSS", rsa).verify(signature = sha256), "absent parameters")
        assertEquals(INVALID, pss(NULL).verify(signature = sha256), "NULL parameters")
        val trailer2 = pss(BcFixtures.pssParams(BcFixtures.SHA256, BcFixtures.SHA256, 32, trailer = 2))
        assertEquals(INVALID, trailer2.verify(signature = sha256), "trailerField 2")
        // BouncyCastle's id-RSASSA-PSS key: INVALID, as mozilla::pkix and webpki refuse the key OID.
        val pssKey = BcFixtures.pair("RSASSA-PSS", size = 2048)
        val pssSignature = sign("RSASSA-PSS", pssKey.private, params = BcFixtures.pssSpec("SHA-384", "SHA-384", 48))
        val onPssKey = Case(BcFixtures.PSS, "RSASSA-PSS", pssKey, BcFixtures.exactParams(BcFixtures.SHA384, 48))
        assertTrue(verifies("RSASSA-PSS", pssKey, pssSignature, BcFixtures.pssSpec("SHA-384", "SHA-384", 48), BC))
        assertEquals(INVALID, onPssKey.verify(signature = pssSignature))
    }

    @Test
    fun `verifier an off-curve brainpool point is INVALID`() {
        for (curve in BcFixtures.BRAINPOOL) {
            val pair = BcFixtures.ec(curve)
            val encoded = pair.public.encoded
            // The last byte of the uncompressed point's y: the point leaves the curve, the SPKI stays well formed.
            val offCurve = flip(encoded)
            val case = Case(BcFixtures.ECDSA_SHA256, "SHA256withECDSA", pair)
            assertEquals(INVALID, case.verify(key = offCurve), curve)
        }
    }

    @Test
    fun `verifier malformed inputs are INVALID and never throw`() {
        val ec = BcFixtures.ec("brainpoolP256r1")
        val ml = BcFixtures.pair("ML-DSA-44")
        val slh = BcFixtures.pair("SLH-DSA-SHA2-128f")
        val composite = BcFixtures.composite(COMPOSITE[2])
        val junk =
            listOf(ByteArray(0), ByteArray(1), ByteArray(64) { 0x30 }, BcFixtures.seq(), BcFixtures.bytes(0x30, 0x80))
        val keys =
            listOf(
                BcFixtures.ECDSA_SHA256 to ec.public.encoded,
                BcFixtures.ML_DSA_44 to ml.public.encoded,
                BcFixtures.SLH_DSA.first { it.second == "SLH-DSA-SHA2-128f" }.first to slh.public.encoded,
                COMPOSITE[2] to composite.public.encoded,
                BcFixtures.SHA256_RSA to rsa.public.encoded,
            )
        for ((oid, key) in keys) {
            val sigAlg = algId(oid, if (oid == BcFixtures.SHA256_RSA) NULL else null)
            for (signature in junk) {
                assertEquals(
                    INVALID,
                    verifier.verify(sigAlg, key, MESSAGE, signature),
                    "$oid sig ${signature.size}",
                )
            }
            // The key's bits truncated or replaced, inside a well-formed SPKI of the same algorithm.
            val algorithm = algorithmOf(key)
            for (bits in listOf(ByteArray(0), ByteArray(1), ByteArray(31) { 7 }, key.copyOf(key.size / 2))) {
                val spki = BcFixtures.spki(algorithm, bits)
                assertEquals(
                    INVALID,
                    verifier.verify(sigAlg, spki, MESSAGE, ByteArray(64) { 1 }),
                    "$oid key ${bits.size}",
                )
            }
            for (spki in junk) {
                assertEquals(
                    INVALID,
                    verifier.verify(sigAlg, spki, MESSAGE, ByteArray(64)),
                    "$oid spki ${spki.size}",
                )
            }
        }
    }

    @Test
    fun `verifier BouncyCastle is never installed and the global provider list is unchanged`() {
        val before = Security.getProviders().map { it.name to it.versionStr }
        val fresh = BcSignatureVerifier()
        val ml = mlDsa.first()
        assertEquals(VERIFIED, ml.verify(with = fresh))
        assertEquals(INVALID, fresh.verify(algId(ml.oid), ml.pair.public.encoded, MESSAGE, ByteArray(1)))
        assertEquals(before, Security.getProviders().map { it.name to it.versionStr }, "the provider list is unchanged")
        assertNull(Security.getProvider(BC.name), "building or using the verifier installs no provider")
    }

    private fun verifies(
        name: String,
        pair: KeyPair,
        signature: ByteArray,
        spec: java.security.spec.AlgorithmParameterSpec? = null,
        provider: java.security.Provider = BC,
    ): Boolean {
        val s = java.security.Signature.getInstance(name, provider)
        s.initVerify(pair.public)
        spec?.let { s.setParameter(it) }
        s.update(MESSAGE)
        return s.verify(signature)
    }

    /** The DER `AlgorithmIdentifier` of the SPKI [spki], read through BouncyCastle's ASN.1 parser. */
    private fun algorithmOf(spki: ByteArray): ByteArray =
        org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
            .getInstance(spki)
            .algorithm.encoded

    /** The algorithm OID of the DER SPKI [spki], read through BouncyCastle's ASN.1 parser. */
    private fun oidOf(spki: ByteArray): String =
        org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
            .getInstance(spki)
            .algorithm.algorithm.id
}

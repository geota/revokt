// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.verify

import dev.revokt.engine.parse.AlgorithmId
import dev.revokt.engine.parse.DerException
import dev.revokt.engine.parse.DerReader
import dev.revokt.engine.parse.HeaderSite
import dev.revokt.engine.parse.Keyability
import dev.revokt.engine.parse.ParseContext
import dev.revokt.engine.verify.RsaPss
import okio.ByteString.Companion.toByteString
import java.math.BigInteger
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec

/** [JcaSignatureVerifier]'s tables (spec §3 "Verifier contract"): every OID it probes, verifies or classifies. */
internal object JcaAlgorithms {
    class Scheme(
        val jcaName: String,
        val keyOids: Set<String>,
        val pss: Boolean = false,
    ) {
        /** Whether [key] can have made this signature: its OID is one of [keyOids], and an EC key names a curve. */
        fun accepts(key: AlgorithmId): Boolean =
            key.oid in keyOids && (key.oid != EC_PUBLIC_KEY || key.parametersOid in CURVES)

        /** Whether this is ECDSA, whose `r` and `s` [ecdsaInRange] checks before the provider. */
        val ecdsa: Boolean get() = EC_PUBLIC_KEY in keyOids
    }

    /** Spec §3: the key cache's bound. */
    const val KEY_CACHE_ENTRIES = 1_024

    const val PKCS1 = "1.2.840.113549.1.1"
    const val RSA_ENCRYPTION = "$PKCS1.1"
    const val RSASSA_PSS = "$PKCS1.10"
    const val EC_PUBLIC_KEY = "1.2.840.10045.2.1"
    const val NIST_SIG = "2.16.840.1.101.3.4.3"

    /** DER `SEQUENCE { INTEGER 1, INTEGER 1 }`, the probe's ECDSA signature. */
    val ECDSA_ONE_ONE = byteArrayOf(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01)

    /** The JCA name of the generic PSS `Signature`, which takes its parameters through `setParameter`. */
    const val RSASSA_PSS_NAME = "RSASSA-PSS"

    /**
     * One of [RsaPss]'s three parameter sets: the hash [jcaName] for the message and MGF1, salt [saltLength] (the hash
     * length), trailer field 1. [service] is the hash-specific `Signature` name Conscrypt registers in place of
     * [RSASSA_PSS_NAME] (Appendix A); [spec] is the same parameters for `setParameter` on either.
     */
    class PssHash(
        val jcaName: String,
        val saltLength: Int,
    ) {
        val service: String get() = "${jcaName.replace("-", "")}withRSA/PSS"

        fun spec(): PSSParameterSpec =
            PSSParameterSpec(
                jcaName,
                "MGF1",
                MGF1ParameterSpec(jcaName),
                saltLength,
                PSSParameterSpec.TRAILER_FIELD_BC,
            )
    }

    /** [RsaPss]'s hash lengths, as JCA hashes. */
    val PSS_HASHES: Map<Int, PssHash> =
        listOf(PssHash("SHA-256", 32), PssHash("SHA-384", 48), PssHash("SHA-512", 64)).associateBy { it.saltLength }

    /** Ed25519, Ed448 (RFC 8410), ML-DSA-44/65/87 (RFC 9881) and the SLH-DSA sets: one OID for key and signature. */
    val SAME_OID: Map<String, String> =
        mapOf("1.3.101.112" to "Ed25519", "1.3.101.113" to "Ed448") +
            mapOf("$NIST_SIG.17" to "ML-DSA-44", "$NIST_SIG.18" to "ML-DSA-65", "$NIST_SIG.19" to "ML-DSA-87") +
            listOf("SHA2", "SHAKE")
                .flatMap { h ->
                    listOf("128", "192", "256").flatMap { n ->
                        listOf("s", "f").map { "SLH-DSA-$h-$n$it" }
                    }
                }.withIndex()
                .associate { (i, name) -> "$NIST_SIG.${20 + i}" to name }

    /**
     * The composite ML-DSA signatures of draft-ietf-lamps-pq-composite-sigs (id-MLDSA44-RSA2048-PSS-SHA256 to
     * id-MLDSA87-ECDSA-P521-SHA512): not one JCA operation (Appendix A), so only a provider registering the OID
     * itself verifies one; under the JDK's providers each is unsupported.
     */
    val COMPOSITE: List<String> = (37..54).map { "1.3.6.1.5.5.7.6.$it" }

    val SIGNATURES: Map<String, Scheme> =
        mapOf(
            "$PKCS1.14" to "SHA224withRSA",
            "$PKCS1.11" to "SHA256withRSA",
            "$PKCS1.12" to "SHA384withRSA",
            "$PKCS1.13" to "SHA512withRSA",
            "$PKCS1.15" to "SHA512/224withRSA",
            "$PKCS1.16" to "SHA512/256withRSA",
        ).mapValues { Scheme(it.value, setOf(RSA_ENCRYPTION)) } +
            mapOf(RSASSA_PSS to Scheme(RSASSA_PSS_NAME, setOf(RSA_ENCRYPTION), pss = true)) +
            (1..4)
                .associate { "1.2.840.10045.4.3.$it" to "SHA${listOf(224, 256, 384, 512)[it - 1]}withECDSA" }
                .mapValues { Scheme(it.value, setOf(EC_PUBLIC_KEY)) } +
            SAME_OID.mapValues { (oid, name) -> Scheme(name, setOf(oid)) } +
            COMPOSITE.associateWith { Scheme(it, setOf(it)) }

    val KEYS: Map<String, String> =
        mapOf(RSA_ENCRYPTION to "RSA", EC_PUBLIC_KEY to "EC") +
            SAME_OID + COMPOSITE.associateWith { it }

    /** secp224r1, P-256, P-384, P-521 (RFC 5480) and brainpoolP256r1/384r1/512r1 (RFC 5639). */
    val CURVES: Set<String> =
        setOf(
            "1.3.132.0.33",
            "1.2.840.10045.3.1.7",
            "1.3.132.0.34",
            "1.3.132.0.35",
            "1.3.36.3.3.2.8.1.1.7",
            "1.3.36.3.3.2.8.1.1.11",
            "1.3.36.3.3.2.8.1.1.13",
        )

    /**
     * Each [CURVES] curve's base point (private key 1) as the SubjectPublicKeyInfo a certificate carries: `id-ecPublicKey`
     * with the curve's OID, the point uncompressed. Public data (SEC 2, RFC 5639), written out so that the curve probe
     * decodes the same form [JcaSignatureVerifier.verify] decodes, through no provider but the one under test (#588).
     */
    val CURVE_PROBE_KEYS: Map<String, ByteArray> =
        mapOf(
            "1.3.132.0.33" to
                "304e301006072a8648ce3d020106052b81040021033a0004b70e0cbd6bb4bf7f321390b94a03c1d356c21122343280d6" +
                "115c1d21bd376388b5f723fb4c22dfe6cd4375a05a07476444d5819985007e34",
            "1.2.840.10045.3.1.7" to
                "3059301306072a8648ce3d020106082a8648ce3d030107034200046b17d1f2e12c4247f8bce6e563a440f277037d812d" +
                "eb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
            "1.3.132.0.34" to
                "3076301006072a8648ce3d020106052b8104002203620004aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b98" +
                "59f741e082542a385502f25dbf55296c3a545e3872760ab73617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147c" +
                "e9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
            "1.3.132.0.35" to
                "30819b301006072a8648ce3d020106052b81040023038186000400c6858e06b70404e9cd9e3ecb662395b4429c648139" +
                "053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd6601183929" +
                "6a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c" +
                "7086a272c24088be94769fd16650",
            "1.3.36.3.3.2.8.1.1.7" to
                "305a301406072a8648ce3d020106092b2403030208010107034200048bd2aeb9cb7e57cb2c4b482ffc81b7afb9de27e1" +
                "e3bd23c23a4453bd9ace3262547ef835c3dac4fd97f8461a14611dc9c27745132ded8e545c1d54c72f046997",
            "1.3.36.3.3.2.8.1.1.11" to
                "307a301406072a8648ce3d020106092b240303020801010b036200041d1c64f068cf45ffa2a63a81b7c13f6b8847a3e7" +
                "7ef14fe3db7fcafe0cbd10e8e826e03436d646aaef87b2e247d4af1e8abe1d7520f9c2a45cb1eb8e95cfd55262b70b29" +
                "feec5864e19c054ff99129280e4646217791811142820341263c5315",
            "1.3.36.3.3.2.8.1.1.13" to
                "30819b301406072a8648ce3d020106092b240303020801010d038182000481aee4bdd82ed9645a21322e9c4c6a9385ed" +
                "9f70b5d916c1b43b62eef4d0098eff3b1f78e2d0d48d50d1687b93b97d5f7c6d5047406a5e688b352209bcb9f8227dde" +
                "385d566332ecc0eabfa9cf7822fdf209f70024a57b1aa000c55b881f8111b2dcde494a5f485e5bca4bd88a2763aed1ca" +
                "2b2fa8f0540678cd1e0f3ad80892",
        ).mapValues { (_, hex) -> unhex(hex) }

    /** The message every curve probe signature is over: one zero byte. */
    val CURVE_PROBE_MESSAGE: ByteArray = ByteArray(1)

    /**
     * For each [CURVE_PROBE_KEYS] key, one valid SHA256withECDSA signature over [CURVE_PROBE_MESSAGE] under private key 1,
     * which a provider must verify before the curve is supported (#588). Made once, offline, with pyca/cryptography:
     * `ec.derive_private_key(1, curve).sign(b"\x00", ec.ECDSA(hashes.SHA256()))`, any nonce; `JcaCurveProbeTest` and
     * `BcSignatureVerifierTest` verify each one.
     */
    val CURVE_PROBE_SIGNATURES: Map<String, ByteArray> =
        mapOf(
            "1.3.132.0.33" to
                "303e021d00ac09c7376bb3c45d99eabf2dc65073434fb6fcb096b8ef0db5734863021d00fd67b1715f929deff12934ac" +
                "d51587ac147df6c8abffb39bfb1e36eb",
            "1.2.840.10045.3.1.7" to
                "304502203184cd1027a2c91c4c784d1e5e08607d97f4ea78f811e98b29ec209afa68dc9e02210087b10b421c71e2d35b" +
                "32011b1e8510800206864d927c4fabf6a617d556d71aa5",
            "1.3.132.0.34" to
                "3065023100cf40d2dc4745e2e154aa0600ee327b82be8f2a15e8da56d2c2d9a96fa2ab516aee1a72e7698e4a79ec860a" +
                "bdb86be3a702302dca07d37551803372f6116d680e34f9e2cf93b080a375901db8a593ca86a6f67ca58c9e07d6cb6766" +
                "e40f498c616da0",
            "1.3.132.0.35" to
                "3081870242008e94a7aa5983542c98dc7e991372c0ccbf2d5c92eb94e6253081a6ab9b2c209c601046ce68fc54dfc9d5" +
                "d75f5c18c860c63026084b5be7ea86216283cdcb29f45e02413935f6672d79325eff197788ba82f4989b6b08488fc311" +
                "f1402d92afe171cadb9cb4fe6b8097e96b997525ba447bc2ce0ef32ad675ca95cef6a171476850867429",
            "1.3.36.3.3.2.8.1.1.7" to
                "304402206e6924737c4f4733fdd8e667fa4be397081dbe4f4880e1f1ff0bdc946952d3fa0220607ca14574994267650e" +
                "8f32e99f85d1848965c323c337b08fa6bc6abbd59742",
            "1.3.36.3.3.2.8.1.1.11" to
                "30640230765a185b1f1f418159a94ea1678d4d0e6eaed3448e5d32f8a174b30e94ac465bd563496de4d9c4c2a8af9c3c" +
                "3192704502303dda34de761a2247cdb95f295354ce8afb848d88f910e9a47f03ded482457c489c04f4c75d751e00eb92" +
                "55cbade3a31c",
            "1.3.36.3.3.2.8.1.1.13" to
                "3081850241009fb2312abda6fa8a209c20fc51438ddec49cb5286b99160be8bf0e1655b2c5ab5a827dc4fc99563b46a0" +
                "b64e7498f94980af6a4656cde897217ac6698a17140a024001cb3b07c66360d629b3309e1ad49a753b990cbe2d269932" +
                "550d885537f162d3cf5c4e66af0d8ea869a5b02526202040a040069e15e65a17254a65624be699d0",
        ).mapValues { (_, hex) -> unhex(hex) }

    private fun unhex(hex: String): ByteArray =
        ByteArray(hex.length / 2) {
            hex.substring(2 * it, 2 * it + 2).toInt(16).toByte()
        }

    /**
     * Whether [signature] is a DER `Ecdsa-Sig-Value` with `1 ≤ r ≤ n − 1` and `1 ≤ s ≤ n − 1` for the curve order [n]:
     * step 1 of ECDSA verification (SEC 1 §4.1.4), which JDK 17.0.0 to 17.0.2 and 18 GA skipped (CVE-2022-21449:
     * `r = s = 0` verified for any message and key). Spec §3 "ECDSA range check" (revision 54). A high `s` is in range.
     */
    fun ecdsaInRange(
        signature: ByteArray,
        n: BigInteger,
    ): Boolean {
        val (r, s) = ecdsaSignature(signature) ?: return false
        return BigInteger.ONE <= r && r < n && BigInteger.ONE <= s && s < n
    }

    /**
     * The `(r, s)` of the DER `Ecdsa-Sig-Value` (RFC 3279 §2.2.3) [der], or null for anything else: a SEQUENCE of
     * exactly two INTEGERs and nothing after it, every length minimal and definite, every INTEGER minimal two's
     * complement (a redundant leading `00` is not) and non-negative; zero is left to the range check. Stricter than
     * SunEC, which verifies a negative INTEGER read as unsigned (spec Appendix A, revision 54).
     */
    fun ecdsaSignature(der: ByteArray): Pair<BigInteger, BigInteger>? =
        try {
            val ctx = ParseContext()
            val outer = DerReader(der, 0, der.size, ctx)
            val fields = outer.child(outer.read(SEQUENCE, HeaderSite.SIGNATURE_VALUE))
            outer.requireEnd("Ecdsa-Sig-Value")
            val r = integer(der, fields)
            val s = integer(der, fields)
            fields.requireEnd("Ecdsa-Sig-Value")
            if (ctx.nonMinimal.isEmpty() && r != null && s != null) r to s else null
        } catch (_: DerException) {
            null
        }

    private fun integer(
        der: ByteArray,
        reader: DerReader,
    ): BigInteger? {
        val content = reader.read(INTEGER, HeaderSite.SIGNATURE_VALUE).content
        val nonNegative = Keyability.minimalInteger(der, content) && der[content.start] >= 0
        return if (nonNegative) BigInteger(content.bytes(der)) else null
    }

    private const val SEQUENCE = 0x30
    private const val INTEGER = 0x02

    /**
     * The parameters of the signature `AlgorithmIdentifier` TLV [sigAlg] when it is one of [RsaPss]'s three encodings,
     * else null: every other `id-RSASSA-PSS` encoding is `INVALID` (spec §3 "`id-RSASSA-PSS`", #158).
     */
    fun pss(sigAlg: ByteArray): PssHash? = RsaPss.ENCODINGS[sigAlg.toByteString()]?.let { PSS_HASHES[it] }
}

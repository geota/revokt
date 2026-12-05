// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.bc.verify

import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.Key
import java.security.KeyFactory
import java.security.KeyFactorySpi
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Provider
import java.security.PublicKey
import java.security.Security
import java.security.Signature
import java.security.spec.AlgorithmParameterSpec
import java.security.spec.ECGenParameterSpec
import java.security.spec.KeySpec
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec

/** DER, OIDs, keys and signatures for revokt-bc's tests; every key and signature is made by a real provider. */
internal object BcFixtures {
    /** A provider for making keys and signatures in tests, never installed, as [BcSignatureVerifier]'s is not. */
    val BC: Provider = BouncyCastleProvider()

    const val PKCS1 = "1.2.840.113549.1.1"
    const val RSA_KEY = "$PKCS1.1"
    const val SHA1_RSA = "$PKCS1.5"
    const val PSS = "$PKCS1.10"
    const val SHA256_RSA = "$PKCS1.11"
    const val SHA512_224_RSA = "$PKCS1.15"
    const val SHA512_256_RSA = "$PKCS1.16"
    const val MGF1 = "$PKCS1.8"
    const val EC_KEY = "1.2.840.10045.2.1"
    const val ECDSA_SHA1 = "1.2.840.10045.4.1"
    const val ECDSA_SHA256 = "1.2.840.10045.4.3.2"
    const val ECDSA_SHA384 = "1.2.840.10045.4.3.3"
    const val ECDSA_SHA512 = "1.2.840.10045.4.3.4"
    const val P256 = "1.2.840.10045.3.1.7"
    const val BRAINPOOL_P256 = "1.3.36.3.3.2.8.1.1.7"
    const val BRAINPOOL_P384 = "1.3.36.3.3.2.8.1.1.11"
    const val BRAINPOOL_P512 = "1.3.36.3.3.2.8.1.1.13"
    const val ED25519 = "1.3.101.112"
    const val ED448 = "1.3.101.113"
    const val NIST_SIG = "2.16.840.1.101.3.4.3"
    const val ML_DSA_44 = "$NIST_SIG.17"
    const val ML_DSA_65 = "$NIST_SIG.18"
    const val ML_DSA_87 = "$NIST_SIG.19"
    const val SHA1 = "1.3.14.3.2.26"
    const val SHA256 = "2.16.840.1.101.3.4.2.1"
    const val SHA384 = "2.16.840.1.101.3.4.2.2"
    const val SHA512 = "2.16.840.1.101.3.4.2.3"

    /** The brainpool curves BouncyCastle brings, by name, with the SHA-2 ECDSA each tests sign with. */
    val BRAINPOOL: List<String> = listOf("brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1")

    /** The 12 SLH-DSA parameter sets, `2.16.840.1.101.3.4.3.20` to `.31` in spec §3's order. */
    val SLH_DSA: List<Pair<String, String>> =
        listOf("SHA2", "SHAKE")
            .flatMap { h -> listOf("128", "192", "256").flatMap { n -> listOf("s", "f").map { "SLH-DSA-$h-$n$it" } } }
            .mapIndexed { i, name -> "$NIST_SIG.${20 + i}" to name }

    /** The composite ML-DSA OIDs of draft-ietf-lamps-pq-composite-sigs, `id-MLDSA44-RSA2048-PSS-SHA256` (.37) on. */
    val COMPOSITE: List<String> = (37..54).map { "1.3.6.1.5.5.7.6.$it" }

    val NULL: ByteArray = bytes(0x05, 0x00)
    val MESSAGE: ByteArray = "revokt-bc verifier test message".encodeToByteArray()

    private val pairs = HashMap<String, KeyPair>()

    /** A key pair from BouncyCastle's generator for [algorithm], cached per [label] (PQ key generation is slow). */
    fun pair(
        algorithm: String,
        spec: AlgorithmParameterSpec? = null,
        size: Int? = null,
        label: String = "$algorithm $spec $size",
    ): KeyPair =
        synchronized(pairs) {
            pairs.getOrPut(label) {
                val g = KeyPairGenerator.getInstance(algorithm, BC)
                spec?.let { g.initialize(it) }
                size?.let { g.initialize(it) }
                g.generateKeyPair()
            }
        }

    /**
     * A composite key pair for [oid]. BouncyCastle's composite `KeyPairGenerator` looks its component generators up by
     * the provider name "BC", so it works only while BouncyCastle is installed: installed for the generation alone, and
     * removed before any verification, which needs no installed provider (as [BcSignatureVerifier] runs).
     */
    fun composite(oid: String): KeyPair =
        synchronized(pairs) {
            pairs.getOrPut("composite $oid") { installed { KeyPairGenerator.getInstance(oid, BC).generateKeyPair() } }
        }

    /** [block] with [BC] installed, removed again before this returns. */
    fun <T> installed(block: () -> T): T {
        check(Security.getProvider(BC.name) == null) { "BouncyCastle is installed already" }
        Security.addProvider(BC)
        try {
            return block()
        } finally {
            Security.removeProvider(BC.name)
        }
    }

    fun rsa(): KeyPair = pair("RSA", size = 2048)

    fun ec(curve: String): KeyPair = pair("EC", ECGenParameterSpec(curve), label = "ec-$curve")

    /** [message] signed under [algorithm] by [provider] (BouncyCastle by default). */
    fun sign(
        algorithm: String,
        key: PrivateKey,
        message: ByteArray = MESSAGE,
        params: AlgorithmParameterSpec? = null,
        provider: Provider = BC,
    ): ByteArray {
        val s = Signature.getInstance(algorithm, provider)
        s.initSign(key)
        params?.let { s.setParameter(it) }
        s.update(message)
        return s.sign()
    }

    fun pssSpec(
        hash: String,
        mgfHash: String,
        salt: Int,
    ): PSSParameterSpec = PSSParameterSpec(hash, "MGF1", MGF1ParameterSpec(mgfHash), salt, 1)

    /** `RSASSA-PSS-params` with each field written out when given (null omits it, so it takes its DEFAULT). */
    fun pssParams(
        hash: String? = null,
        mgfHash: String? = null,
        salt: Int? = null,
        mgf: String = MGF1,
        trailer: Int? = null,
    ): ByteArray =
        seq(
            hash?.let { tlv(0xa0, algId(it)) } ?: ByteArray(0),
            mgfHash?.let { tlv(0xa1, algId(mgf, algId(it))) } ?: ByteArray(0),
            salt?.let { tlv(0xa2, integer(BigInteger.valueOf(it.toLong()))) } ?: ByteArray(0),
            trailer?.let { tlv(0xa3, integer(BigInteger.valueOf(it.toLong()))) } ?: ByteArray(0),
        )

    /**
     * `RSASSA-PSS-params` with [hash] (NULL parameters), MGF1 on [mgfHash], salt [salt] and the trailer omitted: one of
     * the three encodings mozilla::pkix and webpki accept when [mgfHash] is [hash] and [salt] its length.
     */
    fun exactParams(
        hash: String,
        salt: Int,
        mgfHash: String = hash,
    ): ByteArray =
        seq(
            tlv(0xa0, algId(hash, NULL)),
            tlv(0xa1, algId(MGF1, algId(mgfHash, NULL))),
            tlv(0xa2, integer(BigInteger.valueOf(salt.toLong()))),
        )

    fun algId(
        oid: String,
        parameters: ByteArray? = null,
    ): ByteArray = seq(oid(oid), parameters ?: ByteArray(0))

    /** An SPKI with [algorithm] and the given key bits. */
    fun spki(
        algorithm: ByteArray,
        bits: ByteArray,
    ): ByteArray = seq(algorithm, tlv(0x03, bytes(0x00), bits))

    fun flip(
        bytes: ByteArray,
        index: Int = bytes.size - 1,
    ): ByteArray = bytes.copyOf().also { it[index] = (it[index].toInt() xor 1).toByte() }

    fun bytes(vararg values: Int): ByteArray = ByteArray(values.size) { values[it].toByte() }

    fun concat(vararg parts: ByteArray): ByteArray =
        ByteArrayOutputStream().also { out -> parts.forEach { out.write(it) } }.toByteArray()

    /** A TLV with a minimal definite length. */
    fun tlv(
        tag: Int,
        vararg content: ByteArray,
    ): ByteArray {
        val body = concat(*content)
        return concat(bytes(tag), length(body.size), body)
    }

    fun seq(vararg content: ByteArray): ByteArray = tlv(0x30, *content)

    fun integer(value: BigInteger): ByteArray = tlv(0x02, value.toByteArray())

    /** An `ECDSA-Sig-Value` of [r] and [s], each INTEGER in minimal two's complement. */
    fun ecdsa(
        r: BigInteger,
        s: BigInteger,
    ): ByteArray = seq(integer(r), integer(s))

    fun oid(dotted: String): ByteArray {
        val arcs = dotted.split('.').map { BigInteger(it) }
        val out = ByteArrayOutputStream()
        out.write(base128(arcs[0] * BigInteger.valueOf(40) + arcs[1]))
        for (arc in arcs.drop(2)) out.write(base128(arc))
        return tlv(0x06, out.toByteArray())
    }

    private fun base128(value: BigInteger): ByteArray {
        val groups = ArrayList<Int>()
        var v = value
        do {
            groups += v.toInt() and 0x7f
            v = v.shiftRight(7)
        } while (v.signum() > 0)
        groups.reverse()
        return ByteArray(groups.size) { i -> (groups[i] or if (i < groups.size - 1) 0x80 else 0).toByte() }
    }

    private fun length(n: Int): ByteArray =
        when {
            n < 0x80 -> bytes(n)
            n < 0x100 -> bytes(0x81, n)
            n < 0x10000 -> bytes(0x82, n shr 8, n and 0xff)
            else -> bytes(0x83, n shr 16, (n shr 8) and 0xff, n and 0xff)
        }
}

/**
 * A provider over BouncyCastle's own services that counts the `Signature` instances it hands out, so a test sees
 * whether a verification reached the provider's `Signature` at all. Answers are BouncyCastle's, unchanged.
 */
internal class CountingBcProvider(
    signatures: List<String>,
    keyFactories: List<String>,
) : Provider("counting-bc", "1", "revokt-bc test provider over BouncyCastle") {
    @Volatile
    var signaturesMade: Int = 0

    init {
        for (name in signatures) {
            putService(
                Factory(this, "Signature", name) {
                    signaturesMade++
                    Signature.getInstance(name, BcFixtures.BC)
                },
            )
        }
        for (name in keyFactories) {
            putService(
                Factory(this, "KeyFactory", name) { DelegatingKeyFactory(KeyFactory.getInstance(name, BcFixtures.BC)) },
            )
        }
    }

    private class Factory(
        provider: Provider,
        type: String,
        algorithm: String,
        private val make: () -> Any,
    ) : Service(provider, type, algorithm, Any::class.java.name, null, null) {
        override fun newInstance(constructorParameter: Any?): Any = make()
    }
}

/** A `KeyFactorySpi` over a real [KeyFactory], public keys only. */
internal class DelegatingKeyFactory(
    private val inner: KeyFactory,
) : KeyFactorySpi() {
    override fun engineGeneratePublic(keySpec: KeySpec): PublicKey = inner.generatePublic(keySpec)

    override fun engineGeneratePrivate(keySpec: KeySpec): PrivateKey = throw UnsupportedOperationException()

    override fun <T : KeySpec> engineGetKeySpec(
        key: Key,
        keySpec: Class<T>,
    ): T = throw UnsupportedOperationException()

    override fun engineTranslateKey(key: Key): Key = throw UnsupportedOperationException()
}

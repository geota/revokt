// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.testing

import dev.revokt.RevoktTestingApi
import dev.revokt.SignatureVerifier
import dev.revokt.VerifyResult

/** A certificate's identity for [SymVerifier]: SHA-256 of its TBS, the verified message (spec §9.1). */
@RevoktTestingApi
public class CertId private constructor(
    private val sha256: ByteArray,
) {
    /** The lowercase-hex SHA-256 of the TBS. */
    public val hex: String get() = sha256.hex()

    override fun equals(other: Any?): Boolean = other is CertId && sha256.contentEquals(other.sha256)

    override fun hashCode(): Int = sha256.contentHashCode()

    override fun toString(): String = "CertId($hex)"

    @RevoktTestingApi
    public companion object {
        /** The identity of the certificate whose DER TBS is [tbs]. */
        @JvmStatic
        public fun of(tbs: ByteArray): CertId = CertId(sha256(tbs))
    }
}

/** A key's identity for [SymVerifier]: SHA-256 of its `SubjectPublicKeyInfo` TLV (spec §9.1). */
@RevoktTestingApi
public class KeyId private constructor(
    private val sha256: ByteArray,
) {
    /** The lowercase-hex SHA-256 of the SPKI, the reference walker's leaf-issuer key form. */
    public val hex: String get() = sha256.hex()

    internal fun bytes(): ByteArray = sha256.copyOf()

    override fun equals(other: Any?): Boolean = other is KeyId && sha256.contentEquals(other.sha256)

    override fun hashCode(): Int = sha256.contentHashCode()

    override fun toString(): String = "KeyId($hex)"

    @RevoktTestingApi
    public companion object {
        /** The identity of the key whose DER `SubjectPublicKeyInfo` is [spki]. */
        @JvmStatic
        public fun of(spki: ByteArray): KeyId = KeyId(sha256(spki))
    }
}

/**
 * The §9.1 symbolic verifier: crypto replaced by a set of links. A link verifies exactly when its `(CertId, KeyId)`
 * pair is in [ok]; the signature bytes are never read, so a recovered or duplicate-signature key is one more pair.
 * [unsupported] (dotted OIDs) is matched as the startup probe matches it: the TBS signature OID ([verify]'s `sigAlg`),
 * the key OID and the curve OID (the SPKI `AlgorithmIdentifier`'s parameters when they are an OID) each make the link
 * [VerifyResult.UNSUPPORTED], checked before [ok]. An input that is not an `AlgorithmIdentifier` or an SPKI carries no
 * OID and is looked up in [ok] as it is; the verifier never throws.
 */
@RevoktTestingApi
public class SymVerifier(
    private val ok: Set<Pair<CertId, KeyId>>,
    private val unsupported: Set<String>,
) : SignatureVerifier {
    override fun verify(
        sigAlg: ByteArray,
        spki: ByteArray,
        message: ByteArray,
        signature: ByteArray,
    ): VerifyResult {
        val oids = listOfNotNull(algorithmOid(sigAlg)?.first) + spkiOids(spki)
        if (oids.any { it in unsupported }) return VerifyResult.UNSUPPORTED
        return if (CertId.of(message) to KeyId.of(spki) in ok) VerifyResult.VERIFIED else VerifyResult.INVALID
    }

    override fun unsupportedOids(): Set<String> = unsupported

    @RevoktTestingApi
    public companion object {
        /** The key OID and, when the parameters are an OID, the curve OID of an SPKI TLV; empty when it is not one. */
        @JvmStatic
        public fun spkiOids(spki: ByteArray): List<String> =
            read(spki) { r ->
                val outer = r.read(Der.SEQUENCE).children()
                r.requireEnd("SubjectPublicKeyInfo")
                val algorithm = outer.readAny()
                outer.read(Der.BIT_STRING)
                outer.requireEnd("SubjectPublicKeyInfo")
                if (algorithm.tag != Der.SEQUENCE) return@read null
                algorithmOid(algorithm.tlv())?.toList()?.filterNotNull()
            } ?: emptyList()

        /** An `AlgorithmIdentifier` TLV's OID and its parameters' OID if they are one; null for any other input. */
        @JvmStatic
        public fun algorithmOid(der: ByteArray): Pair<String?, String?>? =
            read(der) { r ->
                val a = r.read(Der.SEQUENCE).children()
                r.requireEnd("AlgorithmIdentifier")
                val oid = a.read(Der.OBJECT_IDENTIFIER)
                val parameters = if (a.hasMore()) a.readAny() else null
                a.requireEnd("AlgorithmIdentifier")
                Der.dotted(oid.content()) to
                    parameters?.takeIf { it.tag == Der.OBJECT_IDENTIFIER }?.let { Der.dotted(it.content()) }
            }

        private fun <T> read(
            der: ByteArray,
            block: (DerReader) -> T?,
        ): T? =
            try {
                block(DerReader(der, 0, der.size))
            } catch (_: DerFormatException) {
                null
            }
    }
}

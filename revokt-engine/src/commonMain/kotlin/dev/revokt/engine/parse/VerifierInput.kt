// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse

/**
 * An `AlgorithmIdentifier` as a signature verifier reads it (spec §3 "Verifier contract"): the dotted [oid], the
 * [parameters] TLV (null when absent) and [parametersOid], the parameters' OID when they are one (the named curve of
 * `id-ecPublicKey`, as `Cert.curveOid` reads it).
 */
internal class AlgorithmId(
    val oid: String,
    val parameters: ByteArray?,
    val parametersOid: String?,
) {
    /** True when the parameters are absent or an ASN.1 NULL, the two spellings of "no parameters" (spec §5.1). */
    val noParameters: Boolean get() = parameters == null || parameters.contentEquals(NULL)

    private companion object {
        val NULL = byteArrayOf(0x05, 0x00)
    }
}

/**
 * The verifier's readers over bytes it did not produce (spec §9.1 target "`AlgorithmIdentifier`"): the signed TBS
 * `AlgorithmIdentifier` and the candidate's `SubjectPublicKeyInfo`. Each reads its whole input with the parser's
 * [DerReader] and answers null for anything that is not exactly that shape; none throws.
 */
internal object VerifierInput {
    private const val SEQUENCE = 0x30
    private const val INTEGER = 0x02
    private const val OBJECT_IDENTIFIER = 0x06
    private const val BIT_STRING = 0x03

    /** The `AlgorithmIdentifier` TLV [der]: a SEQUENCE of an OID and at most one parameters element, nothing after. */
    fun algorithm(der: ByteArray): AlgorithmId? =
        read(der) { r ->
            algorithm(der, r).also { r.requireEnd("AlgorithmIdentifier") }
        }

    /** The algorithm of the `SubjectPublicKeyInfo` TLV [der]: a SEQUENCE of an `AlgorithmIdentifier` and a BIT STRING. */
    fun spkiAlgorithm(der: ByteArray): AlgorithmId? =
        read(der) { r ->
            val fields = r.child(r.read(SEQUENCE, HeaderSite.SPKI))
            r.requireEnd("SubjectPublicKeyInfo")
            val algorithm = algorithm(der, fields)
            fields.read(BIT_STRING, HeaderSite.SPKI)
            fields.requireEnd("SubjectPublicKeyInfo")
            algorithm
        }

    /**
     * The INTEGER contents `(r, s)` of the DER `Ecdsa-Sig-Value` (RFC 3279 §2.2.3) [der], or null for anything else: a
     * SEQUENCE of exactly two INTEGERs and nothing after it, every length minimal and definite, every INTEGER minimal
     * two's complement (a redundant leading `00` is not) and non-negative. Stricter than SunEC, which verifies a
     * negative INTEGER read as unsigned (spec Appendix A, revision 54).
     */
    fun ecdsaSignature(der: ByteArray): Pair<ByteArray, ByteArray>? {
        val context = ParseContext()
        return read(der, context) { outer ->
            val fields = outer.child(outer.read(SEQUENCE, HeaderSite.SIGNATURE_VALUE))
            outer.requireEnd("Ecdsa-Sig-Value")
            val r = integer(der, fields)
            val s = integer(der, fields)
            fields.requireEnd("Ecdsa-Sig-Value")
            if (context.nonMinimal.isEmpty() && r != null && s != null) r to s else null
        }
    }

    private fun integer(
        der: ByteArray,
        fields: DerReader,
    ): ByteArray? {
        val content = fields.read(INTEGER, HeaderSite.SIGNATURE_VALUE).content
        return if (Keyability.minimalInteger(der, content) && der[content.start] >= 0) content.bytes(der) else null
    }

    private fun algorithm(
        der: ByteArray,
        r: DerReader,
    ): AlgorithmId? {
        val fields = r.child(r.read(SEQUENCE, HeaderSite.TBS_SIGNATURE))
        val oid = minimalOid(der, fields.read(OBJECT_IDENTIFIER, HeaderSite.TBS_SIGNATURE).content) ?: return null
        val parameters = if (fields.hasMore()) fields.readAny(HeaderSite.TBS_SIGNATURE) else null
        fields.requireEnd("AlgorithmIdentifier")
        val parametersOid =
            if (parameters?.tag == OBJECT_IDENTIFIER) minimalOid(der, parameters.content) ?: return null else null
        return AlgorithmId(oid, parameters?.let { it.tlv.bytes(der) }, parametersOid)
    }

    /**
     * The dotted OID at [content], or null when it does not decode or an arc has a leading `0x80` octet. Stricter than
     * the certificate parser's lenient [Oid.dotted] (spec §9.2): the JDK's `ObjectIdentifier` rejects a padded arc, so
     * a padded `sha256WithRSAEncryption` must not verify here as the real one.
     */
    private fun minimalOid(
        der: ByteArray,
        content: Span,
    ): String? {
        var arcStart = true
        for (i in content.start until content.end) {
            val b = der[i].toInt() and 0xff
            if (arcStart && b == 0x80) return null
            arcStart = b and 0x80 == 0
        }
        return Oid.dotted(der, content)
    }

    private fun <T> read(
        der: ByteArray,
        context: ParseContext = ParseContext(),
        block: (DerReader) -> T?,
    ): T? =
        try {
            block(DerReader(der, 0, der.size, context))
        } catch (_: DerException) {
            null
        }
}

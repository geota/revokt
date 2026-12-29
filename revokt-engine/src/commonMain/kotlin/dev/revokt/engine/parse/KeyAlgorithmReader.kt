// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse

import dev.revokt.KeyAlgorithm
import okio.ByteString
import okio.ByteString.Companion.toByteString

/**
 * The [KeyAlgorithm] of a `SubjectPublicKeyInfo` (spec §4.1 "`KeyAlgorithm`"), as `facts` version 1 classifies keys. It
 * compares OIDs by their content octets, so an OID with an arc over 2^63 is a valid one it does not know, where
 * [VerifierInput] cannot read it.
 */
internal object KeyAlgorithmReader {
    private const val INTEGER = 0x02
    private const val BIT_STRING = 0x03
    private const val OCTET_STRING = 0x04
    private const val NULL = 0x05
    private const val OBJECT_IDENTIFIER = 0x06
    private const val SEQUENCE = 0x30

    /** `id-ecPublicKey`, `id-ecDH` and `id-ecMQV` (RFC 5480). */
    private val EC: Set<ByteString> =
        setOf(
            oid(0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01),
            oid(0x2b, 0x81, 0x04, 0x01, 0x0c),
            oid(0x2b, 0x81, 0x04, 0x01, 0x0d),
        )

    private val CURVES: Map<ByteString, KeyAlgorithm> =
        mapOf(
            oid(0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07) to KeyAlgorithm.EC_P256,
            oid(0x2b, 0x81, 0x04, 0x00, 0x22) to KeyAlgorithm.EC_P384,
            oid(0x2b, 0x81, 0x04, 0x00, 0x23) to KeyAlgorithm.EC_P521,
        )

    /** Every other key: `rsaEncryption`, `id-RSASSA-PSS`, and `pkcs-1` and X.509's `rsa`, which the JDK takes for RSA; RFC 8410; ML-DSA and SLH-DSA (`2.16.840.1.101.3.4.3`). */
    private val KEYS: Map<ByteString, KeyAlgorithm> =
        mapOf(
            oid(0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01) to KeyAlgorithm.RSA,
            oid(0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a) to KeyAlgorithm.RSA,
            oid(0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01) to KeyAlgorithm.RSA,
            oid(0x55, 0x08, 0x01, 0x01) to KeyAlgorithm.RSA,
            oid(0x2b, 0x65, 0x70) to KeyAlgorithm.ED25519,
            oid(0x2b, 0x65, 0x71) to KeyAlgorithm.ED448,
        ) +
            (17..19).associate { nistSignature(it) to KeyAlgorithm.ML_DSA } +
            (20..31).associate { nistSignature(it) to KeyAlgorithm.SLH_DSA }

    private fun nistSignature(last: Int): ByteString = oid(0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, last)

    private fun oid(vararg content: Int): ByteString = ByteArray(content.size) { content[it].toByte() }.toByteString()

    /** The algorithm of the `SubjectPublicKeyInfo` TLV [spki], or null when the key is unreadable. Never throws. */
    fun read(spki: ByteArray): KeyAlgorithm? =
        try {
            val outer = DerReader(spki, 0, spki.size, ParseContext())
            val fields = outer.child(outer.read(SEQUENCE, HeaderSite.SPKI))
            outer.requireEnd("SubjectPublicKeyInfo")
            val algorithm = fields.child(fields.read(SEQUENCE, HeaderSite.SPKI))
            fields.read(BIT_STRING, HeaderSite.SPKI)
            fields.requireEnd("SubjectPublicKeyInfo")
            algorithm(spki, algorithm)
        } catch (_: DerException) {
            null
        }

    private fun algorithm(
        der: ByteArray,
        fields: DerReader,
    ): KeyAlgorithm {
        val oid = oid(der, fields.read(OBJECT_IDENTIFIER, HeaderSite.SPKI))
        val parameters = if (fields.hasMore()) fields.readAny(HeaderSite.SPKI) else null
        fields.requireEnd("AlgorithmIdentifier")
        val named = if (parameters?.tag == OBJECT_IDENTIFIER) oid(der, parameters) else null
        return when {
            oid !in EC -> {
                KEYS[oid] ?: KeyAlgorithm.UNKNOWN
            }

            named != null -> {
                CURVES[named] ?: KeyAlgorithm.EC_OTHER
            }

            else -> {
                if (parameters != null) requireUnnamedCurve(der, fields.child(parameters), parameters.tag)
                KeyAlgorithm.EC_UNNAMED
            }
        }
    }

    /** EC parameters that name no curve: NULL, or RFC 3279's `ECParameters` by structure, its values unread. */
    private fun requireUnnamedCurve(
        der: ByteArray,
        content: DerReader,
        tag: Int,
    ) {
        if (tag == SEQUENCE) {
            content.read(INTEGER, HeaderSite.SPKI)
            val field = content.child(content.read(SEQUENCE, HeaderSite.SPKI))
            oid(der, field.read(OBJECT_IDENTIFIER, HeaderSite.SPKI))
            field.readAny(HeaderSite.SPKI)
            field.requireEnd("FieldID")
            val curve = content.child(content.read(SEQUENCE, HeaderSite.SPKI))
            curve.read(OCTET_STRING, HeaderSite.SPKI)
            curve.read(OCTET_STRING, HeaderSite.SPKI)
            curve.readOptional(BIT_STRING, HeaderSite.SPKI)
            curve.requireEnd("Curve")
            content.read(OCTET_STRING, HeaderSite.SPKI)
            content.read(INTEGER, HeaderSite.SPKI)
            content.readOptional(INTEGER, HeaderSite.SPKI)
        } else if (tag != NULL) {
            fail("EC parameters with tag 0x${tag.toString(16)}")
        }
        content.requireEnd("EC parameters")
    }

    /** The content octets of the OID [tlv]: not empty, ending at an arc's end, no arc with a leading `80` octet. */
    private fun oid(
        der: ByteArray,
        tlv: Tlv,
    ): ByteString {
        var arcStart = true
        for (i in tlv.content.start until tlv.content.end) {
            val b = der[i].toInt() and 0xff
            if (arcStart && b == 0x80) fail("an arc with a leading 80 octet")
            arcStart = b and 0x80 == 0
        }
        if (tlv.content.length == 0 || !arcStart) fail("an OID that is empty or ends inside an arc")
        return tlv.content.bytes(der).toByteString()
    }
}

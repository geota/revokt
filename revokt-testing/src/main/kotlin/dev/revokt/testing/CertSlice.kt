// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.testing

/**
 * The fields of an X.509 certificate the reference walker reads, sliced by the kit's own [DerReader] (spec §3: the kit
 * is built from revokt's public API only, so it does not share revokt's parser). Read as RFC 5280 §4.1 lays the
 * certificate out: `Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }` with nothing after
 * it, and in the TBS an optional `[0]` version, the serial, the `signature` AlgorithmIdentifier, issuer, validity,
 * subject and SPKI, then the optional `[1]` and `[2]` unique ids in either form and the `[3]` extensions; anything after
 * those is ignored. [of] is null for an input that does not fit, or one over the 256 KiB certificate cap of spec §5.1.
 *
 * It matches revokt's candidacy on the plain DER the §9.1 generator writes, and only there. Elsewhere the two differ:
 * a BER or indefinite-length envelope (revokt reads it the JDK's way and re-encodes it, this rejects it), a validity
 * that is not two UTCTime or GeneralizedTime elements, or a critical BOOLEAN of more than one octet (revokt rejects
 * both, this reads them). A fixture with such certificates must not assume the oracle agrees with revokt's parser.
 *
 * [strictDer] is the kit's own reading of spec §9.2's strict DER for the two forms the generator writes that are not:
 * an outer `signatureAlgorithm` other than the TBS `signature` byte for byte (`AlgMismatch`), and an envelope header
 * with a non-minimal length (`ReEncode`). The walker skips a candidate that is not; elsewhere it is no model of §9.2.
 */
@Suppress("LongParameterList") // one parameter per field the reference walker reads
internal class CertSlice private constructor(
    val tbs: ByteArray,
    /** The serial's INTEGER content as encoded (rawSerial, spec §4): sign byte and leading zeros kept. */
    val serial: ByteArray,
    val tbsSigAlg: ByteArray,
    val signature: ByteArray,
    val issuer: ByteArray,
    val subject: ByteArray,
    val spki: ByteArray,
    val ski: ByteArray?,
    val akiKeyId: ByteArray?,
    val strictDer: Boolean,
) {
    companion object {
        /** Spec §5.1 Limits `MAX_CERT_BYTES`. */
        private const val MAX_CERT_BYTES = 262_144
        private const val VERSION = 0xa0
        private const val ISSUER_UID = 0x81
        private const val SUBJECT_UID = 0x82
        private const val EXTENSIONS = 0xa3
        private const val CONSTRUCTED = 0x20
        private const val KEY_IDENTIFIER = 0x80
        private val SKI_OID = DerWriter.oidContent(Der.SUBJECT_KEY_IDENTIFIER)
        private val AKI_OID = DerWriter.oidContent(Der.AUTHORITY_KEY_IDENTIFIER)

        fun of(der: ByteArray): CertSlice? {
            if (der.size > MAX_CERT_BYTES) return null
            return try {
                slice(der)
            } catch (_: DerFormatException) {
                null
            }
        }

        private fun slice(der: ByteArray): CertSlice {
            val top = DerReader(der, 0, der.size)
            val certificate = top.read(Der.SEQUENCE).children()
            top.requireEnd("Certificate")
            val tbsElement = certificate.read(Der.SEQUENCE)
            val outer = certificate.read(Der.SEQUENCE)
            val signatureValue = certificate.read(Der.BIT_STRING)
            certificate.requireEnd("Certificate")

            val r = tbsElement.children()
            r.readOptional(VERSION)?.let { wrapper ->
                val inner = wrapper.children()
                inner.read(Der.INTEGER)
                inner.requireEnd("version")
            }
            val serial = r.read(Der.INTEGER)
            val sigAlg = r.read(Der.SEQUENCE)
            val issuer = r.read(Der.SEQUENCE)
            r.read(Der.SEQUENCE)
            val subject = r.read(Der.SEQUENCE)
            val spki = r.read(Der.SEQUENCE)
            if (r.peekTag()?.let { it and CONSTRUCTED.inv() } == ISSUER_UID) r.readAny()
            if (r.peekTag()?.let { it and CONSTRUCTED.inv() } == SUBJECT_UID) r.readAny()
            var ski: ByteArray? = null
            var aki: ByteArray? = null
            r.readOptional(EXTENSIONS)?.let { wrapper ->
                val list = wrapper.children().read(Der.SEQUENCE).children()
                while (list.hasMore()) {
                    val e = list.read(Der.SEQUENCE).children()
                    val oid = e.read(Der.OBJECT_IDENTIFIER).content()
                    e.readOptional(Der.BOOLEAN)
                    val value = e.read(Der.OCTET_STRING).content()
                    // The first copy that parses, as revokt's walker reads them (spec §5.1 relatedness).
                    if (ski == null && oid.contentEquals(SKI_OID)) ski = single(value, Der.OCTET_STRING)
                    if (aki == null && oid.contentEquals(AKI_OID)) aki = akiKeyId(value)
                }
            }
            return CertSlice(
                tbs = tbsElement.tlv(),
                serial = serial.content(),
                tbsSigAlg = sigAlg.tlv(),
                signature = signatureBits(signatureValue.content()),
                issuer = issuer.tlv(),
                subject = subject.tlv(),
                spki = spki.tlv(),
                ski = ski,
                akiKeyId = aki,
                strictDer =
                    outer.tlv().contentEquals(sigAlg.tlv()) &&
                        listOf(certificate(der), tbsElement, outer, signatureValue).all(::minimalHeader),
            )
        }

        /** The whole certificate's element, read again for its header. */
        private fun certificate(der: ByteArray): DerElement = DerReader(der, 0, der.size).read(Der.SEQUENCE)

        /** Whether [e]'s header is a minimal definite length: short form below 128, else as few octets as fit. */
        private fun minimalHeader(e: DerElement): Boolean {
            val length = e.end - e.contentStart
            val octets = e.contentStart - e.start - 2
            val needed = if (length < 0x80) 0 else (32 - Integer.numberOfLeadingZeros(length) + 7) / 8
            return octets == needed
        }

        /** The content of the one element of [value] if it carries [tag] and fills [value]; else null. */
        private fun single(
            value: ByteArray,
            tag: Int,
        ): ByteArray? =
            try {
                val r = DerReader(value, 0, value.size)
                r.read(tag).content().also { r.requireEnd("key identifier") }
            } catch (_: DerFormatException) {
                null
            }

        /** `AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] IMPLICIT … OPTIONAL, … }`: the `[0]` content. */
        private fun akiKeyId(value: ByteArray): ByteArray? {
            val seq = single(value, Der.SEQUENCE) ?: return null
            return try {
                val r = DerReader(seq, 0, seq.size)
                if (r.peekTag() == KEY_IDENTIFIER) r.readAny().content() else null
            } catch (_: DerFormatException) {
                null
            }
        }

        /** The BIT STRING content after its unused-bits octet, with the last octet's unused bits cleared. */
        private fun signatureBits(content: ByteArray): ByteArray {
            if (content.size < 2) return ByteArray(0)
            val bits = content.copyOfRange(1, content.size)
            val unused = minOf(content[0].toInt() and 0xff, 8)
            bits[bits.lastIndex] = (bits[bits.lastIndex].toInt() and (0xff shl unused)).toByte()
            return bits
        }
    }
}

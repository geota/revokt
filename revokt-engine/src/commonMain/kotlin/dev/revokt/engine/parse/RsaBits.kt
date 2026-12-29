// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse

/** The length of an RSA key (spec §4.1 "`cert.rsaBits`"): the significant bits of its modulus. */
internal object RsaBits {
    private const val INTEGER = 0x02
    private const val BIT_STRING = 0x03
    private const val SEQUENCE = 0x30
    private val SITE = HeaderSite.SPKI

    /**
     * The length of the key in the `SubjectPublicKeyInfo` TLV [spki], whose algorithm the caller has read as RSA. Null
     * unless the BIT STRING has no unused bits and holds exactly an `RSAPublicKey` with minimal headers, two minimal
     * INTEGERs and a modulus above zero. Never throws.
     */
    fun read(spki: ByteArray): Int? =
        try {
            val ctx = ParseContext()
            val top = DerReader(spki, 0, spki.size, ctx)
            val info = top.child(top.read(SEQUENCE, SITE))
            top.requireEnd("SubjectPublicKeyInfo")
            info.read(SEQUENCE, SITE)
            val bits = info.read(BIT_STRING, SITE).content
            info.requireEnd("SubjectPublicKeyInfo")
            if (bits.length == 0 || spki[bits.start].toInt() != 0) fail("a key with unused bits")
            val key = DerReader(spki, bits.start + 1, bits.end, ctx)
            val fields = key.child(key.read(SEQUENCE, SITE))
            key.requireEnd("RSAPublicKey")
            val modulus = fields.read(INTEGER, SITE).content
            val exponent = fields.read(INTEGER, SITE).content
            fields.requireEnd("RSAPublicKey")
            val strict = ctx.nonMinimal.isEmpty() && Keyability.minimalInteger(spki, exponent)
            if (strict) significant(spki, modulus) else null
        } catch (_: DerException) {
            null
        }

    /** The significant bits of the INTEGER at [content], a `00` prefix adding none; null unless it is minimal and above zero. */
    fun significant(
        b: ByteArray,
        content: Span,
    ): Int? {
        if (!Keyability.minimalInteger(b, content) || b[content.start] < 0) return null
        val top = Int.SIZE_BITS - b[content.start].toInt().countLeadingZeroBits()
        return ((content.length - 1) * Byte.SIZE_BITS + top).takeIf { it > 0 }
    }
}

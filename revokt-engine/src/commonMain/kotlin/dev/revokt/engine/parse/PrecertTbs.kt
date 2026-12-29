// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse

/**
 * The precertificate TBS of a certificate with embedded SCTs (spec §5.6): [tbs] is its `Cert.tbs` without the SCT-list
 * extension, and [sctList] that extension's value, in the certificate's `tbsBytes`.
 */
internal class PrecertTbs private constructor(
    val tbs: ByteArray,
    val sctList: Span,
) {
    companion object {
        private const val SEQUENCE = 0x30
        private const val EXTENSIONS = 0xa3

        /**
         * The precertificate TBS of [c], or null unless [c] has exactly one SCT-list extension and the parse skipped no
         * byte of its TBS: a log or a CA may have read skipped bytes otherwise, so what was signed is not known.
         */
        fun of(c: ParsedCertificate): PrecertTbs? {
            val b = c.tbsBytes
            val wrapper = c.tbs.tail.wrapper ?: return null
            val list = c.tbs.extensions.singleOrNull { Oid.matches(b, it.oid, Oid.SCT_LIST_CONTENT) }
            if (list == null || c.ignoredElements.isNotEmpty()) return null
            // Cert.tbs has a minimal header (§9.2), and with nothing skipped the extensions lie end to end up to its end.
            val content = DerReader(b, 0, b.size, ParseContext()).read(SEQUENCE, HeaderSite.TBS).content.start
            val first =
                c.tbs.extensions
                    .first()
                    .tlv.start
            val extensions = b.copyOfRange(first, list.tlv.start) + b.copyOfRange(list.tlv.end, b.size)
            val tail = if (extensions.isEmpty()) extensions else tlv(EXTENSIONS, tlv(SEQUENCE, extensions))
            return PrecertTbs(tlv(SEQUENCE, b.copyOfRange(content, wrapper.start) + tail), list.value)
        }

        private fun tlv(
            tag: Int,
            content: ByteArray,
        ): ByteArray = byteArrayOf(tag.toByte()) + minimalLength(content.size) + content
    }
}

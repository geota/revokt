// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse

import okio.ByteString
import okio.ByteString.Companion.toByteString

/**
 * One SCT that decodes (spec §5.6): RFC 6962 §3.2's fields as the log sent them. [timestamp] holds the unsigned 64-bit
 * milliseconds. Unlike [Sct], which CRLite queries, it holds what a signature check needs.
 */
internal class SignedSct(
    val logId: ByteString,
    val timestamp: Long,
    val extensions: ByteString,
    val hashAlgorithm: Int,
    val signatureAlgorithm: Int,
    val signature: ByteString,
) {
    /** Whether the SCT is from the future at [nowMillis]: compared unsigned, so a time above `Long.MAX_VALUE` always is. */
    fun isAfter(nowMillis: Long): Boolean = timestamp < 0 || timestamp > nowMillis

    /**
     * Whether [extensions] are what a log of the static CT API sends: they parse, and hold exactly one `leaf_index`
     * (type 0) of 5 bytes. Other types are allowed.
     */
    fun hasLeafIndex(): Boolean {
        var found = 0
        var p = 0
        while (p < extensions.size) {
            if (extensions.size - p < EXTENSION_HEADER_BYTES) return false
            val type = extensions[p].toInt()
            val length = ((extensions[p + 1].toInt() and 0xff) shl 8) or (extensions[p + 2].toInt() and 0xff)
            p += EXTENSION_HEADER_BYTES
            if (length > extensions.size - p) return false
            if (type == LEAF_INDEX) {
                if (length != LEAF_INDEX_BYTES) return false
                found++
            }
            p += length
        }
        return found == 1
    }

    private companion object {
        const val EXTENSION_HEADER_BYTES = 3
        const val LEAF_INDEX = 0
        const val LEAF_INDEX_BYTES = 5
    }
}

/** One item of an SCT list: its [bytes] without the length, and its [sct], null when it does not decode (spec §5.6). */
internal class SctItem(
    val bytes: ByteString,
    val sct: SignedSct?,
)

/** A leaf's embedded SCTs in list order, and the precertificate TBS their logs signed (spec §5.6). */
internal class EmbeddedScts(
    val items: List<SctItem>,
    val precertTbs: ByteArray,
)

/**
 * The strict reader of an SCT list (spec §5.6), for checking what a log signed. [SctList] is the lax one CRLite queries
 * with; the two read the same bytes and share nothing. No input makes it throw.
 */
internal object SctReader {
    private const val OCTET_STRING = 0x04
    private const val LOG_ID_BYTES = 32

    /** Version, log id, timestamp and the extensions' length: what an item holds before its extensions. */
    private const val FIXED_BYTES = 1 + LOG_ID_BYTES + 8 + 2

    /** The items of the list that is exactly [list], in order, or null when the list is ignored as a whole. */
    fun read(list: ByteArray): List<SctItem>? = read(list, Span(0, list.size))

    /**
     * The SCTs embedded in [leaf], or null when it has none to judge: no SCT-list extension or two, bytes the parse
     * skipped, or a list that is ignored.
     */
    fun embedded(leaf: ParsedCertificate): EmbeddedScts? {
        val precert = PrecertTbs.of(leaf) ?: return null
        val content = octetString(leaf.tbsBytes, precert.sctList) ?: return null
        return read(leaf.tbsBytes, content)?.let { EmbeddedScts(it, precert.tbs) }
    }

    /** The content of the one OCTET STRING, in DER, that fills [value]. */
    private fun octetString(
        der: ByteArray,
        value: Span,
    ): Span? =
        try {
            val ctx = ParseContext()
            val r = DerReader(der, value.start, value.end, ctx)
            val content = r.read(OCTET_STRING, HeaderSite.EXTENSION_VALUE).content
            content.takeIf { !r.hasMore() && ctx.nonMinimal.isEmpty() }
        } catch (_: DerException) {
            null
        }

    private fun read(
        b: ByteArray,
        list: Span,
    ): List<SctItem>? {
        if (list.length < 2 || u16(b, list.start) != list.length - 2) return null
        val out = ArrayList<SctItem>()
        var p = list.start + 2
        while (p < list.end) {
            if (list.end - p < 2) return null
            val length = u16(b, p)
            p += 2
            if (length == 0 || length > list.end - p) return null
            out.add(SctItem(b.toByteString(p, length), sct(b, Span(p, p + length))))
            p += length
        }
        return out.ifEmpty { null }
    }

    /** The SCT that is exactly [item], or null. */
    private fun sct(
        b: ByteArray,
        item: Span,
    ): SignedSct? {
        if (item.length < FIXED_BYTES || b[item.start].toInt() != 0) return null
        val time = item.start + 1 + LOG_ID_BYTES
        var timestamp = 0L
        for (i in time until time + 8) timestamp = (timestamp shl 8) or (b[i].toLong() and 0xff)
        val extensions = prefixed(b, time + 8, item.end) ?: return null
        val algorithms = extensions.end
        val signature = prefixed(b, algorithms + 2, item.end) ?: return null
        if (signature.end != item.end) return null
        return SignedSct(
            b.toByteString(item.start + 1, LOG_ID_BYTES),
            timestamp,
            b.toByteString(extensions.start, extensions.length),
            b[algorithms].toInt() and 0xff,
            b[algorithms + 1].toInt() and 0xff,
            b.toByteString(signature.start, signature.length),
        )
    }

    /** The bytes after the `u16` length at [p], or null when the length or the bytes pass [end]. */
    private fun prefixed(
        b: ByteArray,
        p: Int,
        end: Int,
    ): Span? {
        if (end - p < 2) return null
        val start = p + 2
        val length = u16(b, p)
        return if (length > end - start) null else Span(start, start + length)
    }

    private fun u16(
        b: ByteArray,
        p: Int,
    ): Int = ((b[p].toInt() and 0xff) shl 8) or (b[p + 1].toInt() and 0xff)
}

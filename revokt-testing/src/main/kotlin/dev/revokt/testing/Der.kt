// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.testing

import java.security.MessageDigest

/**
 * The kit's DER writer: minimal lengths, single-octet tags. revokt-testing is built from revokt's public API only
 * (spec §3), so it carries its own writer and reader rather than revokt's parser: the oracle stays independent of the
 * code it checks, as webpki's tests (rcgen and x509-parser) and upki's (x509-parser) are.
 */
internal object DerWriter {
    private const val SHORT_FORM_LIMIT = 0x80

    fun length(n: Int): ByteArray {
        require(n in 0 until 0x1000000) { "DER length $n is outside the writer's three-octet form" }
        return when {
            n < SHORT_FORM_LIMIT -> byteArrayOf(n.toByte())
            n < 0x100 -> byteArrayOf(0x81.toByte(), n.toByte())
            n < 0x10000 -> byteArrayOf(0x82.toByte(), (n shr 8).toByte(), n.toByte())
            else -> byteArrayOf(0x83.toByte(), (n shr 16).toByte(), (n shr 8).toByte(), n.toByte())
        }
    }

    fun tlv(
        tag: Int,
        vararg content: ByteArray,
    ): ByteArray {
        val body = concat(*content)
        return byteArrayOf(tag.toByte()) + length(body.size) + body
    }

    fun seq(vararg parts: ByteArray): ByteArray = tlv(Der.SEQUENCE, *parts)

    fun seq(parts: List<ByteArray>): ByteArray = tlv(Der.SEQUENCE, parts.fold(ByteArray(0)) { acc, p -> acc + p })

    fun concat(vararg parts: ByteArray): ByteArray = parts.fold(ByteArray(0)) { acc, p -> acc + p }

    fun bytes(vararg values: Int): ByteArray = ByteArray(values.size) { values[it].toByte() }

    fun ascii(text: String): ByteArray = text.encodeToByteArray()

    /** OID content for a dotted string (arcs below 2^63). */
    fun oidContent(dotted: String): ByteArray {
        val arcs = dotted.split('.').map { it.toLong() }
        val out = ArrayList<Byte>()

        fun arc(v: Long) {
            val groups = ArrayList<Int>()
            var x = v
            do {
                groups.add((x and 0x7f).toInt())
                x = x ushr 7
            } while (x != 0L)
            for (i in groups.indices.reversed()) out.add((groups[i] or if (i != 0) 0x80 else 0).toByte())
        }
        arc(arcs[0] * 40 + arcs[1])
        arcs.drop(2).forEach { arc(it) }
        return out.toByteArray()
    }

    fun oid(dotted: String): ByteArray = tlv(Der.OBJECT_IDENTIFIER, oidContent(dotted))

    fun extension(
        oid: String,
        value: ByteArray,
        critical: Boolean? = null,
    ): ByteArray =
        seq(
            oid(oid),
            if (critical == null) ByteArray(0) else tlv(Der.BOOLEAN, bytes(if (critical) 0xff else 0)),
            tlv(Der.OCTET_STRING, value),
        )

    /** A critical basicConstraints: `cA = TRUE` with [ca], else the empty SEQUENCE (`cA` at its DEFAULT FALSE). */
    fun basicConstraints(ca: Boolean): ByteArray =
        extension(Der.BASIC_CONSTRAINTS, if (ca) seq(tlv(Der.BOOLEAN, bytes(0xff))) else seq(), critical = true)
}

/** A malformed input to [DerReader]. */
internal class DerFormatException(
    message: String,
) : Exception(message)

/** One element read by [DerReader]: its [tag], the whole TLV `[start, end)` and the content `[contentStart, end)`. */
internal class DerElement(
    val bytes: ByteArray,
    val tag: Int,
    val start: Int,
    val contentStart: Int,
    val end: Int,
) {
    fun tlv(): ByteArray = bytes.copyOfRange(start, end)

    fun content(): ByteArray = bytes.copyOfRange(contentStart, end)

    /** A reader over this element's content. */
    fun children(): DerReader = DerReader(bytes, contentStart, end)
}

/**
 * The kit's DER reader over `[start, end)` of [bytes]: single-octet tags and definite lengths of up to four octets
 * (a non-minimal length is read as written). Anything else throws [DerFormatException].
 */
internal class DerReader(
    private val bytes: ByteArray,
    start: Int,
    private val end: Int,
) {
    private var pos = start

    fun hasMore(): Boolean = pos < end

    fun peekTag(): Int? = if (pos < end) bytes[pos].toInt() and 0xff else null

    fun readAny(): DerElement {
        val start = pos
        if (end - pos < 2) fail("truncated header at $pos")
        val tag = bytes[pos++].toInt() and 0xff
        if (tag and 0x1f == 0x1f) fail("high-tag-number form at $start")
        val first = bytes[pos++].toInt() and 0xff
        val length =
            if (first < 0x80) {
                first.toLong()
            } else {
                val n = first and 0x7f
                if (n == 0) fail("indefinite length at $start")
                if (n > 4 || end - pos < n) fail("bad length at $start")
                var v = 0L
                repeat(n) { v = (v shl 8) or (bytes[pos++].toLong() and 0xff) }
                v
            }
        if (length > end - pos) fail("length $length past the end at $start")
        val contentStart = pos
        pos += length.toInt()
        return DerElement(bytes, tag, start, contentStart, pos)
    }

    fun read(tag: Int): DerElement {
        val e = readAny()
        if (e.tag != tag) fail("tag 0x${e.tag.toString(16)} where 0x${tag.toString(16)} at ${e.start}")
        return e
    }

    fun readOptional(tag: Int): DerElement? = if (peekTag() == tag) readAny() else null

    fun requireEnd(what: String) {
        if (pos != end) fail("${end - pos} trailing bytes in $what")
    }

    private fun fail(message: String): Nothing = throw DerFormatException(message)
}

internal object Der {
    const val BOOLEAN: Int = 0x01
    const val INTEGER: Int = 0x02
    const val BIT_STRING: Int = 0x03
    const val OCTET_STRING: Int = 0x04
    const val NULL: Int = 0x05
    const val OBJECT_IDENTIFIER: Int = 0x06
    const val SEQUENCE: Int = 0x30
    const val SET: Int = 0x31

    const val BASIC_CONSTRAINTS: String = "2.5.29.19"
    const val SUBJECT_KEY_IDENTIFIER: String = "2.5.29.14"
    const val AUTHORITY_KEY_IDENTIFIER: String = "2.5.29.35"

    /** Dotted form of OID content bytes, or null when the content is empty, ends mid-arc or has an arc over 2^63. */
    fun dotted(content: ByteArray): String? {
        if (content.isEmpty()) return null
        val arcs = ArrayList<Long>()
        var value = 0L
        var inArc = false
        for (byte in content) {
            val b = byte.toInt() and 0xff
            if (value > (Long.MAX_VALUE shr 7)) return null
            value = (value shl 7) or (b and 0x7f).toLong()
            inArc = b and 0x80 != 0
            if (!inArc) {
                arcs.add(value)
                value = 0
            }
        }
        if (inArc) return null
        val first = arcs[0]
        val head =
            when {
                first < 40 -> "0.$first"
                first < 80 -> "1.${first - 40}"
                else -> "2.${first - 80}"
            }
        return (listOf(head) + arcs.drop(1).map { it.toString() }).joinToString(".")
    }
}

internal fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

private val HEX_DIGITS = "0123456789abcdef".toCharArray()

/** Lowercase hex, by nibble lookup: the walker builds several of these per certificate on the fuzzer's hot path. */
internal fun ByteArray.hex(): String {
    val out = CharArray(size * 2)
    for (i in indices) {
        val b = this[i].toInt() and 0xff
        out[2 * i] = HEX_DIGITS[b ushr 4]
        out[2 * i + 1] = HEX_DIGITS[b and 0x0f]
    }
    return String(out)
}

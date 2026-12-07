// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.verify.crx

/** Bytes that are not a protobuf message (crlset.md "CRX3 verification": `CRX_INVALID`). */
internal class ProtobufException(
    message: String,
) : Exception(message)

/**
 * One protobuf field as the wire gives it: [number], and for a length-delimited field ([wireType] 2) its bytes
 * `[start, end)` of the message's array. A field of another wire type is skipped by [ProtobufReader.next] and carries
 * no bytes.
 */
internal class ProtobufField(
    val number: Long,
    val wireType: Int,
    val start: Int,
    val end: Int,
)

/**
 * A reader of the protobuf binary wire format (protobuf's "Encoding" guide) over `bytes[start, end)`, as much of it as
 * crx3.proto's three messages need, every field read the way protobuf's parser reads an unknown one so the caller keeps
 * only the fields it knows: value varints of at most 10 bytes; a tag of at most 5 bytes whose value fits 32 bits and
 * whose field number is not 0; wire types 0 (varint), 1 (8 bytes), 2 (a varint length of at most 5 bytes, then that
 * many bytes, within the message), 5 (4 bytes), and 3
 * (a group, skipped to the end-group tag of its own field number, nested at most [MAX_DEPTH] deep, protobuf's default
 * recursion limit); an end-group tag outside its group, wire types 6 and 7, and a field cut by the message's end throw
 * [ProtobufException]. Nothing is allocated per field beyond [ProtobufField].
 */
internal class ProtobufReader(
    private val bytes: ByteArray,
    start: Int = 0,
    private val end: Int = bytes.size,
) {
    private var pos = start

    init {
        require(start in 0..end && end <= bytes.size) { "[$start, $end) is not within ${bytes.size} bytes" }
    }

    /** The next field, or null at the message's end. A field of wire type 0, 1, 3 or 5 is read past already. */
    fun next(): ProtobufField? {
        if (pos == end) return null
        val (number, wireType) = tag()
        if (wireType == END_GROUP) fail("an end-group tag outside a group")
        val start = if (wireType == LENGTH_DELIMITED) lengthPrefix() else pos
        skip(number, wireType, 0)
        return ProtobufField(number, wireType, start, pos)
    }

    /**
     * Every remaining length-delimited field, in order, to [block]: the fields crx3.proto's messages know are all
     * `bytes` or messages, and a known number with another wire type is an unknown field, as protobuf reads it.
     */
    inline fun forEachLengthDelimited(block: (ProtobufField) -> Unit) {
        while (true) {
            val field = next() ?: return
            if (field.wireType == LENGTH_DELIMITED) block(field)
        }
    }

    /** The position after a length-delimited field's length, which is left unread for [skip]. */
    private fun lengthPrefix(): Int {
        val at = pos
        val length = varint(MAX_SHORT_VARINT_BYTES)
        val start = pos
        pos = at
        if (length < 0 || length > end - start) fail("a field of $length bytes past the message's end")
        return start
    }

    private fun tag(): Pair<Long, Int> {
        val tag = varint(MAX_SHORT_VARINT_BYTES)
        if (tag < 0 || tag > MAX_TAG) fail("a tag over 32 bits")
        val number = tag ushr 3
        if (number == 0L) fail("field number 0")
        return number to (tag and 7).toInt()
    }

    /** Skips the value of a field [number] of [wireType] whose tag was just read, inside [depth] groups. */
    private fun skip(
        number: Long,
        wireType: Int,
        depth: Int,
    ) {
        when (wireType) {
            VARINT -> {
                varint()
            }

            FIXED64 -> {
                advance(8)
            }

            LENGTH_DELIMITED -> {
                val length = varint(MAX_SHORT_VARINT_BYTES)
                if (length < 0 || length > end - pos) fail("a field of $length bytes past the message's end")
                pos += length.toInt()
            }

            START_GROUP -> {
                skipGroup(number, depth)
            }

            FIXED32 -> {
                advance(4)
            }

            else -> {
                fail("wire type $wireType")
            }
        }
    }

    /** Skips a group of field [number], nested [depth] groups deep, to its own end-group tag. */
    private fun skipGroup(
        number: Long,
        depth: Int,
    ) {
        if (depth == MAX_DEPTH) fail("groups nested over $MAX_DEPTH deep")
        while (true) {
            if (pos == end) fail("a group without its end-group tag")
            val (inner, innerType) = tag()
            if (innerType == END_GROUP) {
                if (inner != number) fail("an end-group tag of field $inner closing field $number")
                return
            }
            skip(inner, innerType, depth + 1)
        }
    }

    private fun advance(n: Int) {
        if (n > end - pos) fail("a fixed-size field past the message's end")
        pos += n
    }

    /**
     * A varint of at most [maxBytes] bytes as an unsigned 64-bit value in a [Long] (negative above 2^63 − 1): 10 for a
     * value, whose bits past the 64th, in a 10th byte above 1, are dropped as protobuf's parser drops them, and
     * [MAX_SHORT_VARINT_BYTES] for a tag or a length, as protobuf's `ReadTag` and `ReadSize` read them.
     */
    private fun varint(maxBytes: Int = MAX_VARINT_BYTES): Long {
        var value = 0L
        var shift = 0
        repeat(maxBytes) {
            if (pos == end) fail("a varint past the message's end")
            val b = bytes[pos++].toInt() and 0xFF
            value = value or ((b and 0x7F).toLong() shl shift)
            if (b and 0x80 == 0) return value
            shift += 7
        }
        fail("a varint over $maxBytes bytes")
    }

    private fun fail(message: String): Nothing = throw ProtobufException(message)

    companion object {
        const val VARINT = 0
        const val FIXED64 = 1
        const val LENGTH_DELIMITED = 2
        const val START_GROUP = 3
        const val END_GROUP = 4
        const val FIXED32 = 5

        /** Protobuf's default recursion limit (`io::CodedInputStream::kDefaultRecursionLimit`). */
        const val MAX_DEPTH = 100

        private const val MAX_TAG = 0xFFFF_FFFFL
        private const val MAX_VARINT_BYTES = 10
        private const val MAX_SHORT_VARINT_BYTES = 5
    }
}

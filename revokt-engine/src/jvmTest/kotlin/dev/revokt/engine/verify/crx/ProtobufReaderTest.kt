// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.verify.crx

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The protobuf wire reader behind crlset.md's `CrxFileHeader` (crx3.proto), rule by rule. */
class ProtobufReaderTest {
    private fun fields(bytes: ByteArray): List<Pair<Long, Int>> {
        val r = ProtobufReader(bytes)
        val out = ArrayList<Pair<Long, Int>>()
        while (true) out += (r.next() ?: return out).let { it.number to it.wireType }
    }

    private fun rejects(
        bytes: ByteArray,
        message: String,
    ) {
        val e = assertFailsWith<ProtobufException> { fields(bytes) }
        assertTrue(e.message.orEmpty().contains(message), "${e.message} does not say $message")
    }

    @Test
    fun `every wire type reads, and only length-delimited fields carry bytes`() {
        val bytes =
            Protobuf.tag(1, 0) + Protobuf.varint(Long.MIN_VALUE) + Protobuf.tag(2, 1) + ByteArray(8) +
                Protobuf.bytesField(
                    3,
                    byteArrayOf(7, 8),
                ) + Protobuf.tag(4, 3) + Protobuf.tag(5, 0) + Protobuf.varint(1) +
                Protobuf.tag(4, 4) + Protobuf.tag(6, 5) + ByteArray(4) + Protobuf.bytesField(0x1FFF_FFFFL, ByteArray(0))
        assertEquals(listOf(1L to 0, 2L to 1, 3L to 2, 4L to 3, 6L to 5, 0x1FFF_FFFFL to 2), fields(bytes))
        val r = ProtobufReader(bytes, 0, bytes.size)
        repeat(2) { r.next() }
        val field = checkNotNull(r.next())
        assertEquals(listOf<Byte>(7, 8), bytes.copyOfRange(field.start, field.end).toList())
        assertNull(ProtobufReader(ByteArray(0)).next())
    }

    @Test
    fun `malformed wire data is refused`() {
        rejects(Protobuf.tag(1, 6), "wire type 6")
        rejects(Protobuf.tag(1, 7), "wire type 7")
        rejects(byteArrayOf(0x00), "field number 0")
        rejects(Protobuf.varint(1L shl 32), "over 32 bits")
        rejects(Protobuf.varint(-1), "over 5 bytes")
        // A tag or a length takes at most 5 bytes, as protobuf's ReadTag and ReadSize read them; a value takes 10.
        rejects(
            byteArrayOf(0xA2.toByte(), 0x80.toByte(), 0x80.toByte(), 0x80.toByte(), 0x80.toByte(), 0, 0),
            "over 5 bytes",
        )
        rejects(
            byteArrayOf(0x22, 0x80.toByte(), 0x80.toByte(), 0x80.toByte(), 0x80.toByte(), 0x80.toByte(), 0),
            "over 5 bytes",
        )
        rejects(
            Protobuf.tag(1, 3) + Protobuf.tag(2, 2) + ByteArray(5) { 0x80.toByte() } + byteArrayOf(0),
            "over 5 bytes",
        )
        assertEquals(
            listOf(4L to 2),
            fields(byteArrayOf(0xA2.toByte(), 0x80.toByte(), 0x80.toByte(), 0x80.toByte(), 0, 0)),
        )
        assertEquals(
            listOf(4L to 2),
            fields(byteArrayOf(0x22, 0x80.toByte(), 0x80.toByte(), 0x80.toByte(), 0x80.toByte(), 0)),
        )
        assertEquals(listOf(1L to 0), fields(Protobuf.tag(1, 0) + ByteArray(9) { 0x80.toByte() } + byteArrayOf(1)))
        rejects(Protobuf.tag(1, 0) + ByteArray(10) { 0x80.toByte() } + byteArrayOf(0), "over 10 bytes")
        rejects(byteArrayOf(0x80.toByte()), "past the message's end")
        rejects(Protobuf.tag(1, 2) + Protobuf.varint(2) + byteArrayOf(1), "past the message's end")
        rejects(Protobuf.tag(1, 2) + Protobuf.varint(-1), "over 5 bytes")
        rejects(Protobuf.tag(1, 2) + Protobuf.varint(0xFFFF_FFFFL), "past the message's end")
        rejects(Protobuf.tag(1, 1) + ByteArray(7), "past the message's end")
        rejects(Protobuf.tag(1, 5) + ByteArray(3), "past the message's end")
        rejects(Protobuf.tag(1, 4), "outside a group")
        rejects(Protobuf.tag(1, 3), "without its end-group tag")
        rejects(Protobuf.tag(1, 3) + Protobuf.tag(2, 4), "closing field 1")
        rejects(Protobuf.tag(1, 3) + Protobuf.tag(2, 2) + Protobuf.varint(5), "past the message's end")
        rejects(Protobuf.tag(1, 3) + Protobuf.tag(2, 1) + ByteArray(2), "past the message's end")
        rejects(Protobuf.tag(1, 3) + Protobuf.tag(2, 7), "wire type 7")
    }

    @Test
    fun `groups nest at most 100 deep`() {
        val deep = { n: Int ->
            val open = (1..n).fold(ByteArray(0)) { acc, i -> acc + Protobuf.tag(i.toLong(), 3) }
            (n downTo 1).fold(open) { acc, i -> acc + Protobuf.tag(i.toLong(), 4) }
        }
        assertEquals(1, fields(deep(ProtobufReader.MAX_DEPTH)).size)
        rejects(deep(ProtobufReader.MAX_DEPTH + 1), "nested over")
    }

    @Test
    fun `a reader stays within its range`() {
        val bytes = Protobuf.bytesField(1, byteArrayOf(1, 2, 3)) + Protobuf.bytesField(2, byteArrayOf(4))
        val inner = ProtobufReader(bytes, 2, 5) // the first field's three bytes, read as a message
        assertFailsWith<ProtobufException> { inner.next() } // 01 is field 0 with wire type 1
        assertFailsWith<IllegalArgumentException> { ProtobufReader(bytes, 3, 2) }
        assertFailsWith<IllegalArgumentException> { ProtobufReader(bytes, 0, bytes.size + 1) }
        assertFailsWith<IllegalArgumentException> { ProtobufReader(bytes, -1, 2) }
    }
}

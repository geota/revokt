// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse

import dev.revokt.engine.parse.TestDer.bytes
import dev.revokt.engine.parse.TestDer.concat
import dev.revokt.engine.parse.TestDer.tlv
import dev.revokt.engine.parse.TestDer.tlvWithLength
import dev.revokt.engine.parse.TestSct.item
import dev.revokt.engine.parse.TestSct.leaf
import dev.revokt.engine.parse.TestSct.list
import dev.revokt.engine.parse.TestSct.u16
import okio.ByteString.Companion.toByteString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Spec §5.6, the strict SCT list. Each rule is tried one byte short and one byte long where it has a length. */
class SctReaderTest {
    private fun decoded(vararg items: ByteArray): List<Boolean>? = SctReader.read(list(*items))?.map { it.sct != null }

    private fun sct(
        timestamp: Long = 100,
        extensions: ByteArray = ByteArray(0),
    ): SignedSct =
        assertNotNull(
            assertNotNull(SctReader.read(list(item(timestamp = timestamp, extensions = extensions)))).single().sct,
        )

    @Test
    fun `sct reader gives every field and the bytes of each item in order`() {
        val first = item(timestamp = 0x0102030405060708, extensions = bytes(9, 8, 7))
        val second = item(timestamp = -1, signature = ByteArray(0))
        val items = assertNotNull(SctReader.read(list(first, second)))
        assertEquals(listOf(first.toByteString(), second.toByteString()), items.map { it.bytes })
        val a = assertNotNull(items[0].sct)
        assertEquals(TestSct.LOG_ID.toByteString(), a.logId)
        assertEquals(0x0102030405060708, a.timestamp)
        assertEquals(bytes(9, 8, 7).toByteString(), a.extensions)
        assertEquals(4, a.hashAlgorithm)
        assertEquals(3, a.signatureAlgorithm)
        assertEquals(TestSct.SIGNATURE.toByteString(), a.signature)
        val b = assertNotNull(items[1].sct)
        assertEquals(-1, b.timestamp)
        assertEquals(0, b.extensions.size)
        assertEquals(0, b.signature.size)
    }

    @Test
    fun `sct reader ignores the whole list for a length that does not fit exactly`() {
        val good = list(item(), item())
        assertNotNull(SctReader.read(good))
        for (n in 0 until good.size) assertNull(SctReader.read(good.copyOf(n)), "cut to $n bytes")
        assertNull(SctReader.read(good + bytes(0)), "a byte after the list")
        assertNull(SctReader.read(good + u16(item())), "a whole item after the list")
        // The list's own length right, an item's wrong: the items before it are not kept.
        val one = u16(item())
        assertNull(SctReader.read(u16(concat(one, bytes(0)))), "one byte of a second length")
        assertNull(SctReader.read(u16(concat(one, bytes(0, 1)))), "an item past the end")
        assertNull(SctReader.read(u16(concat(one, bytes(0, 0)))), "an empty item last")
        assertNull(SctReader.read(u16(concat(bytes(0, 0), one))), "an empty item first")
        assertNull(SctReader.read(bytes(0, 0)), "an empty list")
    }

    @Test
    fun `sct reader reads the longest list the format holds and none longer`() {
        val longest = list(item(signature = ByteArray(0xffff - 2 - 47)))
        assertEquals(65_537, longest.size)
        assertNotNull(assertNotNull(SctReader.read(longest)).single().sct)
        assertNull(SctReader.read(longest + bytes(0)))
        assertNull(SctReader.read(bytes(0, 0) + ByteArray(0x10000)), "a length that is right modulo 2^16")
    }

    @Test
    fun `an item that does not decode leaves the items beside it`() {
        val good = item(extensions = bytes(1, 2))
        for (n in 1 until good.size) {
            assertEquals(
                listOf(true, false, true),
                decoded(good, good.copyOf(n), good),
                "$n bytes",
            )
        }
        assertEquals(listOf(false, true), decoded(good + bytes(0), good), "a byte after the signature")
        assertEquals(listOf(false, true), decoded(item(version = 1), good), "version 1")
        assertEquals(listOf(false, true), decoded(item(version = 0x80), good), "version 128")
    }

    @Test
    fun `embedded scts are one DER octet string holding the list`() {
        val content = list(item())
        val n = content.size
        assertEquals(1, assertNotNull(SctReader.embedded(leaf(TestSct.extension(tlv(0x04, content))))).items.size)
        val ignored =
            mapOf(
                "a byte after it" to tlv(0x04, content) + bytes(0),
                "a non-minimal length" to tlvWithLength(0x04, bytes(0x81, n), content),
                "an indefinite length" to bytes(0x04, 0x80) + content + bytes(0, 0),
                "a length past the end" to bytes(0x04, n + 1) + content,
                "the constructed form" to tlv(0x24, tlv(0x04, content)),
                "another tag" to tlv(0x30, content),
                "no octet string" to content,
                "an empty value" to ByteArray(0),
                "a byte after the list" to tlv(0x04, content + bytes(0)),
                "an empty list" to tlv(0x04, bytes(0, 0)),
                "an empty octet string" to tlv(0x04),
            )
        for ((name, value) in ignored) assertNull(SctReader.embedded(leaf(TestSct.extension(value))), name)
    }

    @Test
    fun `embedded scts are ignored for two lists, none, and skipped bytes`() {
        val list = TestSct.extension()
        val other = TestDer.basicConstraints(ca = false)
        assertNull(SctReader.embedded(leaf(list, other, list)), "two")
        assertNull(SctReader.embedded(leaf(other)), "none")
        assertNull(SctReader.embedded(leaf()), "no extensions")
        assertNull(
            SctReader.embedded(TestSct.parsed(TestCert(extensions = listOf(list), tbsTrailing = bytes(5, 0)).der)),
        )
        val afterList = { exts: List<ByteArray> -> tlv(0xa3, TestDer.seq(*exts.toTypedArray()), bytes(5, 0)) }
        val skipped = TestCert(extensions = listOf(list), extensionsWrapper = afterList)
        assertNull(SctReader.embedded(TestSct.parsed(skipped.der)))
    }

    @Test
    fun `an sct is from the future above now, compared unsigned`() {
        val now = 1_798_000_000_000
        assertFalse(sct(now).isAfter(now))
        assertTrue(sct(now + 1).isAfter(now))
        assertFalse(sct(0).isAfter(0))
        assertFalse(sct(Long.MAX_VALUE).isAfter(Long.MAX_VALUE))
        assertTrue(sct(Long.MAX_VALUE + 1).isAfter(Long.MAX_VALUE))
        assertTrue(sct(-1).isAfter(now))
        // A clock before 1970, whose unsigned value would be the largest there is.
        assertTrue(sct(0).isAfter(-1))
        assertTrue(sct(-2).isAfter(-1))
    }

    @Test
    fun `a tiled log's extensions hold one leaf index of five bytes`() {
        fun ext(
            type: Int,
            size: Int,
        ) = bytes(type) + u16(ByteArray(size) { 7 })
        val index = ext(0, 5)
        assertTrue(sct(extensions = index).hasLeafIndex())
        assertTrue(sct(extensions = ext(1, 0) + index + ext(255, 300)).hasLeafIndex(), "other types beside it")
        val wrong =
            mapOf(
                "none" to ByteArray(0),
                "another type only" to ext(1, 5),
                "two" to index + index,
                "four bytes" to ext(0, 4),
                "six bytes" to ext(0, 6),
                "a good one, then a short one" to index + ext(0, 4),
                "a truncated header after it" to index + bytes(1, 0),
                "a truncated extension after it" to index + bytes(1, 0, 1),
            )
        for ((name, extensions) in wrong) assertFalse(sct(extensions = extensions).hasLeafIndex(), name)
        for (n in 0 until index.size) assertFalse(sct(extensions = index.copyOf(n)).hasLeafIndex(), "$n bytes")
    }
}

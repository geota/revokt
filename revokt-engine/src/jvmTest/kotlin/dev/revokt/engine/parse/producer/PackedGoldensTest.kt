// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse.producer

import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** [PackedGoldens] returns every line as the file holds it, and packs the hex runs the goldens are made of (#490). */
class PackedGoldensTest {
    private fun roundTrip(s: String) = assertEquals(s, PackedGoldens.unpack(PackedGoldens.pack(s)), s.take(80))

    @Test
    fun `a line decodes to itself, whatever its hex runs`() {
        val hex = "0123456789abcdef".repeat(300)
        val sct = "1.3.6.1.4.1.11129.2.4.2,0,${hex.take(250)},${hex.take(64)}@1700000000000"
        val extensions = "2.5.29.19,1,${hex.take(40)},-;$sct"
        listOf(
            "",
            "OK",
            "\t",
            "REJECT unexpected end of input",
            hex.take(15),
            hex.take(16),
            hex.take(17),
            hex.take(31),
            "LOCATED\t${hex.take(64)}\t${hex.take(33)}\t-\t${hex.take(2)}",
            "OK\t${hex.take(4000)}\t0\t$extensions",
            "${hex.take(20)}ABCDEF${hex.take(20)}",
            hex.uppercase(),
            hex,
            "x".repeat(20_000),
            "café ${hex.take(40)}",
            "€ ${hex.take(40)}",
            "😀\t${hex.take(40)}",
        ).forEach(::roundTrip)
    }

    @Test
    fun `random lines over the goldens' alphabet decode to themselves`() {
        val alphabet = "0123456789abcdef0123456789abcdefABCDEFxyz\t;,+@-OK é"
        val random = Random(490)
        repeat(5_000) {
            val runs = random.nextInt(0, 12)
            val s =
                buildString {
                    repeat(runs) {
                        if (random.nextBoolean()) {
                            repeat(random.nextInt(0, 70)) { append("0123456789abcdef"[random.nextInt(16)]) }
                        } else {
                            repeat(random.nextInt(0, 10)) { append(alphabet[random.nextInt(alphabet.length)]) }
                        }
                    }
                }
            roundTrip(s)
        }
    }

    @Test
    fun `hex runs are held at about half their size`() {
        val line = "OK\t" + "5a".repeat(2_000) + "\t3\t" + "c0ffee00".repeat(100)
        val packed = PackedGoldens.pack(line).size
        assertTrue(packed < line.length / 2 + 32, "$packed octets for ${line.length} chars")
    }

    @Test
    fun `the map reads like the lines it was built from`() {
        val lines = linkedMapOf("b" to "OK\t" + "ab".repeat(40), "a" to "REJECT x", "c" to "")
        val packed = PackedGoldens.of(lines)
        assertEquals<Map<String, String>>(lines, packed)
        assertEquals(lines.keys.toList(), packed.keys.toList())
        assertEquals(lines.entries.map { it.key to it.value }, packed.entries.map { it.key to it.value })
        assertEquals(3, packed.size)
        assertTrue("c" in packed)
        assertFalse("d" in packed)
        assertNull(packed["d"])
        val more = PackedGoldens.of(mapOf("d" to "e"))
        assertEquals(listOf("b", "a", "c", "d"), PackedGoldens.concat(packed, more).keys.toList())
        val builder = PackedGoldens.Builder()
        assertTrue(builder.put("k", "1"))
        assertFalse(builder.put("k", "2"))
        assertEquals(mapOf("k" to "1"), builder.build())
    }
}

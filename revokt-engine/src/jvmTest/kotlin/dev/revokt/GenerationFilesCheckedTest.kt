// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt

import dev.revokt.engine.c2sp.C2spIndex
import dev.revokt.engine.c2sp.Window
import okio.ByteString.Companion.toByteString
import org.junit.jupiter.api.Timeout
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * `GenerationFiles.ofChecked`, Load's step 4 (spec §6.5): the filters step 3 hashed are taken with that hash and no
 * copy, `index.bin` is copied and hashed, and the image is validated as every other construction validates it.
 */
@Timeout(60)
class GenerationFilesCheckedTest {
    private val logId = ByteArray(32) { 7 }.toByteString()
    private val full = byteArrayOf(1, 2, 3)
    private val delta = byteArrayOf(4, 5)
    private val index =
        C2spIndex.write(
            C2spIndex.index(
                listOf(
                    "full" to mapOf(logId to Window(1u, 5u)),
                    "delta" to mapOf(logId to Window(5u, 9u)),
                ),
            ),
        )

    private fun checked(bytes: ByteArray): GenerationFiles.Checked =
        assertNotNull(GenerationFiles.Checked.check(bytes, bytes.toByteString().sha256()))

    private fun image(
        filters: Map<String, GenerationFiles.Checked>,
        index: ByteArray = this.index,
    ): GenerationFiles = GenerationFiles.ofChecked("g1", Dataset.CRLITE, FilterFormat.V3, index, filters, 1)

    @Test
    fun `check takes bytes only when they hash to the hash it is given`() {
        val c = checked(full)
        assertContentEquals(full.toByteString().sha256().toByteArray(), c.sha256.toByteArray())
        assertNull(GenerationFiles.Checked.check(delta, full.toByteString().sha256()))
        assertNull(GenerationFiles.Checked.check(full.copyOf(2), full.toByteString().sha256()))
    }

    @Test
    fun `an image holds the copy check hashed, so a later write to the array checked changes nothing`() {
        val read = full.copyOf()
        val c = checked(read)
        read.fill(0)
        val g = image(mapOf("full" to c, "delta" to checked(delta)))
        assertContentEquals(full, g.bytes("full"))
        assertContentEquals(full.toByteString().sha256().toByteArray(), g.sha256("full"))
    }

    @Test
    fun `a checked image holds each filter under its checked hash, and index_bin under its own`() {
        val g = image(mapOf("full" to checked(full), "delta" to checked(delta)))
        assertEquals(setOf("index.bin", "full", "delta"), g.names)
        assertContentEquals(full, g.bytes("full"))
        assertContentEquals(full.toByteString().sha256().toByteArray(), g.sha256("full"))
        assertContentEquals(delta.toByteString().sha256().toByteArray(), g.sha256("delta"))
        assertContentEquals(index.toByteString().sha256().toByteArray(), g.sha256("index.bin"))
        assertEquals(
            GenerationFiles
                .Builder()
                .generationId("g1")
                .format(FilterFormat.V3)
                .sourceTimestampMillis(1)
                .file("index.bin", index)
                .file("full", full)
                .file("delta", delta)
                .build(),
            g,
            "the same image the copying path builds",
        )
    }

    @Test
    fun `index_bin is copied, so a later write to the caller's index changes nothing`() {
        val given = index.copyOf()
        val g = image(mapOf("full" to checked(full), "delta" to checked(delta)), given)
        given.fill(0)
        assertContentEquals(index, g.bytes("index.bin"))
        assertContentEquals(index.toByteString().sha256().toByteArray(), g.sha256("index.bin"))
    }

    @Test
    fun `a checked image is validated as every image is, and index_bin is never a checked filter`() {
        fun message(block: () -> GenerationFiles): String =
            assertFailsWith<IllegalArgumentException> { block() }.message!!
        assertTrue("[delta]" in message { image(mapOf("full" to checked(full))) })
        assertTrue(
            "[stray]" in
                message { image(mapOf("full" to checked(full), "delta" to checked(delta), "stray" to checked(full))) },
        )
        assertTrue("malformed" in message { image(mapOf("full" to checked(full)), byteArrayOf(1, 2)) })
        assertTrue("never a checked filter" in message { image(mapOf("index.bin" to checked(index))) })
    }
}

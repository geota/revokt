// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.ChainSource
import dev.revokt.Finding
import dev.revokt.PathStatus
import dev.revokt.RevoktLimits
import dev.revokt.engine.walker.ByteChain
import dev.revokt.engine.walker.DetachedMatchKeys
import dev.revokt.engine.walker.PathDecision
import dev.revokt.engine.walker.PathDetail
import okio.ByteString.Companion.toByteString
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes
import kotlin.time.TestTimeSource

/** The path-cache insertion bound of trust-managers.md "Caches" (B163), over synthetic match key cells only. */
class DetachedMatchCacheTest {
    // Synthetic match-key cell of exactly the requested retained byte count; not a certificate input.
    private fun keys(size: Int = 67): DetachedMatchKeys =
        DetachedMatchKeys(
            key(1),
            key(2),
            ByteArray(size - 66).toByteString(),
            byteArrayOf(2).toByteString(),
            byteArrayOf(1).toByteString(),
        )

    private fun assertInsertion(
        keys: List<DetachedMatchKeys?>,
        expected: Boolean,
    ) {
        val decision =
            PathDecision(
                Finding.Path
                    .Builder()
                    .status(PathStatus.FOUND)
                    .source(ChainSource.PLATFORM)
                    .build(),
                PathDetail(),
                listOf(key(2)),
                byteArrayOf(1),
                emptyList(),
                emptyList(),
                buildThrew = false,
                parses = emptyList(),
                detachedMatchKeys = keys,
            )
        val cache = TtlCache<PathKey, PathEntry>(1, 10.minutes, TestTimeSource())
        val slot = PathSlot(cache, PathKey(key(1), 1, "peer.example")) {}
        val chain = ByteChain(emptyList())
        slot.store(decision, chain)
        assertEquals(expected, slot.lookup(chain) != null)
        assertEquals(if (expected) 1 else 0, cache.size)
        assertTrue(cacheableDecision(decision), "the path-cache insertion bound does not change verdict cacheability")
    }

    @Test
    fun `the detached path cache counts every position including gaps`() {
        val max = RevoktLimits.MAX_DEPTH + 1
        val cells = List(max) { keys() }
        assertInsertion(cells, true)
        assertInsertion(cells + null, false)
    }

    @Test
    fun `the detached path cache counts all retained key bytes`() {
        val quarter = (RevoktLimits.MAX_PRESENTED_BYTES / 4).toInt()
        val cells = List(4) { keys(quarter) }
        assertInsertion(cells, true)
        assertInsertion(cells.dropLast(1) + keys(quarter + 1), false)
    }

    @Test
    fun `detached matching names and serial are read only`() {
        val cell = keys()
        val subject = cell.subjectRaw.copyOf()
        val serial = cell.serial.copyOf()
        val issuer = cell.issuerRaw.copyOf()
        cell.subjectRaw.fill(7)
        cell.issuerRaw.fill(7)
        cell.serial.fill(7)
        assertContentEquals(subject, cell.subjectRaw)
        assertContentEquals(issuer, cell.issuerRaw)
        assertContentEquals(serial, cell.serial)
    }
}

// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.update

import dev.revokt.RevoktLimits
import dev.revokt.SyncOutcome
import dev.revokt.engine.preload.PreloadBundle
import dev.revokt.engine.preload.PreloadRecord
import dev.revokt.engine.seed.parse.TestZip
import okio.ByteString.Companion.decodeHex
import okio.ByteString.Companion.toByteString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * Spec §7.4 "The bundle" (data-path fixture (i), B148): the bundle is read under seed-archive.md's zip rules with at most
 * 2 × `MAX_PRELOAD_RECORDS` + 1 central-directory entries in a central directory of at most 128 bytes per entry allowed;
 * only an entry named exactly a record's `id` is read, and it counts only when it matches the record's signed size and
 * SHA-256. Anything that breaks the zip rules has every attachment fetched per record.
 */
internal class PreloadBundleTest : PreloadFixture() {
    private val limits = PreloadBundle.limits(RevoktLimits.MAX_PRELOAD_RECORDS, RevoktLimits.MAX_FILTER_BYTES)
    private val maxEntries = 2 * RevoktLimits.MAX_PRELOAD_RECORDS + 1

    private fun recordOf(p: Pre): PreloadRecord = PreloadRecord(p.id, p.hash.decodeHex(), p.size, p.location)

    /** What [PreloadBundle.read] gives for [bytes] and every fixture record, by id. */
    private fun read(bytes: ByteArray): Map<String, ByteArray> {
        val found = LinkedHashMap<String, ByteArray>()
        PreloadBundle.read(bytes.toByteString(), pres.map(::recordOf), limits) { r, data -> found[r.id] = data }
        return found
    }

    private fun unreadable(bytes: ByteArray) {
        assertFailsWith<PreloadBundle.BundleUnreadable> { read(bytes) }
    }

    /**
     * The fixture's records and their `.meta.json` entries, then fillers to [entries] in all, each filler's name sized so
     * its central-directory entry is [fillerDirectoryBytes] bytes (46 fixed bytes and the name).
     */
    private fun filled(
        entries: Int,
        fillerDirectoryBytes: Int = 128,
        configure: TestZip.() -> Unit = {},
    ): TestZip {
        val zip = TestZip()
        for (r in pres) {
            zip.add(r.id, r.body, TestZip.STORED)
            zip.add("${r.id}.meta.json", "{}".encodeToByteArray(), TestZip.STORED)
        }
        val nameLength = fillerDirectoryBytes - 46
        var i = 0
        while (zip.entries.size < entries) {
            val name = "f${i++}".padEnd(nameLength, 'x')
            zip.add(name, byteArrayOf(1), TestZip.STORED)
        }
        return zip.apply(configure)
    }

    /** [maxEntries] entries, the last name padded so that the central directory is [bytes] bytes. */
    private fun directoryOf(bytes: Long): TestZip {
        val zip = filled(maxEntries)
        val last = zip.entries.last()
        zip.entries[zip.entries.size - 1] =
            TestZip.Entry(last.name + "y".repeat((bytes - directoryBytes(zip)).toInt()), last.data, TestZip.STORED)
        assertEquals(bytes, directoryBytes(zip))
        return zip
    }

    private fun directoryBytes(zip: TestZip): Long = zip.entries.sumOf { 46L + it.name.length + it.extra.size }

    @Test
    fun `the fixture records' entries are read and the meta json entries are not`() {
        val found = read(bundleOf())
        assertEquals(pres.map { it.id }, found.keys.toList())
        for (p in pres) assertTrue(found.getValue(p.id).contentEquals(p.body))
    }

    @Test
    fun `data-path (i, part) a bundle of 16,385 entries in a 2,097,280-byte central directory is read`() {
        val zip = filled(maxEntries)
        assertEquals(maxEntries, zip.entries.size)
        // The record entries' names are shorter, so pad the last filler to bring the directory to the cap exactly.
        val short = 128L * maxEntries - directoryBytes(zip)
        val last = zip.entries.last()
        zip.entries[zip.entries.size - 1] =
            TestZip.Entry(last.name + "y".repeat(short.toInt()), last.data, TestZip.STORED)
        assertEquals(2_097_280L, directoryBytes(zip))
        assertEquals(pres.size, read(zip.bytes()).size)
    }

    @Test
    fun `data-path (i, part) 16,386 entries or a central directory one byte over the limit are unreadable`() {
        unreadable(filled(maxEntries + 1, fillerDirectoryBytes = 60).bytes())
        val zip = filled(maxEntries)
        val over = 128L * maxEntries - directoryBytes(zip) + 1
        val last = zip.entries.last()
        zip.entries[zip.entries.size - 1] =
            TestZip.Entry(last.name + "y".repeat(over.toInt()), last.data, TestZip.STORED)
        assertEquals(2_097_281L, directoryBytes(zip))
        unreadable(zip.bytes())
    }

    @Test
    fun `data-path (i, part) a zip comment, zip64 or overlapping entries make the bundle unreadable`() {
        unreadable(bundleOf { endComment = "c".encodeToByteArray() })
        unreadable(bundleOf { entry("${pres[0].id}.meta.json").size = 0xFFFF_FFFFL })
        unreadable(bundleOf { entry("${pres[0].id}.meta.json").offset = { 0L } })
    }

    @Test
    fun `a wanted entry failing its CRC-32 after matching ones gives nothing, so every record is fetched`() {
        // The first two records' entries come first and match; the last one's CRC is wrong.
        unreadable(bundleOf { entry(pres[2].id).crc = 0 })
        bundle = bundleOf { entry(pres[2].id).crc = 0 }
        val server = preloadServer()
        preloadSync(server).assert(SyncOutcome.INSTALLED)
        assertEquals(pres.map { attachments + it.location }, server.attachmentFetches())
    }

    @Test
    fun `data-path (i, part) an unread meta json entry with a mismatched local name is unreadable`() {
        unreadable(bundleOf { entry("${pres[2].id}.meta.json").localName = "${pres[2].id}.meta.jsom" })
    }

    @Test
    fun `an entry of another size than its signed one is never inflated, and one of another hash is not given`() {
        val tooLong = pres[0].body + byteArrayOf(0x0a)
        val sameSize = pres[1].body.copyOf().also { it[it.size - 3] = 'A'.code.toByte() }
        val bytes =
            bundleOf {
                entries.replaceAll {
                    when (it.name) {
                        pres[0].id -> TestZip.Entry(it.name, tooLong)
                        pres[1].id -> TestZip.Entry(it.name, sameSize)
                        else -> it
                    }
                }
            }
        assertEquals(listOf(pres[2].id), read(bytes).keys.toList())
    }

    @Test
    fun `an entry declaring another size than its record's is not inflated, so a lie there spoils nothing else`() {
        // The central directory claims 2 GiB for the first record's entry: inflating it would fail the whole bundle.
        val bytes = bundleOf { entry(pres[0].id).size = 0x7FFF_FFFFL }
        assertEquals(listOf(pres[1].id, pres[2].id), read(bytes).keys.toList())
    }

    @Test
    fun `of two entries named one record's id, the one that matches is given`() {
        val wrong = pres[0].body.copyOf().also { it[it.size - 3] = 'A'.code.toByte() }
        val bytes = bundleOf { entries.add(0, TestZip.Entry(pres[0].id, wrong)) }
        assertTrue(read(bytes).getValue(pres[0].id).contentEquals(pres[0].body))
    }

    @Test
    fun `a throw from the consumer propagates as it is, never as an unreadable bundle`() {
        val boom = IllegalStateException("store")
        val thrown =
            assertFailsWith<IllegalStateException> {
                PreloadBundle.read(bundleOf().toByteString(), pres.map(::recordOf), limits) { _, _ -> throw boom }
            }
        assertEquals(boom, thrown)
    }

    @Test
    fun `data-path (i) an unreadable bundle in a sync has every attachment fetched per record and installs`() {
        bundle = bundleOf { entry("${pres[2].id}.meta.json").localName = "${pres[2].id}.meta.jsom" }
        val server = preloadServer()
        preloadSync(server).assert(SyncOutcome.INSTALLED)
        assertEquals(1, server.bundleFetches())
        assertEquals(pres.map { attachments + it.location }, server.attachmentFetches())
    }

    /** [bundled]'s bundle served to a fresh store: unreadable, so every record's attachment is fetched on its own. */
    private fun fetchesEachRecord(
        case: String,
        bundled: () -> ByteArray,
    ) {
        bundle = bundled()
        val server = preloadServer()
        preloadSync(server).assert(SyncOutcome.INSTALLED)
        assertEquals(1, server.bundleFetches(), case)
        assertEquals(pres.map { attachments + it.location }, server.attachmentFetches(), case)
        assertEquals(pres.size, preloadSet().certificates.size, case)
    }

    @Test
    fun `data-path (i) each bundle outside the zip rules in a sync has every attachment fetched per record`() {
        val cases =
            listOf<Pair<String, PreloadBundleTest.() -> ByteArray>>(
                "16,386 entries" to { filled(maxEntries + 1, fillerDirectoryBytes = 60).bytes() },
                "a central directory one byte longer" to { directoryOf(2_097_281L).bytes() },
                "an end record with a comment" to { bundleOf { endComment = "c".encodeToByteArray() } },
                "a zip64 record" to { bundleOf { entry("${pres[0].id}.meta.json").size = 0xFFFF_FFFFL } },
                "two overlapping entries" to { bundleOf { entry("${pres[0].id}.meta.json").offset = { 0L } } },
            )
        // A fixture each: the bundle is fetched only with no generation loaded.
        for ((case, bytes) in cases) PreloadBundleTest().apply { fetchesEachRecord(case) { bytes() } }
    }

    @Test
    fun `data-path (i) a bundle of 16,385 entries in a sync fetches no attachment per record`() {
        val zip = filled(maxEntries)
        val short = 128L * maxEntries - directoryBytes(zip)
        val last = zip.entries.last()
        zip.entries[zip.entries.size - 1] =
            TestZip.Entry(last.name + "y".repeat(short.toInt()), last.data, TestZip.STORED)
        bundle = zip.bytes()
        val server = preloadServer()
        preloadSync(server).assert(SyncOutcome.INSTALLED)
        assertEquals(emptyList(), server.attachmentFetches())
    }

    @Test
    fun `the bundle is fetched from the attachment base under its bucket and collection name`() {
        val server = preloadServer()
        preloadSync(server).assert(SyncOutcome.INSTALLED)
        assertEquals(
            listOf("https://firefox-settings-attachments.cdn.mozilla.net/bundles/security-state--intermediates.zip"),
            server.attachmentRequests().filter { "bundles/" in it },
        )
    }
}

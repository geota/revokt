// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.crlset

import dev.revokt.engine.crlset.TestCrlSet.Companion.archive
import dev.revokt.engine.crlset.TestCrlSet.Companion.hash
import dev.revokt.engine.crlset.TestCrlSet.Companion.manifest
import dev.revokt.engine.seed.parse.TestZip
import dev.revokt.engine.verify.crx.TestCrx
import dev.revokt.verify.JcaSignatureVerifier
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * crlset.md "The archive" and the manifest, one case per clause (test-plan "M2 CRLSet rows", `CrlSetArchiveTest`; B148),
 * and the whole CRX read ([CrlSetCrx]).
 */
class CrlSetArchiveTest {
    /** Bytes standing in for a CRX's prefix and header, before the archive. */
    private val header = Random(531).nextBytes(1321)

    private fun read(zip: TestZip): CrxContents = read(zip.bytes())

    private fun read(archive: ByteArray): CrxContents = CrxArchive.read(header + archive, header.size)

    private fun malformed(
        zip: TestZip,
        message: String,
    ) = malformed(zip.bytes(), message)

    private fun malformed(
        archive: ByteArray,
        message: String,
    ) {
        val e = kotlin.test.assertFailsWith<CrlSetMalformedException> { read(archive) }
        assertTrue(e.message.orEmpty().contains(message), "${e.message} does not say $message")
    }

    @Test
    fun `the archive's crl-set and manifest are read and its other entries left unread`() {
        val crlSet = TestCrlSet().record(hash(1), byteArrayOf(1)).bytes()
        val contents = read(archive(crlSet))
        assertEquals("10968", contents.manifestVersion)
        assertContentEquals(crlSet, contents.crlSet)
        // Entry order is not a rule here, and the archive may start right at the CRX's end of header.
        val reordered = archive(crlSet).apply { entries.reverse() }
        assertContentEquals(crlSet, read(reordered).crlSet)
        assertContentEquals(crlSet, CrxArchive.read(archive(crlSet).bytes(), 0).crlSet)
    }

    @Test
    fun `the production archive's extra entries are left unread`() {
        val crx = ProductionCrlSet.crx
        val contents = CrxArchive.read(crx, ProductionCrlSet.ARCHIVE_OFFSET)
        assertEquals("10970", contents.manifestVersion)
        // LICENSE is stored: one flipped byte of its text breaks only its CRC-32, which is never checked, being unread.
        val license = "Copyright 2015 The Chromium Authors".encodeToByteArray()
        val at = (0..crx.size - license.size).single { i -> license.indices.all { crx[i + it] == license[it] } }
        val corrupt = crx.copyOf().also { it[at] = 'c'.code.toByte() }
        assertContentEquals(contents.crlSet, CrxArchive.read(corrupt, ProductionCrlSet.ARCHIVE_OFFSET).crlSet)
        // Offsets counted from the CRX's first byte are not the archive's.
        kotlin.test.assertFailsWith<CrlSetMalformedException> { CrxArchive.read(crx, 0) }
        val read =
            CrlSetCrx.read(
                crx,
                dev.revokt.engine.verify.crx.Crx3.CRLSET_KEY_SHA256,
                dev.revokt.engine.verify.crx.Crx3.PUBLISHER_KEY_SHA256,
                JcaSignatureVerifier(),
            )
        assertEquals(ProductionCrlSet.SEQUENCE, assertIs<CrlSetRead.Read>(read, "$read").file.sequence)
    }

    @Test
    fun `exactly one crl-set and one manifest json, by exact name`() {
        malformed(archive().apply { entries.removeAt(0) }, "0 entries named \"crl-set\"")
        malformed(archive().apply { entries.removeAt(1) }, "0 entries named \"manifest.json\"")
        malformed(archive().apply { add("crl-set", ByteArray(2), TestZip.STORED) }, "2 entries named \"crl-set\"")
        malformed(archive().apply { add("manifest.json", manifest(), TestZip.STORED) }, "2 entries named")
        val upper = archive().apply { entries[0] = TestZip.Entry("CRL-SET", TestCrlSet().bytes(), TestZip.STORED) }
        malformed(upper, "0 entries named \"crl-set\"")
        malformed(archive().apply { entries[0] = TestZip.Entry("crl-set/", ByteArray(0), TestZip.STORED) }, "0 entries")
        // Two entries of another name are not this reader's concern: they stay unread.
        read(archive().apply { add("LICENSE", ByteArray(3), TestZip.STORED) })
    }

    @Test
    fun `a deflated crl-set reads, and an entry inflating past MAX_CRX_BYTES does not`() {
        val crlSet = TestCrlSet().record(hash(1), *Array(200) { byteArrayOf(it.toByte()) }).bytes()
        val deflated = archive(crlSet).apply { entries[0].method = TestZip.DEFLATED }
        assertContentEquals(crlSet, read(deflated).crlSet)
        val big = ByteArray((CrxArchive.MAX_CRX_BYTES + 1).toInt())
        malformed(archive(crlSet = big).apply { entries[0].method = TestZip.DEFLATED }, "over its cap")
        // The declared size lies: the cap holds while inflating.
        val lying =
            archive(crlSet = big).apply {
                entries[0].apply {
                    method = TestZip.DEFLATED
                    size = 10
                }
            }
        malformed(lying, "inflates past its cap")
        val small = archive(crlSet = ByteArray(101)).bytes()
        val e = kotlin.test.assertFailsWith<CrlSetMalformedException> { CrxArchive.read(small, 0, maxCrxBytes = 100) }
        assertTrue("over its cap" in e.message.orEmpty(), e.message)
    }

    @Test
    fun `the zip rules hold for every entry`() {
        // A central directory of 1 MiB + 1 byte: comments on unread entries fill it.
        val full = archive()
        val base = full.entries.sumOf { 46 + it.name.length }
        var left = CrxArchive.MAX_DIRECTORY_BYTES + 1 - base
        var n = 0
        while (left > 0) {
            val name = "pad$n"
            val comment = minOf(left - 46 - name.length, 65_535L).coerceAtLeast(0L).toInt()
            full.add(name, ByteArray(0), TestZip.STORED).entry(name).comment = ByteArray(comment)
            left -= 46 + name.length + comment
            n++
        }
        assertEquals(0L, left)
        malformed(full, "central directory")
        malformed(archive().apply { endComment = byteArrayOf(1) }, "no end record")
        malformed(archive().apply { endCommentLength = 1 }, "comment")
        malformed(archive().apply { entry("LICENSE").size = 0xFFFF_FFFFL }, "zip64")
        malformed(archive().apply { entry("LICENSE").offset = { 0L } }, "overlaps")
        malformed(archive().apply { entry("LICENSE").flags = 0x0801 }, "encrypted")
        malformed(archive().apply { entry("LICENSE").method = 12 }, "neither stored nor deflated")
        // Offsets counted from the CRX's first byte, not the archive's.
        val fromCrx =
            archive().apply {
                for (e in entries) e.offset = { it + header.size }
                directoryOffset = { it + header.size }
            }
        malformed(fromCrx, "")
    }

    @Test
    fun `an unread entry's local header is checked, its data not inflated`() {
        malformed(archive().apply { entry("LICENSE").localName = "LICENCE" }, "differs")
        malformed(archive().apply { entry("_metadata/").localFlags = 0 }, "differs")
        malformed(archive().apply { entry("LICENSE").localSize = 1 }, "other sizes")
        malformed(archive().apply { entry("_metadata/verified_contents.json").compressedSize = 9_999 }, "")
        // A stored LICENSE whose CRC-32 is wrong reads, being unread (B148); as does an unread entry's bad deflate stream.
        read(archive().apply { entry("LICENSE").crc = 1 })
        read(
            archive().apply {
                entry("LICENSE").apply {
                    method = TestZip.DEFLATED
                    compressed = byteArrayOf(-1, -1)
                }
            },
        )
        // The read entries are checked whole.
        malformed(archive().apply { entry("crl-set").crc = 1 }, "CRC-32")
        malformed(archive().apply { entry("manifest.json").localName = "manifest.jsom" }, "differs")
    }

    @Test
    fun `the manifest is an object whose version is one to four decimal components`() {
        for (bad in listOf(
            "1.02",
            "1.2.3.4.5",
            "4294967296",
            "",
            ".",
            "1.",
            ".1",
            "1..2",
            "-1",
            "+1",
            "1a",
            " 1",
            "01",
        )) {
            malformed(archive(manifest = manifest(bad)), "version")
        }
        malformed(archive(manifest = "[]".encodeToByteArray()), "not a JSON object")
        malformed(archive(manifest = "{".encodeToByteArray()), "not JSON")
        malformed(archive(manifest = "{\"version\":10968}".encodeToByteArray()), "no string version")
        malformed(archive(manifest = "{}".encodeToByteArray()), "no string version")
        malformed(archive(manifest = "{\"version\":\"1\",\"version\":\"1\"}".encodeToByteArray()), "not JSON")
        for (good in listOf("10968", "1.0.0.0", "0", "4294967295.4294967295.0.1", "0.0")) {
            assertEquals(good, read(archive(manifest = manifest(good))).manifestVersion)
        }
    }

    @Test
    fun `a CRX reads to its crl-set only when it verifies and every part is well-formed`() {
        val verifier = JcaSignatureVerifier()
        val crlSet = TestCrlSet().set("Sequence", "10970").record(hash(1), byteArrayOf(9)).bytes()
        val crx = TestCrx(archive = archive(crlSet).bytes())
        val read = CrlSetCrx.read(crx.bytes(), TestCrx.crlSetPin, TestCrx.publisherPin, verifier)
        val ok = assertIs<CrlSetRead.Read>(read, "$read")
        assertEquals("10968", ok.version)
        assertEquals(10970, ok.file.sequence)
        assertTrue(ok.toString().contains("10968"))
        val flipped = crx.bytes().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
        val invalid = CrlSetCrx.read(flipped, TestCrx.crlSetPin, TestCrx.publisherPin, verifier)
        assertEquals(CrlSetFailure.CRX_INVALID, assertIs<CrlSetRead.Failed>(invalid).failure)
        assertTrue(invalid.toString().contains("PROOF"))
        val badArchive = TestCrx(archive = archive(manifest = manifest("x")).bytes()).bytes()
        val malformed = CrlSetCrx.read(badArchive, TestCrx.crlSetPin, TestCrx.publisherPin, verifier)
        assertEquals(CrlSetFailure.CRLSET_MALFORMED, assertIs<CrlSetRead.Failed>(malformed).failure)
        val badFile = TestCrx(archive = archive(crlSet = byteArrayOf(0)).bytes()).bytes()
        val badCrlSet = CrlSetCrx.read(badFile, TestCrx.crlSetPin, TestCrx.publisherPin, verifier)
        assertEquals(CrlSetFailure.CRLSET_MALFORMED, assertIs<CrlSetRead.Failed>(badCrlSet).failure)
        val notZip = TestCrx(archive = ByteArray(30)).bytes()
        val notZipRead = CrlSetCrx.read(notZip, TestCrx.crlSetPin, TestCrx.publisherPin, verifier)
        assertEquals(CrlSetFailure.CRLSET_MALFORMED, assertIs<CrlSetRead.Failed>(notZipRead).failure)
    }
}

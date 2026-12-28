// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.denylist

import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.RevoktLimits
import dev.revokt.engine.generation.GenerationSnapshot
import java.io.IOException
import java.io.InputStream
import java.nio.file.Files
import java.nio.file.Path
import java.time.LocalDate
import java.time.ZoneOffset
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * onecrl.md §3 "Loading" (`DenylistLoadTest`), the parser and the class-path read: which files load, which are
 * ignored as `SEED_UNREADABLE` (fixture (dl2)'s clauses), the class loaders' order, a bounded read, and the generation a
 * loaded file is. `start()`'s publication and the sticky warning are `DenylistStartTest`'s (revokt-jsse).
 */
class DenylistLoadTest {
    private fun parse(text: String): DenylistFile = DenylistFile.parse(text.encodeToByteArray())

    private fun refused(
        text: String,
        message: String,
    ) {
        assertFailsWith<DenylistMalformedException>(message) { parse(text) }
    }

    @Test
    fun `a file of the job's shape loads its date and every entry`() {
        val file = parse(TestDenylist.json())
        assertEquals("2026.12.07", file.date)
        assertEquals(
            LocalDate
                .of(2026, 12, 7)
                .atStartOfDay(ZoneOffset.UTC)
                .toInstant()
                .toEpochMilli(),
            file.dateMillis,
        )
        assertEquals(TestDenylist.ENTRIES.map { it }, file.spkiSha256.map { it.hex() })
    }

    @Test
    fun `inputs are not read, so any value loads`() {
        for (inputs in listOf("null", "[]", "{}", "\"x\"", "[1,2]")) {
            val file = parse(TestDenylist.raw(inputs = inputs, spkiSha256 = "[]"))
            assertTrue(file.spkiSha256.isEmpty(), inputs)
        }
    }

    @Test
    fun `whitespace and member order are not read (B162)`() {
        val spaced =
            """
            { "spkiSha256" : [ "${"01".repeat(32)}" ] ,
              "inputs" : [ ] , "date" : "2026.01.31" , "denylistFormat" : 1 }
            """.trimIndent()
        assertEquals("2026.01.31", parse(spaced).date)
    }

    @Test
    fun `data-path (dl2) a denylistFormat other than the integer 1 is refused`() {
        for (format in listOf("2", "0", "-1", "1.0", "1e0", "\"1\"", "true", "null", "18446744073709551617")) {
            refused(TestDenylist.json(format = format), format)
        }
    }

    @Test
    fun `data-path (dl2) a date that is not a calendar YYYY dot MM dot DD is refused`() {
        val bad =
            listOf(
                "2026.02.30",
                "2026.02.29",
                "2100.02.29",
                "2026.04.31",
                "2026.13.01",
                "2026.00.10",
                "2026.12.00",
                "2026-12-07",
                "2026.12.7",
                "26.12.07",
                "20261.12.07",
                "2026.12.07 ",
                "２026.12.07",
                "",
                "2026.1a.07",
            )
        for (date in bad) refused(TestDenylist.json(date = date), date)
        for (date in listOf("2028.02.29", "2000.02.29", "2026.12.31", "0001.01.01", "9999.12.31")) {
            assertEquals(date, parse(TestDenylist.json(date = date)).date)
        }
        refused(TestDenylist.raw(date = "20261207", spkiSha256 = "[]"), "a number")
        refused(TestDenylist.raw(date = "null", spkiSha256 = "[]"), "null")
    }

    @Test
    fun `the date's millis are 00 00 UTC of that day`() {
        for (date in listOf("1970.01.01", "2028.02.29", "1969.12.31", "9999.12.31", "0001.01.01")) {
            val (y, m, d) = date.split('.').map(String::toInt)
            val expected =
                LocalDate
                    .of(y, m, d)
                    .atStartOfDay(ZoneOffset.UTC)
                    .toInstant()
                    .toEpochMilli()
            assertEquals(expected, DenylistFile.calendarDateMillis(date), date)
        }
    }

    @Test
    fun `data-path (dl2) an entry that is not 64 lowercase hex is refused`() {
        val upper = "AB".repeat(32)
        val bad =
            listOf(
                listOf(upper),
                listOf("ab".repeat(31) + "aB"),
                listOf("ab".repeat(31) + "a"),
                listOf("ab".repeat(32) + "a"),
                listOf("ab".repeat(31) + "ag"),
                listOf(""),
            )
        for (entries in bad) refused(TestDenylist.json(spkiSha256 = entries), entries.toString())
        refused(TestDenylist.raw(spkiSha256 = "[1]"), "a number")
        refused(TestDenylist.raw(spkiSha256 = "[null]"), "null")
        refused(TestDenylist.raw(spkiSha256 = "[[\"${"01".repeat(32)}\"]]"), "nested")
        refused(TestDenylist.raw(spkiSha256 = "{}"), "an object")
        refused(TestDenylist.raw(spkiSha256 = "\"${"01".repeat(32)}\""), "a string")
    }

    @Test
    fun `data-path (dl2) entries that are not strictly ascending are refused`() {
        val (a, b, c) = TestDenylist.ENTRIES
        refused(TestDenylist.json(spkiSha256 = listOf(a, a)), "two equal entries")
        refused(TestDenylist.json(spkiSha256 = listOf(a, b, b, c)), "two equal entries inside")
        refused(TestDenylist.json(spkiSha256 = listOf(b, a)), "descending")
        refused(TestDenylist.json(spkiSha256 = listOf(a, c, b)), "out of order at the end")
        assertEquals(1, parse(TestDenylist.json(spkiSha256 = listOf(c))).spkiSha256.size)
    }

    @Test
    fun `a file without exactly the four members, or that is not a JSON object, is refused (B162)`() {
        val full = TestDenylist.json()
        refused(full.replace(",\"inputs\":${TestDenylist.INPUTS}", ""), "no inputs")
        refused(full.replace("\"denylistFormat\":1,", ""), "no denylistFormat")
        refused(full.removeSuffix("}") + ",\"extra\":1}", "an extra member")
        refused(full.removeSuffix("}") + ",\"date\":\"2026.12.08\"}", "a duplicate member")
        refused("[$full]", "an array")
        refused("\"$full\"", "a string")
        refused(full.dropLast(1), "truncated")
        refused(full + "x", "trailing bytes")
        refused("", "empty")
    }

    @Test
    fun `data-path (dl2) a file over MAX_JSON_BYTES is refused, and one at it is read`() {
        val text = TestDenylist.json()
        val atCap = text.padEnd(RevoktLimits.MAX_JSON_BYTES.toInt(), ' ').encodeToByteArray()
        assertEquals("2026.12.07", DenylistFile.parse(atCap).date)
        val over = text.padEnd(RevoktLimits.MAX_JSON_BYTES.toInt() + 1, ' ').encodeToByteArray()
        assertFailsWith<DenylistMalformedException> { DenylistFile.parse(over) }
    }

    @Test
    fun `absent from every class loader is Absent`() {
        assertSame(BundledLoad.Absent, DenylistLoader.load({ null }, { null }))
        withFiles(emptyMap()) { assertSame(BundledLoad.Absent, DenylistLoader.load({ it }, { null })) }
        assertSame(BundledLoad.Absent, DenylistLoader.read({ null }))
    }

    @Test
    fun `SeedSource's class loader is read first, then the thread context loader`() {
        withFiles(mapOf(DenylistLoader.resource to TestDenylist.json(date = "2026.01.01"))) { first ->
            withFiles(mapOf(DenylistLoader.resource to TestDenylist.json(date = "2026.02.02"))) { second ->
                withFiles(emptyMap()) { none ->
                    assertEquals("2026.01.01", loaded(DenylistLoader.load({ first }, { second })).date)
                    assertEquals("2026.02.02", loaded(DenylistLoader.load({ none }, { second })).date)
                }
                val thread = Thread.currentThread()
                val saved = thread.contextClassLoader
                thread.contextClassLoader = second
                try {
                    assertEquals("2026.02.02", loaded(DenylistLoader.load()).date)
                } finally {
                    thread.contextClassLoader = saved
                }
            }
        }
    }

    @Test
    fun `fallback acquisition is lazy and guarded`() {
        withFiles(mapOf(DenylistLoader.resource to TestDenylist.json())) { first ->
            var acquired = 0
            assertIs<BundledLoad.Loaded<DenylistFile>>(
                DenylistLoader.load({ first }, {
                    acquired++
                    null
                }),
            )
            assertTrue(DenylistLoader.hasSource({ first }, { null }))
            assertEquals(0, acquired)
        }
        val failure = DenylistLoader.load({ null }, { throw IllegalStateException("unavailable") })
        assertIs<IllegalStateException>(assertIs<BundledLoad.Unreadable>(failure).cause)
        assertTrue(DenylistLoader.hasSource({ null }, { error("unavailable") }))
        assertFalse(DenylistLoader.hasSource({ null }, { null }))
        withFiles(emptyMap()) { none ->
            assertSame(BundledLoad.Absent, DenylistLoader.load({ none }, { none }))
        }
    }

    @Test
    fun `a malformed file is Unreadable with the clause it breaks`() {
        withFiles(mapOf(DenylistLoader.resource to TestDenylist.json(format = "2"))) { loader ->
            val load = assertIs<BundledLoad.Unreadable>(DenylistLoader.load({ loader }, { null }))
            assertEquals("denylistFormat is not 1", load.reason)
            assertNull(load.cause)
        }
    }

    @Test
    fun `a lookup, open or read that throws is Unreadable, not a throw`() {
        val open = assertIs<BundledLoad.Unreadable>(DenylistLoader.read({ throw IOException("disk") }))
        assertIs<IOException>(open.cause)
        val midway = DenylistLoader.read({ FailingStream(TestDenylist.json().encodeToByteArray().inputStream()) })
        assertIs<IOException>(assertIs<BundledLoad.Unreadable>(midway).cause)
        val lookupFails =
            object : ClassLoader(null) {
                override fun getResource(name: String) = error("broken loader")
            }
        assertIs<IllegalStateException>(
            assertIs<BundledLoad.Unreadable>(DenylistLoader.load({ lookupFails }, { null })).cause,
        )
    }

    @Test
    fun `a fatal error propagates`() {
        assertFailsWith<OutOfMemoryError> { DenylistLoader.read({ throw OutOfMemoryError("test") }) }
    }

    @Test
    fun `nonfatal parser failures are unreadable and sanitized independently of the stream`() {
        val bytes = TestDenylist.json().encodeToByteArray()
        for (failure in listOf(StackOverflowError("private input"), IllegalStateException("private input"))) {
            val result =
                DenylistLoader.read({ bytes.inputStream() }, parse = { _, _ -> throw failure })
            val unreadable = assertIs<BundledLoad.Unreadable>(result)
            assertEquals("the file's parse threw ${failure::class.java.name}", unreadable.reason)
        }
    }

    @Test
    fun `parser failures preserve the fatal and interrupt contract`() {
        val bytes = TestDenylist.json().encodeToByteArray()
        val fatal = OutOfMemoryError("test")
        assertSame(
            fatal,
            assertFailsWith<OutOfMemoryError> {
                DenylistLoader.read({ bytes.inputStream() }, parse = { _, _ -> throw fatal })
            },
        )
        try {
            assertIs<BundledLoad.Unreadable>(
                DenylistLoader.read({ bytes.inputStream() }, parse = { _, _ -> throw InterruptedException("test") }),
            )
            assertTrue(Thread.currentThread().isInterrupted)
        } finally {
            Thread.interrupted()
        }
    }

    @Test
    fun `the read stops one byte past the cap`() {
        var served = 0L
        val endless =
            object : InputStream() {
                override fun read(): Int = 0x20.also { served++ }

                override fun read(
                    b: ByteArray,
                    off: Int,
                    len: Int,
                ): Int {
                    b.fill(0x20, off, off + len)
                    served += len
                    return len
                }
            }
        assertIs<BundledLoad.Unreadable>(DenylistLoader.read({ endless }, maxBytes = 100_000))
        assertEquals(100_001, served)
    }

    @Test
    fun `a loaded file is the DENYLIST generation, its own path evidence`() {
        val file = parse(TestDenylist.json())
        val generation = DenylistLoader.generation(file)
        assertEquals("2026.12.07", generation.generationId)
        assertEquals(Freshness.ARTIFACT_DATE, generation.freshness)
        assertEquals(file.dateMillis, generation.sourceTimestampMillis)
        assertEquals(file.dateMillis, generation.signedTimestamp)
        assertEquals(false, generation.fromSeed)
        assertNull(generation.seedFormat)
        assertEquals(false, generation.pending)
        assertNull(generation.generationFile)
        assertNull(generation.signedTimestampMillis)
        assertSame(file, generation.pathEvidence)
        // #535's invariant: an L1/L2 dataset's generation carries its evidence.
        val snapshot = GenerationSnapshot(1, mapOf(Dataset.DENYLIST to generation))
        assertSame(file, snapshot.pathEvidence[Dataset.DENYLIST])
    }

    private fun loaded(load: BundledLoad<DenylistFile>): DenylistFile =
        assertIs<BundledLoad.Loaded<DenylistFile>>(load).file

    /** An input stream that throws after its first byte. */
    private class FailingStream(
        private val inner: InputStream,
    ) : InputStream() {
        private var read = 0

        override fun read(): Int = if (read++ == 0) inner.read() else throw IOException("midway")
    }

    /** Runs [block] with a class loader serving [files] (name to text) from a temporary directory, nothing else. */
    private fun withFiles(
        files: Map<String, String>,
        block: (ClassLoader) -> Unit,
    ) {
        val dir = Files.createTempDirectory("revokt-525-denylist")
        try {
            for ((name, text) in files) {
                val file = dir.resolve(name)
                Files.createDirectories(file.parent)
                Files.write(file, text.encodeToByteArray())
            }
            block(DirLoader(dir, files.keys))
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    private class DirLoader(
        private val dir: Path,
        private val names: Set<String>,
    ) : ClassLoader(null) {
        // A file URL, never a network one.
        override fun findResource(name: String) =
            dir
                .resolve(name)
                .takeIf { name in names }
                ?.toUri()
                ?.toURL()
    }
}

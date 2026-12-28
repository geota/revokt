// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.distrust

import dev.revokt.engine.denylist.BundledLoad
import dev.revokt.engine.denylist.DenylistLoader
import okio.ByteString.Companion.decodeHex
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame

/**
 * onecrl.md §3 "The distrust dates": which `/revokt/distrust.json` loads, and each clause that refuses one. The class-path
 * read is the denylist's (`DenylistLoadTest`).
 */
class DistrustLoadTest {
    private val a = "01".repeat(32)
    private val b = "fe".repeat(32)

    private fun entry(
        key: String,
        after: String = "1732924800",
    ) = """{"spkiSha256":"$key","distrustAfter":$after}"""

    private fun json(
        anchors: String = "[${entry(a)},${entry(b, "1744761599")}]",
        format: String = "1",
        date: String = "\"2026.12.28\"",
    ) = """{"distrustFormat":$format,"date":$date,"inputs":[],"anchors":$anchors}"""

    private fun parse(text: String) = DistrustFile.parse(text.encodeToByteArray())

    private fun refused(
        text: String,
        clause: String,
    ) {
        val e = assertFailsWith<DistrustMalformedException>(text) { parse(text) }
        assertEquals(true, clause in e.message.orEmpty(), "$text: ${e.message}")
    }

    @Test
    fun `a file of the job's shape loads its date and each root's last instant`() {
        val file = parse(json())
        assertEquals("2026.12.28", file.date)
        assertEquals(1_798_416_000_000, file.dateMillis)
        assertEquals(mapOf(a.decodeHex() to 1_732_924_800_000, b.decodeHex() to 1_744_761_599_000), file.anchors)
        assertEquals("DistrustFile(date=2026.12.28, anchors=2)", file.toString())
    }

    @Test
    fun `inputs are not read, nor whitespace and member order`() {
        for (inputs in listOf("null", "{}", "[1]")) {
            assertEquals(2, parse(json().replace("[]", inputs)).anchors.size, inputs)
        }
        val swapped = """ { "anchors" : [ { "distrustAfter" : 1 , "spkiSha256" : "$a" } ] , "inputs" : [] , """
        assertEquals(1, parse("""$swapped "date" : "2026.12.28" , "distrustFormat" : 1 }""").anchors.size)
    }

    @Test
    fun `the file's own members are exact`() {
        for (format in listOf(
            "2",
            "0",
            "1.0",
            "\"1\"",
            "true",
            "null",
        )) {
            refused(json(format = format), "distrustFormat")
        }
        for (date in listOf("\"2026.02.30\"", "\"2026-12-28\"", "20261228", "null")) refused(json(date = date), "date")
        refused(json().replace("\"inputs\":[],", ""), "members")
        refused(json().replace("\"inputs\":[]", "\"inputs\":[],\"more\":1"), "members")
        refused("[]", "not a JSON object")
        refused("{", "not JSON")
        refused(json().replace("\"date\"", "\"date\":\"2026.12.27\",\"date\""), "not JSON")
    }

    @Test
    fun `anchors are a non-empty array of exact entries`() {
        refused(json("[]"), "empty")
        for (value in listOf("{}", "null", "\"$a\"")) refused(json(value), "not an array")
        for (value in listOf("[1]", "[[]]", "[null]")) refused(json(value), "not an object")
        refused(json("""[{"spkiSha256":"$a"}]"""), "members")
        refused(json("""[{"spkiSha256":"$a","distrustAfter":1,"name":"x"}]"""), "members")
        for (key in listOf("AB".repeat(32), "01".repeat(31), a + "01", "0g".repeat(32), "")) {
            refused(json("[${entry(key)}]"), "64 lowercase hex")
        }
        refused(json("""[{"spkiSha256":1,"distrustAfter":1}]"""), "64 lowercase hex")
    }

    @Test
    fun `anchors ascend, each key once`() {
        refused(json("[${entry(b)},${entry(a)}]"), "not above")
        refused(json("[${entry(a)},${entry(a)}]"), "not above")
        refused(json("[${entry(a)},${entry(a, "1")}]"), "not above")
    }

    @Test
    fun `a date is an integer second a certificate can name`() {
        val max = DistrustFile.MAX_SECONDS
        for (after in listOf("0", "-1", "1.0", "1e3", "\"1\"", "null", "${max + 1}", "99999999999999999999")) {
            refused(json("[${entry(a, after)}]"), "distrustAfter")
        }
        for (after in listOf(
            1,
            max,
        )) {
            assertEquals(after * 1_000, parse(json("[${entry(a, "$after")}]")).anchors.values.single())
        }
    }

    @Test
    fun `a file over the cap is refused, one at it loads`() {
        val bytes = json().encodeToByteArray()
        assertEquals(2, DistrustFile.parse(bytes, bytes.size.toLong()).anchors.size)
        assertFailsWith<DistrustMalformedException> { DistrustFile.parse(bytes, bytes.size - 1L) }
    }

    @Test
    fun `the loader reads its own resource, and names the clause of a bad one`() {
        assertEquals("revokt/distrust.json", DistrustLoader.resource)
        assertEquals("revokt/denylist.json", DenylistLoader.resource)
        assertSame(BundledLoad.Absent, DistrustLoader.read({ null }))
        val loaded = DistrustLoader.read({ json().encodeToByteArray().inputStream() })
        assertEquals(2, assertIs<BundledLoad.Loaded<DistrustFile>>(loaded).file.anchors.size)
        val bad = DistrustLoader.read({ json(format = "2").encodeToByteArray().inputStream() })
        assertEquals("distrustFormat is not 1", assertIs<BundledLoad.Unreadable>(bad).reason)
        assertNull(bad.cause)
    }
}

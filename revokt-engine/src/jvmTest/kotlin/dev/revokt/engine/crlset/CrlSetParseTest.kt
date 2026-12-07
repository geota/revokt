// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.crlset

import dev.revokt.engine.crlset.TestCrlSet.Companion.b64
import dev.revokt.engine.crlset.TestCrlSet.Companion.hash
import dev.revokt.engine.crlset.TestCrlSet.Companion.list
import dev.revokt.engine.json.JsonBudget
import okio.Buffer
import okio.ByteString.Companion.toByteString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** crlset.md "The `crl-set` file", one case per clause (test-plan "M2 CRLSet rows", `CrlSetParseTest`). */
class CrlSetParseTest {
    private fun parse(crlSet: TestCrlSet): CrlSetFile = CrlSetFile.parse(crlSet.bytes())

    private fun malformed(
        bytes: ByteArray,
        message: String,
    ) {
        val e = assertFailsWith<CrlSetMalformedException> { CrlSetFile.parse(bytes) }
        assertTrue(e.message.orEmpty().contains(message), "${e.message} does not say $message")
    }

    private fun malformed(
        message: String,
        configure: TestCrlSet.() -> Unit,
    ) = malformed(TestCrlSet().apply(configure).bytes(), message)

    @Test
    fun `the production file parses to its counts`() {
        val crx = ProductionCrlSet.crx
        val file = CrlSetFile.parse(CrxArchive.read(crx, ProductionCrlSet.ARCHIVE_OFFSET).crlSet)
        assertEquals(ProductionCrlSet.SEQUENCE, file.sequence)
        assertEquals(ProductionCrlSet.NOT_AFTER, file.notAfterSeconds)
        assertEquals(ProductionCrlSet.BLOCKED, file.blockedSpkis.size)
        assertEquals(ProductionCrlSet.KNOWN_INTERCEPTION, file.knownInterceptionSpkis.size)
        assertTrue(file.blockedSpkis.containsAll(file.knownInterceptionSpkis))
        assertTrue(file.limitedSubjects.isEmpty())
        assertEquals(ProductionCrlSet.PARENTS, file.parentCount)
        assertEquals(ProductionCrlSet.SERIALS, file.serialCount)
    }

    @Test
    fun `a production-shaped file parses`() {
        val file =
            parse(
                TestCrlSet()
                    .set("BlockedSPKIs", list(hash(1), hash(2)))
                    .set("BlockedInterceptionSPKIs", list(hash(3)))
                    .set("NumParents", "2")
                    .record(hash(10), byteArrayOf(1), byteArrayOf(2, 3))
                    .record(hash(11), byteArrayOf(0x7f, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1)),
            )
        assertEquals(10968, file.sequence)
        assertEquals(1796884356, file.notAfterSeconds)
        assertEquals(setOf(hash(1), hash(2), hash(3)).map { it.toByteString() }.toSet(), file.blockedSpkis)
        assertEquals(setOf(hash(3).toByteString()), file.knownInterceptionSpkis)
        assertEquals(2, file.parentCount)
        assertEquals(3, file.serialCount)
        assertTrue(file.isListed(hash(10).toByteString(), byteArrayOf(2, 3)))
        assertTrue(file.toString().contains("10968"))
    }

    @Test
    fun `the header length must fit the file and the header be a JSON object`() {
        malformed(ByteArray(0), "no header length")
        malformed(ByteArray(1), "no header length")
        malformed("past the file") { headerLength = headerJson().length + 1 }
        malformed("not JSON") { headerLength = headerJson().length - 1 }
        malformed("not JSON") { header = "{\"Version\":0,}" } // a trailing comma, which Chromium accepts
        malformed("not JSON") { header = "{\"Version\":0,\"Version\":0}" }
        malformed("not a JSON object") { header = "[]" }
        malformed("not a JSON object") { header = "null" }
    }

    @Test
    fun `ContentType, Version, Sequence and NotAfter are required and bounded`() {
        malformed("ContentType") { set("ContentType", null) }
        malformed("ContentType") { set("ContentType", "\"crlset\"") }
        malformed("ContentType") { set("ContentType", "1") }
        malformed("Version") { set("Version", "1") }
        malformed("Version") { set("Version", "0.0") }
        malformed("Version") { set("Version", null) }
        malformed("Version") { set("Version", "\"0\"") }
        for (bad in listOf(null, "-1", "2147483648", "1.5", "\"1\"", "18446744073709551615")) {
            malformed("Sequence") { set("Sequence", bad) }
        }
        for (bad in listOf(null, "-1", "9007199254740992", "1.5", "1e3", "null")) {
            malformed("NotAfter") { set("NotAfter", bad) }
        }
        val edges = parse(TestCrlSet().set("Sequence", "2147483647").set("NotAfter", "9007199254740991"))
        assertEquals(Int.MAX_VALUE.toLong(), edges.sequence)
        assertEquals((1L shl 53) - 1, edges.notAfterSeconds)
        val zero = parse(TestCrlSet().set("Sequence", "0").set("NotAfter", "0"))
        assertEquals(0, zero.sequence)
        assertEquals(0, zero.notAfterSeconds)
    }

    @Test
    fun `each hash list is absent, null or an array of padded base64 SHA-256s`() {
        for (key in listOf("BlockedSPKIs", "KnownInterceptionSPKIs", "BlockedInterceptionSPKIs")) {
            malformed(key) { set(key, "\"${b64(hash(1))}\"") }
            malformed(key) { set(key, "{}") }
            malformed(key) { set(key, "[1]") }
            malformed(key) { set(key, "[null]") }
            malformed(key) { set(key, list(hash(1).copyOf(31))) }
            malformed(key) { set(key, list(hash(1) + byteArrayOf(0))) }
            malformed(key) { set(key, "[\"${b64(hash(1)).trimEnd('=')}\"]") }
            malformed(key) { set(key, "[\"${b64(hash(1)).replace('=', 'A')}\"]") }
            malformed(key) { set(key, "[\"${b64(hash(1)).replaceRange(0, 1, "-")}\"]") }
            malformed(key) { set(key, "[\"${b64(hash(1)).replaceRange(5, 6, "_")}\"]") }
            malformed(key) { set(key, "[\"${b64(hash(1)).replaceRange(0, 1, "\\u0041")}x\"]") }
            assertTrue(parse(TestCrlSet().set(key, null)).blockedSpkis.isEmpty())
            assertTrue(parse(TestCrlSet().set(key, "null")).knownInterceptionSpkis.isEmpty())
        }
        // The unused low bits of the last character are zero: one spelling per hash.
        val canonical = b64(ByteArray(32))
        assertEquals("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", canonical)
        malformed("BlockedSPKIs") { set("BlockedSPKIs", "[\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB=\"]") }
        malformed("BlockedSPKIs") { set("BlockedSPKIs", "[\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAC=\"]") }
        val all = (0..255).map { ByteArray(32) { i -> if (i == 31) it.toByte() else (i * 7).toByte() } }
        val file = parse(TestCrlSet().set("BlockedSPKIs", list(*all.toTypedArray())))
        assertEquals(all.map { it.toByteString() }.toSet(), file.blockedSpkis)
        // KnownInterceptionSPKIs null, as production carries it, is empty.
        assertTrue(parse(TestCrlSet()).knownInterceptionSpkis.isEmpty())
    }

    @Test
    fun `LimitedSubjects is absent, null or an object of hash to hash list`() {
        malformed("LimitedSubjects") { set("LimitedSubjects", "[]") }
        malformed("LimitedSubjects") { set("LimitedSubjects", "\"x\"") }
        malformed("LimitedSubjects' value") { set("LimitedSubjects", "{\"${b64(hash(1))}\":null}") }
        malformed("LimitedSubjects' value") { set("LimitedSubjects", "{\"${b64(hash(1))}\":\"${b64(hash(2))}\"}") }
        malformed("LimitedSubjects' value") { set("LimitedSubjects", "{\"${b64(hash(1))}\":[\"x\"]}") }
        malformed("a LimitedSubjects key") { set("LimitedSubjects", "{\"x\":[]}") }
        malformed("a LimitedSubjects key") { set("LimitedSubjects", "{\"${b64(hash(1).copyOf(31))}\":[]}") }
        assertTrue(parse(TestCrlSet().set("LimitedSubjects", "null")).limitedSubjects.isEmpty())
        val file =
            parse(
                TestCrlSet().set(
                    "LimitedSubjects",
                    "{\"${b64(hash(1))}\":${list(hash(2), hash(3))},\"${b64(hash(4))}\":[]}",
                ),
            )
        assertEquals(
            mapOf(hash(1) to setOf(hash(2), hash(3)), hash(4) to emptySet())
                .map { (k, v) ->
                    k.toByteString() to v.map { it.toByteString() }.toSet()
                }.toMap(),
            file.limitedSubjects,
        )
    }

    @Test
    fun `members Chromium does not read are not read`() {
        val file =
            parse(TestCrlSet().set("DeltaFrom", "7").set("NumParents", "\"many\"").set("Unknown", "{\"a\":[1,2]}"))
        assertEquals(10968, file.sequence)
        assertEquals(0, file.parentCount)
    }

    @Test
    fun `the records follow the header to the end`() {
        assertEquals(0, parse(TestCrlSet()).serialCount)
        val one = TestCrlSet().record(hash(1), byteArrayOf(5))
        val bytes = one.bytes()
        // A record cut inside its parent, its count or a serial.
        val headerEnd = bytes.size - (32 + 4 + 2)
        for (cut in headerEnd + 1 until bytes.size) malformed(bytes.copyOf(cut), "cut")
        val cutSerial =
            Buffer()
                .write(
                    TestCrlSet().bytes(),
                ).write(hash(1))
                .writeIntLe(2)
                .writeByte(1)
                .writeByte(9)
                .writeByte(3)
                .writeByte(1)
                .readByteArray()
        malformed(cutSerial, "cut inside serial 1")
        val cutCount =
            Buffer()
                .write(
                    TestCrlSet().bytes(),
                ).write(hash(1))
                .writeIntLe(3)
                .writeByte(0)
                .writeByte(0)
                .readByteArray()
        malformed(cutCount, "cut by the file's end")
        val cutBefore =
            Buffer()
                .write(TestCrlSet().bytes())
                .write(hash(1))
                .writeIntLe(2)
                .writeByte(1)
                .writeByte(7)
                .readByteArray()
        malformed(cutBefore, "cut before serial 1")
        // A count over 2^25, even with the bytes for it, is refused before anything is read.
        val over =
            Buffer()
                .write(TestCrlSet().bytes())
                .write(hash(1))
                .writeIntLe((1 shl 25) + 1)
                .readByteArray()
        val overCap = assertFailsWith<CrlSetMalformedException> { CrlSetFile.parse(over) }
        assertEquals("a record of ${(1L shl 25) + 1} serials", overCap.message)
        val huge =
            Buffer()
                .write(TestCrlSet().bytes())
                .write(hash(1))
                .writeIntLe(-1)
                .readByteArray()
        malformed(huge, "4294967295 serials")
        // A parent listed twice, whose earlier serials Chromium drops.
        malformed("appears twice") { record(hash(1), byteArrayOf(1)).record(hash(2)).record(hash(1), byteArrayOf(2)) }
        // An empty record and an empty serial are records.
        val empty = parse(TestCrlSet().record(hash(1)).record(hash(2), ByteArray(0), ByteArray(255) { 1 }))
        assertEquals(2, empty.parentCount)
        assertEquals(2, empty.serialCount)
    }

    @Test
    fun `parsing allocates the file's serial offsets and little else`() {
        // 2^20 one-byte serials in one record: the offsets are 4 MiB; a boxed sort would take about 20 bytes more each.
        val count = 1 shl 20
        val serials = kotlin.random.Random(531).nextBytes(count)
        val header = TestCrlSet().bytes()
        val bytes = Buffer().write(header).write(hash(1)).writeIntLe(count)
        for (b in serials) bytes.writeByte(1).writeByte(b.toInt())
        val file = bytes.readByteArray()
        CrlSetFile.parse(TestCrlSet().record(hash(2), byteArrayOf(1), byteArrayOf(2)).bytes()) // warm-up
        val (parsed, allocated) = JsonBudget.allocated { CrlSetFile.parse(file) }
        assertEquals(count, parsed.serialCount)
        for (b in serials.take(1000)) assertEquals(b >= 0, parsed.isListed(hash(1).toByteString(), byteArrayOf(b)))
        if (JsonBudget.supported) {
            val bound = 4L * count + 256 * 1024
            assertTrue(allocated in 0..bound, "parsing allocated $allocated bytes, over ${4L * count} + 256 KiB")
        }
    }

    @Test
    fun `serials are looked up by length, then bytes, with Chromium's normalisation`() {
        val serials =
            listOf(
                byteArrayOf(0x00),
                byteArrayOf(0x01),
                byteArrayOf(0x7f),
                byteArrayOf(0x80.toByte()),
                byteArrayOf(0xff.toByte()),
                byteArrayOf(0x01, 0x00),
                byteArrayOf(0x80.toByte(), 0x01),
                byteArrayOf(0x00, 0x80.toByte(), 0x01),
                ByteArray(20) { (it + 1).toByte() },
                ByteArray(0),
            )
        val file = parse(TestCrlSet().record(hash(1), *serials.shuffled(kotlin.random.Random(531)).toTypedArray()))
        val parent = hash(1).toByteString()
        assertTrue(file.isListed(parent, byteArrayOf(0x00)))
        assertTrue(file.isListed(parent, byteArrayOf(0x00, 0x00))) // 00 00 → 00
        assertTrue(file.isListed(parent, byteArrayOf(0x00, 0x01))) // → 01
        assertTrue(file.isListed(parent, byteArrayOf(0x7f)))
        assertTrue(file.isListed(parent, byteArrayOf(0x01, 0x00)))
        assertTrue(file.isListed(parent, byteArrayOf(0x00, 0x80.toByte(), 0x01))) // → 80 01, listed
        assertTrue(file.isListed(parent, ByteArray(20) { (it + 1).toByte() }))
        assertTrue(file.isListed(parent, ByteArray(0)))
        // A negative serial is never listed, though 80, ff and 80 01 are in the file.
        assertFalse(file.isListed(parent, byteArrayOf(0x80.toByte())))
        assertFalse(file.isListed(parent, byteArrayOf(0xff.toByte())))
        assertFalse(file.isListed(parent, byteArrayOf(0x80.toByte(), 0x01)))
        // Normalisation is the certificate's only: 00 00 80 01 → 80 01 is listed, but 00 80 01 as listed never matches.
        assertTrue(file.isListed(parent, byteArrayOf(0x00, 0x00, 0x80.toByte(), 0x01)))
        assertFalse(file.isListed(parent, byteArrayOf(0x02)))
        assertFalse(file.isListed(parent, byteArrayOf(0x01, 0x01)))
        assertFalse(file.isListed(parent, ByteArray(21) { 1 }))
        assertFalse(file.isListed(hash(2).toByteString(), byteArrayOf(0x01)))
    }
}

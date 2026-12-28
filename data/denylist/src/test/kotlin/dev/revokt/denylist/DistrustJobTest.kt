// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.denylist

import java.nio.file.Files
import java.nio.file.Path
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail as testFail

/**
 * onecrl.md §3 "The distrust dates": the job over NSS's recorded `certdata.txt` and the history recorded with it gives exactly
 * the 33 dates, each rule of the job fails it, and a failure keeps the last release's file while the denylist goes on.
 */
class DistrustJobTest {
    private val corpus = Path.of(requireNotNull(System.getProperty("revokt.denylistCorpus")))
    private val history = RecordedInputs(corpus).history
    private val certdata = Files.readAllBytes(corpus.resolve("nss-b6ab982f/certdata.txt"))
    private val certdataUrl = Nss.fileUrl(RecordedInputs.NSS_COMMIT, Nss.CERTDATA)
    private val version = "2026.12.28"
    private val none = """{"departed":[],"corrections":[]}""".encodeToByteArray()

    private fun job(
        certdata: ByteArray = this.certdata,
        history: ByteArray = this.history,
        overrides: Map<String, ByteArray> = emptyMap(),
        read: () -> ByteArray = { history },
    ) = DenylistJob(
        RecordedInputs(corpus, mapOf(certdataUrl to certdata) + overrides),
        RecordedInputs.PINS,
        read,
    )

    private fun fails(
        says: String,
        block: () -> Unit,
    ) {
        try {
            block()
        } catch (e: DenylistJobException) {
            assertTrue(says in e.message.orEmpty(), "'$says' not in '${e.message}'")
            return
        }
        testFail("the job did not fail ($says)")
    }

    private fun DenylistOutput.released() = PreviousRelease(file, distrust.file, licence)

    private val last by lazy { job().build("2026.12.21", null).released() }

    /** The recorded file with [change] made to it, which must change it. */
    private fun edited(change: (String) -> String): ByteArray {
        val before = certdata.decodeToString()
        return change(before).also { assertTrue(it != before, "the edit changes nothing") }.encodeToByteArray()
    }

    private fun entry(
        key: String,
        after: String,
    ) = """{"spkiSha256":"$key","distrustAfter":$after,"nssCommit":"${"0a".repeat(20)}","reason":"a test"}"""

    /** A correction to [after] of a date that is [answers]. */
    private fun correction(
        key: String,
        after: String,
        answers: String,
    ) = entry(key, after).replace(",\"nssCommit\"", ",\"answers\":$answers,\"nssCommit\"")

    /** The recorded history with [corrections]. */
    private fun corrected(vararg corrections: String): ByteArray =
        history
            .decodeToString()
            .replace("\"corrections\": []", "\"corrections\": [${corrections.joinToString(",")}]")
            .encodeToByteArray()

    @Test
    fun `the recorded inputs give the 33 dates, 7 from NSS and 26 from the history, the same bytes twice`() {
        val out = job().build(version, null)
        assertContentEquals(out.distrust.file, job().build(version, null).distrust.file)
        assertEquals(33, out.distrust.entries)
        assertNull(out.distrust.held)
        assertTrue(out.publish)
        val text = out.distrust.file.decodeToString()
        val inputs = DistrustInputs(RecordedInputs.NSS_COMMIT, RecordedInputs.CERTDATA_SHA256, sha256(history).hex())
        assertTrue(
            text.startsWith(
                """{"distrustFormat":1,"date":"$version","inputs":${inputs.json()},"anchors":[{"spkiSha256":"""",
            ),
            text,
        )
        assertFalse(text.any { it.isWhitespace() })
        assertEquals(inputs, DistrustInputs.of(out.distrust.file))
        val roots = Nss.roots(certdata)
        assertEquals(166, roots.size)
        assertEquals(112, roots.count { it.serverTrust })
        // Entrust Root Certification Authority - G2, 2024-11-30T23:59:59Z, and GeoTrust Global CA from the history.
        val g2 = """{"spkiSha256":"$ENTRUST_G2","distrustAfter":1733011199}"""
        assertTrue(g2 in text, text)
        assertEquals(7, roots.count { it.after != null })
        assertEquals(26, DistrustHistory.parse(history).departed.size)
    }

    @Test
    fun `the history the released job reads is well formed`() {
        // Not against the recorded NSS commit: a root that left NSS since is in this file and still in that commit.
        val file = requireNotNull(System.getProperty("revokt.distrustHistory"))
        assertTrue(DistrustHistory.parse(history(mapOf("--history" to file))()).departed.isNotEmpty())
    }

    @Test
    fun `only NSS's grammar is read`() {
        val end = "BEGINDATA\n"
        for (
        (says, change) in
        mapOf<String, (String) -> String>(
            "has no BEGINDATA" to { it.replace(end, "") },
            "is not a line of the certdata grammar" to { it.replace(end, "$end x\n") },
            "line 1 is not a line" to { "x\n$it" },
            "holds a carriage return" to { it.replace(end, "BEGINDATA\r\n") },
            "without exactly its attributes" to
                { it.replaceFirst("CKA_CERTIFICATE_TYPE CK_CERTIFICATE_TYPE CKC_X_509\n", "") },
            "no trust object of its own" to
                { it.replaceFirst("CKO_NSS_TRUST", "CKO_NSS_BUILTIN_ROOT_LIST").let(::untrusted) },
        )
        ) {
            fails(says) { Nss.roots(edited(change)) }
        }
        // A renamed date attribute never reads as "no date".
        fails("is not a line") {
            Nss.roots(edited { it.replace("CKA_NSS_SERVER_DISTRUST_AFTER M", "CKA_NSS_TLS_DISTRUST_AFTER M") })
        }
        fails(
            "is not a line",
        ) { Nss.roots(edited { it.replaceFirst("CKT_NSS_MUST_VERIFY_TRUST", "CKT_NSS_SOMETHING") }) }
        fails("is not a line") {
            Nss.roots(
                edited { it.replaceFirst("CKA_TOKEN CK_BBOOL CK_TRUE\n", "CKA_TOKEN CK_BBOOL CK_TRUE\n".repeat(2)) },
            )
        }
        fails("is not a line") { Nss.roots(edited { it.replaceFirst("\nEND\n", "\n") }) }
        fails("is not a line") { Nss.roots(edited { it.replaceFirst("\\060\\", "\\460\\") }) }
        fails("holds no certificate") { Nss.roots("BEGINDATA\n".encodeToByteArray()) }
    }

    /** [text] with its first trust object cut down to what a root list object has. */
    private fun untrusted(text: String): String {
        val start = text.indexOf("CKO_NSS_BUILTIN_ROOT_LIST", text.indexOf("CKO_CERTIFICATE"))
        val from = text.indexOf("CKA_CERT_SHA1_HASH", start)
        return text.removeRange(from, text.indexOf("CKA_TRUST_STEP_UP_APPROVED CK_BBOOL CK_FALSE\n", from) + 45)
    }

    @Test
    fun `a server date is no date, or 13 bytes that name a time`() {
        // 241130235959Z, Entrust's.
        val date = "\\062\\064\\061\\061\\063\\060\\062\\063\\065\\071\\065\\071\\132"

        fun octal(text: String) = text.map { "\\%03o".format(it.code) }.joinToString("")

        fun dated(text: String) = Nss.roots(edited { it.replace(date, octal(text)) }).mapNotNull { it.after }.toSet()
        assertTrue(2_524_607_999 in dated("491231235959Z"), "the last second of 2049")
        for (bad in listOf(
            "501130235959Z",
            "991130235959Z",
            "241130235959",
            "20241130235959Z",
            "241130235959z",
            "24113023595 Z",
        )) {
            fails("not YYMMDDHHMMSSZ") { dated(bad) }
        }
        for (bad in listOf("240230235959Z", "241301235959Z", "241130245959Z", "241130235960Z", "240030000000Z")) {
            fails("is no time") { dated(bad) }
        }
        fails("a server distrust date of CK_TRUE") {
            Nss.roots(
                edited {
                    it.replaceFirst("SERVER_DISTRUST_AFTER CK_BBOOL CK_FALSE", "SERVER_DISTRUST_AFTER CK_BBOOL CK_TRUE")
                },
            )
        }
        // One root of the file has no date attribute at all: NSS reads that as no date.
        val less = Nss.roots(edited { it.replaceFirst("CKA_NSS_SERVER_DISTRUST_AFTER CK_BBOOL CK_FALSE\n", "") })
        assertEquals(Nss.roots(certdata), less)
    }

    @Test
    fun `certificates of one key must agree on its date`() {
        val empty = DistrustHistory.parse(none)

        fun dates(vararg roots: Nss.Root) = Distrust.dates(roots.toList(), empty)
        val a = "a".repeat(64)
        assertEquals(mapOf(a to 5L), dates(Nss.Root(a, 5, true), Nss.Root(a, 5, false)))
        assertEquals(
            mapOf(a to 5L),
            dates(Nss.Root(a, 5, false), Nss.Root(a, null, false)),
            "no server trust without a date",
        )
        fails("do not agree") { dates(Nss.Root(a, 5, true), Nss.Root(a, 6, true)) }
        fails("do not agree") { dates(Nss.Root(a, 5, false), Nss.Root(a, null, true)) }
        assertEquals(emptyMap(), dates(Nss.Root(a, null, true), Nss.Root(a, null, true)))
    }

    @Test
    fun `the history's two lists are exact, and neither goes stale`() {
        val a = "a".repeat(64)
        val b = "b".repeat(64)
        val roots = listOf(Nss.Root(a, 5, true), Nss.Root(b, null, true))

        fun dates(
            departed: String,
            corrections: String,
        ) = Distrust.dates(
            roots,
            DistrustHistory.parse("""{"departed":[$departed],"corrections":[$corrections]}""".encodeToByteArray()),
        )
        val c = "c".repeat(64)
        assertEquals(mapOf(a to 5L, c to 9L), dates(entry(c, "9"), ""))
        assertEquals(mapOf(a to 4L, b to 7L), dates("", "${correction(a, "4", "5")},${correction(b, "7", "null")}"))
        assertEquals(mapOf(a to 5L), dates(entry(c, "9"), correction(c, "null", "9")), "a null date removes the root")
        for (key in listOf(a, b)) fails("in NSS's certdata.txt again") { dates(entry(key, "5"), "") }
        fails("changes nothing") { dates("", correction(a, "5", "5")) }
        fails("changes nothing") { dates("", correction(b, "null", "null")) }
        fails("answers 6, and the date is 5 now") { dates("", correction(a, "4", "6")) }
        fails("answers null, and the date is 5 now") { dates("", correction(a, "4", "null")) }
        fails("answers is not a date or null") { dates("", correction(a, "4", "0")) }
        fails("not exactly") { dates("", entry(a, "4")) }
        fails("not exactly") { dates(correction(c, "9", "9"), "") }
        fails("not above") { dates("${entry(c, "9")},${entry(c, "9")}", "") }
        fails("not above") { dates("", "${correction(b, "9", "null")},${correction(a, "9", "5")}") }
        fails("has no date") { dates(entry(c, "null"), "") }
        for (after in listOf(
            "0",
            "\"9\"",
            "1.0",
            "253402300800",
        )) {
            fails("not a date or null") { dates(entry(c, after), "") }
        }
        fails("64 lowercase hex") { dates(entry("C".repeat(64), "9"), "") }
        fails("40 lowercase hex") { dates(entry(c, "9").replace("0a0a", "0a"), "") }
        fails("one line of ASCII") { dates(entry(c, "9").replace("a test", "a\\ntest"), "") }
        fails("one line of ASCII") { dates(entry(c, "9").replace("a test", ""), "") }
        fails("not exactly") { dates(entry(c, "9").replace(""","reason":"a test"""", ""), "") }
        fails("not exactly") { DistrustHistory.parse("""{"departed":[]}""".encodeToByteArray()) }
        fails("is not an array") { DistrustHistory.parse("""{"departed":[],"corrections":{}}""".encodeToByteArray()) }
        fails("is not JSON") { DistrustHistory.parse("{".encodeToByteArray()) }
    }

    @Test
    fun `a date that is gone or later is held at the last release's, and a person lets it through`() {
        val entrust = "\\062\\064\\061\\061\\063\\060\\062\\063\\065\\071\\065\\071\\132"
        val later = edited { it.replace(entrust, entrust.replaceFirst("\\064", "\\065")) }
        val gone =
            edited {
                it.replace(
                    Regex("CKA_NSS_SERVER_DISTRUST_AFTER MULTILINE_OCTAL\n.*\nEND\n"),
                    "CKA_NSS_SERVER_DISTRUST_AFTER CK_BBOOL CK_FALSE\n",
                )
            }
        for (loose in listOf(later, gone)) {
            val out = job(loose).build(version, last)
            assertContentEquals(last.distrust, out.distrust.file)
            assertTrue("gone or later than the last release's" in out.distrust.held.orEmpty(), out.distrust.held)
            assertTrue(ENTRUST_G2 in out.distrust.held.orEmpty())
            assertFalse(out.publish, "neither file is new")
        }
        // NSS's own later date, or none, is let through by a correction that says the same, which is stale a release later.
        val before = Nss.roots(certdata).filter { it.after != null }
        for (loose in listOf(later, gone)) {
            val now = Nss.roots(loose).associate { it.spkiSha256 to it.after }
            val moved = before.filter { now[it.spkiSha256] != it.after }.map { it.spkiSha256 }.sorted()
            val agreed = job(loose, corrected(*moved.map { correction(it, "${now[it]}", "${now[it]}") }.toTypedArray()))
            val out = agreed.build(version, last)
            assertNull(out.distrust.held)
            assertTrue(out.publish)
            assertTrue(
                "changes nothing" in
                    agreed
                        .build("2027.01.04", out.released())
                        .distrust.held
                        .orEmpty(),
            )
            assertNull(job(loose).build("2027.01.04", out.released()).distrust.held)
        }
        // An earlier date and a new root pass.
        val earlier = job(edited { it.replace(entrust, entrust.replaceFirst("\\064", "\\063")) }).build(version, last)
        assertNull(earlier.distrust.held)
        assertTrue(earlier.publish)
        val fewer = job(history = none).build("2026.12.21", null).released()
        assertNull(job().build(version, fewer).distrust.held)
        assertTrue(job().build(version, fewer).publish)
        // A correction that names the root lets it go, and equal dates release nothing.
        val dropped = job(history = corrected(correction(ENTRUST_G2, "null", "1733011199"))).build(version, last)
        assertNull(dropped.distrust.held)
        assertEquals(32, dropped.distrust.entries)
        assertTrue(dropped.publish)
        val same = job().build(version, last)
        assertNull(same.distrust.held)
        assertFalse(same.publish)
    }

    @Test
    fun `a correction left behind does not undo a date NSS sets again`() {
        val entrust = "\\062\\064\\061\\061\\063\\060\\062\\063\\065\\071\\065\\071\\132"
        val attribute = "CKA_NSS_SERVER_DISTRUST_AFTER"
        val dated = "$attribute MULTILINE_OCTAL\n$entrust\nEND\n"
        val gone = edited { it.replace(dated, "$attribute CK_BBOOL CK_FALSE\n") }
        val now = Nss.roots(gone).associate { it.spkiSha256 to it.after }
        val moved = Nss.roots(certdata).filter { now[it.spkiSha256] != it.after }.map { it.spkiSha256 }
        val agreed = corrected(*moved.sorted().map { correction(it, "null", "null") }.toTypedArray())
        // Released without the date; then NSS has it again, and nobody took the correction out.
        val second = job(gone, agreed).build(version, last)
        assertNull(second.distrust.held)
        val third = job(history = agreed).build("2027.01.04", second.released())
        assertTrue("answers null, and the date is" in third.distrust.held.orEmpty(), third.distrust.held)
        // Without it the date is released again.
        val reviewed = job().build("2027.01.04", second.released())
        assertNull(reviewed.distrust.held)
        assertEquals(33, reviewed.distrust.entries)
    }

    @Test
    fun `a failure of the dates leaves the denylist's release, its jar whole`() {
        val refused = mapOf(Nss.REFS_URL to ByteArray(0))
        val denylist = last.denylist.decodeToString()
        val fewer =
            denylist
                .replace(
                    Regex(""""spkiSha256":\["[0-9a-f]{64}","""),
                    "\"spkiSha256\":[",
                ).encodeToByteArray()
        val before = PreviousRelease(fewer, last.distrust, job().build("2026.12.21", null).licence)
        for (
        (name, broken) in
        mapOf(
            "refs" to job(overrides = refused),
            "certdata" to job(certdata = ByteArray(0)),
            "history" to job(history = ByteArray(0)),
            "no history" to job(read = history(mapOf("--history" to corpus.resolve("none.json").toString()))),
            "licence" to job(overrides = mapOf(Nss.fileUrl(RecordedInputs.NSS_COMMIT, Nss.COPYING) to ByteArray(3))),
        )
        ) {
            val out = broken.build(version, before)
            assertTrue(out.publish, name)
            assertTrue(out.distrust.held != null, name)
            assertContentEquals(last.distrust, out.distrust.file, name)
            assertTrue(""""distrust":{"distrustFormat":1,"date":"2026.12.21"""" in out.predicate.decodeToString(), name)
            assertContentEquals(
                job().build(version, null).licence,
                out.licence,
                "$name: the licence of the last release's NSS commit",
            )
            // With no last release there is nothing to keep.
            fails("") { broken.build(version, null) }
        }
        // A last release whose own dates would not load, or are not older, fails the whole run.
        fails("would not load") {
            job().build(version, PreviousRelease(last.denylist, ByteArray(1), ByteArray(0)))
        }
        val newer = job().build("2026.12.29", null)
        fails("is not before $version") {
            job().build(version, PreviousRelease(last.denylist, newer.distrust.file, newer.licence))
        }
        fails("does not end with NSS's licence") {
            job(overrides = refused).build(version, PreviousRelease(last.denylist, last.distrust, ByteArray(9)))
        }
    }

    @Test
    fun `a held run writes why`() {
        val dir = Files.createTempDirectory("distrust-held")
        try {
            val out = job(certdata = ByteArray(0)).build(version, last)
            DenylistJob.write(dir, out)
            assertEquals("lib/ckfw/builtins/certdata.txt has no BEGINDATA\n", Files.readString(dir.resolve("held")))
            assertContentEquals(last.distrust, Files.readAllBytes(dir.resolve("distrust.json")))
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun `NSS's refs name one commit for master`() {
        assertEquals(RecordedInputs.NSS_COMMIT, Nss.commit(RecordedInputs.refs(RecordedInputs.NSS_COMMIT)))
        val line = "003f${RecordedInputs.NSS_COMMIT} refs/heads/master\n"
        for (body in listOf("", line + line, line.uppercase(), line.replace("master", "master2"), " $line")) {
            fails("do not name one commit") { Nss.commit(body.encodeToByteArray()) }
        }
    }

    @Test
    fun `inputs mutated at random fail the job, never anything else`() {
        val random = Random(638)
        // The first objects of the file, so that each round is short.
        val text = certdata.decodeToString()
        val head = text.substring(text.indexOf("BEGINDATA"), text.indexOf("CKA_CLASS", text.indexOf("CKO_NSS_TRUST")))
        repeat(2_000) {
            val bytes = head.encodeToByteArray()
            repeat(1 + random.nextInt(4)) { bytes[random.nextInt(bytes.size)] = random.nextInt(128).toByte() }
            try {
                Nss.roots(bytes)
            } catch (_: DenylistJobException) {
                // The only failure the job reports.
            }
        }
    }

    private companion object {
        const val ENTRUST_G2 = "76ee8590374c715437bbca6bba6028eadde2dc6dbbb8c3f610e851f11d1ab7f5"
    }
}

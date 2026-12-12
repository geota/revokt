// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.denylist

import dev.revokt.engine.denylist.DenylistFile
import dev.revokt.engine.json.Json
import dev.revokt.engine.json.JsonArray
import dev.revokt.engine.json.JsonInteger
import dev.revokt.engine.json.JsonObject
import dev.revokt.engine.json.JsonString
import java.io.ByteArrayOutputStream
import java.nio.file.Files
import java.nio.file.Path
import java.util.Base64
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.test.fail as testFail

/**
 * onecrl.md §3 "What it holds", "The artifact" and fixture (dl3): the job over the inputs fixture (dl3) records
 * ([RecordedInputs], the corpus in `-Drevokt.denylistCorpus`), the input rules it verifies, the file's shape and its
 * self-load, the previous release's comparison and the predicate (docs/attestation/denylist-v1.md).
 */
class DenylistJobTest {
    private val corpus: Path =
        Path.of(
            requireNotNull(System.getProperty("revokt.denylistCorpus")) {
                "-Drevokt.denylistCorpus"
            },
        )
    private val version = "2026.12.06"

    private fun job(overrides: Map<String, ByteArray> = emptyMap()) = DenylistJob(RecordedInputs(corpus, overrides))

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

    private fun crate(): ByteArray = Files.readAllBytes(corpus.resolve("rustls-webpki-${RecordedInputs.VERSION}.crate"))

    private fun gunzip(b: ByteArray) = GZIPInputStream(b.inputStream()).use { it.readBytes() }

    private fun gzip(b: ByteArray) =
        ByteArrayOutputStream()
            .also { o ->
                GZIPOutputStream(o).use {
                    it.write(b)
                }
            }.toByteArray()

    private fun json(bytes: ByteArray) = Json.parse(bytes) as JsonObject

    private fun str(v: Any?) = (v as JsonString).value

    private fun hexBytes(row: String) = Regex("0x([0-9a-f]{2})").findAll(row).joinToString("") { it.groupValues[1] }

    @Test
    fun `data-path (dl3) the recorded inputs give 109 entries, the 8 webpki SPKIs among them, the same bytes twice`() {
        val first = job().build(version, null)
        val second = job().build(version, null)
        assertContentEquals(first.file, second.file)
        assertContentEquals(first.licence, second.licence)
        assertContentEquals(first.predicate, second.predicate)
        assertEquals(109, first.entries.size)
        assertEquals(first.entries.sorted(), first.entries)
        // The webpki files, found by listing the .crate rather than through the list's parser, each wrapped as a
        // SEQUENCE.
        val files = CrateArchive.files(crate())
        val distrusted = files.filterKeys { it.startsWith("rustls-webpki-0.103.17/src/data/distrusted/") }
        assertEquals(8, distrusted.size)
        for ((name, spki) in distrusted) {
            assertEquals(0x30, derSequence(spki)[0].toInt())
            assertTrue(sha256(derSequence(spki)).hex() in first.entries, "$name is not in the union")
        }
        assertEquals(
            DenylistInputs(
                RecordedInputs.COMMIT,
                RecordedInputs.INC_SHA256,
                RecordedInputs.VERSION,
                RecordedInputs.CKSUM,
            ),
            first.inputs,
        )
        val text = first.file.decodeToString()
        assertTrue(
            text.startsWith(
                """{"denylistFormat":1,"date":"2026.12.06","inputs":[""" +
                    """{"name":"chromium","commit":"${RecordedInputs.COMMIT}",""" +
                    """"sha256":"${RecordedInputs.INC_SHA256}"},{"name":"rustls-webpki","version":"0.103.17",""" +
                    """"cksum":"${RecordedInputs.CKSUM}"}],"spkiSha256":["""",
            ),
            text,
        )
        assertFalse(text.any { it.isWhitespace() }, "the file is not compact")
        assertTrue(first.publish, "the first release has no previous one")
        val licence = first.licence.decodeToString()
        assertTrue(
            "Copyright 2015 The Chromium Authors" in licence && "Copyright 2015 Brian Smith." in licence,
            licence,
        )
    }

    @Test
    fun `data-path (dl3) the kSPKIBlockList rows are taken as they are, and kKnownInterceptionList is not read`() {
        val inc = Files.readAllBytes(corpus.resolve("chromium-87c0b533/cert_verify_proc_blocklist.inc"))
        val rows = Chromium.blockList(inc).map { it.hex() }
        assertEquals(109, rows.size)
        assertEquals("04dde9aa9a79f614986823", rows.first().take(22))
        // Each list's rows read by plain text search, independently of the parser: the two lists share 9 of the 11.
        val text = inc.decodeToString().replace(Regex("//[^\n]*"), "")

        fun section(name: String) =
            text
                .substring(text.indexOf(name))
                .let { it.substring(it.indexOf('=') + 1, it.indexOf("};")) }
                .let { s -> Regex("\\{([^{}]*)}").findAll(s).map { m -> hexBytes(m.value) } }
                .toSet()
        val blocked = section("kSPKIBlockList")
        val intercepted = section("kKnownInterceptionList")
        assertEquals(blocked, rows.toSet())
        assertEquals(2, (intercepted - blocked).size)
        val entries = job().build(version, null).entries.toSet()
        assertEquals(blocked, entries)
        assertTrue((intercepted - blocked).none { it in entries }, "an interception entry was read")
    }

    @Test
    fun `data-path (dl3) a crate that fails its index checksum fails the job`() {
        val bad = crate().also { it[it.size / 2] = (it[it.size / 2] + 1).toByte() }
        fails("fails its index checksum") {
            job(mapOf(Webpki.crateUrl(RecordedInputs.VERSION) to bad)).build(version, null)
        }
        val index = RecordedInputs.INDEX.replace(RecordedInputs.CKSUM, "0".repeat(64)).encodeToByteArray()
        fails("fails its index checksum") { job(mapOf(Webpki.INDEX_URL to index)).build(version, null) }
    }

    @Test
    fun `data-path (dl3) inputs whose union equals the previous release's release nothing, a dropped entry fails`() {
        val older = job().build("2026.11.30", null).file
        assertFalse(job().build(version, older).publish)
        val text = older.decodeToString()
        val dropped = text.replace(Regex(""""spkiSha256":\["[0-9a-f]{64}","""), "\"spkiSha256\":[").encodeToByteArray()
        assertTrue(job().build(version, dropped).publish)
        fails("the previous release's file would not load") {
            job().build(version, text.replace("\"denylistFormat\":1", "\"denylistFormat\":2").encodeToByteArray())
        }
        fails("is not before $version") { job().build(version, job().build(version, null).file) }
        // A list that loses an entry never releases silently: an actual shrink, and a swap at the same count.
        val gone = "0".repeat(64)
        val shrink = text.replace("\"spkiSha256\":[", "\"spkiSha256\":[\"$gone\",").encodeToByteArray()
        fails("drops 1 of the previous release's entries [$gone]") { job().build(version, shrink) }
        assertTrue(job().build(version, shrink, setOf(gone)).publish)
        val first = Regex(""""spkiSha256":\["([0-9a-f]{64})"""").find(text)!!.groupValues[1]
        val swap = text.replace("\"spkiSha256\":[\"$first\"", "\"spkiSha256\":[\"$gone\"").encodeToByteArray()
        assertEquals(DenylistFile.parse(older).spkiSha256.size, DenylistFile.parse(swap).spkiSha256.size)
        fails("drops 1 of the previous release's entries [$gone]") { job().build(version, swap) }
        fails("and the allowed removals are [$first]") { job().build(version, swap, setOf(first)) }
        assertTrue(job().build(version, swap, setOf(gone)).publish)
        fails("drops 0 of the previous release's entries") { job().build(version, older, setOf(gone)) }
        fails("there is no previous release") { job().build(version, null, setOf(gone)) }
        fails("is not before $version") { job().build(version, job().build("2026.12.07", null).file) }
    }

    @Test
    fun `data-path (dl3) the previous file is read from the released jar`() {
        val dir = Files.createTempDirectory("denylist-prev")
        try {
            val file = job().build("2026.11.30", null).file
            val jar = dir.resolve("prev.jar")
            ZipOutputStream(Files.newOutputStream(jar)).use { z ->
                z.putNextEntry(ZipEntry(DenylistJob.RESOURCE))
                z.write(file)
                z.closeEntry()
            }
            assertContentEquals(file, DenylistJob.previousFile(jar))
            Files.write(dir.resolve("empty.jar"), ByteArray(0))
            fails("the previous jar") { DenylistJob.previousFile(dir.resolve("empty.jar")) }
            ZipOutputStream(Files.newOutputStream(dir.resolve("other.jar"))).use { z ->
                z.putNextEntry(ZipEntry("revokt/seed-compat.zip"))
            }
            fails("holds no revokt/denylist.json") { DenylistJob.previousFile(dir.resolve("other.jar")) }
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun `data-path (dl3) the predicate's fields are the file's, and a file the loader refuses is never attested`() {
        val out = job().build(version, null)
        val p = json(out.predicate)
        val f = json(out.file)
        assertEquals(version, str(p["version"]))
        assertEquals(1L, (p["denylistFormat"] as JsonInteger).toLongOrNull())
        val file = p["file"] as JsonObject
        assertEquals(DenylistJob.RESOURCE, str(file["name"]))
        assertEquals(sha256(out.file).hex(), str(file["sha256"]))
        assertEquals(f["inputs"], p["inputs"])
        assertEquals((f["spkiSha256"] as JsonArray).size.toLong(), (p["entries"] as JsonInteger).toLongOrNull())
        val text = out.predicate.decodeToString()
        assertTrue(
            text.startsWith(
                """{"version":"$version","denylistFormat":1,"file":{"name":"revokt/denylist.json","sha256":"""",
            ),
            text,
        )
        assertTrue(text.endsWith(""","entries":109}""" + "\n"), text)

        // A file the loader would refuse is never accepted: a date that is no calendar date, entries out of order.
        fails("would not load: date is not a YYYY.MM.DD date") { job().build("2026.02.30", null) }
        fails("would not load: the file is not JSON") { job().build("2026.12.06\",\"x", null) }
        val entries = out.entries
        fails("would not load") {
            DenylistJob.selfLoad(DenylistJob.fileBytes(version, out.inputs, entries.reversed()), version, entries)
        }
        fails("would not load") {
            DenylistJob.selfLoad(
                DenylistJob.fileBytes(
                    version,
                    out.inputs,
                    entries + entries.last(),
                ),
                version,
                entries,
            )
        }
        fails("not 2026.12.07") { DenylistJob.selfLoad(out.file, "2026.12.07", entries) }
        fails("other entries than the union") { DenylistJob.selfLoad(out.file, version, entries.drop(1)) }
    }

    @Test
    fun `data-path (dl3) a run that fails writes nothing, and one that succeeds writes the four outputs`() {
        val dir = Files.createTempDirectory("denylist-out")
        try {
            val args = mapOf("--version" to version, "--out" to dir.toString())
            assertEquals(0, run(job(), args))
            assertEquals(
                setOf("denylist.json", "LICENSE-DATA", "predicate.json", "publish"),
                dir.toFile().list()!!.toSet(),
            )
            assertEquals("true\n", Files.readString(dir.resolve("publish")))
            assertEquals(1, run(job(mapOf(Webpki.crateUrl(RecordedInputs.VERSION) to ByteArray(1))), args))
            assertEquals(emptyList(), dir.toFile().list()!!.toList())
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun `data-path (dl3) Gitiles' answers are checked before anything is read from them`() {
        fails("no 40-hex commit") {
            job(mapOf(Chromium.MAIN_URL to ")]}'\n{\"commit\":\"87C0\"}".encodeToByteArray())).build(version, null)
        }
        fails("prefix") {
            job(
                mapOf(Chromium.MAIN_URL to "{\"commit\":\"${RecordedInputs.COMMIT}\"}".encodeToByteArray()),
            ).build(version, null)
        }
        val inc = Chromium.fileUrl(RecordedInputs.COMMIT, Chromium.INC)
        fails("is not base64") { job(mapOf(inc to "not base64!".encodeToByteArray())).build(version, null) }
    }

    @Test
    fun `data-path (dl3) kSPKIBlockList is read only in its exact shape`() {
        fun inc(body: String) =
            "static constexpr uint8_t\n    kSPKIBlockList[][crypto::hash::kSha256Size] = {\n$body\n};\n"
                .encodeToByteArray()
        val row = (0 until 32).joinToString(", ") { "0x%02x".format(it) }
        assertEquals(2, Chromium.blockList(inc("    // a.pem\n    {$row},\n    {$row}")).size)
        assertEquals(1, Chromium.blockList(inc("{$row,},")).size)
        fails("block comment") { Chromium.blockList(inc("/* {$row} */ {$row}")) }
        fails("has 31 bytes") { Chromium.blockList(inc("{${(0 until 31).joinToString(",") { "0x00" }}}")) }
        fails("has 33 bytes") { Chromium.blockList(inc("{$row, 0x00}")) }
        fails("two hex digits") { Chromium.blockList(inc("{${row.replaceFirst("0x00", "0x000")}}")) }
        fails("expected '0x'") { Chromium.blockList(inc("{${row.replaceFirst("0x00", "00")}}")) }
        fails("is empty") { Chromium.blockList(inc("")) }
        fails(
            "0 active and 0 written",
        ) { Chromium.blockList("kKnownInterceptionList[][32] = {{$row}};".encodeToByteArray()) }
        fails("2 active and 2 written") { Chromium.blockList(inc("{$row}") + inc("{$row}")) }
        // Only the declaration Chromium compiles: not one in a comment, under a changed dimension, nested or conditional.
        val decl = "static constexpr uint8_t kSPKIBlockList[][crypto::hash::kSha256Size] = {{$row}};"
        fails("0 active and 1 written") { Chromium.blockList("/* $decl */".encodeToByteArray()) }
        fails("0 active and 1 written") { Chromium.blockList("// $decl".encodeToByteArray()) }
        fails("1 active and 2 written") { Chromium.blockList("// $decl\n$decl".encodeToByteArray()) }
        fails(
            "0 active and 0 written",
        ) { Chromium.blockList(decl.replace("kSha256Size", "kSha512Size").encodeToByteArray()) }
        fails("0 active and 0 written") {
            Chromium.blockList(decl.replace("[crypto::hash::kSha256Size]", "[64]").encodeToByteArray())
        }
        assertEquals(
            1,
            Chromium.blockList(decl.replace("[crypto::hash::kSha256Size]", "[32]").encodeToByteArray()).size,
        )
        fails("not at the top level") { Chromium.blockList("namespace net {\n$decl\n}".encodeToByteArray()) }
        fails("compiles conditionally") { Chromium.blockList("#if BUILDFLAG(X)\n$decl\n#endif".encodeToByteArray()) }
        fails("0 active and 1 written") { Chromium.blockList("const char* s = \"$decl\";".encodeToByteArray()) }
        fails("ends inside the list") {
            Chromium.blockList(inc("{$row}").decodeToString().substringBefore("};").encodeToByteArray())
        }
        fails("is not UTF-8") { Chromium.blockList(inc("{$row}") + byteArrayOf(0xff.toByte())) }
    }

    @Test
    fun `data-path (dl3) the newest release is the highest version neither yanked nor a pre-release`() {
        fun line(
            v: String,
            yanked: Boolean = false,
            name: String = "rustls-webpki",
            cksum: String = "a".repeat(64),
        ) = """{"name":"$name","vers":"$v","cksum":"$cksum","yanked":$yanked}"""

        fun newest(vararg lines: String) = Webpki.newest(lines.joinToString("\n").encodeToByteArray()).version
        assertEquals(RecordedInputs.VERSION, Webpki.newest(RecordedInputs.INDEX.encodeToByteArray()).version)
        assertEquals(
            "0.103.17",
            newest(line("0.103.17"), line("0.104.0-alpha.9"), line("0.103.18", yanked = true), line("0.9.100")),
        )
        assertEquals("0.10.0", newest(line("0.9.0"), line("0.10.0"), line("0.2.0")))
        fails("lists no release") { newest(line("1.0.0-rc.1"), line("0.1.0", yanked = true)) }
        fails("is not a rustls-webpki version") { newest(line("1.0.0", name = "webpki")) }
        fails("is not a rustls-webpki version") { newest(line("1.0")) }
        fails("is not 64 lowercase hex") { newest(line("1.0.0", cksum = "A".repeat(64))) }
        fails("share 1.0.0") { newest(line("1.0.0"), line("1.0.0+meta")) }
        fails("build metadata") { newest(line("1.0.0+meta")) }
        fails("is not JSON") { newest("{") }
    }

    @Test
    fun `data-path (dl3) DISTRUSTED_SPKIS is read only in its exact shape, from files in the crate`() {
        val root = "rustls-webpki-9.9.9/src/"

        fun files(
            list: String,
            vararg extra: Pair<String, ByteArray>,
        ) = mapOf(
            root + "verify_cert.rs" to
                "pub(crate) const DISTRUSTED_SPKIS: &[&[u8]] = &[\n$list\n];\n".encodeToByteArray(),
            root + "data/a.der" to byteArrayOf(1, 2),
            *extra,
        )

        fun read(list: String) = Webpki.distrusted(files(list), "9.9.9")
        assertContentEquals(byteArrayOf(1, 2), read("    // one\n    include_bytes!(\"data/a.der\"),").single())
        assertEquals(2, read("include_bytes!(\"data/a.der\"), include_bytes!( \"data/a.der\" )").size)
        fails("no plain relative path") { read("include_bytes!(\"../src/data/a.der\")") }
        fails("no plain relative path") { read("include_bytes!(\"/data/a.der\")") }
        fails("not in the .crate") { read("include_bytes!(\"data/b.der\")") }
        fails("expected 'include_bytes!'") { read("b\"\\x30\"") }
        fails("is empty") { read("") }
        fails("is empty") {
            Webpki.distrusted(
                files(
                    "include_bytes!(\"data/e.der\")",
                    root + "data/e.der" to ByteArray(0),
                ),
                "9.9.9",
            )
        }
        fails("0 active and 0 written") { Webpki.distrusted(mapOf(root + "verify_cert.rs" to ByteArray(0)), "9.9.9") }
        // Only the declaration rustls-webpki compiles: never one in a comment (nested ones too), a test module, a
        // literal or under an attribute.
        val decl = "pub(crate) const DISTRUSTED_SPKIS: &[&[u8]] = &[include_bytes!(\"data/a.der\")];"

        fun source(text: String) =
            Webpki.distrusted(
                mapOf(
                    root + "verify_cert.rs" to text.encodeToByteArray(),
                    root + "data/a.der" to byteArrayOf(1),
                ),
                "9.9.9",
            )
        assertEquals(1, source("const DISTRUSTED_SPKIS: &[&[u8]] = &[include_bytes!(\"data/a.der\")];").size)
        fails("0 active and 1 written") { source("// $decl") }
        fails("0 active and 1 written") { source("/* outer /* inner */ $decl */") }
        fails("1 active and 2 written") { source("/// $decl\n$decl") }
        // A comment is whitespace to the compiler: a second declaration spelled around one is still a second one.
        fails("2 active and 1 written") { source("$decl\nconst/**/DISTRUSTED_SPKIS: &[&[u8]] = &[];") }
        fails("not at the top level") { source("#[cfg(test)]\nmod tests {\n$decl\n}") }
        fails("under an attribute") { source("#[cfg(any())]\n$decl") }
        fails("compiles conditionally") { source("#![cfg(any())]\nconst X: u8 = 1;\n$decl") }
        fails("0 active and 1 written") { source("const S: &str = \"$decl\";") }
        assertEquals(1, source("const C: char = '{';\nconst S: &str = \"}//\";\n$decl").size)
        fails("no src/verify_cert.rs") { Webpki.distrusted(files("include_bytes!(\"data/a.der\")"), "9.9.8") }
    }

    /**
     * One ustar entry: a GNU header for [name] of [type] (a POSIX one when [prefix] is set), with its checksum, and
     * [data] padded to whole blocks.
     */
    private fun entry(
        name: String,
        data: ByteArray,
        type: Char = '0',
        size: String = "%011o".format(data.size),
        prefix: String? = null,
    ): ByteArray {
        val h = ByteArray(512)
        name.encodeToByteArray().copyInto(h, 0)
        size.encodeToByteArray().copyInto(h, 124)
        h[156] = type.code.toByte()
        (if (prefix == null) "ustar  \u0000" else "ustar\u000000").encodeToByteArray().copyInto(h, 257)
        prefix?.encodeToByteArray()?.copyInto(h, 345)
        " ".repeat(8).encodeToByteArray().copyInto(h, 148)
        "%06o\u0000 ".format(h.sumOf { it.toInt() and 0xff }).encodeToByteArray().copyInto(h, 148)
        return h + data + ByteArray((512 - data.size % 512) % 512)
    }

    @Test
    fun `data-path (dl3) the crate's tar is read only when every header checks out`() {
        val end = ByteArray(1024)
        assertEquals(
            mapOf("a/b" to listOf<Byte>(7), "a/very/long" to listOf<Byte>(8)),
            CrateArchive
                .files(
                    gzip(
                        entry("a/b", byteArrayOf(7)) + entry("a", ByteArray(0), '5') +
                            entry("a/link", ByteArray(0), '2') +
                            entry("././@LongLink", "a/very/long\u0000".encodeToByteArray(), 'L') +
                            entry("x", byteArrayOf(8)) +
                            end,
                    ),
                ).mapValues { it.value.toList() },
        )
        fails("pax header") { CrateArchive.files(gzip(entry("pax", "16 path=a/pax\n".encodeToByteArray(), 'x') + end)) }
        // A POSIX path is prefix/name: an unrelated prefix never stands in for the path the job looks up.
        assertEquals(
            setOf("other/rustls-webpki-9.9.9/src/verify_cert.rs", "plain/name"),
            CrateArchive
                .files(
                    gzip(
                        entry("rustls-webpki-9.9.9/src/verify_cert.rs", byteArrayOf(1), prefix = "other") +
                            entry("plain/name", byteArrayOf(2), prefix = "") +
                            end,
                    ),
                ).keys,
        )
        fails("two entries named alike") {
            CrateArchive.files(
                gzip(entry("b", byteArrayOf(1), prefix = "a") + entry("a/b", byteArrayOf(2)) + end),
            )
        }
        fails("two entries named alike") {
            CrateArchive.files(
                gzip(entry("a", byteArrayOf(1)) + entry("a", byteArrayOf(2)) + end),
            )
        }
        fails("ends without its end blocks") { CrateArchive.files(gzip(entry("a", byteArrayOf(1)))) }
        fails("runs past the archive") { CrateArchive.files(gzip(entry("a", ByteArray(600)).copyOf(1024))) }
        fails("is not gzip") { CrateArchive.files(byteArrayOf(1, 2, 3)) }
        val tar = gunzip(crate())
        fails("header checksum") { CrateArchive.files(gzip(tar.copyOf().also { it[3] = (it[3] + 1).toByte() })) }
        fails("not a ustar header") { CrateArchive.files(gzip(tar.copyOf().also { it[257] = 'v'.code.toByte() })) }
        fails("not octal") { CrateArchive.files(gzip(entry("a", byteArrayOf(1), size = "00000000009") + end)) }
        fails("unpacks to more than") { CrateArchive.files(gzip(ByteArray(CrateArchive.MAX_UNPACKED + 1))) }
    }

    /** A `.crate` of rustls-webpki [v] with [files] under its root, and the index line naming its checksum. */
    private fun crate(
        v: String,
        vararg files: Pair<String, ByteArray>,
    ): Map<String, ByteArray> {
        val crate =
            gzip(
                files.fold(ByteArray(0)) { acc, (name, data) -> acc + entry("rustls-webpki-$v/$name", data) } +
                    ByteArray(1024),
            )
        val line = """{"name":"rustls-webpki","vers":"$v","cksum":"${sha256(crate).hex()}","yanked":false}""" + "\n"
        return mapOf(Webpki.INDEX_URL to line.encodeToByteArray(), Webpki.crateUrl(v) to crate)
    }

    private val isc: ByteArray get() = CrateArchive.files(crate()).getValue("rustls-webpki-0.103.17/LICENSE")

    @Test
    fun `data-path (dl3) an entry only webpki lists reaches the file, wrapped as a SEQUENCE`() {
        val spki = ByteArray(40) { (it * 7).toByte() }
        val source =
            "pub(crate) const DISTRUSTED_SPKIS: &[&[u8]] = &[include_bytes!(\"data/x.der\")];"
                .encodeToByteArray()
        val out =
            job(
                crate("9.0.0", "src/verify_cert.rs" to source, "src/data/x.der" to spki, "LICENSE" to isc),
            ).build(version, null)
        // The SEQUENCE TLV by hand: tag 0x30, the short-form length 40, the contents.
        val expected = sha256(byteArrayOf(0x30, 40) + spki).hex()
        assertEquals(110, out.entries.size)
        assertTrue("\"$expected\"" in out.file.decodeToString())
        assertEquals("9.0.0", out.inputs.webpkiVersion)
    }

    @Test
    fun `data-path (dl3) each input's licence is checked on its own`() {
        val chromium = Chromium.fileUrl(RecordedInputs.COMMIT, Chromium.LICENSE)
        fails("Chromium's LICENSE is empty") { job(mapOf(chromium to ByteArray(0))).build(version, null) }
        fails("Chromium's LICENSE is empty") {
            job(
                mapOf(chromium to Base64.getEncoder().encode("//\n// \n".encodeToByteArray())),
            ).build(version, null)
        }
        val mit =
            Base64.getEncoder().encode(
                "Permission is hereby granted, free of charge, to any person".encodeToByteArray(),
            )
        fails("Chromium's LICENSE no longer holds the terms") { job(mapOf(chromium to mit)).build(version, null) }
        val source =
            "pub(crate) const DISTRUSTED_SPKIS: &[&[u8]] = &[include_bytes!(\"data/x.der\")];"
                .encodeToByteArray()

        fun webpki(licence: ByteArray) =
            crate(
                "9.0.0",
                "src/verify_cert.rs" to source,
                "src/data/x.der" to byteArrayOf(1),
                "LICENSE" to licence,
            )
        fails("rustls-webpki's LICENSE is empty") { job(webpki(ByteArray(0))).build(version, null) }
        fails("rustls-webpki's LICENSE no longer holds the terms") {
            job(webpki(Base64.getDecoder().decode(mit))).build(version, null)
        }
        fails("the .crate holds no LICENSE") {
            job(
                crate(
                    "9.0.0",
                    "src/verify_cert.rs" to source,
                    "src/data/x.der" to byteArrayOf(1),
                ),
            ).build(version, null)
        }
    }

    @Test
    fun `data-path (dl3) inputs mutated at random fail the job, never anything else`() {
        val random = Random(525)
        val inc = Files.readAllBytes(corpus.resolve("chromium-87c0b533/cert_verify_proc_blocklist.inc"))
        val tar = gunzip(crate())
        repeat(300) {
            val i =
                inc.copyOf().also { b ->
                    repeat(1 + random.nextInt(4)) {
                        b[random.nextInt(b.size)] =
                            random.nextInt(256).toByte()
                    }
                }
            val t =
                tar.copyOf().also { b ->
                    repeat(1 + random.nextInt(4)) {
                        b[random.nextInt(b.size)] =
                            random.nextInt(256).toByte()
                    }
                }
            for (attempt in listOf({
                Chromium.blockList(i)
            }, { Webpki.distrusted(CrateArchive.files(gzip(t)), RecordedInputs.VERSION) })) {
                try {
                    attempt()
                } catch (_: DenylistJobException) {
                    // The only failure the job reports.
                }
            }
        }
        // A whole run over mutated Gitiles text fails the same way.
        val b64 = Base64.getEncoder().encode(inc.copyOf().also { it[inc.size / 3] = '{'.code.toByte() })
        try {
            job(mapOf(Chromium.fileUrl(RecordedInputs.COMMIT, Chromium.INC) to b64)).build(version, null)
        } catch (_: DenylistJobException) {
            // Refused, as it should be when the shape breaks.
        }
    }
}

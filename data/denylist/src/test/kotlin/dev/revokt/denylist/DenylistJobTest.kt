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
 * self-load, the previous release's comparison and the predicate (docs/attestation/denylist-v2.md).
 */
class DenylistJobTest {
    private val corpus: Path =
        Path.of(
            requireNotNull(System.getProperty("revokt.denylistCorpus")) {
                "-Drevokt.denylistCorpus"
            },
        )
    private val version = "2026.12.06"
    private val history: ByteArray =
        Files.readAllBytes(Path.of(requireNotNull(System.getProperty("revokt.distrustHistory"))))

    private fun job(overrides: Map<String, ByteArray> = emptyMap()) =
        DenylistJob(RecordedInputs(corpus, overrides), RecordedInputs.PINS, history)

    /** A last release whose denylist is [denylist], its other files those of a run a week before. */
    private fun release(denylist: ByteArray): PreviousRelease {
        val before = job().build("2026.11.30", null)
        return PreviousRelease(denylist, before.distrust.file, before.licence)
    }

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
        assertFalse(job().build(version, release(older)).publish)
        val text = older.decodeToString()
        val dropped = text.replace(Regex(""""spkiSha256":\["[0-9a-f]{64}","""), "\"spkiSha256\":[").encodeToByteArray()
        assertTrue(job().build(version, release(dropped)).publish)
        fails("the previous release's file would not load") {
            job().build(
                version,
                release(text.replace("\"denylistFormat\":1", "\"denylistFormat\":2").encodeToByteArray()),
            )
        }
        fails("is not before $version") { job().build(version, release(job().build(version, null).file)) }
        // A list that loses an entry never releases silently: an actual shrink, and a swap at the same count.
        val gone = "0".repeat(64)
        val shrink = text.replace("\"spkiSha256\":[", "\"spkiSha256\":[\"$gone\",").encodeToByteArray()
        fails("drops 1 of the previous release's entries [$gone]") { job().build(version, release(shrink)) }
        assertTrue(job().build(version, release(shrink), setOf(gone)).publish)
        val first = Regex(""""spkiSha256":\["([0-9a-f]{64})"""").find(text)!!.groupValues[1]
        val swap = text.replace("\"spkiSha256\":[\"$first\"", "\"spkiSha256\":[\"$gone\"").encodeToByteArray()
        assertEquals(DenylistFile.parse(older).spkiSha256.size, DenylistFile.parse(swap).spkiSha256.size)
        fails("drops 1 of the previous release's entries [$gone]") { job().build(version, release(swap)) }
        fails("and the allowed removals are [$first]") { job().build(version, release(swap), setOf(first)) }
        assertTrue(job().build(version, release(swap), setOf(gone)).publish)
        fails("drops 0 of the previous release's entries") { job().build(version, release(older), setOf(gone)) }
        fails("there is no previous release") { job().build(version, null, setOf(gone)) }
        fails("is not before $version") { job().build(version, release(job().build("2026.12.07", null).file)) }
    }

    @Test
    fun `data-path (dl3) the previous file is read from the released jar`() {
        val dir = Files.createTempDirectory("denylist-prev")
        try {
            val out = job().build("2026.11.30", null)
            val entries =
                mapOf(
                    DenylistJob.RESOURCE to out.file,
                    Distrust.RESOURCE to out.distrust.file,
                    "META-INF/LICENSE-DATA" to out.licence,
                )

            fun jar(
                name: String,
                held: Map<String, ByteArray>,
            ): Path =
                dir.resolve(name).also { path ->
                    ZipOutputStream(Files.newOutputStream(path)).use { z ->
                        for ((entry, bytes) in held) {
                            z.putNextEntry(ZipEntry(entry))
                            z.write(bytes)
                            z.closeEntry()
                        }
                    }
                }
            val read = PreviousRelease.of(jar("prev.jar", entries))
            assertContentEquals(out.file, read.denylist)
            assertContentEquals(out.distrust.file, read.distrust)
            assertContentEquals(out.distrust.copying, read.nssLicence(RecordedInputs.NSS_COMMIT))
            for (name in entries.keys) {
                fails("holds no $name") { PreviousRelease.of(jar("less.jar", entries - name)) }
            }
            Files.write(dir.resolve("empty.jar"), ByteArray(0))
            fails("the previous jar") { PreviousRelease.of(dir.resolve("empty.jar")) }
            ZipOutputStream(Files.newOutputStream(dir.resolve("other.jar"))).use { z ->
                z.putNextEntry(ZipEntry("revokt/seed-compat.zip"))
            }
            fails("holds no revokt/denylist.json") { PreviousRelease.of(dir.resolve("other.jar")) }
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
        assertTrue(
            ""","entries":109,"distrust":{"distrustFormat":1,"date":"$version","file":{"name":"revokt/dis""" in text,
        )
        val distrust = p["distrust"] as JsonObject
        assertEquals(sha256(out.distrust.file).hex(), str((distrust["file"] as JsonObject)["sha256"]))
        assertEquals(json(out.distrust.file)["inputs"], distrust["inputs"])
        assertTrue(text.endsWith(""","entries":33}}""" + "\n"), text)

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
    fun `data-path (dl3) a run that fails writes nothing, and one that succeeds writes its outputs`() {
        val dir = Files.createTempDirectory("denylist-out")
        try {
            val args = mapOf("--version" to version, "--out" to dir.toString())
            assertEquals(0, run(job(), args))
            assertEquals(
                setOf("denylist.json", "distrust.json", "LICENSE-DATA", "predicate.json", "publish", "held"),
                dir.toFile().list()!!.toSet(),
            )
            assertEquals("true\n", Files.readString(dir.resolve("publish")))
            assertEquals("", Files.readString(dir.resolve("held")))
            assertEquals(1, run(job(mapOf(Webpki.crateUrl(RecordedInputs.VERSION) to ByteArray(1))), args))
            assertEquals(emptyList(), dir.toFile().list()!!.toList())
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun `data-path (dl3) a response body is read whole within its deadline and its cap, or the run fails`() {
        assertContentEquals(
            byteArrayOf(1, 2),
            readWithin(byteArrayOf(1, 2).inputStream(), 2, java.time.Duration.ofSeconds(5), "GET x"),
        )
        fails("GET x is over 2 bytes") {
            readWithin(byteArrayOf(1, 2, 3).inputStream(), 2, java.time.Duration.ofSeconds(5), "GET x")
        }
        // A server that sends the headers and then stalls: the pipe is never written.
        val stalled = java.io.PipedInputStream(java.io.PipedOutputStream())
        fails(
            "GET x did not finish within PT0.2S",
        ) { readWithin(stalled, 2, java.time.Duration.ofMillis(200), "GET x") }
        val broken =
            object : java.io.InputStream() {
                override fun read(): Int = throw java.io.IOException("reset")
            }
        fails("GET x failed while reading: java.io.IOException") {
            readWithin(broken, 2, java.time.Duration.ofSeconds(5), "GET x")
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
                        entry("a/b", byteArrayOf(7)) + entry("a/", ByteArray(0), '5') +
                            entry("././@LongLink", "a/very/long\u0000".encodeToByteArray(), 'L') +
                            entry("x", byteArrayOf(8)) +
                            end,
                    ),
                ).mapValues { it.value.toList() },
        )
        // Only files, directories and long names, as Cargo unpacks: no link, device, fifo or pax header.
        for (type in listOf('1', '2', '3', '4', '6', '7', 'x', 'g', 'K', 'S')) {
            fails("no file or directory") { CrateArchive.files(gzip(entry("a/link", ByteArray(0), type) + end)) }
        }
        // A directory never shares a file's path, two directories never share one, and no file sits inside a file.
        val named = "two entries named alike"
        fails(named) { CrateArchive.files(gzip(entry("a", byteArrayOf(1)) + entry("a/", ByteArray(0), '5') + end)) }
        fails(named) { CrateArchive.files(gzip(entry("a/", ByteArray(0), '5') + entry("a", byteArrayOf(1)) + end)) }
        fails(named) { CrateArchive.files(gzip(entry("a/", ByteArray(0), '5') + entry("a", ByteArray(0), '5') + end)) }
        fails("inside another file's path") {
            CrateArchive.files(
                gzip(entry("a", byteArrayOf(1)) + entry("a/b", byteArrayOf(2)) + end),
            )
        }
        fails("not canonical") { CrateArchive.files(gzip(entry("a/../b/", ByteArray(0), '5') + end)) }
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
        // A member path is canonical, so two spellings never name one file Cargo would unpack once.
        val alias = entry("c-1/src/verify_cert.rs", byteArrayOf(1)) + entry("c-1/src/./verify_cert.rs", byteArrayOf(2))
        fails("not canonical") { CrateArchive.files(gzip(alias + end)) }
        for (path in listOf("a//b", "a/../b", "../b", "/b", "a\\b", "a/", "")) {
            fails("not canonical") { CrateArchive.files(gzip(entry(path, byteArrayOf(1)) + end)) }
        }
        fails("not canonical") { CrateArchive.files(gzip(entry("", byteArrayOf(1), prefix = "") + end)) }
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

    /** The recorded crate's files, as release [v], with [changes] applied (a null removes the file). */
    private fun release(
        v: String,
        vararg changes: Pair<String, ByteArray?>,
    ): Map<String, ByteArray> {
        val files =
            CrateArchive
                .files(
                    crate(),
                ).mapKeys { it.key.removePrefix("rustls-webpki-${RecordedInputs.VERSION}/") }
                .toMutableMap()
        for ((name, bytes) in changes) if (bytes == null) files.remove(name) else files[name] = bytes
        return crate(v, *files.toList().toTypedArray())
    }

    private val isc: ByteArray get() = CrateArchive.files(crate()).getValue("rustls-webpki-0.103.17/LICENSE")

    @Test
    fun `data-path (dl3) webpki's list is the pinned one, checked file by file against the newest release`() {
        // The same files under a newer version: the pinned hashes, and the version read recorded.
        val same = job(release("9.0.0")).build(version, null)
        assertEquals(109, same.entries.size)
        assertEquals("9.0.0", same.inputs.webpkiVersion)
        assertTrue(WebpkiPin.ENTRIES.all { it.spkiSha256 in same.entries })
        // Any changed or missing file fails, naming the version and every file.
        val der = "src/" + WebpkiPin.ENTRIES[2].file
        val other = "src/" + WebpkiPin.ENTRIES[7].file
        val pinned = "differs from the pinned ${WebpkiPin.VERSION} in"
        fails("rustls-webpki 9.0.0 $pinned src/verify_cert.rs:") {
            job(release("9.0.0", "src/verify_cert.rs" to "// changed\n".encodeToByteArray())).build(version, null)
        }
        fails(
            "rustls-webpki 9.0.0 $pinned $der:",
        ) { job(release("9.0.0", der to byteArrayOf(0x30, 0))).build(version, null) }
        fails("rustls-webpki 9.0.0 $pinned $der, $other:") {
            job(release("9.0.0", der to null, other to ByteArray(1))).build(version, null)
        }
        // The SPKI hashes are those of the pinned files, each wrapped as a SEQUENCE, computed here independently.
        val files = CrateArchive.files(crate())
        for (entry in WebpkiPin.ENTRIES) {
            val content = files.getValue("rustls-webpki-${RecordedInputs.VERSION}/src/${entry.file}")
            assertEquals(entry.fileSha256, sha256(content).hex())
            val n = content.size
            val length =
                when {
                    n < 0x80 -> byteArrayOf(n.toByte())
                    n < 0x100 -> byteArrayOf(0x81.toByte(), n.toByte())
                    else -> byteArrayOf(0x82.toByte(), (n shr 8).toByte(), n.toByte())
                }
            assertEquals(entry.spkiSha256, sha256(byteArrayOf(0x30) + length + content).hex())
        }
        assertEquals(
            sha256(files.getValue("rustls-webpki-${RecordedInputs.VERSION}/src/verify_cert.rs")).hex(),
            WebpkiPin.VERIFY_CERT_SHA256,
        )
        // webpki's hashes reach the file even when Chromium's list lacks them.
        val inc = Files.readAllBytes(corpus.resolve("chromium-87c0b533/cert_verify_proc_blocklist.inc"))
        val rows = Chromium.blockList(inc).filterNot { it.hex() in WebpkiPin.ENTRIES.map { e -> e.spkiSha256 } }
        assertEquals(101, rows.size)
        val reduced =
            "static constexpr uint8_t kSPKIBlockList[][crypto::hash::kSha256Size] = {\n" +
                rows.joinToString("") { r -> "{" + r.joinToString(", ") { "0x%02x".format(it) } + "},\n" } + "};\n"
        val incUrl = Chromium.fileUrl(RecordedInputs.COMMIT, Chromium.INC)
        val out = job(mapOf(incUrl to Base64.getEncoder().encode(reduced.encodeToByteArray()))).build(version, null)
        assertEquals(109, out.entries.size)
        assertTrue(WebpkiPin.ENTRIES.all { it.spkiSha256 in out.entries })
    }

    @Test
    fun `data-path (dl3) each input's licence is its pinned text, byte for byte`() {
        val chromium = Chromium.fileUrl(RecordedInputs.COMMIT, Chromium.LICENSE)
        val recorded = Files.readAllBytes(corpus.resolve("chromium-87c0b533/LICENSE"))
        val pinned = RecordedInputs.PINS.getValue("chromium")
        val empty = sha256(ByteArray(0)).hex()
        fails("Chromium's LICENSE at ${RecordedInputs.COMMIT} is not the pinned licence: pinned $pinned, read $empty") {
            job(mapOf(chromium to ByteArray(0))).build(version, null)
        }
        // A notice with one clause gone, the binary-redistribution clause, is another text.
        val cut =
            recorded.decodeToString().replace(
                "//    * Redistributions in binary form must reproduce the above\n",
                "",
            )
        assertTrue(cut.length < recorded.size)
        fails("is not the pinned licence") {
            job(mapOf(chromium to Base64.getEncoder().encode(cut.encodeToByteArray()))).build(version, null)
        }

        fun webpki(licence: ByteArray) = release("9.0.0", "LICENSE" to licence)
        val isc = this.isc
        val webpkiPin = RecordedInputs.PINS.getValue("rustls-webpki")
        val nssPin = RecordedInputs.PINS.getValue("nss")
        fails("rustls-webpki 9.0.0's LICENSE is not the pinned licence: pinned $webpkiPin, read $empty") {
            job(webpki(ByteArray(0))).build(version, null)
        }
        // The notice-retention condition gone.
        val retention =
            isc.decodeToString().replace(
                "provided that the above\ncopyright notice and this permission notice appear in all copies",
                "",
            )
        assertTrue(retention.length < isc.size)
        fails("is not the pinned licence") { job(webpki(retention.encodeToByteArray())).build(version, null) }
        assertEquals(109, job(webpki(isc)).build(version, null).entries.size)
        fails("no licence pin for rustls-webpki") {
            DenylistJob(RecordedInputs(corpus), mapOf("chromium" to pinned), history).build(version, null)
        }
        fails("the .crate holds no LICENSE") { job(release("9.0.0", "LICENSE" to null)).build(version, null) }
        // LICENSE-DATA holds each text byte for byte after a heading stating its length.
        val release = job().build(version, null)
        val text = String(release.licence, Charsets.ISO_8859_1)
        assertTrue("under BSD-3-Clause, LICENSE (${recorded.size} bytes):\n\n" in text, text)
        assertTrue(String(recorded, Charsets.ISO_8859_1) in text)
        assertTrue(String(isc, Charsets.ISO_8859_1) in text)
        assertTrue(text.endsWith(String(release.distrust.copying, Charsets.ISO_8859_1)))
        assertEquals(RecordedInputs.PINS, DenylistArgs.pins("chromium=$pinned,rustls-webpki=$webpkiPin,nss=$nssPin"))
        assertEquals(null, DenylistArgs.pins("chromium=$pinned"))
        assertEquals(null, DenylistArgs.pins("chromium=$pinned,rustls-webpki=${webpkiPin.uppercase()},nss=$nssPin"))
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
            }, { Webpki.pinned(CrateArchive.files(gzip(t)), RecordedInputs.VERSION) })) {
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

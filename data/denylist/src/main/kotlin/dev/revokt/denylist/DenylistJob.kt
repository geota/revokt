// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// detekt 1.23 cannot read the 2.4 stdlib's metadata and reports the code after a call returning Nothing as unreachable
// (as in revokt-engine's SeedJob); kotlinc's own check holds.
@file:Suppress("UnreachableCode")

package dev.revokt.denylist

import dev.revokt.RevoktLimits
import dev.revokt.engine.denylist.DenylistFile
import dev.revokt.engine.denylist.DenylistMalformedException
import dev.revokt.engine.distrust.DistrustFile
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.util.zip.ZipException
import java.util.zip.ZipFile

/** GETs [url] and returns its body, at most [maxBytes]; anything but a whole 200 response throws. */
internal fun interface Fetch {
    fun get(
        url: String,
        maxBytes: Int,
    ): ByteArray
}

/** The inputs a file names (onecrl.md §3 "The artifact"), each verified in the run that read it. */
internal data class DenylistInputs(
    val chromiumCommit: String,
    val chromiumSha256: String,
    val webpkiVersion: String,
    val webpkiCksum: String,
) {
    /** The file's `inputs` member, compact, in the spec's member order. */
    fun json(): String =
        """[{"name":"${DenylistJob.CHROMIUM}","commit":"$chromiumCommit","sha256":"$chromiumSha256"},""" +
            """{"name":"${Webpki.NAME}","version":"$webpkiVersion","cksum":"$webpkiCksum"}]"""
}

/**
 * What one run produced: [file], `/revokt/denylist.json`; [distrust], `/revokt/distrust.json`; [licence],
 * `META-INF/LICENSE-DATA`; [predicate], the docs/attestation/denylist-v2.md predicate; [publish], whether the entries of
 * either file differ from the previous release's.
 */
internal class DenylistOutput(
    val file: ByteArray,
    val distrust: DistrustOutput,
    val licence: ByteArray,
    val predicate: ByteArray,
    val entries: List<String>,
    val inputs: DenylistInputs,
    val publish: Boolean,
)

/** The last release's files, from its jar [jar] (already verified by its attestations, release-seed.yml). */
internal class PreviousRelease(
    val denylist: ByteArray,
    val distrust: ByteArray,
    private val licences: ByteArray,
) {
    /** NSS's licence at [commit], the last section of the jar's `LICENSE-DATA`, whose heading states its length. */
    fun nssLicence(commit: String): ByteArray {
        val heading = Regex(Regex.escape(DenylistJob.nssHeading(commit)) + """ \(([0-9]{1,9}) bytes\):\n\n""")
        val found = heading.findAll(String(licences, Charsets.ISO_8859_1)).lastOrNull()
        val start = found?.let { it.range.last + 1 }
        if (start == null || licences.size - start != found.groupValues[1].toInt()) {
            fail("the previous jar's LICENSE-DATA does not end with NSS's licence")
        }
        return licences.copyOfRange(start, licences.size)
    }

    companion object {
        /** [jar]'s files; a jar without one of them is none this job made. */
        fun of(jar: Path): PreviousRelease =
            try {
                ZipFile(jar.toFile()).use { z ->
                    fun read(name: String): ByteArray {
                        val entry = z.getEntry(name) ?: fail("the previous jar holds no $name")
                        return z.getInputStream(entry).use { it.readNBytes(RevoktLimits.MAX_JSON_BYTES.toInt() + 1) }
                    }
                    PreviousRelease(read(DenylistJob.RESOURCE), read(Distrust.RESOURCE), read("META-INF/LICENSE-DATA"))
                }
            } catch (e: ZipException) {
                fail("the previous jar is not a jar", e)
            } catch (e: IOException) {
                fail("the previous jar cannot be read: ${e::class.java.name}", e)
            }
    }
}

/**
 * The weekly denylist job (onecrl.md §3, B152): reads Chromium's `main` and rustls-webpki's newest release through
 * [fetch], verifies the `.crate` against its index checksum, reads Chromium's list and checks webpki's against its pin
 * ([WebpkiPin]), writes the union as compact JSON, and
 * accepts the file only when the engine's own loader ([DenylistFile.parse]) loads it to exactly that union and date.
 * [Distrust] writes the distrust dates beside it, from NSS and what [history] reads, `distrust-history.json`.
 * The output is a function of the inputs it names and the version alone, so a rebuild from them is byte-identical.
 * [licencePins] holds the SHA-256 of each input's licence text the maintainer approved, by input name (B173).
 */
internal class DenylistJob(
    private val fetch: Fetch,
    private val licencePins: Map<String, String>,
    private val history: () -> ByteArray,
    private val log: (String) -> Unit = {},
) {
    /**
     * The file of [version] (`YYYY.MM.DD`, the run's UTC date), compared with [previous], the last release.
     * [allowRemoval] is the maintainer's override for a release that drops entries: exactly the dropped hashes (B173).
     */
    fun build(
        version: String,
        previous: PreviousRelease?,
        allowRemoval: Set<String>? = null,
    ): DenylistOutput {
        val commit = Chromium.commit(fetch.get(Chromium.MAIN_URL, MAX_SMALL))
        val inc = Chromium.decodeText(fetch.get(Chromium.fileUrl(commit, Chromium.INC), MAX_TEXT), Chromium.INC)
        val chromiumLicence =
            Chromium.decodeText(
                fetch.get(Chromium.fileUrl(commit, Chromium.LICENSE), MAX_TEXT),
                "Chromium's LICENSE",
            )
        val chromium = Chromium.blockList(inc)
        log("chromium $commit: ${chromium.size} kSPKIBlockList entries")

        val release = Webpki.newest(fetch.get(Webpki.INDEX_URL, MAX_INDEX))
        val crate = fetch.get(Webpki.crateUrl(release.version), MAX_CRATE)
        val cksum = sha256(crate).hex()
        if (cksum != release.cksum) fail("the ${Webpki.NAME} ${release.version} .crate fails its index checksum")
        val files = CrateArchive.files(crate)
        val webpki = Webpki.pinned(files, release.version)
        val webpkiLicence = files["${Webpki.NAME}-${release.version}/LICENSE"] ?: fail("the .crate holds no LICENSE")
        log("${Webpki.NAME} ${release.version}: ${webpki.size} DISTRUSTED_SPKIS entries")

        val entries = (chromium.map { it.hex() } + webpki).toSortedSet().toList()
        val inputs = DenylistInputs(commit, sha256(inc).hex(), release.version, release.cksum)
        val file = fileBytes(version, inputs, entries)
        val loaded = selfLoad(file, version, entries)
        if (previous == null &&
            allowRemoval != null
        ) {
            fail("an allowed removal names entries but there is no previous release")
        }
        val changed = previous == null || changed(previous.denylist, version, loaded, allowRemoval.orEmpty())
        checkLicence(chromiumLicence, CHROMIUM, "Chromium's LICENSE at $commit", licencePins)
        checkLicence(webpkiLicence, Webpki.NAME, "${Webpki.NAME} ${release.version}'s LICENSE", licencePins)
        val distrust = Distrust(fetch, licencePins, history, log).build(version, previous)
        val licence = licence(version, inputs, chromiumLicence, webpkiLicence, distrust)
        val predicate = predicate(version, file, inputs, entries.size, distrust)
        return DenylistOutput(file, distrust, licence, predicate, entries, inputs, changed || distrust.publish)
    }

    companion object {
        const val MAX_SMALL: Int = 64 shl 10
        const val MAX_TEXT: Int = 4 shl 20
        const val MAX_INDEX: Int = 16 shl 20
        const val MAX_CRATE: Int = 16 shl 20

        /** The jar entry of the file, which the engine's loader reads. */
        const val RESOURCE: String = "revokt/denylist.json"

        /** onecrl.md §3: compact JSON with `denylistFormat`, `date`, `inputs` and `spkiSha256`, in that order. */
        fun fileBytes(
            version: String,
            inputs: DenylistInputs,
            entries: List<String>,
        ): ByteArray =
            (
                """{"denylistFormat":${DenylistFile.FORMAT},"date":"$version","inputs":${inputs.json()},""" +
                    """"spkiSha256":[${entries.joinToString(",") { "\"$it\"" }}]}"""
            ).encodeToByteArray()

        /** The loader's rules (onecrl.md §3 "Loading") hold of [file], and it loads to [version] and [entries] exactly. */
        fun selfLoad(
            file: ByteArray,
            version: String,
            entries: List<String>,
        ): DenylistFile {
            val loaded =
                try {
                    DenylistFile.parse(file, RevoktLimits.MAX_JSON_BYTES)
                } catch (e: DenylistMalformedException) {
                    fail("the file would not load: ${e.message}", e)
                }
            if (loaded.date != version) fail("the file loads with date ${loaded.date}, not $version")
            val loadedEntries = loaded.spkiSha256.map { it.hex() }
            val same = loadedEntries.toSet() == entries.toSet() && loadedEntries.size == entries.size
            if (!same) fail("the file loads to other entries than the union")
            return loaded
        }

        /**
         * Whether [loaded]'s entries differ from [previous]'s, the last release's file, which must itself load and be
         * older than [version]: a previous release the loader would refuse fails the job.
         */
        fun changed(
            previous: ByteArray,
            version: String,
            loaded: DenylistFile,
            allowRemoval: Set<String> = emptySet(),
        ): Boolean {
            val old =
                try {
                    DenylistFile.parse(previous, RevoktLimits.MAX_JSON_BYTES)
                } catch (e: DenylistMalformedException) {
                    fail("the previous release's file would not load: ${e.message}", e)
                }
            if (old.date >= version) fail("the previous release's date ${old.date} is not before $version")
            // A list that loses an entry, even one a new entry replaces, never releases silently (B173): the run fails
            // and names the dropped hashes, unless the maintainer names exactly those.
            val removed = (old.spkiSha256 - loaded.spkiSha256).map { it.hex() }.toSortedSet()
            if (removed != allowRemoval.toSortedSet()) {
                fail(
                    "the new list drops ${removed.size} of the previous release's entries ${removed.joinToString(
                        ",",
                        "[",
                        "]",
                    )}, " +
                        "and the allowed removals are ${allowRemoval.sorted().joinToString(
                            ",",
                            "[",
                            "]",
                        )}: a maintainer names exactly " +
                        "the dropped entries with -Prevokt.denylistAllowRemoval to release it",
                )
            }
            return old.spkiSha256 != loaded.spkiSha256
        }

        /** The input names [DenylistInputs] gives, which key the licence pins. */
        const val CHROMIUM: String = "chromium"

        /**
         * [text], input [name]'s licence, is the text the maintainer approved: its SHA-256 is the pin. A notice that
         * changed in any byte stops the run, naming the input and both hashes, until the maintainer reviews the new
         * terms and re-pins it (B173).
         */
        fun checkLicence(
            text: ByteArray,
            name: String,
            what: String,
            pins: Map<String, String>,
        ) {
            val pinned = pins[name] ?: fail("no licence pin for $name")
            val read = sha256(text).hex()
            if (read != pinned) {
                fail(
                    "$what is not the pinned licence: pinned $pinned, read $read; review its terms and re-pin it (DataArtifacts.DENYLIST_LICENCE_PINS)",
                )
            }
        }

        /** docs/attestation/denylist-v2.md: the predicate's fields, each the files' own. */
        fun predicate(
            version: String,
            file: ByteArray,
            inputs: DenylistInputs,
            entries: Int,
            distrust: DistrustOutput,
        ): ByteArray =
            (
                """{"version":"$version","denylistFormat":${DenylistFile.FORMAT},"file":${named(RESOURCE, file)},""" +
                    """"inputs":${inputs.json()},"entries":$entries,""" +
                    """"distrust":{"distrustFormat":${DistrustFile.FORMAT},"date":"${distrust.date}",""" +
                    """"file":${named(Distrust.RESOURCE, distrust.file)},"inputs":${distrust.inputs.json()},""" +
                    """"entries":${distrust.entries}}}""" + "\n"
            ).encodeToByteArray()

        private fun named(
            resource: String,
            file: ByteArray,
        ): String = """{"name":"$resource","sha256":"${sha256(file).hex()}"}"""

        /** The heading of NSS's licence, up to its length. */
        fun nssHeading(commit: String): String =
            "\n${Nss.NAME} $commit, ${Nss.CERTDATA} (CKA_NSS_SERVER_DISTRUST_AFTER), under MPL-2.0, ${Nss.COPYING}"

        /**
         * `META-INF/LICENSE-DATA`: each input with the licence its source carries, read at the version the file names,
         * byte for byte after a heading that states its length, so the jar's verifier can check each one on its own.
         */
        fun licence(
            version: String,
            inputs: DenylistInputs,
            chromium: ByteArray,
            webpki: ByteArray,
            distrust: DistrustOutput,
        ): ByteArray {
            val head =
                "revokt-denylist $version holds SHA-256 hashes of the SubjectPublicKeyInfos these inputs list,\n" +
                    "and the dates NSS gives some of them, each under its licence below.\n\n" +
                    "$CHROMIUM ${inputs.chromiumCommit}, ${Chromium.INC} (kSPKIBlockList), under BSD-3-Clause, " +
                    "LICENSE (${chromium.size} bytes):\n\n"
            val middle =
                "\n${Webpki.NAME} ${inputs.webpkiVersion}, src/verify_cert.rs (DISTRUSTED_SPKIS), under ISC, " +
                    "LICENSE (${webpki.size} bytes):\n\n"
            val last = nssHeading(distrust.inputs.nssCommit) + " (${distrust.copying.size} bytes):\n\n"
            return head.encodeToByteArray() + chromium + middle.encodeToByteArray() + webpki +
                last.encodeToByteArray() + distrust.copying
        }

        /**
         * Writes [output] to [dir] as [DenylistOutput]'s files, `held` why the distrust dates are the last release's or empty, each through a temporary file. Call [clear] before
         * the run, so a run that fails leaves none of them.
         */
        fun write(
            dir: Path,
            output: DenylistOutput,
        ) {
            Files.createDirectories(dir)
            for ((name, bytes) in files(output)) {
                val tmp = Files.createTempFile(dir, ".$name", ".tmp")
                Files.write(tmp, bytes)
                Files.move(tmp, dir.resolve(name), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
            }
        }

        /** Deletes the job's outputs from [dir]. */
        fun clear(dir: Path) {
            for (name in NAMES) Files.deleteIfExists(dir.resolve(name))
        }

        private val NAMES =
            listOf("denylist.json", "distrust.json", "LICENSE-DATA", "predicate.json", "publish", "held")

        private fun files(output: DenylistOutput): List<Pair<String, ByteArray>> =
            NAMES.zip(
                listOf(
                    output.file,
                    output.distrust.file,
                    output.licence,
                    output.predicate,
                    "${output.publish}\n".encodeToByteArray(),
                    output.distrust.held
                        ?.let { "$it\n" }
                        .orEmpty()
                        .encodeToByteArray(),
                ),
            )
    }
}

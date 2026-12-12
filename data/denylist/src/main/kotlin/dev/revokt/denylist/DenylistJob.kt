// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

// detekt 1.23 cannot read the 2.4 stdlib's metadata and reports the code after a call returning Nothing as unreachable
// (as in revokt-engine's SeedJob); kotlinc's own check holds.
@file:Suppress("UnreachableCode")

package dev.revokt.denylist

import dev.revokt.RevoktLimits
import dev.revokt.engine.denylist.DenylistFile
import dev.revokt.engine.denylist.DenylistMalformedException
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
        """[{"name":"chromium","commit":"$chromiumCommit","sha256":"$chromiumSha256"},""" +
            """{"name":"${Webpki.NAME}","version":"$webpkiVersion","cksum":"$webpkiCksum"}]"""
}

/**
 * What one run produced: [file], `/revokt/denylist.json`; [licence], `META-INF/LICENSE-DATA`; [predicate], the
 * docs/attestation/denylist-v1.md predicate; [publish], whether `spkiSha256` differs from the previous release's.
 */
internal class DenylistOutput(
    val file: ByteArray,
    val licence: ByteArray,
    val predicate: ByteArray,
    val entries: List<String>,
    val inputs: DenylistInputs,
    val publish: Boolean,
)

/**
 * The weekly denylist job (onecrl.md §3, B152): reads Chromium's `main` and rustls-webpki's newest release through
 * [fetch], verifies the `.crate` against its index checksum, extracts both lists, writes the union as compact JSON, and
 * accepts the file only when the engine's own loader ([DenylistFile.parse]) loads it to exactly that union and date.
 * The output is a function of the inputs it names and the version alone, so a rebuild from them is byte-identical.
 */
internal class DenylistJob(
    private val fetch: Fetch,
    private val log: (String) -> Unit = {},
) {
    /**
     * The file of [version] (`YYYY.MM.DD`, the run's UTC date), compared with [previous], the last release's file.
     * [allowRemoval] is the maintainer's override for a release that drops entries: exactly the dropped hashes (B173).
     */
    fun build(
        version: String,
        previous: ByteArray?,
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
        val webpki = Webpki.distrusted(files, release.version).map { sha256(derSequence(it)) }
        val webpkiLicence = files["${Webpki.NAME}-${release.version}/LICENSE"] ?: fail("the .crate holds no LICENSE")
        log("${Webpki.NAME} ${release.version}: ${webpki.size} DISTRUSTED_SPKIS entries")

        val entries = (chromium + webpki).map { it.hex() }.toSortedSet().toList()
        val inputs = DenylistInputs(commit, sha256(inc).hex(), release.version, release.cksum)
        val file = fileBytes(version, inputs, entries)
        val loaded = selfLoad(file, version, entries)
        if (previous == null &&
            allowRemoval != null
        ) {
            fail("an allowed removal names entries but there is no previous release")
        }
        val publish = previous == null || changed(previous, version, loaded, allowRemoval.orEmpty())
        checkLicence(chromiumLicence, "Chromium's LICENSE", BSD_3_CLAUSE)
        checkLicence(webpkiLicence, "${Webpki.NAME}'s LICENSE", ISC)
        val licence = licence(version, inputs, chromiumLicence, webpkiLicence)
        return DenylistOutput(file, licence, predicate(version, file, inputs, entries.size), entries, inputs, publish)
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

        /** Phrases each input's licence must hold, read with `//` and line breaks folded away. */
        val BSD_3_CLAUSE: List<String> =
            listOf(
                "Redistribution and use in source and binary forms, with or without modification, are permitted provided",
                "Neither the name of",
                "THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS \"AS IS\"",
            )
        val ISC: List<String> =
            listOf(
                "Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted",
                "THE SOFTWARE IS PROVIDED \"AS IS\" AND THE AUTHORS DISCLAIM ALL WARRANTIES",
            )

        /**
         * [text], one input's licence, is non-empty UTF-8 and still the licence the manifest declares ([phrases]); a
         * notice whose terms changed stops the run for review.
         */
        fun checkLicence(
            text: ByteArray,
            what: String,
            phrases: List<String>,
        ) {
            val folded = utf8(text, what).replace("//", " ").replace(Regex("\\s+"), " ").trim()
            if (folded.isEmpty()) fail("$what is empty")
            val missing = phrases.filterNot { it in folded }
            if (missing.isNotEmpty()) fail("$what no longer holds the terms the manifest declares: ${missing.first()}")
        }

        /** The previous release's file, from its jar [jar] (already verified by its attestations, release-seed.yml). */
        fun previousFile(jar: Path): ByteArray =
            try {
                ZipFile(jar.toFile()).use { z ->
                    val entry = z.getEntry(RESOURCE) ?: fail("the previous jar holds no $RESOURCE")
                    z.getInputStream(entry).use { it.readNBytes(RevoktLimits.MAX_JSON_BYTES.toInt() + 1) }
                }
            } catch (e: ZipException) {
                fail("the previous jar is not a jar", e)
            } catch (e: IOException) {
                fail("the previous jar cannot be read: ${e::class.java.name}", e)
            }

        /** docs/attestation/denylist-v1.md: the predicate's fields, each the file's own. */
        fun predicate(
            version: String,
            file: ByteArray,
            inputs: DenylistInputs,
            entries: Int,
        ): ByteArray =
            (
                """{"version":"$version","denylistFormat":${DenylistFile.FORMAT},""" +
                    """"file":{"name":"$RESOURCE","sha256":"${sha256(
                        file,
                    ).hex()}"},"inputs":${inputs.json()},"entries":$entries}""" +
                    "\n"
            ).encodeToByteArray()

        /** `META-INF/LICENSE-DATA`: each input with the licence its source carries, read at the version the file names. */
        fun licence(
            version: String,
            inputs: DenylistInputs,
            chromium: ByteArray,
            webpki: ByteArray,
        ): ByteArray =
            buildString {
                append(
                    "revokt-denylist $version holds SHA-256 hashes of the SubjectPublicKeyInfos these inputs list,\n",
                )
                append("each under its licence below.\n\n")
                append("chromium ${inputs.chromiumCommit}, ${Chromium.INC} (kSPKIBlockList), under BSD-3-Clause:\n\n")
                append(utf8(chromium, "Chromium's LICENSE").trimEnd('\n')).append("\n\n")
                append("${Webpki.NAME} ${inputs.webpkiVersion}, src/verify_cert.rs (DISTRUSTED_SPKIS), under ISC:\n\n")
                append(utf8(webpki, "${Webpki.NAME}'s LICENSE").trimEnd('\n')).append("\n")
            }.encodeToByteArray()

        /**
         * Writes [output] to [dir] as [DenylistOutput]'s four files, each through a temporary file. Call [clear] before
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

        private val NAMES = listOf("denylist.json", "LICENSE-DATA", "predicate.json", "publish")

        private fun files(output: DenylistOutput): List<Pair<String, ByteArray>> =
            NAMES.zip(listOf(output.file, output.licence, output.predicate, "${output.publish}\n".encodeToByteArray()))
    }
}

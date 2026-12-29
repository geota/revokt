// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.buildlogic

/**
 * The data artifacts' facts (spec §3, §6.5, §7.2; #145), in one place: the files and jars `data-artifact` writes. In 0.2
 * a seed is a GitHub release asset with attestations (#149 attaches it), not a Maven artifact: an app bundles the jar
 * itself, so `SeedSource.bundled()` finds its resource (the maintainer's decision, 2026-11-23). There is no POM; the
 * licence text travels in the jar.
 */
object DataArtifacts {
    /** The CRLite channels' wire names (`CrliteChannel.wireName`), one seed each. */
    val CHANNELS: List<String> = listOf("compat", "default")

    /** Spec §3: the data artifacts' licence text, exactly. */
    const val LICENSE = "No copyright claimed; contains Mozilla Remote Settings data"

    /** The jar entry that holds [LICENSE]. */
    const val LICENSE_ENTRY = "META-INF/LICENSE-DATA"

    /** The manifest attribute that holds [LICENSE]. */
    const val LICENSE_ATTRIBUTE = "Revokt-Data-License"

    /** The project whose internals the seed job's entry calls (`friendPaths`, #145). */
    const val ENGINE_PROJECT = ":revokt-engine"

    /** The Gradle property that carries the date version, `YYYY.MM.DD` (spec §7.2). */
    const val VERSION_PROPERTY = "revokt.seedVersion"

    /** The Gradle property that names the released seed jar `seedTimestamp<Channel>` re-verifies (#308). */
    const val SEED_JAR_PROPERTY = "revokt.seedJar"

    /** The Gradle property that names the file `seedTimestamp<Channel>` writes the verified `<ts>` to (#308). */
    const val SEED_TIMESTAMP_OUT_PROPERTY = "revokt.seedTimestampOut"

    /** The base name of [channel]'s archive and jar: `revokt-seed-<channel>.zip`, `revokt-seed-<channel>-<version>.jar`. */
    fun name(channel: String): String = "revokt-seed-$channel"

    /** `SeedSource.bundled()`'s resource for [channel], relative to the class-path root. */
    fun resource(channel: String): String = "revokt/seed-$channel.zip"

    /** The denylist job's project (onecrl.md §3, #525): `data-artifact` gives it [DenylistArtifact]'s tasks. */
    const val DENYLIST_PROJECT = ":revokt-denylist"

    /** The denylist artifact's name: `revokt-denylist-<version>.jar`. */
    const val DENYLIST_NAME = "revokt-denylist"

    /** The denylist's resource, relative to the class-path root, which the engine's `DenylistLoader` reads. */
    const val DENYLIST_RESOURCE = "revokt/denylist.json"

    /** The distrust dates' resource in the same jar, which the engine's `DistrustLoader` reads. */
    const val DISTRUST_RESOURCE = "revokt/distrust.json"

    /** The dated roots NSS no longer holds and the maintainer's corrections, in the denylist project's directory. */
    const val DISTRUST_HISTORY = "distrust-history.json"

    /** The denylist jar's [LICENSE_ATTRIBUTE]: its inputs' licences, whose texts are its [LICENSE_ENTRY]. */
    const val DENYLIST_LICENSE = "BSD-3-Clause AND ISC AND MPL-2.0; contains data from Chromium, rustls-webpki and NSS, see $LICENSE_ENTRY"

    /** The Gradle property that carries the denylist's date version, `YYYY.MM.DD`. */
    const val DENYLIST_VERSION_PROPERTY = "revokt.denylistVersion"

    /** The Gradle property that names the last released denylist jar, verified by its attestations (release-seed.yml). */
    const val PREVIOUS_DENYLIST_PROPERTY = "revokt.previousDenylistJar"

    /** The Gradle property that names the entries a release may drop, exactly, comma-separated (the maintainer's, B173). */
    const val DENYLIST_ALLOW_REMOVAL_PROPERTY = "revokt.denylistAllowRemoval"

    /**
     * The SHA-256 of each denylist input's licence text, as the maintainer approved it (B173): the job fails on any other
     * text, naming the input and both hashes, and the jar's verifier checks each section of `LICENSE-DATA` against it.
     * Re-pin only after reading the new terms.
     */
    val DENYLIST_LICENCE_PINS: Map<String, String> =
        mapOf(
            // Chromium's LICENSE (BSD-3-Clause) at 87c0b533.
            "chromium" to "368cca1106be99d39ecd32a38d8305585d802a475effb66380b91ffc9bcf709b",
            // rustls-webpki 0.103.17's LICENSE (ISC-style).
            "rustls-webpki" to "5b698ca13897be3afdb7174256fa1574f8c6892b8bea1a66dd6469d3fe27885a",
            // NSS's COPYING (MPL-2.0) at b6ab982f.
            "nss" to "a20c1a32d1f8102432360b42e932869f7c11c7cdbacf9cac554c422132af47f4",
        )

    /** [DENYLIST_LICENCE_PINS] as the job's `--licence-pins` value. */
    fun licencePins(): String = DENYLIST_LICENCE_PINS.entries.joinToString(",") { "${it.key}=${it.value}" }

    /** The job's outputs, in its output directory: the files, the licences, the predicate, whether to release, and why the
     * distrust dates are the last release's (empty when they are new). */
    const val DENYLIST_FILE = "denylist.json"
    const val DISTRUST_FILE = "distrust.json"
    const val DENYLIST_LICENSE_FILE = "LICENSE-DATA"
    const val DENYLIST_PREDICATE_FILE = "predicate.json"
    const val DENYLIST_PUBLISH_FILE = "publish"
    const val DENYLIST_HELD_FILE = "held"
    val DENYLIST_OUTPUTS: List<String> =
        listOf(DENYLIST_FILE, DISTRUST_FILE, DENYLIST_LICENSE_FILE, DENYLIST_PREDICATE_FILE, DENYLIST_PUBLISH_FILE, DENYLIST_HELD_FILE)
}

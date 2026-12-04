// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse.oracle

import org.junit.jupiter.api.DynamicTest
import org.junit.jupiter.api.TestFactory
import java.lang.reflect.InvocationTargetException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * The §9.2 replay against oracle 2 on each emulator image of the matrix (test-plan.md `CertificateFactoryReplayTest`,
 * #386), read from the image's recording: D1 and its recorded domain, D2 and D3 on `parse(encoded)`, the raw-byte
 * reference and D6, as `ConscryptReplayTest` runs them on the uber artifact, so every PR replays the images' views; and
 * the recordings themselves against the matrix and the committed corpus. The device side, which records each image and
 * fails until the committed recording is its view, is revokt-android's `CertificateFactoryReplayTest`.
 */
class AndroidImageReplayTest {
    @Test
    fun `every matrix image has its recording, at its revision, and no other image has one`() {
        val matrix = AndroidImages.matrix
        assertTrue(matrix.isNotEmpty(), "the build passed no Android images (revokt.matrixAndroid)")
        val recorded = AndroidImages.recordings.mapValues { it.value.version }
        assertEquals(
            matrix.filter { it.key !in AndroidImages.pending }.associate { it.key to it.version },
            recorded,
            "the recordings (parse/oracle/android/<key>.tsv, by @version) against gradle/oracle-matrix.properties, " +
                "but the images pending #${AndroidImages.STRICT_DER_ISSUE}; ${AndroidImages.RERECORD}",
        )
    }

    /**
     * API 28 and 31 are exempt by name until #471 (AndroidImages.pending): each is a matrix image, has no recording, and
     * the exemption fails once revokt rejects non-strict DER, #471's behaviour, so it cannot outlive the issue.
     */
    @Test
    fun `the images pending #471 are named, unrecorded, and pending only until revokt rejects non-strict DER`() {
        val keys = AndroidImages.matrix.map { it.key }.toSet()
        assertEquals(setOf("28", "31"), AndroidImages.pending.keys, "the images pending #471")
        assertTrue(keys.containsAll(AndroidImages.pending.keys), "a pending image is not in the matrix: $keys")
        assertEquals(
            emptySet(),
            AndroidImages.pending.keys intersect AndroidImages.recordings.keys,
            "pending and recorded",
        )
        assertEquals(
            false,
            AndroidImages.strictDerLanded(),
            "revokt rejects ${AndroidImages.STRICT_DER_PROBE}: #${AndroidImages.STRICT_DER_ISSUE} has landed, so " +
                "remove the pending exemption (AndroidImages.pending, the device test's replay/pending.tsv) and " +
                "commit the recordings of 28 and 31",
        )
    }

    @Test
    fun `each recording holds the committed corpus in corpus order, and its issuer store read-back`() {
        val corpus = AndroidImages.inputs.map { it.name to PlatformReplay.sha(it.der) }
        for ((key, r) in AndroidImages.recordings) {
            assertEquals(corpus, r.observations.map { it.name to it.sha256 }, "Android $key: ${AndroidImages.RERECORD}")
            assertTrue(
                r.issuerStore.size >= ISSUER_STORE_FLOOR,
                "Android $key: ${r.issuerStore.size} store certificates",
            )
            assertEquals(r.issuerStore.sorted().distinct(), r.issuerStore, "Android $key: the store lines sorted, once")
            assertTrue(
                r.fingerprint.isNotBlank() && r.apex.isNotBlank(),
                "Android $key: no fingerprint or APEX version",
            )
            // The committed file is exactly what the device's encoder writes, but its comment lines.
            val text = AndroidImages.recordingTexts.getValue(key)
            assertEquals(text.lines().filterNot { it.startsWith("#") }.joinToString("\n"), r.encode(), "Android $key")
        }
    }

    /**
     * Every test of `PlatformReplayTest` (D1, the raw-byte reference, D2 and D3, D6) on each image's recording, as
     * `ConscryptReplayTest` runs them on the uber artifact.
     */
    @TestFactory
    fun `the replay on each image's recording`(): List<DynamicTest> =
        PlatformReplay.images.flatMap { replay ->
            val t = object : PlatformReplayTest(replay, d1Floor = D1_FLOOR, d2Floor = D2_FLOOR, d6Floor = D6_FLOOR) {}
            PlatformReplayTest::class.java.methods
                .filter { it.isAnnotationPresent(Test::class.java) }
                .sortedBy { it.name }
                .map { m ->
                    DynamicTest.dynamicTest("${replay.oracle.label}: ${m.name}") {
                        try {
                            m.invoke(t)
                        } catch (e: InvocationTargetException) {
                            throw e.targetException
                        }
                    }
                }
        }

    /**
     * The recording path is faithful: the uber Conscrypt's view recorded by the instrumented tier's own code
     * ([PlatformObservation.observe]), encoded, decoded and replayed as a [RecordedOracle], is the live replay's
     * (oracle 2 on the uber artifact): the same accepted inputs, bytes read, parses, platform views and classes.
     */
    @Test
    fun `a recording of the uber Conscrypt replays as the live oracle does`() {
        val live = PlatformReplay.conscrypt
        val observations =
            AndroidImages.inputs.map {
                PlatformObservation.observe(
                    it.name,
                    it.der,
                    Oracle2.factory,
                    Oracle2.ocspNoCheckEmpty,
                )
            }
        val recording = PlatformRecording("uber", "-", "-", "-", observations, emptyList())
        val text = recording.encode()
        assertEquals(text, PlatformRecording.decode(text).encode(), "the recording round-trips")
        val replayed =
            PlatformReplay(RecordedOracle(AndroidImages.Image("uber", Oracle2.version), PlatformRecording.decode(text)))
        val names = AndroidImages.inputs.map { it.name }.toSet()
        val liveAccepted = live.accepted.filter { it.name in names }
        assertEquals(liveAccepted.map { it.name }, replayed.accepted.map { it.name }, "accepted inputs")
        for ((l, r) in liveAccepted.zip(replayed.accepted)) {
            assertEquals(
                l.read?.der?.let(PlatformReplay::sha),
                r.read?.der?.let(PlatformReplay::sha),
                "${l.name}: read",
            )
            assertEquals(PlatformObservation.summary(l.parse), PlatformObservation.summary(r.parse), "${l.name}: parse")
            assertEquals(view(l.view), view(r.view), "${l.name}: platform view")
            assertEquals(live.outsideDomain(l), replayed.outsideDomain(r), "${l.name}: D1 domain")
        }
        assertEquals(live.tbsDiffering intersect names, replayed.tbsDiffering, "CONSCRYPT_TBS")
        assertEquals(live.spkiReencoded intersect names, replayed.spkiReencoded, "SPKI re-encoded")
        assertEquals(live.spkiNullParameters intersect names, replayed.spkiNullParameters, "SPKI NULL parameters")
        assertEquals(
            live.timeOffsetDropped.filterKeys { it in names },
            replayed.timeOffsetDropped,
            "CONSCRYPT_TIME_OFFSET",
        )
        assertEquals(live.julianTimes.filterKeys { it in names }, replayed.julianTimes, "CONSCRYPT_TIME_JULIAN")
        assertTrue(replayed.accepted.size > D2_FLOOR, "only ${replayed.accepted.size} accepted")
    }

    /** A recording cut or edited anywhere fails to decode, so a truncated rebuild from logcat cannot pass `check`. */
    @Test
    fun `a recording cut, padded or with an unknown or repeated field fails to decode`() {
        val sha = "ab".repeat(32)
        val good =
            PlatformRecording(
                "v",
                "f",
                "a",
                "p",
                listOf(PlatformObservation("x", sha, PlatformObservation.Outcome.REJECT)),
                listOf(sha, "cd".repeat(32)),
            ).encode()
        assertEquals(good, PlatformRecording.decode(good).encode(), "the recording round-trips")
        val lines = good.trimEnd('\n').lines()
        val broken =
            mapOf(
                "no E line" to lines.dropLast(1),
                "the last store line lost" to lines.dropLast(2) + lines.last(),
                "the last store line cut" to lines.dropLast(2) + lines[lines.size - 2].dropLast(3) + lines.last(),
                "a store value that is not a SHA-256" to lines.dropLast(2) + "S\tnot-a-sha" + lines.last(),
                "a line after the E line" to lines + "S\t$sha",
                "an unknown field" to listOf("@colour\tblue") + lines,
                "a repeated field" to listOf("@apex\tb") + lines,
                "a missing field" to lines.filterNot { it.startsWith("@provider") },
            )
        for ((what, text) in broken) {
            val thrown = runCatching { PlatformRecording.decode(text.joinToString("\n")) }.exceptionOrNull()
            assertTrue(thrown is IllegalStateException || thrown is IllegalArgumentException, "$what: $thrown")
        }
    }

    /** A platform view as text, every field. */
    private fun view(v: PlatformReplay.PlatformView): String =
        listOf(
            v.javaFields.map { "${it.name}/${it.unavailable}/${it.mismatch}" },
            v.tbs?.let(JavaFields::hex),
            v.publicKey?.let(JavaFields::hex),
            v.notBefore,
            v.notAfter,
            v.times?.let { JavaFields.hex(it.first) + "/" + JavaFields.hex(it.second) },
        ).joinToString(" | ")

    private companion object {
        /** The floors of `ConscryptReplayTest`, whose uber artifact each image's platform Conscrypt is close to. */
        const val D1_FLOOR = 200
        const val D2_FLOOR = 500
        const val D6_FLOOR = 500

        /** Fewer system CA certificates than this on an image means the store read back nothing useful. */
        const val ISSUER_STORE_FLOOR = 100
    }
}

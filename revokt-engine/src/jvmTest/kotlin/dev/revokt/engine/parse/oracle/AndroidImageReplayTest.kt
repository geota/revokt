// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse.oracle

import dev.revokt.engine.parse.producer.ExternalCorpus
import org.junit.jupiter.api.DynamicTest
import org.junit.jupiter.api.TestFactory
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.lang.reflect.InvocationTargetException
import java.util.zip.GZIPOutputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * The §9.2 replay against oracle 2 on each emulator image of the matrix (test-plan.md `CertificateFactoryReplayTest`,
 * #386), read from the image's recording: D1 and its recorded domain, D2 and D3 on `parse(encoded)`, the raw-byte
 * reference and D6, as `ConscryptReplayTest` runs them on the uber artifact, so every PR replays the images' views; and
 * the recordings themselves against the matrix and the committed corpus. With the large corpus (`-Prevokt.corpus`), each
 * image's large-corpus recording in revokt-corpus `replay/android/<key>/` joins its oracle (#472), and the replay runs
 * over the large corpus on every image too. The device side, which records each image and fails until the recordings
 * are its view, is revokt-android's `CertificateFactoryReplayTest` and `LargeCorpusReplayTest`.
 */
class AndroidImageReplayTest {
    @Test
    fun `every matrix image has its recording, at its revision, and no other image has one`() {
        val matrix = AndroidImages.matrix
        assertTrue(matrix.isNotEmpty(), "the build passed no Android images (revokt.matrixAndroid)")
        val recorded = AndroidImages.recordings.mapValues { it.value.version }
        assertEquals(
            matrix.associate { it.key to it.version },
            recorded,
            "the recordings (parse/oracle/android/<key>.tsv, by @version) against gradle/oracle-matrix.properties; " +
                AndroidImages.RERECORD,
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
     * The large corpus's side (#472): every matrix image has its large-corpus recording at its revision, recorded on the
     * device its committed recording names. Before the first recordings land in revokt-corpus this fails, as the committed
     * recordings' test did (#386): the android matrix's first run records them.
     */
    @Test
    fun `every matrix image has its large-corpus recording, at its revision, from the device of its committed one`() {
        ExternalCorpus.dir ?: return println("large-corpus recordings: no large corpus on this run (-Prevokt.corpus)")
        assertEquals(
            AndroidImages.matrix.associate { it.key to it.version },
            AndroidImages.large.mapValues { it.value.head.version },
            "the large-corpus recordings (revokt-corpus replay/android/<key>/, by @version) against " +
                "gradle/oracle-matrix.properties; ${AndroidImages.RERECORD_LARGE}",
        )
        for ((key, recording) in AndroidImages.large) {
            val large = recording.head
            val committed = AndroidImages.recordings[key] ?: continue
            assertEquals(
                listOf(committed.fingerprint, committed.apex, committed.provider),
                listOf(large.fingerprint, large.apex, large.provider),
                "Android $key: the large-corpus recording's device (fingerprint, APEX, provider) is not the " +
                    "committed recording's; re-record both",
            )
        }
    }

    @Test
    fun `each large-corpus recording holds the large corpus in corpus order, shard by shard`() {
        ExternalCorpus.dir ?: return println("large-corpus recordings: no large corpus on this run (-Prevokt.corpus)")
        // The shards in digit order, each in corpus order: a stable sort by shard of the corpus order.
        val expected =
            AndroidImages.largeInputs
                .map { it.name to PlatformReplay.sha(it.der) }
                .sortedBy { PlatformRecording.shard(it.second) }
        for ((key, large) in AndroidImages.large) {
            assertEquals(
                expected,
                large.read().observations.map { it.name to it.sha256 },
                "Android $key: ${AndroidImages.RERECORD_LARGE}",
            )
        }
    }

    /** The shard reader fails closed: a missing or extra shard, a misplaced line, a store line or a mixed head fails. */
    @Test
    fun `a large-corpus recording is read only from its 16 whole shards`(
        @TempDir tmp: File,
    ) {
        fun observation(digit: Int) =
            PlatformObservation("x/$digit", "%x".format(digit) + "0".repeat(63), PlatformObservation.Outcome.REJECT)

        fun write(
            dir: File,
            shard: (Int) -> PlatformRecording?,
        ): File {
            dir.mkdirs()
            for (d in 0 until PlatformRecording.SHARDS) {
                val r = shard(d) ?: continue
                GZIPOutputStream(File(dir, "%x.tsv.gz".format(d)).outputStream()).use {
                    it.write(r.encode(listOf("a comment")).toByteArray())
                }
            }
            return dir
        }

        fun recording(
            digit: Int,
            apex: String = "a",
            store: List<String> = emptyList(),
            observations: List<PlatformObservation> = listOf(observation(digit)),
        ) = PlatformRecording("v", "f", apex, "p", observations, store)

        val good = AndroidImages.largeRecording(write(File(tmp, "good")) { recording(it) })
        assertEquals((0 until PlatformRecording.SHARDS).map { "x/$it" }, good.observations.map { it.name })
        assertEquals(listOf("v", "f", "a", "p"), listOf(good.version, good.fingerprint, good.apex, good.provider))
        val broken =
            mapOf(
                "a shard missing" to write(File(tmp, "missing")) { d -> recording(d).takeIf { d != 7 } },
                "a line in another digit's shard" to
                    write(
                        File(tmp, "misplaced"),
                    ) { d -> recording(d, observations = listOf(observation((d + 1) % 16))) },
                "a store line" to write(File(tmp, "store")) { d -> recording(d, store = listOf("ab".repeat(32))) },
                "shards with different heads" to write(File(tmp, "heads")) { d -> recording(d, apex = "a$d") },
                "a file beside the shards" to
                    write(File(tmp, "extra")) { recording(it) }.also { File(it, "notes.txt").writeText("x") },
            )
        for ((what, dir) in broken) {
            val thrown = runCatching { AndroidImages.largeRecording(dir) }.exceptionOrNull()
            assertTrue(thrown is IllegalStateException || thrown is IllegalArgumentException, "$what: $thrown")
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
                PlatformReplay.sha(l.read.der),
                PlatformReplay.sha(r.read.der),
                "${l.name}: read",
            )
            assertEquals(PlatformObservation.summary(l.parse), PlatformObservation.summary(r.parse), "${l.name}: parse")
            assertEquals(view(l.view), view(r.view), "${l.name}: platform view")
            assertEquals(live.outsideDomain(l), replayed.outsideDomain(r), "${l.name}: D1 domain")
        }
        assertEquals(live.tbsDiffering intersect names, replayed.tbsDiffering, "CONSCRYPT_TBS")
        assertEquals(live.spkiReencoded intersect names, replayed.spkiReencoded, "SPKI re-encoded")
        assertEquals(live.spkiNullParameters intersect names, replayed.spkiNullParameters, "SPKI NULL parameters")
        assertEquals(live.spkiEcSeedDropped intersect names, replayed.spkiEcSeedDropped, "SPKI EC seed dropped")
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
        const val D1_FLOOR = 100
        const val D2_FLOOR = 120
        const val D6_FLOOR = 100

        /** Fewer system CA certificates than this on an image means the store read back nothing useful. */
        const val ISSUER_STORE_FLOOR = 100
    }
}

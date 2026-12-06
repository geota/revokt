// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import android.os.Build
import android.os.SystemClock
import android.util.Log
import dev.revokt.engine.parse.oracle.JavaFields
import dev.revokt.engine.parse.oracle.PlatformObservation
import dev.revokt.engine.parse.oracle.PlatformRecording
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.Timeout
import java.io.File
import java.security.DigestInputStream
import java.security.MessageDigest
import java.util.Base64
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream

/**
 * `CertificateFactoryReplayTest`'s replay over the large corpus (test-plan.md §9.2, #472): the x509-limbo vectors, the
 * issuer corpus and the CT seed leaves of the pinned revokt-corpus tag, about 178 000 inputs, against the platform
 * `CertificateFactory` of every image of the matrix.
 *
 * The nightly android job pushes revokt-engine's `deviceLargeBundle` to [BUNDLE]: the inputs in 16 shards by the first
 * hex digit of their SHA-256, an index of each shard's line count and SHA-256, and each image's large-corpus recording
 * from the pinned corpus (`replay/android/<key>/`). An app cannot read `/data/local/tmp`, so the test streams them
 * through the shell (`cat`). It records each input with [PlatformObservation.observe], as the committed corpus's test
 * does, into the shards of this image's recording in its own files directory ([OUTPUT]), which the job pulls and uploads
 * as the `android-large-<key>` artifact, and then compares them, every field but the comment lines, with the pinned
 * corpus's. It fails until they are equal: a new corpus tag, a Conscrypt APEX that changes an outcome, or a new image
 * revision. As for the committed corpus there is no recording mode: the recording is written on every run, nothing
 * switches the comparison off, a missing bundle, a shard read short, a crash or a device outside the matrix fails, and a
 * recording reaches the pinned corpus only by a reviewed commit and a new tag. revokt-engine's `AndroidImageReplayTest`
 * replays D1, D2, D3 and D6 over each image's large-corpus recording under `-Prevokt.corpus`.
 */
class LargeCorpusReplayTest {
    @get:Rule
    val timeout: Timeout = Timeout.seconds(TIMEOUT_SECONDS)

    @Test
    fun theImageLargeCorpusRecordingIsThisDevicesView() {
        val image = ReplayDevice.image()
        assertTrue(
            "API ${Build.VERSION.SDK_INT} ${Build.TYPE} is not an image of the matrix (replay/images.tsv)",
            image != null,
        )
        val (key, version) = checkNotNull(image)
        val listing = shellText("ls $BUNDLE").lines().map { it.trim() }
        assertTrue(
            "no large-corpus bundle at $BUNDLE: push revokt-engine's deviceLargeBundle (docs/dev/corpus.md, \"The " +
                "instrumented tier\")",
            "inputs.tsv" in listing,
        )
        val index =
            shellText("cat $BUNDLE/inputs.tsv").lines().filter { it.isNotBlank() }.map { it.split('\t') }
        assertEquals(
            "$BUNDLE/inputs.tsv: one line per shard",
            (0 until PlatformRecording.SHARDS).map { "%x".format(it) },
            index.map { it[0] },
        )
        val factory = ReplayDevice.factory()
        val out = File(ReplayDevice.context().filesDir, "$OUTPUT/$key")
        out.deleteRecursively()
        check(out.mkdirs()) { "cannot create $out" }
        val apex = ReplayDevice.apex()
        val started = SystemClock.elapsedRealtime()
        val crashed = ArrayList<String>()
        var inputs = 0
        var accepted = 0
        for (digit in 0 until PlatformRecording.SHARDS) {
            val name = "%x".format(digit)
            val head =
                PlatformRecording.head(
                    header(key, name),
                    version,
                    Build.FINGERPRINT,
                    apex,
                    factory.provider.name,
                )
            val sha = MessageDigest.getInstance("SHA-256")
            var lines = 0
            GZIPOutputStream(File(out, "$name.tsv.gz").outputStream()).bufferedWriter().use { w ->
                w.write(head)
                val shard = ReplayDevice.shellStream("cat $BUNDLE/inputs/$name.tsv.gz")
                DigestInputStream(GZIPInputStream(shard), sha).bufferedReader().useLines { input ->
                    for (line in input) {
                        val inputName = line.substringBefore('\t')
                        val der = Base64.getDecoder().decode(line.substringAfter('\t'))
                        val o = PlatformObservation.observe(inputName, der, factory)
                        check(PlatformRecording.shard(o.sha256) == digit) { "$inputName in shard $name" }
                        if (o.outcome == PlatformObservation.Outcome.CRASH) crashed += "$inputName: ${o.crash}"
                        if (o.outcome == PlatformObservation.Outcome.ACCEPT) accepted++
                        w.write(o.encode())
                        w.write("\n")
                        lines++
                    }
                }
                w.write(PlatformRecording.end(lines, 0))
            }
            // A shard read short (a cut push, a cat that stopped) fails here rather than recording fewer inputs.
            val (_, count, digest) = index[digit]
            assertEquals("$BUNDLE/inputs/$name.tsv.gz: lines read", count.toInt(), lines)
            assertEquals("$BUNDLE/inputs/$name.tsv.gz: SHA-256 of what was read", digest, JavaFields.hex(sha.digest()))
            inputs += lines
        }
        val seconds = (SystemClock.elapsedRealtime() - started) / MILLIS
        Log.i(
            DEVICE_TAG,
            "API ${Build.VERSION.SDK_INT} ${Build.TYPE} ($version): the large corpus, $inputs inputs, $accepted " +
                "accepted, ${crashed.size} crashed, recorded in $seconds s to ${out.absolutePath}",
        )
        assertTrue(
            "the platform CertificateFactory crashed on the large corpus: ${crashed.take(MAX_SHOWN)}",
            crashed.isEmpty(),
        )
        val differences = differences(key, out)
        assertTrue(
            "Android $key ($version): the pinned corpus's replay/android/$key/ is not this device's view of the " +
                "large corpus (APEX $apex); the computed recording is the android-large-$key artifact " +
                "(docs/dev/corpus.md, \"The instrumented tier\"): ${differences.size} differences, " +
                "${differences.take(MAX_SHOWN)}",
            differences.isEmpty(),
        )
    }

    private companion object {
        /**
         * 31 to 35 s for revokt-corpus v7's 177 824 inputs on the arm64 API 31 Play image (2 cores, an Apple M-series
         * host); a hosted runner's x86_64 emulator is slower, so the room is wide.
         */
        const val TIMEOUT_SECONDS = 1200L
        const val MAX_SHOWN = 20
        const val MAX_LINE = 160
        const val MILLIS = 1000

        /** Where the android job pushes revokt-engine's `deviceLargeBundle`. */
        const val BUNDLE = "/data/local/tmp/revokt-large"

        /** The directory under the test APK's files directory where the recording's shards are written, per image key. */
        const val OUTPUT = "revokt-large"

        /** What [command] prints as the shell user, as text. */
        fun shellText(command: String): String =
            ReplayDevice.shellStream(command).use { it.readBytes().decodeToString() }

        /** The comment lines of shard [digit] of the recording of [key] (revokt-corpus files carry no REUSE header). */
        fun header(
            key: String,
            digit: String,
        ): List<String> =
            listOf(
                "The platform CertificateFactory's view of the large corpus on Android $key, the inputs whose SHA-256",
                "starts $digit (revokt #472), recorded by revokt-android's LargeCorpusReplayTest. Regenerate, never edit.",
            )

        /** A recording's lines but its comments. */
        fun lines(text: String): List<String> = text.lines().filter { it.isNotEmpty() && !it.startsWith("#") }

        /**
         * Where the pinned corpus's recording of [key] (in the bundle) is not the one written to [out], shard by shard;
         * empty when they are equal. Every line but the comments counts: the `@` fields, each observation and the `E` line.
         */
        fun differences(
            key: String,
            out: File,
        ): List<String> {
            val shards = (0 until PlatformRecording.SHARDS).map { "%x.tsv.gz".format(it) }
            val pinned = shellText("ls $BUNDLE/recordings/$key").lines().map { it.trim() }.filter { it.isNotEmpty() }
            if (pinned.isEmpty()) return listOf("no large-corpus recording of Android $key in the pinned corpus")
            if (pinned.sorted() != shards.sorted()) return listOf("the pinned recording's shards are $pinned")
            val result = ArrayList<String>()
            for (shard in shards) {
                val before =
                    lines(
                        GZIPInputStream(
                            ReplayDevice.shellStream("cat $BUNDLE/recordings/$key/$shard"),
                        ).bufferedReader().use { it.readText() },
                    )
                val after =
                    lines(GZIPInputStream(File(out, shard).inputStream()).bufferedReader().use { it.readText() })
                if (before == after) continue
                val b = before.associateBy { it.substringBefore('\t') + "\t" + nameOf(it) }
                val a = after.associateBy { it.substringBefore('\t') + "\t" + nameOf(it) }
                for (k in (b.keys + a.keys)) {
                    val x = b[k]
                    val y = a[k]
                    when {
                        x == null -> result += "$shard ${k.trim()}: not recorded"
                        y == null -> result += "$shard ${k.trim()}: recorded, not in the corpus"
                        x != y -> result += "$shard ${k.trim()}: recorded ${x.take(MAX_LINE)}, here ${y.take(MAX_LINE)}"
                    }
                }
                if (b == a) result += "$shard: the observations are in another order than the corpus"
            }
            return result
        }

        /** The input name of an observation line, empty for the other lines (an `@` field or the `E` line). */
        private fun nameOf(line: String): String =
            if (line.startsWith(PlatformObservation.INPUT + "\t")) line.split('\t')[1] else ""
    }
}

// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse.oracle

import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser
import dev.revokt.engine.parse.producer.ExternalCorpus
import dev.revokt.engine.parse.producer.ProducerCorpus
import java.io.File
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.zip.GZIPInputStream
import kotlin.test.fail

/**
 * Oracle 2 on one emulator image of the matrix (spec §9.2 "the platform Conscrypt on the instrumented tier", #386): the
 * platform `CertificateFactory`'s view of the committed corpus as the image's recording holds it, and of the large corpus
 * as its [large] recording in revokt-corpus holds it (#472) when the run has the large corpus. Its version is the
 * image's system-image revision as `gradle/oracle-matrix.properties` names it, so its record entries and the classes that
 * hold on it are the image's; the Conscrypt APEX version the device reported is beside it in the recording. It has no
 * factory: `PlatformReplay` reads its accepted inputs from [observation].
 */
internal class RecordedOracle(
    val image: AndroidImages.Image,
    val recording: PlatformRecording,
    val large: AndroidImages.LargeRecording? = null,
) : PlatformOracle {
    override val id = "2"

    override val version: String = image.version

    override val label: String = "oracle 2 (Android ${image.key}, ${image.version})"

    override val tbsDivergence = "CONSCRYPT_TBS"

    override val timeDivergence = "CONSCRYPT_TIME_OFFSET"

    override val julianDivergence = "CONSCRYPT_TIME_JULIAN"

    override val factory: CertificateFactory
        get() = throw UnsupportedOperationException("$label is a recording: it has no CertificateFactory")

    override fun run(b: ByteArray): PlatformOracle.Outcome =
        throw UnsupportedOperationException("$label is a recording: PlatformReplay reads its observations")

    override fun read(
        name: String,
        certificate: X509Certificate,
    ): ProducerCorpus.Input = throw UnsupportedOperationException("$label is a recording: it reads no certificate")

    /**
     * The inputs the recordings cover, in corpus order: the committed corpus, then the large corpus where the image has
     * its [large] recording.
     */
    val inputs: List<ProducerCorpus.Input> by lazy {
        if (large == null) AndroidImages.inputs else AndroidImages.inputs + AndroidImages.largeInputs
    }

    /**
     * Every recorded observation by input name, the large-corpus recording read from disk on each call: a caller holds the
     * map only while it needs it, so five images' large-corpus recordings are not all held at once (about 100 MB each).
     */
    fun observations(): Map<String, PlatformObservation> =
        (recording.observations + large?.read()?.observations.orEmpty()).associateBy { it.name }

    /**
     * The recorded view of [input] in [byName] ([observations]); an input the recording lacks, or holds with other bytes,
     * is a stale recording.
     */
    fun observation(
        input: ProducerCorpus.Input,
        byName: Map<String, PlatformObservation>,
    ): PlatformObservation {
        val fix = if (ExternalCorpus.owns(input.name)) AndroidImages.RERECORD_LARGE else AndroidImages.RERECORD
        val o = byName[input.name] ?: fail("$label: ${input.name} is not in the recording; $fix")
        if (o.sha256 != PlatformReplay.sha(input.der)) fail("$label: ${input.name}: other bytes recorded; $fix")
        return o
    }

    /** The bytes the image reads for each input it accepts where they differ from the input, for the golden recorders. */
    fun reads(): List<ProducerCorpus.Input> =
        observations().values.mapNotNull { o ->
            o.accepted?.read?.let { ProducerCorpus.Input("${o.name} (platform encoded)", it) }
        }
}

/**
 * The emulator images of the §9.2 matrix (`gradle/oracle-matrix.properties`, passed in by the build as
 * `revokt.matrixAndroid`, `<key>=<version>` per image) and their committed recordings, `parse/oracle/android/<key>.tsv`
 * (#386). An image's recording is written by the instrumented tier's `CertificateFactoryReplayTest`, which fails on the
 * device until the recording is its device's view, and logs the view it computed.
 */
internal object AndroidImages {
    /** One image of the matrix: its key (`28`, `36-userdebug`) and its system-image revision (`<tag>/x86_64-<api>_r<n>`). */
    class Image(
        val key: String,
        val version: String,
    )

    /** How a stale or missing recording is fixed, as failures say. */
    const val RERECORD =
        "run the android matrix (the run/android label) and commit the recording its CertificateFactoryReplayTest " +
            "logs (docs/dev/corpus.md, \"The instrumented tier\")"

    /** The resource directory of the recordings. */
    const val DIR = "/dev/revokt/engine/parse/oracle/android"

    /** The matrix's images, in matrix order; empty when the build passed none. */
    val matrix: List<Image> by lazy {
        System
            .getProperty("revokt.matrixAndroid")
            .orEmpty()
            .split(',')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .map { Image(it.substringBefore('='), it.substringAfter('=')) }
    }

    /** The committed recordings' text by image key. */
    val recordingTexts: Map<String, String> by lazy {
        val dir = AndroidImages::class.java.getResource(DIR)?.let { File(it.toURI()) }
        dir
            ?.listFiles { f -> f.name.endsWith(".tsv") }
            .orEmpty()
            .sortedBy { it.name }
            .associate { it.name.removeSuffix(".tsv") to it.readText() }
    }

    /** The committed recordings by image key. */
    val recordings: Map<String, PlatformRecording> by lazy {
        recordingTexts.mapValues { PlatformRecording.decode(it.value) }
    }

    /** The committed corpus, which the device replays from the test APK's assets. */
    val inputs: List<ProducerCorpus.Input> by lazy { ProducerCorpus.inputs.filterNot { ExternalCorpus.owns(it.name) } }

    /** The names of [inputs]. */
    val inputNames: Set<String> by lazy { inputs.mapTo(HashSet()) { it.name } }

    /**
     * The large corpus's inputs (ExternalCorpus), in corpus order, none without it: the device replays them from the
     * bundle the android job pushes (#472), and an image's large-corpus recording covers them.
     */
    val largeInputs: List<ProducerCorpus.Input> by lazy {
        ProducerCorpus.inputs.filter { ExternalCorpus.owns(it.name) }
    }

    /** The large corpus's directory of the images' recordings (#472): `replay/android/<key>/<0-f>.tsv.gz`. */
    const val LARGE_DIR = "android"

    /** How a stale or missing large-corpus recording is fixed, as failures say. */
    const val RERECORD_LARGE =
        "run the android matrix (the run/android label), commit the android-large-<key> artifact's recording to " +
            "revokt-corpus replay/android/<key>/ under a new tag and pin it (docs/dev/corpus.md, \"The instrumented " +
            "tier\")"

    /**
     * One image's large-corpus recording (#472) in the large corpus's `replay/android/<key>/`: each of the 16 shards
     * `<0-f>.tsv.gz` is a recording of its own (the `@` fields, the observations of the inputs whose SHA-256 starts with
     * its digit in corpus order, no store lines, its `E` line) and exactly what the device's encoder writes but its
     * comments; every shard must carry the same `@` fields. [read] decodes and checks it from disk on each call, so it is
     * held only while it is used.
     */
    class LargeRecording(
        val dir: File,
    ) {
        /** Its `@` fields, from shard 0's head, without observations; [read] requires every shard to carry them. */
        val head: PlatformRecording by lazy {
            val text =
                GZIPInputStream(File(dir, "0.tsv.gz").inputStream()).bufferedReader().useLines { lines ->
                    lines.takeWhile { it.startsWith("#") || it.startsWith("@") }.joinToString("\n")
                }
            PlatformRecording.decode(text + "\n" + PlatformRecording.end(0, 0))
        }

        fun read(): PlatformRecording = largeRecording(dir)
    }

    /** The large-corpus recordings by image key (#472); empty without the large corpus or before any is recorded. */
    val large: Map<String, LargeRecording> by lazy {
        val root = ExternalCorpus.replay(LARGE_DIR)?.takeIf { it.isDirectory } ?: return@lazy emptyMap()
        root
            .listFiles()
            .orEmpty()
            .sortedBy { it.name }
            .associate { dir ->
                check(dir.isDirectory) { "$dir: replay/$LARGE_DIR holds one directory per image key" }
                dir.name to LargeRecording(dir)
            }
    }

    /** The large-corpus recording in [dir]'s 16 shards, checked as [LargeRecording] says. */
    fun largeRecording(dir: File): PlatformRecording {
        val files =
            dir
                .listFiles()
                .orEmpty()
                .map { it.name }
                .sorted()
        val shards = (0 until PlatformRecording.SHARDS).map { "%x.tsv.gz".format(it) }
        check(files == shards.sorted()) { "$dir: the 16 shards <0-f>.tsv.gz and nothing else, not $files" }
        val parts =
            shards.mapIndexed { digit, name ->
                val text = GZIPInputStream(File(dir, name).inputStream()).bufferedReader().use { it.readText() }
                val r = PlatformRecording.decode(text)
                check(r.issuerStore.isEmpty()) { "$dir/$name: store lines in a large-corpus recording" }
                for (o in r.observations) {
                    check(
                        PlatformRecording.shard(o.sha256) == digit,
                    ) { "$dir/$name: ${o.name} in another digit's shard" }
                }
                check(text.lines().filterNot { it.startsWith("#") }.joinToString("\n") == r.encode()) {
                    "$dir/$name: not what the device's encoder writes"
                }
                r
            }
        val head = parts.map { listOf(it.version, it.fingerprint, it.apex, it.provider) }.distinct()
        check(head.size == 1) { "$dir: shards with different @ fields: $head" }
        val first = parts.first()
        return PlatformRecording(
            first.version,
            first.fingerprint,
            first.apex,
            first.provider,
            parts.flatMap { it.observations },
            emptyList(),
        )
    }

    /**
     * Oracle 2 on each matrix image whose recording names its version, in matrix order, with its large-corpus recording
     * where that names the version too.
     */
    val oracles: List<RecordedOracle> by lazy {
        matrix.mapNotNull { image ->
            recordings[image.key]?.takeIf { it.version == image.version }?.let {
                RecordedOracle(image, it, large[image.key]?.takeIf { l -> l.head.version == image.version })
            }
        }
    }
}

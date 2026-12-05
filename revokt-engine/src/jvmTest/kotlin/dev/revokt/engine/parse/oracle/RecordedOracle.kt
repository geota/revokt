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
import kotlin.test.fail

/**
 * Oracle 2 on one emulator image of the matrix (spec §9.2 "the platform Conscrypt on the instrumented tier", #386): the
 * platform `CertificateFactory`'s view of the committed corpus as the image's recording holds it. Its version is the
 * image's system-image revision as `gradle/oracle-matrix.properties` names it, so its record entries and the classes that
 * hold on it are the image's; the Conscrypt APEX version the device reported is beside it in the recording. It has no
 * factory: `PlatformReplay` reads its accepted inputs from [observation].
 */
internal class RecordedOracle(
    val image: AndroidImages.Image,
    val recording: PlatformRecording,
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

    /** The inputs the recording covers: the committed corpus, in corpus order (the large corpus is not on the device). */
    val inputs: List<ProducerCorpus.Input> get() = AndroidImages.inputs

    private val byName: Map<String, PlatformObservation> by lazy { recording.observations.associateBy { it.name } }

    /** The recorded view of [input]; an input the recording lacks, or holds with other bytes, is a stale recording. */
    fun observation(input: ProducerCorpus.Input): PlatformObservation {
        val o = byName[input.name] ?: fail("$label: ${input.name} is not in the recording; ${AndroidImages.RERECORD}")
        if (o.sha256 != PlatformReplay.sha(input.der)) {
            fail("$label: ${input.name} has other bytes in the recording; ${AndroidImages.RERECORD}")
        }
        return o
    }

    /** The bytes the image reads for each input it accepts where they differ from the input, for the golden recorders. */
    fun reads(): List<ProducerCorpus.Input> =
        recording.observations.mapNotNull { o ->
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

    /** The committed corpus, which the device replays: the large corpus is not in the test APK. */
    val inputs: List<ProducerCorpus.Input> by lazy { ProducerCorpus.inputs.filterNot { ExternalCorpus.owns(it.name) } }

    /** Oracle 2 on each matrix image whose recording names its version, in matrix order. */
    val oracles: List<RecordedOracle> by lazy {
        matrix.mapNotNull { image ->
            recordings[image.key]?.takeIf { it.version == image.version }?.let { RecordedOracle(image, it) }
        }
    }
}

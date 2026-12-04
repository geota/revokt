// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import android.content.Context
import android.os.Build
import android.system.Os
import android.util.Log
import androidx.test.platform.app.InstrumentationRegistry
import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser
import dev.revokt.engine.parse.oracle.JavaFields
import dev.revokt.engine.parse.oracle.PlatformObservation
import dev.revokt.engine.parse.oracle.PlatformRecording
import dev.revokt.engine.store.DirectoryStorage
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.Timeout
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.FileSystems
import java.nio.file.Files
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.zip.GZIPOutputStream

/**
 * `CertificateFactoryReplayTest` of test-plan.md "0.3 Android, OkHttp and Ktor rows" [emulator] (§9.2, #386), on every
 * image of the matrix:
 *
 * - the §9.2 corpus replay against the platform `CertificateFactory` (Conscrypt, oracle 2 on the instrumented tier): each
 *   committed corpus input as the platform sees it, recorded by [PlatformObservation.observe], the code revokt-engine's
 *   JVM replay runs over the uber Conscrypt. The image's committed recording must be this device's view; revokt-engine's
 *   `AndroidImageReplayTest` replays D1, D2, D3 and D6 over it, and `RecordsTest` records the classes that hold on the
 *   image (D1-dom, the re-encoding allow-list, the `CONSCRYPT_*` divergences) in the corpus records under the image's
 *   revision. A difference fails until the recording is regenerated (docs/dev/corpus.md, "The instrumented tier"): the
 *   test logs the view it computed under [RECORDING_TAG]. There is no recording mode: no argument, property or file
 *   changes what the test does, it never writes a recording, it compares every field of the recording but its comments,
 *   and a device that is not an image of the matrix fails rather than skips. The one exemption is by name and issue:
 *   API 28 and 31 are pending #471 (`replay/pending.tsv`), which fails once revokt rejects non-strict DER;
 * - the issuer store read back from the device (`AndroidCAStore`'s system certificates, through the platform
 *   `X509Certificate.getEncoded()`), which replaces the AOSP-source copy as the issuer corpus of this tier: D1 and D2 at
 *   zero tolerance (every certificate parses, its `Cert.tbs` is the platform's `getTBSCertificate()` and its normalised
 *   Java fields are the platform's), and its SHA-256 set in the recording;
 * - the default file system lists the `unix` attribute view, so `JvmStorage`'s ownership check reads `unix:uid` here and
 *   is never skipped (spec §3).
 *
 * The corpus comes in the test APK's `replay/` assets, built by revokt-engine's `deviceReplayBundle`: the committed
 * corpus (1 842 inputs, about 2.6 MB that the APK deflates to about 175 KB; the large corpus is not on this tier), the
 * matrix's images and their recordings.
 */
class CertificateFactoryReplayTest {
    @get:Rule
    val timeout: Timeout = Timeout.seconds(TIMEOUT_SECONDS)

    @Test
    fun theImageRecordingIsThisDevicesViewOfTheCorpusAndItsIssuerStore() {
        val computed = view.recording
        val crashed = computed.observations.filter { it.outcome == PlatformObservation.Outcome.CRASH }
        assertTrue(
            "the platform CertificateFactory crashed on the committed corpus: ${crashed.map {
                "${it.name}: ${it.crash}"
            }}",
            crashed.isEmpty(),
        )
        // No skip and no recording mode: the device must be an image of the matrix, and the committed recording of its
        // key is compared whole. A device the matrix does not name fails here rather than passing unchecked.
        val image = image()
        assertTrue(
            "API ${Build.VERSION.SDK_INT} ${Build.TYPE} is not an image of the matrix (replay/images.tsv)",
            image != null,
        )
        val (key, version) = checkNotNull(image)
        val committed = assets("replay/recordings/$key.tsv")?.let { PlatformRecording.decode(String(it)) }
        pending(key)?.let { (issue, probe) ->
            // An image pending an issue by name (AndroidImages.pending: 28 and 31 until #471). Its recording is logged for
            // that issue; the exemption fails once revokt rejects the probe, #471's behaviour, or once a recording exists.
            assertTrue(
                "Android $key is pending #$issue and has a committed recording: remove the exemption",
                committed == null,
            )
            assertTrue(
                "revokt rejects $probe: #$issue has landed, so remove the pending exemption and commit Android " +
                    "$key's recording",
                probeParses(probe),
            )
            logRecording(key, computed)
            Log.i(
                DEVICE_TAG,
                "Android $key: the image recording is pending #$issue (strict DER); logged under $RECORDING_TAG",
            )
            assumeTrue("Android $key: the image recording is pending #$issue (AndroidImages.pending)", false)
        }
        val differences = differences(committed, computed, version)
        if (differences.isNotEmpty()) logRecording(key, computed)
        assertTrue(
            "Android $key ($version): the committed recording parse/oracle/android/$key.tsv is not this " +
                "device's view (APEX ${computed.apex}; recorded ${committed?.apex}); the computed one is in logcat " +
                "under $RECORDING_TAG " +
                "(docs/dev/corpus.md, \"The instrumented tier\"): ${differences.take(MAX_SHOWN)}",
            differences.isEmpty(),
        )
    }

    @Test
    fun theIssuerStoreReadBackParsesAndAgreesWithThePlatform() {
        val failures = ArrayList<String>()
        for ((alias, certificate) in view.store) {
            val encoded = certificate.encoded
            val c =
                when (val parse = CertificateParser.parse(encoded)) {
                    is CertificateParse.Failed -> {
                        failures += "$alias ${JavaFields.sha(encoded)}: D1: ${parse.reason} ${parse.detail}"
                        continue
                    }

                    is CertificateParse.Parsed -> {
                        parse.certificate
                    }
                }
            if (!certificate.tbsCertificate.contentEquals(c.tbsBytes)) {
                failures += "$alias ${JavaFields.sha(encoded)}: D2: Cert.tbs is not getTBSCertificate()"
            }
            for (f in JavaFields.compare(certificate, c).filter { it.mismatch != null }) {
                failures += "$alias ${JavaFields.sha(encoded)}: D2: ${f.name}: ${f.mismatch}"
            }
        }
        assertEquals("the issuer store's read-back under D1 and D2 (zero tolerance)", emptyList<String>(), failures)
        assertTrue("only ${view.store.size} system CA certificates", view.store.size >= ISSUER_STORE_FLOOR)
    }

    @Test
    fun theDefaultFileSystemListsTheUnixAttributeView() {
        val views = FileSystems.getDefault().supportedFileAttributeViews()
        Log.i(DEVICE_TAG, "API ${Build.VERSION.SDK_INT}: the default file system's attribute views $views")
        assertTrue("no unix view in $views", "unix" in views)
        // JvmStorage's ownership check (DirectoryStorage.defaultOwner) reads unix:uid, not the no-view fallback's null.
        val dir = File(context().filesDir, "revokt-unix-view").toPath()
        Files.createDirectories(dir)
        val probe = Files.createTempFile(dir, "probe", null)
        try {
            val owner = DirectoryStorage.defaultOwner(dir)
            assertEquals("the directory's unix:uid", Os.getuid(), owner(dir))
            assertEquals("a probe file's unix:uid", Os.getuid(), owner(probe))
        } finally {
            Files.deleteIfExists(probe)
            Files.deleteIfExists(dir)
        }
    }

    /** What this device computed: the recording, and the issuer store's certificates by alias. */
    private class DeviceView(
        val recording: PlatformRecording,
        val store: List<Pair<String, X509Certificate>>,
    )

    private companion object {
        const val TIMEOUT_SECONDS = 600L
        const val MAX_SHOWN = 20
        const val PENDING_FIELDS = 3
        const val ISSUER_STORE_FLOOR = 100

        /** The logcat tag of the computed recording's lines, apart from the suite's [DEVICE_TAG] step-summary lines. */
        const val RECORDING_TAG = "revokt-replay"

        /** Characters of base64 per logcat line, under the logger's line limit. */
        const val CHUNK = 3000

        /** The pause after each recording line, so logd keeps up (only on the failure path). */
        const val LOG_PACE_MILLIS = 50L

        /** The provider the platform's `CertificateFactory.getInstance("X.509")` must be: the platform Conscrypt. */
        const val CONSCRYPT = "AndroidOpenSSL"

        val view: DeviceView by lazy { compute() }

        fun context(): Context = InstrumentationRegistry.getInstrumentation().context

        /** An asset of the test APK, or null. */
        fun assets(path: String): ByteArray? =
            try {
                context().assets.open(path).use { it.readBytes() }
            } catch (_: java.io.IOException) {
                null
            }

        /** The issue and probe input an image's recording is pending (`replay/pending.tsv`), or null. */
        fun pending(key: String): Pair<Int, String>? =
            String(checkNotNull(assets("replay/pending.tsv")) { "no replay/pending.tsv in the test APK" })
                .lines()
                .map { it.split('\t') }
                .firstOrNull { it.size == PENDING_FIELDS && it[0] == key }
                ?.let { it[1].toInt() to it[2] }

        /** Whether revokt parses the corpus input named [name]. */
        fun probeParses(name: String): Boolean {
            val line =
                String(checkNotNull(assets("replay/corpus.tsv")))
                    .lineSequence()
                    .firstOrNull { it.substringBefore('\t') == name } ?: error("$name is not in the corpus")
            return CertificateParser.parse(
                Base64.getDecoder().decode(line.substringAfter('\t')),
            ) is CertificateParse.Parsed
        }

        /** This device's image of the matrix (`replay/images.tsv`): its key and version, by API level and build type. */
        fun image(): Pair<String, String>? {
            val key =
                if (Build.TYPE ==
                    "userdebug"
                ) {
                    "${Build.VERSION.SDK_INT}-userdebug"
                } else {
                    "${Build.VERSION.SDK_INT}"
                }
            return String(checkNotNull(assets("replay/images.tsv")) { "no replay/images.tsv in the test APK" })
                .lines()
                .filter { it.isNotBlank() }
                .map { it.substringBefore('\t') to it.substringAfter('\t') }
                .firstOrNull { it.first == key }
        }

        fun compute(): DeviceView {
            val factory = CertificateFactory.getInstance("X.509")
            check(
                factory.provider.name == CONSCRYPT,
            ) { "the platform X.509 factory is ${factory.provider}, not Conscrypt" }
            val corpus = checkNotNull(assets("replay/corpus.tsv")) { "no replay/corpus.tsv in the test APK" }
            val observations =
                corpus.inputStream().bufferedReader().useLines { lines ->
                    lines
                        .filter { it.isNotBlank() }
                        .map { line ->
                            val name = line.substringBefore('\t')
                            val der = Base64.getDecoder().decode(line.substringAfter('\t'))
                            PlatformObservation.observe(name, der, factory)
                        }.toList()
                }
            val store =
                KeyStore.getInstance("AndroidCAStore").run {
                    load(null)
                    aliases()
                        .toList()
                        .filter { it.startsWith("system:") }
                        .sorted()
                        .map { it to getCertificate(it) as X509Certificate }
                }
            val recording =
                PlatformRecording(
                    version = image()?.second ?: "not an image of the matrix",
                    fingerprint = Build.FINGERPRINT,
                    apex = apex(),
                    provider = factory.provider.name,
                    observations = observations,
                    issuerStore = store.map { JavaFields.sha(it.second.encoded) }.distinct().sorted(),
                )
            val accepted = observations.count { it.outcome == PlatformObservation.Outcome.ACCEPT }
            Log.i(
                DEVICE_TAG,
                "API ${Build.VERSION.SDK_INT} ${Build.TYPE} (${recording.version}): ${Build.FINGERPRINT}; " +
                    "Conscrypt APEX ${recording.apex}; CertificateFactory ${recording.provider}: " +
                    "${observations.size} corpus inputs, $accepted accepted; issuer store ${store.size} system " +
                    "certificates, ${recording.issuerStore.size} " +
                    "distinct, SHA-256 of their list ${JavaFields.sha(
                        recording.issuerStore.joinToString("\n").toByteArray(),
                    )}",
            )
            return DeviceView(recording, store)
        }

        /** The Conscrypt APEX and its version code, or why there is none (API 28 predates the APEX). */
        fun apex(): String {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
                return "none: API ${Build.VERSION.SDK_INT} predates the Conscrypt APEX, so Conscrypt is the system " +
                    "image's"
            }
            // The nightly's own query (its "log the image and its Conscrypt APEX" step), as the shell user.
            val apexes =
                shell("pm list packages --apex-only --show-versioncode")
                    .lines()
                    .map { it.trim() }
                    .filter { it.contains("conscrypt", ignoreCase = true) }
            return apexes.joinToString(", ").ifEmpty { "none found" }
        }

        /** Where [committed] (null: none for this image) is not [computed], at [version]; empty when it is. */
        fun differences(
            committed: PlatformRecording?,
            computed: PlatformRecording,
            version: String,
        ): List<String> {
            if (committed == null) return listOf("no recording for this image")
            val out = ArrayList<String>()
            // Every field of the recording counts: the image's revision, what the device reports beside it, each
            // observation and the issuer store. Only the comment lines are not compared.
            if (committed.version != version) out += "@version ${committed.version}, the matrix's $version"
            if (committed.fingerprint != computed.fingerprint) {
                out += "@fingerprint ${committed.fingerprint}, here ${computed.fingerprint}"
            }
            if (committed.apex != computed.apex) out += "@apex ${committed.apex}, here ${computed.apex}"
            if (committed.provider != computed.provider) {
                out += "@provider ${committed.provider}, here ${computed.provider}"
            }
            val before = committed.observations.associate { it.name to it.encode() }
            val after = computed.observations.associate { it.name to it.encode() }
            for (name in (before.keys + after.keys)) {
                val b = before[name]
                val a = after[name]
                when {
                    b == null -> out += "$name: not recorded"
                    a == null -> out += "$name: recorded, not in the corpus"
                    a != b -> out += "$name: recorded ${b.take(MAX_LINE)}, here ${a.take(MAX_LINE)}"
                }
            }
            if (committed.observations.map { it.name } != computed.observations.map { it.name } && out.isEmpty()) {
                out += "the observations are in another order than the corpus"
            }
            val store = committed.issuerStore.toSet()
            for (s in computed.issuerStore.filter { it !in store }) out += "issuer store: $s not recorded"
            for (s in committed.issuerStore.filter { it !in computed.issuerStore }) {
                out +=
                    "issuer store: $s recorded, absent"
            }
            return out
        }

        /**
         * Logs [recording] for [key] as committed, gzipped and in base64, one chunk a line:
         * `<key> <index>/<count> <base64>` under [RECORDING_TAG]; docs/dev/corpus.md has the command that rebuilds it.
         */
        fun logRecording(
            key: String,
            recording: PlatformRecording,
        ) {
            // The REUSE header the committed file carries, spelled in two parts so that this source declares none.
            val spdx = "SPDX-"
            val header =
                listOf(
                    "${spdx}FileCopyrightText: 2026 revokt contributors",
                    "${spdx}License-Identifier: Apache-2.0",
                    "The platform CertificateFactory's view of the committed corpus and the issuer store on Android $key",
                    "(#386), recorded by revokt-android's CertificateFactoryReplayTest. Regenerate, never edit.",
                )
            val gzipped =
                ByteArrayOutputStream().also { out ->
                    GZIPOutputStream(out).use { it.write(recording.encode(header).toByteArray()) }
                }
            val bytes = gzipped.toByteArray()
            val chunks = Base64.getEncoder().encodeToString(bytes).chunked(CHUNK)
            // logd drops lines an app writes faster than it drains them (run 47246667540 lost the last 15 of 91), so the
            // lines are paced, and the SHA-256 of the gzipped recording lets the reader check it has every chunk.
            Log.i(RECORDING_TAG, "$key sha256 ${JavaFields.sha(bytes)} chunks ${chunks.size}")
            for ((i, chunk) in chunks.withIndex()) {
                Log.i(RECORDING_TAG, "$key ${i + 1}/${chunks.size} $chunk")
                Thread.sleep(LOG_PACE_MILLIS)
            }
        }

        const val MAX_LINE = 160
    }
}

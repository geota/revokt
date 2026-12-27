// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.jsse

import dev.revokt.CrliteChannel
import dev.revokt.Enforcement
import dev.revokt.FetchRequest
import dev.revokt.FetchResponse
import dev.revokt.GenerationFiles
import dev.revokt.HttpFetcher
import dev.revokt.KotlinRevocationEngine
import dev.revokt.MozillaRemoteSettings
import dev.revokt.PreparedGeneration
import dev.revokt.RevocationEngine
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktTestingApi
import dev.revokt.engine.seed.SeedJob
import dev.revokt.engine.seed.SeedJobResult
import dev.revokt.verify.JcaSignatureVerifier
import java.io.File
import java.io.IOException
import java.util.concurrent.atomic.AtomicInteger

/**
 * A real seed for the sole-seed decode (spec §4 S bullet, §5.1 lifecycle): built once by the engine's [SeedJob] from
 * data/seed's committed fixture, a Remote Settings exchange signed under the test suite's own keys (never a real or
 * Mozilla key), whose filters are the committed `corpus/clubcard` ones. A `Revokt` loads it under [remoteSettings],
 * which pins the fixture's test root, as data/seed's `smokeLoadTestSeed` does.
 */
internal object TestSeed {
    private val fixture = File(checkNotNull(System.getProperty("revokt.seedFixture")) { "revokt.seedFixture not set" })
    private val corpus =
        File(checkNotNull(System.getProperty("revokt.clubcardCorpus")) { "revokt.clubcardCorpus not set" })

    private fun read(name: String): String = File(fixture, name).readText().trim()

    /** The fixture's Remote Settings source, its test root pinned. */
    val remoteSettings: MozillaRemoteSettings =
        MozillaRemoteSettings.DEFAULT
            .newBuilder()
            .pinnedRootSpkiSha256s(listOf(read("pin.txt").chunked(2).map { it.toInt(16).toByte() }.toByteArray()))
            .build()

    /** The seed archive's bytes, in `seedFormat` 1. */
    val bytes: ByteArray by lazy { build(seedFormat = 1) }

    /** The seed archive's bytes in `seedFormat` 2, with the fixture's `onecrl` collection (onecrl.md §2). */
    val bytes2: ByteArray by lazy { build(seedFormat = 2) }

    private fun build(seedFormat: Int): ByteArray {
        val built =
            SeedJob(
                remoteSettings,
                FixtureFetcher(),
                JcaSignatureVerifier(),
                CrliteChannel.COMPAT,
                seedFormat = seedFormat,
            ).build(nowMillis)
        check(built is SeedJobResult.Built) { "the test seed did not build: $built" }
        return built.build.bytes
    }

    /**
     * The sole-seed `ENFORCE` configuration over [seed] and [engine]: the fixture's pinned source with a fetcher that
     * fails every request, so the start task's first sync fails and nothing reaches the network.
     */
    fun soleSeed(
        seed: ScriptedSeed,
        engine: RevocationEngine,
    ): Revokt.Builder =
        Revokt
            .builder()
            .channel(CrliteChannel.COMPAT)
            .seed(seed.source)
            .remoteSettings(remoteSettings)
            .http(HttpFetcher { throw IOException("no network in tests") })
            .enforcement(Enforcement.ENFORCE)
            .revocationEngine(engine)

    /** The fixture's clock reading (`now.txt`), when its exchange was recorded. */
    val nowMillis: Long by lazy { read("now.txt").toLong() }

    /** Answers each request from the fixture's `routes.tsv`; any other URL is a 404. */
    internal class FixtureFetcher : HttpFetcher {
        private val routes: Map<String, String> =
            File(fixture, "routes.tsv")
                .readLines()
                .filter { it.isNotBlank() && !it.startsWith("#") }
                .associate { it.substringBefore('\t') to it.substringAfter('\t') }

        private companion object {
            const val CORPUS = "corpus:"
        }

        override fun fetch(request: FetchRequest): FetchResponse {
            val file = routes[request.url] ?: return FetchResponse.Builder().status(404).build()
            val path = file.removePrefix(CORPUS).let { if (it == file) File(fixture, it) else File(corpus, it) }
            return FetchResponse
                .Builder()
                .status(200)
                .body(path.readBytes())
                .build()
        }
    }
}

/**
 * A [KotlinRevocationEngine] that counts its `prepare`, prepared-generation closes ([discards]) and `close` calls, runs
 * [onPrepare] on the preparing thread before it prepares, and records at `close()` how many prepared generations had
 * been closed by then.
 */
internal class CountingEngine(
    private val onPrepare: () -> Unit = {},
    private val inner: RevocationEngine = KotlinRevocationEngine(),
) : RevocationEngine by inner {
    val prepares = AtomicInteger()
    val discards = AtomicInteger()
    val closes = AtomicInteger()

    /** [discards] when [close] was called; -1 before. */
    @Volatile
    var discardsAtClose = -1

    override fun prepare(generation: GenerationFiles): PreparedGeneration {
        prepares.incrementAndGet()
        onPrepare()
        return Counted(inner.prepare(generation))
    }

    /** [prepared], its `close()` counted in [discards]. */
    private inner class Counted(
        val prepared: PreparedGeneration,
    ) : PreparedGeneration by prepared {
        override fun close() {
            discards.incrementAndGet()
            prepared.close()
        }
    }

    override fun close() {
        discardsAtClose = discards.get()
        closes.incrementAndGet()
        inner.close()
    }
}

/** The id of the `CRLITE` generation this instance's handshakes query, null with none. */
internal val Revokt.servedCrlite: String? get() =
    runtime.snapshot.snapshot.crlite
        ?.generationId

/** Runs [after] on the loading thread once each publish on this instance is readable, before the publish returns. */
internal fun Revokt.afterPublish(after: () -> Unit) {
    val ref = runtime.snapshot
    val hook = ref.beforePublish
    ref.beforePublish = { next, expose ->
        if (hook == null) expose() else hook(next, expose)
        after()
    }
}

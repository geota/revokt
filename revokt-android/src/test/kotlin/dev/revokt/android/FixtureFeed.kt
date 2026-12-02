// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.android

import dev.revokt.CrliteChannel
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
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicInteger

/**
 * data/seed's committed fixture (a Remote Settings exchange signed under the test suite's own keys, never a real or
 * Mozilla key, whose filters are the committed `corpus/clubcard` ones), as revokt-jsse's `TestSeed` reads it: its
 * pinned source, its clock reading, and the seed the engine's [SeedJob] builds from it.
 */
internal object FixtureFeed {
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

    /** The fixture's clock reading (`now.txt`), when its exchange was recorded. */
    val nowMillis: Long by lazy { read("now.txt").toLong() }

    /** The seed archive's bytes, for the sole-seed decode. */
    val seed: ByteArray by lazy {
        val built = SeedJob(remoteSettings, Routes(), JcaSignatureVerifier(), CrliteChannel.COMPAT).build(nowMillis)
        check(built is SeedJobResult.Built) { "the test seed did not build: $built" }
        built.build.bytes
    }

    /** Answers each request from the fixture's `routes.tsv`; any other URL is a 404. */
    private class Routes : HttpFetcher {
        private val routes: Map<String, String> =
            File(fixture, "routes.tsv")
                .readLines()
                .filter { it.isNotBlank() && !it.startsWith("#") }
                .associate { it.substringBefore('\t') to it.substringAfter('\t') }

        override fun fetch(request: FetchRequest): FetchResponse {
            val file = routes[request.url] ?: return FetchResponse.Builder().status(404).build()
            val path = file.removePrefix("corpus:").let { if (it == file) File(fixture, it) else File(corpus, it) }
            return FetchResponse
                .Builder()
                .status(200)
                .body(path.readBytes())
                .build()
        }
    }

    /**
     * The fixture's exchange as a fetcher: [syncs] counts the `monitor/changes` requests, one per sync that fetched;
     * [fail] answers 503; [hold], when set, holds each sync's first request until counted down, once [entered] says a
     * sync is in it.
     */
    class Feed : HttpFetcher {
        private val routes = Routes()
        val syncs = AtomicInteger()

        @Volatile var fail = false

        @Volatile var hold: CountDownLatch? = null
        val entered = CountDownLatch(1)

        override fun fetch(request: FetchRequest): FetchResponse {
            if ("/monitor/" in request.url) {
                syncs.incrementAndGet()
                entered.countDown()
                hold?.await()
            }
            if (fail) {
                return FetchResponse
                    .Builder()
                    .status(503)
                    .body(ByteArray(0))
                    .build()
            }
            return routes.fetch(
                FetchRequest
                    .Builder()
                    .url(request.url.substringBefore("&_since="))
                    .maxBodyBytes(request.maxBodyBytes)
                    .build(),
            )
        }
    }
}

/** The Kotlin engine, counting its `prepare` calls and running [onPrepare] on the preparing thread first. */
internal class PrepareHook(
    private val onPrepare: () -> Unit,
    private val inner: RevocationEngine = KotlinRevocationEngine(),
) : RevocationEngine by inner {
    val prepares = AtomicInteger()

    override fun prepare(generation: GenerationFiles): PreparedGeneration {
        prepares.incrementAndGet()
        onPrepare()
        return inner.prepare(generation)
    }
}

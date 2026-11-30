// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.ktor.fetch

import dev.revokt.HttpFetcher
import dev.revokt.RevoktInternalApi
import dev.revokt.SeedSource
import dev.revokt.jsse.Revokt
import dev.revokt.ktor.KtorHttpFetcher
import dev.revokt.ktor.RevoktKtorWiring
import io.ktor.client.HttpClient
import io.ktor.client.engine.cio.CIO
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import org.junit.jupiter.api.Timeout
import java.io.IOException
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * The fetcher's R checks (spec §4 `http`: the self-lockout R, §10 "No self-lockout"; R `CIO_ON_ANDROID`; §5.4 in
 * ktor.md): `Revokt.Builder.build()` refuses a client wired to a revokt trust manager, and on Android one whose engine is
 * CIO, and a fetch over such a client throws before any request, for a fetcher that reached `build()` wrapped.
 */
@Timeout(60)
class KtorHttpFetcherBuildTest {
    private val closeables = ArrayList<AutoCloseable>()

    private fun <T : AutoCloseable> track(value: T): T = value.also { closeables.add(it) }

    @AfterTest
    fun close() {
        for (c in closeables.asReversed()) c.close()
    }

    private fun builder(fetcher: HttpFetcher): Revokt.Builder = Revokt.builder().seed(SeedSource.none()).http(fetcher)

    private fun mockEngine(): MockEngine = MockEngine { respond("x") }

    /** A client as an adapter wires one: its `engine { }` block marks the engine configuration it receives. */
    private fun marked(): HttpClient =
        track(
            HttpClient(MockEngine) {
                engine {
                    addHandler { respond("x") }
                    RevoktKtorWiring.markWired(this)
                }
            },
        )

    @Test
    fun `a client an adapter marked fails build(), and a fetch over it sends nothing`() {
        val engine = mockEngine()
        val client = track(HttpClient(engine))
        RevoktKtorWiring.markWired(client.engine.config)
        val fetcher = KtorHttpFetcher(client)
        val e = assertFailsWith<IllegalArgumentException> { builder(fetcher).build() }
        assertTrue("self-lockout" in e.message.orEmpty(), "the message names the rule: ${e.message}")
        assertFailsWith<IllegalArgumentException> { fetcher.requireBuildable() }
        // Wrapped, it reaches build() unchecked; its fetch fails closed.
        val wrapped = HttpFetcher { fetcher.fetch(it) }
        track(builder(wrapped).build())
        assertFailsWith<IOException> { wrapped.fetch(request("https://feed.example/x")) }
        assertEquals(0, engine.requestHistory.size)
    }

    @Test
    fun `the mark an adapter's engine block sets is the one the fetcher reads`() {
        val client = marked()
        assertFailsWith<IllegalArgumentException> { KtorHttpFetcher(client).requireBuildable() }
        // Another client over a fresh engine is not marked.
        KtorHttpFetcher(track(HttpClient(mockEngine()))).requireBuildable()
    }

    @Test
    fun `a CIO client whose trust manager is revokt's fails build(), with or without the adapter`() {
        val revokt = track(Revokt.builder().seed(SeedSource.none()).build())
        val wired = track(HttpClient(CIO) { engine { https { trustManager = revokt.trustManager } } })
        assertFailsWith<IllegalArgumentException> { builder(KtorHttpFetcher(wired)).build() }
        val plain = track(HttpClient(CIO) { engine { https { trustManager = TestPki.recordingTrustManager() } } })
        track(builder(KtorHttpFetcher(plain)).build())
        track(builder(KtorHttpFetcher(track(HttpClient(CIO)))).build())
    }

    @Test
    fun `CIO on Android fails build() with CIO_ON_ANDROID, and a fetch over it sends nothing`() {
        val cio = track(HttpClient(CIO))
        val onAndroid = KtorHttpFetcher(cio) { true }
        val e = assertFailsWith<IllegalArgumentException> { builder(onAndroid).build() }
        assertTrue(e.message.orEmpty().startsWith("CIO_ON_ANDROID:"), "the message names the code: ${e.message}")
        LoopbackHttps(handlers = mapOf("/x" to respond(200))).use { server ->
            assertFailsWith<IOException> { onAndroid.fetch(request(server.url("/x"))) }
            assertEquals(0, server.hits("/x"))
        }
    }

    @Test
    fun `on Android another engine builds, and on the JVM CIO builds`() {
        track(builder(KtorHttpFetcher(track(HttpClient(mockEngine()))) { true }).build())
        track(builder(KtorHttpFetcher(track(HttpClient(CIO))) { false }).build())
        // The public constructor probes this JVM, which is not Android.
        track(builder(KtorHttpFetcher(track(HttpClient(CIO)))).build())
    }

    @Test
    fun `the check runs at build(), not when the fetcher is made`() {
        val client = track(HttpClient(mockEngine()))
        val fetcher = KtorHttpFetcher(client)
        fetcher.requireBuildable()
        RevoktKtorWiring.markWired(client.engine.config)
        assertFailsWith<IllegalArgumentException> { fetcher.requireBuildable() }
    }
}

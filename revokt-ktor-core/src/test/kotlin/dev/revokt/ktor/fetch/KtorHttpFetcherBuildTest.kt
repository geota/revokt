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
import dev.revokt.okhttp.withRevokt
import io.ktor.client.HttpClient
import io.ktor.client.engine.cio.CIO
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.client.engine.okhttp.OkHttp
import okhttp3.ConnectionSpec
import okhttp3.OkHttpClient
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.io.IOException
import java.net.URLClassLoader
import java.security.KeyStore
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import javax.tools.ToolProvider
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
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

    /** What a Java caller sees (spec §4 "Public type rule"): the checked exception, and only the constructor over a client. */
    @Test
    fun `Java sees fetch's IOException, and one constructor`() {
        val type = KtorHttpFetcher::class.java
        val visible = type.methods.filterNot { it.isSynthetic }
        assertEquals(
            listOf<Class<*>>(IOException::class.java),
            visible.single { it.name == "fetch" }.exceptionTypes.toList(),
        )
        val constructors = type.constructors.filterNot { it.isSynthetic }.map { it.parameterTypes.toList() }
        assertEquals(listOf(listOf<Class<*>>(HttpClient::class.java)), constructors)
    }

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
        val onAndroid = KtorHttpFetcher.over(cio, { true }, ::readBody)
        val e = assertFailsWith<IllegalArgumentException> { builder(onAndroid).build() }
        assertTrue(e.message.orEmpty().startsWith("CIO_ON_ANDROID:"), "the message names the code: ${e.message}")
        LoopbackHttps(handlers = mapOf("/x" to respond(200))).use { server ->
            assertFailsWith<IOException> { onAndroid.fetch(request(server.url("/x"))) }
            assertEquals(0, server.hits("/x"))
        }
    }

    @Test
    fun `on Android another engine builds, and on the JVM CIO builds`() {
        track(builder(KtorHttpFetcher.over(track(HttpClient(mockEngine())), { true }, ::readBody)).build())
        track(builder(KtorHttpFetcher.over(track(HttpClient(CIO)), { false }, ::readBody)).build())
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

    @Test
    fun `an OkHttp engine over a preconfigured client wired with revokt fails build(), and its fetch sends nothing`() {
        val revokt = track(Revokt.builder().seed(SeedSource.none()).build())
        val platform = platformTrustManager()
        val wired = OkHttpClient().withRevokt(revokt)
        val preconfigured =
            listOf(
                // As .revokt(...) wires it: revokt's socket factory and trust manager.
                wired,
                // revokt's socket factory, paired with a plain trust manager.
                OkHttpClient.Builder().sslSocketFactory(wired.sslSocketFactory, platform).build(),
                // A bare socket factory from revokt's sslContext(), paired with a plain trust manager (#480).
                OkHttpClient.Builder().sslSocketFactory(revokt.sslContext().socketFactory, platform).build(),
                // A plain socket factory, paired with revokt's trust manager.
                OkHttpClient
                    .Builder()
                    .sslSocketFactory(
                        SSLContext.getDefault().socketFactory,
                        revokt.trustManager,
                    ).build(),
            )
        for (client in preconfigured) {
            val ktor = track(HttpClient(OkHttp) { engine { this.preconfigured = client } })
            val fetcher = KtorHttpFetcher(ktor)
            val e = assertFailsWith<IllegalArgumentException> { builder(fetcher).build() }
            assertTrue("self-lockout" in e.message.orEmpty(), "the message names the rule: ${e.message}")
            LoopbackHttps(handlers = mapOf("/x" to respond(200))).use { server ->
                // The refusal itself, not a TLS failure: these clients would reject the loopback certificate too.
                val fetch = assertFailsWith<IOException> { fetcher.fetch(request(server.url("/x"))) }
                assertEquals(e.message, fetch.message)
                assertEquals(0, server.hits("/x"))
            }
        }
    }

    @Test
    fun `an OkHttp engine over a preconfigured client that replaces the hostname verifier fails build()`() {
        val lax = OkHttpClient.Builder().hostnameVerifier(HostnameVerifier { _, _ -> true }).build()
        val ktor = track(HttpClient(OkHttp) { engine { preconfigured = lax } })
        val e = assertFailsWith<IllegalArgumentException> { builder(KtorHttpFetcher(ktor)).build() }
        assertTrue("hostnameVerifier" in e.message.orEmpty(), "the message names the rule: ${e.message}")
        assertFailsWith<IOException> { KtorHttpFetcher(ktor).fetch(request("https://feed.example/x")) }
    }

    @Test
    fun `a verifier that only has the name of revokt's fails build()`(
        @TempDir dir: File,
    ) {
        val source = dir.resolve("dev/revokt/okhttp/PerHostVerifier.java")
        source.parentFile.mkdirs()
        source.writeText(
            """
            package dev.revokt.okhttp;
            public final class PerHostVerifier implements javax.net.ssl.HostnameVerifier {
                public boolean verify(String host, javax.net.ssl.SSLSession session) { return true; }
            }
            """.trimIndent(),
        )
        val compiler = ToolProvider.getSystemJavaCompiler()
        assertEquals(0, compiler.run(null, null, null, "-d", dir.path, source.path))
        // Not a child of this test's loader, which would find revokt-okhttp's own class first.
        val loader = track(URLClassLoader(arrayOf(dir.toURI().toURL()), ClassLoader.getPlatformClassLoader()))
        val named = loader.loadClass("dev.revokt.okhttp.PerHostVerifier").getConstructor().newInstance()
        assertEquals(
            OkHttpClient()
                .withRevokt(plainRevokt())
                .hostnameVerifier.javaClass.name,
            named.javaClass.name,
        )
        val client = OkHttpClient.Builder().hostnameVerifier(named as HostnameVerifier).build()
        val ktor = track(HttpClient(OkHttp) { engine { preconfigured = client } })
        val e = assertFailsWith<IllegalArgumentException> { builder(KtorHttpFetcher(ktor)).build() }
        assertTrue("hostnameVerifier" in e.message.orEmpty(), "the message names the rule: ${e.message}")
    }

    private fun plainRevokt(): Revokt = track(Revokt.builder().seed(SeedSource.none()).build())

    @Test
    fun `an OkHttp engine with no preconfigured client, a plain one or a cleartext-only one builds and fetches`() {
        val trust = TestPki.recordingTrustManager()
        val tls =
            OkHttpClient
                .Builder()
                .sslSocketFactory(TestPki.clientContext(trust).socketFactory, trust)
                .build()
        // Wired once, its TLS then replaced: the verifier revokt set asks OkHttp's default.
        val replaced =
            OkHttpClient()
                .withRevokt(plainRevokt())
                .newBuilder()
                .sslSocketFactory(TestPki.clientContext(trust).socketFactory, trust)
                .build()
        track(builder(KtorHttpFetcher(track(HttpClient(OkHttp) { engine { preconfigured = replaced } }))).build())
        val cleartext = OkHttpClient.Builder().connectionSpecs(listOf(ConnectionSpec.CLEARTEXT)).build()
        track(builder(KtorHttpFetcher(track(HttpClient(OkHttp)))).build())
        track(builder(KtorHttpFetcher(track(HttpClient(OkHttp) { engine { preconfigured = cleartext } }))).build())
        val ktor = track(HttpClient(OkHttp) { engine { preconfigured = tls } })
        track(builder(KtorHttpFetcher(ktor)).build())
        LoopbackHttps(handlers = mapOf("/ok" to respond(200, "ok".encodeToByteArray()))).use { server ->
            assertContentEquals("ok".encodeToByteArray(), KtorHttpFetcher(ktor).fetch(request(server.url("/ok"))).body)
        }
    }

    private fun platformTrustManager(): X509TrustManager =
        TrustManagerFactory
            .getInstance(TrustManagerFactory.getDefaultAlgorithm())
            .apply { init(null as KeyStore?) }
            .trustManagers
            .single() as X509TrustManager
}

// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse.fetch

import dev.revokt.CrliteChannel
import dev.revokt.Enforcement
import dev.revokt.FetchRequest
import dev.revokt.HttpFetcher
import dev.revokt.RevoktInternalApi
import dev.revokt.SeedSource
import dev.revokt.SyncOutcome
import dev.revokt.SyncStopReason
import dev.revokt.jsse.JdkHttpFetcher
import dev.revokt.jsse.Revokt
import dev.revokt.jsse.TestSeed
import org.junit.jupiter.api.Timeout
import java.io.BufferedReader
import java.io.FileDescriptor
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStreamReader
import java.io.PrintStream
import java.lang.reflect.Modifier
import java.net.InetAddress
import java.net.Socket
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLContextSpi
import javax.net.ssl.SSLSocketFactory
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotSame
import kotlin.test.assertTrue

/**
 * Spec §4 `http` R, §10 "No self-lockout" (trust-managers.md "The fetcher over a wired client"): `JdkHttpFetcher`
 * refuses, at `build()` and at each fetch, a socket factory that a revokt instance's `sslContext()` handed out, as
 * `OkHttpFetcher` refuses a base client wired with revokt. The JVM-global defaults a test changes are restored in a
 * `finally`; `SSLContext.setDefault`, whose effect `HttpsURLConnection` keeps for the life of the JVM, runs in a child
 * JVM ([SetDefaultProbe]).
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class JdkHttpFetcherLockoutTest {
    private val trustManager = TestPki.recordingTrustManager()

    private fun request(url: String): FetchRequest =
        FetchRequest
            .Builder()
            .url(url)
            .maxBodyBytes(1 shl 20)
            .timeoutMillis(10_000)
            .build()

    private fun bare(): Revokt.Builder = Revokt.builder().seed(SeedSource.none())

    private fun withRevokt(block: (Revokt) -> Unit) {
        val revokt = bare().http(HttpFetcher { throw IOException("unused") }).build()
        try {
            block(revokt)
        } finally {
            revokt.close()
        }
    }

    @Test
    fun `a socket factory from revokt's sslContext fails build() and every fetch, before any request`() {
        withRevokt { revokt ->
            val factories =
                listOf(
                    revokt.sslContext().socketFactory,
                    revokt.sslContext(trustManager).socketFactory,
                    revokt.sslContext(trustManager, emptyArray()).socketFactory,
                )
            LoopbackHttps(handlers = mapOf("/ok" to respond(200, "ok".encodeToByteArray()))).use { server ->
                for (factory in factories) {
                    val fetcher = JdkHttpFetcher.over { factory }
                    val e = assertFailsWith<IllegalArgumentException> { bare().http(fetcher).build() }
                    assertEquals(BUILD_REFUSAL, e.message)
                    val fetch = assertFailsWith<IOException> { fetcher.fetch(request(server.url("/ok"))) }
                    assertEquals(FETCH_REFUSAL, fetch.message)
                }
                assertEquals(0, server.hits("/ok"))
            }
        }
    }

    @Test
    fun `a revokt factory set as HttpsURLConnection's default fails build() of the default fetcher and its fetches`() {
        val previous = HttpsURLConnection.getDefaultSSLSocketFactory()
        withRevokt { revokt ->
            HttpsURLConnection.setDefaultSSLSocketFactory(revokt.sslContext().socketFactory)
            try {
                // The fetcher the builder defaults to on the JVM, and one made by hand.
                assertEquals(BUILD_REFUSAL, assertFailsWith<IllegalArgumentException> { bare().build() }.message)
                val fetcher = JdkHttpFetcher()
                assertEquals(
                    BUILD_REFUSAL,
                    assertFailsWith<IllegalArgumentException> { bare().http(fetcher).build() }.message,
                )
                val fetch = assertFailsWith<IOException> { fetcher.fetch(request("https://127.0.0.1:9/x")) }
                assertEquals(FETCH_REFUSAL, fetch.message)
            } finally {
                HttpsURLConnection.setDefaultSSLSocketFactory(previous)
            }
        }
    }

    @Test
    fun `SSLContext setDefault to revokt's context fails build() of the default fetcher and its fetches`() {
        // HttpsURLConnection keeps the first default factory it reads for the life of the JVM, so this runs where
        // nothing has read it yet: a child JVM, which also keeps the replaced default out of this one.
        val java = Path.of(System.getProperty("java.home"), "bin", "java").toString()
        val probe =
            // The child's stdout set to Windows' Cp1252 everywhere (JDK 19+ read it), so every platform checks the
            // UTF-8 exchange below.
            ProcessBuilder(
                java,
                "-Dstdout.encoding=Cp1252",
                "-cp",
                System.getProperty("java.class.path"),
                SetDefaultProbe::class.java.name,
            ).redirectError(ProcessBuilder.Redirect.INHERIT)
                .start()
        try {
            // UTF-8 both ways: the refusals carry a '§', and a child's stdout defaults to the platform's encoding
            // (Cp1252 on Windows).
            val lines = BufferedReader(InputStreamReader(probe.inputStream, Charsets.UTF_8)).readLines()
            assertTrue(probe.waitFor(30, TimeUnit.SECONDS), "the probe exited")
            assertEquals(0, probe.exitValue(), "$lines")
            assertEquals(
                listOf("default: $BUILD_REFUSAL", "fetcher: $BUILD_REFUSAL", "fetch: $FETCH_REFUSAL"),
                lines,
                "$lines",
            )
        } finally {
            // A probe that hangs past the @Timeout is not left running.
            probe.destroyForcibly()
        }
    }

    @Test
    fun `a default replaced by revokt's after build() fails the next fetch, and the sync is FAILED`() {
        withRevokt { other ->
            var current: SSLSocketFactory = TestPki.clientContext(trustManager).socketFactory
            val fetcher = JdkHttpFetcher.over { current }
            LoopbackHttps(handlers = mapOf("/ok" to respond(200, "ok".encodeToByteArray()))).use { server ->
                val revokt =
                    bare()
                        .channel(CrliteChannel.COMPAT)
                        .remoteSettings(TestSeed.remoteSettings)
                        .enforcement(Enforcement.OBSERVE)
                        .http(fetcher)
                        .build()
                revokt.use {
                    assertEquals(200, fetcher.fetch(request(server.url("/ok"))).status)
                    current = other.sslContext().socketFactory
                    val e = assertFailsWith<IOException> { fetcher.fetch(request(server.url("/ok"))) }
                    assertEquals(FETCH_REFUSAL, e.message)
                    assertEquals(1, server.hits("/ok"))
                    // The loader maps the refusal as it does OkHttpFetcher's: a failed fetch, never a crash. The start
                    // task's first sync is the one to read: a later one is held back by the failure's backoff.
                    revokt.start()
                    val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30)
                    while (revokt.state.value.lastSync == null && System.nanoTime() < deadline) Thread.sleep(10)
                    val synced = checkNotNull(revokt.state.value.lastSync) { "no first sync" }
                    assertEquals(SyncOutcome.FAILED, synced.outcome, "$synced")
                    assertEquals(SyncStopReason.CHANGESET_FETCH, synced.stopReason, "$synced")
                    assertIs<IOException>(synced.cause, "$synced")
                    assertEquals(FETCH_REFUSAL, synced.cause.message)
                }
            }
        }
    }

    @Test
    fun `a context revokt did not make builds and fetches, beside revokt's own`() {
        withRevokt { revokt ->
            // revokt's contexts in the same process taint no other factory.
            revokt.sslContext(trustManager).socketFactory
            val plain = TestPki.clientContext(trustManager)
            val fetcher = JdkHttpFetcher.over { plain.socketFactory }
            bare().http(fetcher).build().close()
            LoopbackHttps(handlers = mapOf("/ok" to respond(200, "ok".encodeToByteArray()))).use { server ->
                assertEquals(200, fetcher.fetch(request(server.url("/ok"))).status)
            }
        }
    }

    @Test
    fun `a factory that wraps revokt's is not recognised, the residual`() {
        withRevokt { revokt ->
            val wrapped = Wrapping(revokt.sslContext().socketFactory)
            bare().http(JdkHttpFetcher.over { wrapped }).build().close()
        }
    }

    @Test
    fun `revokt's context keeps the provider and protocol, and hands out factories of the provider's own sockets`() {
        withRevokt { revokt ->
            val context = revokt.sslContext()
            val provided = SSLContext.getInstance("TLS").apply { init(null, arrayOf(revokt.trustManager), null) }
            assertEquals(provided.provider, context.provider)
            assertEquals(provided.protocol, context.protocol)
            assertEquals(
                provided.socketFactory.createSocket().use { it.javaClass },
                context.socketFactory.createSocket().use { it.javaClass },
            )
            assertNotSame(context.socketFactory, context.socketFactory)
        }
    }

    @Test
    fun `revokt's context overrides every SSLContextSpi engine method, so none falls back to the base class`() {
        // A method a later JDK adds to SSLContextSpi would otherwise run the base implementation, not the provider's.
        val spi = Class.forName("dev.revokt.jsse.RevoktSslContext\$Spi")
        val declared = spi.declaredMethods.map { it.name to it.parameterTypes.toList() }.toSet()
        val missing =
            SSLContextSpi::class.java.declaredMethods
                .filter { it.name.startsWith("engine") && !Modifier.isPrivate(it.modifiers) }
                .map { it.name to it.parameterTypes.toList() }
                .filterNot { it in declared }
        assertEquals(emptyList(), missing)
    }

    /** A consumer's factory around [inner], forwarding every call. */
    private class Wrapping(
        private val inner: SSLSocketFactory,
    ) : SSLSocketFactory() {
        override fun getDefaultCipherSuites(): Array<String> = inner.defaultCipherSuites

        override fun getSupportedCipherSuites(): Array<String> = inner.supportedCipherSuites

        override fun createSocket(): Socket = inner.createSocket()

        override fun createSocket(
            s: Socket?,
            host: String?,
            port: Int,
            autoClose: Boolean,
        ): Socket = inner.createSocket(s, host, port, autoClose)

        override fun createSocket(
            host: String?,
            port: Int,
        ): Socket = inner.createSocket(host, port)

        override fun createSocket(
            host: String?,
            port: Int,
            localHost: InetAddress?,
            localPort: Int,
        ): Socket = inner.createSocket(host, port, localHost, localPort)

        override fun createSocket(
            host: InetAddress?,
            port: Int,
        ): Socket = inner.createSocket(host, port)

        override fun createSocket(
            address: InetAddress?,
            port: Int,
            localAddress: InetAddress?,
            localPort: Int,
        ): Socket = inner.createSocket(address, port, localAddress, localPort)
    }

    internal companion object {
        const val BUILD_REFUSAL: String =
            "http: JdkHttpFetcher's socket factory (HttpsURLConnection.getDefaultSSLSocketFactory()) is wired with " +
                "revokt (revokt made it: a revokt instance's sslContext() or revokt-okhttp's .revokt(...)); revokt's " +
                "own fetches must not run behind a revokt trust manager (spec §4, §10 \"No self-lockout\")"
        const val FETCH_REFUSAL: String = "JdkHttpFetcher's socket factory is wired with revokt"
    }
}

/**
 * The child JVM of `SSLContext setDefault to revokt's context ...`: nothing has read `HttpsURLConnection`'s default
 * factory when it replaces the default context with revokt's, so the default fetcher reads a revokt factory. It prints
 * one line per refusal; the default context is restored before it exits.
 */
object SetDefaultProbe {
    @JvmStatic
    fun main(args: Array<String>) {
        // The parent reads UTF-8, whatever this platform's stdout encoding is.
        val out = PrintStream(FileOutputStream(FileDescriptor.out), true, "UTF-8")
        // A fetcher that never reads the default factory, so the instance's build() leaves it unread.
        val revokt =
            Revokt
                .builder()
                .seed(SeedSource.none())
                .http(HttpFetcher { throw IOException("unused") })
                .build()
        val previous = SSLContext.getDefault()
        try {
            SSLContext.setDefault(revokt.sslContext())
            val default = assertFailsWith<IllegalArgumentException> { Revokt.builder().seed(SeedSource.none()).build() }
            out.println("default: ${default.message}")
            val fetcher = JdkHttpFetcher()
            out.println("fetcher: ${assertFailsWith<IllegalArgumentException> { fetcher.requireBuildable() }.message}")
            val request =
                FetchRequest
                    .Builder()
                    .url("https://127.0.0.1:9/x")
                    .maxBodyBytes(1)
                    .timeoutMillis(10_000)
                    .build()
            val fetch = assertFailsWith<IOException> { fetcher.fetch(request) }
            out.println("fetch: ${fetch.message}")
        } finally {
            SSLContext.setDefault(previous)
            revokt.close()
        }
    }
}

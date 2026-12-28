// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import dev.revokt.CrliteChannel
import dev.revokt.Enforcement
import dev.revokt.FetchRequest
import dev.revokt.MozillaRemoteSettings
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktStorage
import dev.revokt.SeedSource
import dev.revokt.SyncOutcome
import dev.revokt.SyncResult
import dev.revokt.android.DevicePki.baseCa
import dev.revokt.android.DevicePki.baseLeaf
import dev.revokt.jsse.Revokt
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.Timeout
import java.io.IOException
import java.net.Authenticator
import java.net.InetSocketAddress
import java.net.ProtocolException
import java.net.Proxy
import java.net.ProxySelector
import java.net.ServerSocket
import java.net.SocketAddress
import java.net.SocketTimeoutException
import java.net.URI
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import kotlin.concurrent.thread

/**
 * `AndroidFetcherDeviceTest` of test-plan.md "0.3 Android, OkHttp and Ktor rows" [emulator] ((g), android.md "The
 * fetcher"): `AndroidHttpFetcher` on the platform's own `HttpsURLConnection` (AOSP `external/okhttp`). Each row is the
 * first sync of an instance whose Remote Settings base URL is a loopback server presenting a leaf under the test APK's
 * trusted [baseCa], so its outcome is the engine's: `FAILED`, with the response's status where the platform returned
 * one, except the `timeoutMillis` rows, which call the fetcher itself. No default `Authenticator` is set, and the default `ProxySelector` and hostname verifier are restored after each
 * row.
 */
@OptIn(RevoktInternalApi::class)
class AndroidFetcherDeviceTest {
    @get:Rule
    val timeout: Timeout = Timeout.seconds(120)

    private val opened = ArrayList<Revokt>()
    private val closing = ArrayList<AutoCloseable>()
    private val proxySelector: ProxySelector? = ProxySelector.getDefault()
    private val hostnameVerifier: HostnameVerifier = HttpsURLConnection.getDefaultHostnameVerifier()

    @Before
    fun noAuthenticator() {
        Authenticator.setDefault(null)
    }

    @After
    fun restore() {
        ProxySelector.setDefault(proxySelector)
        HttpsURLConnection.setDefaultHostnameVerifier(hostnameVerifier)
        opened.forEach { it.close() }
        closing.forEach { it.close() }
    }

    private fun <T : AutoCloseable> T.closed(): T = also { closing += it }

    /** The first sync of an instance fetching from `https://<host>:<port>/v1` with `AndroidHttpFetcher()`. */
    private fun firstSync(
        port: Int,
        host: String = "127.0.0.1",
    ): SyncResult {
        val revokt =
            Revokt
                .builder()
                .channel(CrliteChannel.COMPAT)
                .seed(SeedSource.none())
                .remoteSettings(
                    MozillaRemoteSettings.DEFAULT
                        .newBuilder()
                        .baseUrl("https://$host:$port/v1")
                        .build(),
                ).http(AndroidHttpFetcher())
                .storage(RevoktStorage.inMemory())
                .enforcement(Enforcement.OBSERVE)
                .build()
                .also { opened += it }
        revokt.start()
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(WAIT_SECONDS)
        while (true) {
            revokt.state.value.lastSync
                ?.let { return it }
            check(System.nanoTime() < deadline) { "no sync ended in $WAIT_SECONDS s" }
            Thread.sleep(POLL_MILLIS)
        }
    }

    private fun proxyAll(proxy: HttpProxy) = proxyAll(proxy.port)

    private fun proxyAll(port: Int) {
        ProxySelector.setDefault(
            object : ProxySelector() {
                override fun select(uri: URI?): List<Proxy> =
                    listOf(Proxy(Proxy.Type.HTTP, InetSocketAddress(loopback, port)))

                override fun connectFailed(
                    uri: URI?,
                    sa: SocketAddress?,
                    ioe: IOException?,
                ) = Unit
            },
        )
    }

    private fun SyncResult.assertFailed(httpStatus: Int?) {
        assertEquals("$this", SyncOutcome.FAILED, outcome)
        assertEquals("$this", httpStatus, this.httpStatus)
    }

    @Test
    fun a401IsFailedWithItsStatus() {
        val server =
            TlsServer(baseLeaf.chain, baseLeaf.keys.private) {
                head(401, "WWW-Authenticate: Basic realm=\"revokt\"")
            }.closed()
        firstSync(server.port).assertFailed(401)
        assertEquals(1, server.requests.size)
    }

    private fun noProxy() {
        ProxySelector.setDefault(
            object : ProxySelector() {
                override fun select(uri: URI?): List<Proxy> = listOf(Proxy.NO_PROXY)

                override fun connectFailed(
                    uri: URI?,
                    sa: SocketAddress?,
                    ioe: IOException?,
                ) = Unit
            },
        )
    }

    /** The fetcher's throwable, or one in its cause chain, is a [T]. */
    private inline fun <reified T : Throwable> SyncResult.assertCause() {
        val chain = generateSequence(cause) { it.cause }.toList()
        assertTrue("${T::class.java.simpleName} in $chain", chain.any { it is T })
    }

    @Test
    fun a407WithNoProxyConfiguredIsFailedWithNoStatus() {
        // An empty body: the connection is released (the fetcher's Connection: close) before followUpRequest, which
        // then reads the client's own proxy, null, and throws NullPointerException (android.md "407s").
        val server =
            TlsServer(baseLeaf.chain, baseLeaf.keys.private) {
                head(407, "Proxy-Authenticate: Basic realm=\"revokt\"")
            }.closed()
        noProxy()
        val result = firstSync(server.port)
        result.assertFailed(null)
        result.assertCause<NullPointerException>()
        assertEquals("the origin answered once and the platform threw", 1, server.requests.size)
    }

    @Test
    fun a407WithABodyAndNoProxyConfiguredIsFailedWithNoStatus() {
        // With a body the route is still attached, and followUpRequest refuses a 407 on a direct route.
        val server =
            TlsServer(baseLeaf.chain, baseLeaf.keys.private) {
                head(407, "Proxy-Authenticate: Basic realm=\"revokt\"", body = "proxy authentication required\n")
            }.closed()
        noProxy()
        val result = firstSync(server.port)
        result.assertFailed(null)
        result.assertCause<ProtocolException>()
        assertEquals(1, server.requests.size)
    }

    @Test
    fun a407ToTheConnectIsFailedWithNoStatus() {
        // The origin is reachable only through the proxy, as behind a proxy it is: Android's HttpsURLConnection (AOSP
        // okhttp's RouteSelector) appends a direct route after the selector's proxies and takes it when the CONNECT
        // fails, so a listening loopback origin would be fetched directly.
        val origin = ServerSocket(0, 1, loopback).use { it.localPort }
        val proxy = HttpProxy { head(407, "Proxy-Authenticate: Basic realm=\"revokt\"") }.closed()
        proxyAll(proxy)
        firstSync(origin).assertFailed(null)
        assertTrue(
            "${proxy.requests}",
            proxy.requests.isNotEmpty() && proxy.requests.all { it.startsWith("CONNECT 127.0.0.1:$origin ") },
        )
    }

    @Test
    fun a407ToTheConnectFallsBackToADirectRouteThatBypassesTheProxy() {
        // android.md "407s": the direct route RouteSelector appends after the proxy reaches a directly reachable origin.
        val server = TlsServer(baseLeaf.chain, baseLeaf.keys.private) { head(503, "Retry-After: 60") }.closed()
        val proxy = HttpProxy { head(407, "Proxy-Authenticate: Basic realm=\"revokt\"") }.closed()
        proxyAll(proxy)
        firstSync(server.port).assertFailed(503)
        assertTrue("${proxy.requests}", proxy.requests.isNotEmpty() && proxy.requests.all { it.startsWith("CONNECT ") })
        assertEquals("the origin answered the direct fetch", 1, server.requests.size)
    }

    @Test
    fun a407FromInsideTheTunnelIsFailedWithStatus407() {
        val server =
            TlsServer(baseLeaf.chain, baseLeaf.keys.private) {
                // With a body, as a proxy's 407 page has: with none, AOSP okhttp releases the connection on reading the
                // response (the fetcher sends Connection: close) and then dereferences its null route in
                // HttpEngine.followUpRequest (NullPointerException), FAILED with no status.
                head(407, "Proxy-Authenticate: Basic realm=\"revokt\"", body = "proxy authentication required\n")
            }.closed()
        val proxy = HttpProxy { head(200) }.closed()
        proxyAll(proxy)
        firstSync(server.port).assertFailed(407)
        assertTrue("${proxy.requests}", proxy.requests.first().startsWith("CONNECT 127.0.0.1:${server.port} "))
        assertTrue("the request went through the tunnel", server.requests.isNotEmpty())
    }

    @Test
    fun anEmpty407FromInsideTheTunnelIsFailedWithNoStatus() {
        // android.md "An empty 407 inside the tunnel has no status": AOSP okhttp releases the connection (Connection:
        // close, empty body) and HttpEngine.followUpRequest throws NullPointerException on its null route.
        val server =
            TlsServer(baseLeaf.chain, baseLeaf.keys.private) {
                head(407, "Proxy-Authenticate: Basic realm=\"revokt\"")
            }.closed()
        val proxy = HttpProxy { head(200) }.closed()
        proxyAll(proxy)
        val result = firstSync(server.port)
        result.assertFailed(null)
        result.assertCause<NullPointerException>()
        assertTrue("${proxy.requests}", proxy.requests.first().startsWith("CONNECT 127.0.0.1:${server.port} "))
        assertTrue("the request went through the tunnel", server.requests.isNotEmpty())
    }

    @Test
    fun aCertificateLackingTheHostsSanIsFailed() {
        val wrong = DevicePki.leaf(baseCa, dns = listOf("not-this-host.example"))
        val server = TlsServer(wrong.chain, wrong.keys.private).closed()
        firstSync(server.port).assertFailed(null)
        assertEquals("no request on a connection the verifier refused", 0, server.requests.size)
    }

    @Test
    fun aCertificateLackingTheHostsSanIsFailedUnderAPermissiveDefaultVerifier() {
        HttpsURLConnection.setDefaultHostnameVerifier { _, _ -> true }
        val wrong = DevicePki.leaf(baseCa, dns = listOf("not-this-host.example"))
        val server = TlsServer(wrong.chain, wrong.keys.private).closed()
        firstSync(server.port).assertFailed(null)
        assertEquals("the default verifier never applies", 0, server.requests.size)
    }

    @Test
    fun aCertificateNamingTheHostOnlyInItsCnIsFailed() {
        val cnOnly = DevicePki.leaf(baseCa, cn = "localhost")
        val server = TlsServer(cnOnly.chain, cnOnly.keys.private).closed()
        firstSync(server.port, host = "localhost").assertFailed(null)
        // The client refuses the host, and can end the sync, before the server's own side of the handshake ends.
        await { server.handshakes.get() > 0 }
        assertTrue("the handshake completed", server.handshakes.get() > 0)
        assertEquals("no CN fallback", 0, server.requests.size)
    }

    @Test
    fun aResumedConnectionToAHostItsCertificateDoesNotNameIsFailed() {
        val wrong = DevicePki.leaf(baseCa, dns = listOf("not-this-host.example"))
        val server = TlsServer(wrong.chain, wrong.keys.private, tls12Only = true).closed()
        // A handshake on the default factory, with no host check, puts the session in its cache for 127.0.0.1:port.
        (HttpsURLConnection.getDefaultSSLSocketFactory().createSocket("127.0.0.1", server.port) as SSLSocket).use {
            it.startHandshake()
        }
        firstSync(server.port).assertFailed(null)
        // The server records a session once its own side of the handshake ends, which in TLS 1.2's abbreviated
        // handshake is after the client's Finished: the client may already have refused the host and ended the sync.
        await { server.sessionIds.size >= 2 }
        val ids = server.sessionIds.toList()
        assertTrue("the fetcher's connection resumed the session: $ids", ids.size >= 2 && ids[1] == ids[0])
        assertEquals("the verifier is asked on resumption", 0, server.requests.size)
    }

    @Test
    fun theLeafUnderTheTrustedCaReachesTheServer() {
        // The rows' control: the same trust and leaf, and a status the fetcher returns, so a FAILED with no status above
        // is the platform's refusal, never a handshake that could not have passed.
        val server = TlsServer(baseLeaf.chain, baseLeaf.keys.private) { head(503, "Retry-After: 60") }.closed()
        firstSync(server.port).assertFailed(503)
        assertTrue(server.requests.single().startsWith("GET /v1/buckets/monitor/collections/changes/changeset"))
    }

    @Test
    fun timeoutMillisEndsAHandshakeThatTricklesIn() {
        noProxy()
        assertEndsAtTheDeadline(DripServer(DripServer.TLS_RECORD_HEADER, awaitRequest = false))
    }

    @Test
    fun timeoutMillisEndsHeadersOrAGzipHeaderThatNeverEnd() {
        noProxy()
        assertEndsAtTheDeadline(DripServer("HTTP/1.1 200 OK\r\nX: ".toByteArray(), leaf = baseLeaf))
        val gzip = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n".toByteArray() + DripServer.GZIP_FILE_NAME
        assertEndsAtTheDeadline(DripServer(gzip, leaf = baseLeaf))
    }

    @Test
    fun timeoutMillisEndsAProxysAnswerAndATunnelsHandshakeThatTrickleIn() {
        for (server in listOf(
            DripServer("HTTP/1.1 200 OK\r\nX: ".toByteArray()),
            DripServer(DripServer.TLS_RECORD_HEADER, tunnel = true),
        )) {
            proxyAll(server.port)
            assertEndsAtTheDeadline(server)
        }
    }

    /** One `AndroidHttpFetcher` fetch from [server], through it when it is the proxy, ends soon after its 1 s timeout. */
    private fun assertEndsAtTheDeadline(server: DripServer) {
        server.closed()
        val request =
            FetchRequest
                .Builder()
                .url("https://127.0.0.1:${server.port}/x")
                .maxBodyBytes(1024)
                .timeoutMillis(1_000)
                .build()
        val thrown = AtomicReference<Throwable?>()
        val worker =
            thread(
                isDaemon = true,
            ) { thrown.set(runCatching { AndroidHttpFetcher().fetch(request) }.exceptionOrNull()) }
        worker.join(TimeUnit.SECONDS.toMillis(DEADLINE_SECONDS))
        assertTrue("still fetching: ${worker.stackTrace.take(12)}", !worker.isAlive)
        assertTrue("threw ${thrown.get()}", thrown.get() is SocketTimeoutException)
        assertTrue("the server was never reached", server.connections.get() > 0)
    }

    /** Waits until [condition] holds, at most [WAIT_SECONDS]; the caller asserts what it waited for. */
    private fun await(condition: () -> Boolean) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(WAIT_SECONDS)
        while (!condition() && System.nanoTime() < deadline) Thread.sleep(POLL_MILLIS)
    }

    private companion object {
        const val WAIT_SECONDS = 30L
        const val DEADLINE_SECONDS = 10L
        const val POLL_MILLIS = 50L
    }
}

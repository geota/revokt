// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.okhttp.fetch

import com.sun.net.httpserver.HttpExchange
import dev.revokt.CrliteChannel
import dev.revokt.Enforcement
import dev.revokt.FetchRequest
import dev.revokt.FetchResponse
import dev.revokt.HttpFetcher
import dev.revokt.MozillaRemoteSettings
import dev.revokt.RevoktInternalApi
import dev.revokt.SeedSource
import dev.revokt.SyncOutcome
import dev.revokt.SyncStopReason
import dev.revokt.jsse.Revokt
import dev.revokt.okhttp.OkHttpFetcher
import dev.revokt.okhttp.revokt
import okhttp3.Authenticator
import okhttp3.Cache
import okhttp3.CertificatePinner
import okhttp3.Cookie
import okhttp3.CookieJar
import okhttp3.Dns
import okhttp3.HttpUrl
import okhttp3.Interceptor
import okhttp3.OkHttpClient
import okhttp3.Request
import org.junit.jupiter.api.Assumptions.assumeTrue
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InterruptedIOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import java.nio.file.Files
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.zip.GZIPOutputStream
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLPeerUnverifiedException
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * `OkHttpFetcher` against a loopback HTTPS server with a test CA (spec §3 `HttpFetcher` and `FetchResponse`, §4 `http`,
 * test plan data-path (g) for the OkHttp fetcher). The base client trusts the test CA through its own
 * `sslSocketFactory`, which the fetcher keeps. `test` runs these on OkHttp 4.12 and `testOkHttp5` on OkHttp 5.
 */
@OptIn(RevoktInternalApi::class)
class OkHttpFetcherTest {
    private val trustManager = TestPki.recordingTrustManager()
    private val clients = Collections.synchronizedList(ArrayList<OkHttpClient>())

    /** A base client over the test CA; the fetcher's own client shares its pool and dispatcher. */
    private fun base(): OkHttpClient.Builder =
        OkHttpClient
            .Builder()
            .sslSocketFactory(TestPki.clientContext(trustManager).socketFactory, trustManager)

    private fun fetcher(base: OkHttpClient = base().build()): OkHttpFetcher {
        clients.add(base)
        return OkHttpFetcher(base)
    }

    @AfterTest
    fun closeClients() {
        for (client in clients) {
            client.connectionPool.evictAll()
            client.dispatcher.executorService.shutdown()
        }
    }

    private fun request(
        url: String,
        maxBodyBytes: Long = 1 shl 20,
        timeoutMillis: Long = 10_000,
        header: Pair<String, String>? = null,
    ): FetchRequest =
        FetchRequest
            .Builder()
            .url(url)
            .header("User-Agent", "revokt-test")
            .header("If-None-Match", "\"1700000000000\"")
            .apply { header?.let { header(it.first, it.second) } }
            .maxBodyBytes(maxBodyBytes)
            .timeoutMillis(timeoutMillis)
            .build()

    private fun FetchResponse.header(name: String): List<String> =
        headers.entries.filter { it.key.equals(name, ignoreCase = true) }.flatMap { it.value }

    @Test
    fun `a 200 returns status, headers and body over the base client's TLS, and the request carries its headers`() {
        val handlers = mapOf("/ok" to respond(200, "hello".encodeToByteArray(), "Backoff" to "30"))
        LoopbackHttps(handlers = handlers).use { server ->
            val response = fetcher().fetch(request(server.url("/ok")))
            assertEquals(200, response.status)
            assertContentEquals("hello".encodeToByteArray(), response.body)
            assertEquals(listOf("30"), response.header("Backoff"))
            val seen = server.seen.single()
            assertEquals(listOf("revokt-test"), seen.headers["user-agent"])
            assertEquals(listOf("\"1700000000000\""), seen.headers["if-none-match"])
            assertEquals(listOf("gzip"), seen.headers["accept-encoding"], "OkHttp asks for gzip")
            assertTrue(
                trustManager.serverChecks.isNotEmpty(),
                "the handshake ran through the base client's trust manager",
            )
        }
    }

    @Test
    fun `the request's Accept-Encoding is not sent, so OkHttp asks for gzip and inflates`() {
        val plain = "inflated by OkHttp".encodeToByteArray()
        val handlers = mapOf("/gz" to respond(200, gzip(plain), "Content-Encoding" to "gzip"))
        LoopbackHttps(handlers = handlers).use { server ->
            val req = request(server.url("/gz"), header = "accept-encoding" to "br")
            assertContentEquals(plain, fetcher().fetch(req).body)
            assertEquals(listOf("gzip"), server.seen.single().headers["accept-encoding"])
        }
    }

    @Test
    fun `data-path (g) a Remote Settings 3xx is returned with its status, never followed`() {
        // The base client's defaults follow redirects, http to https ones included.
        val fetcher = fetcher()
        for (status in listOf(301, 302, 303, 307, 308)) {
            val handlers =
                mapOf(
                    "/from" to respond(status, ByteArray(0), "Location" to "/to"),
                    "/to" to respond(200, "followed".encodeToByteArray()),
                )
            LoopbackHttps(handlers = handlers).use { server ->
                val response = fetcher.fetch(request(server.url("/from")))
                assertEquals(status, response.status)
                assertEquals(listOf("/to"), response.header("Location"))
                assertEquals(0, server.hits("/to"), "a $status was followed")
            }
        }
    }

    @Test
    fun `a 304 is returned with no body`() {
        val handlers = mapOf("/cs" to respond(304, ByteArray(0), "Content-Encoding" to "gzip"))
        LoopbackHttps(handlers = handlers).use { server ->
            val response = fetcher().fetch(request(server.url("/cs")))
            assertEquals(304, response.status)
            assertEquals(0, response.body.size)
        }
    }

    @Test
    fun `a 4xx or 5xx is returned with its status and its body, read under the cap`() {
        val handlers =
            mapOf(
                "/missing" to respond(404, "no such bucket".encodeToByteArray()),
                "/down" to respond(503, ByteArray(0), "Retry-After" to "120"),
                "/big-error" to respond(500, ByteArray(2048)),
            )
        val fetcher = fetcher()
        LoopbackHttps(handlers = handlers).use { server ->
            val missing = fetcher.fetch(request(server.url("/missing")))
            assertEquals(404, missing.status)
            assertContentEquals("no such bucket".encodeToByteArray(), missing.body)
            val down = fetcher.fetch(request(server.url("/down")))
            assertEquals(503, down.status)
            assertEquals(listOf("120"), down.header("Retry-After"))
            assertFailsWith<BodyOverCapException> {
                fetcher.fetch(request(server.url("/big-error"), maxBodyBytes = 1024))
            }
        }
    }

    @Test
    fun `a gzip body is inflated and its Content-Encoding and Content-Length are dropped`() {
        val plain = ByteArray(10_000) { (it % 7).toByte() }
        val handlers = mapOf("/gz" to respond(200, gzip(plain), "Content-Encoding" to "gzip", "ETag" to "\"5\""))
        LoopbackHttps(handlers = handlers).use { server ->
            val response = fetcher().fetch(request(server.url("/gz"), maxBodyBytes = plain.size.toLong()))
            assertEquals(200, response.status)
            assertContentEquals(plain, response.body)
            assertEquals(emptyList(), response.header("Content-Encoding"))
            assertEquals(emptyList(), response.header("Content-Length"))
            assertEquals(listOf("\"5\""), response.header("ETag"))
        }
    }

    @Test
    fun `data-path (g) a gzip body inflating past its cap throws before the cap is exceeded`() {
        // 64 MiB of zeros in about 64 KiB of gzip: an uncapped read would buffer all of it.
        val bomb = gzip(ByteArray(64 shl 20))
        val handlers =
            mapOf(
                "/bomb" to respond(200, bomb, "Content-Encoding" to "gzip"),
                "/exact" to respond(200, gzip(ByteArray(4096)), "Content-Encoding" to "gzip"),
                "/over" to respond(200, gzip(ByteArray(4097)), "Content-Encoding" to "gzip"),
            )
        val fetcher = fetcher()
        LoopbackHttps(handlers = handlers).use { server ->
            assertFailsWith<BodyOverCapException> { fetcher.fetch(request(server.url("/bomb"), maxBodyBytes = 4096)) }
            // One byte over the cap is over it; the cap itself is not.
            assertEquals(4096, fetcher.fetch(request(server.url("/exact"), maxBodyBytes = 4096)).body.size)
            assertFailsWith<BodyOverCapException> { fetcher.fetch(request(server.url("/over"), maxBodyBytes = 4096)) }
        }
    }

    @Test
    fun `a body an interceptor left gzip-encoded is inflated under the cap too`() {
        // An application interceptor that names an encoding turns OkHttp's own inflating off.
        val asksForGzip =
            Interceptor { chain ->
                chain.proceed(
                    chain
                        .request()
                        .newBuilder()
                        .header("Accept-Encoding", "gzip")
                        .build(),
                )
            }
        val fetcher = fetcher(base().addInterceptor(asksForGzip).build())
        val plain = ByteArray(5000) { (it % 11).toByte() }
        val handlers =
            mapOf(
                "/gz" to respond(200, gzip(plain), "Content-Encoding" to "gzip"),
                "/bomb" to respond(200, gzip(ByteArray(64 shl 20)), "Content-Encoding" to "gzip"),
            )
        LoopbackHttps(handlers = handlers).use { server ->
            val response = fetcher.fetch(request(server.url("/gz")))
            assertContentEquals(plain, response.body)
            assertEquals(emptyList(), response.header("Content-Encoding"))
            assertEquals(emptyList(), response.header("Content-Length"))
            assertFailsWith<BodyOverCapException> { fetcher.fetch(request(server.url("/bomb"), maxBodyBytes = 4096)) }
        }
    }

    @Test
    fun `an identity body over the cap throws too`() {
        val fetcher = fetcher()
        LoopbackHttps(handlers = mapOf("/raw" to respond(200, ByteArray(4097)))).use { server ->
            assertFailsWith<BodyOverCapException> { fetcher.fetch(request(server.url("/raw"), maxBodyBytes = 4096)) }
            assertEquals(4097, fetcher.fetch(request(server.url("/raw"), maxBodyBytes = 4097)).body.size)
        }
    }

    @Test
    fun `a Content-Encoding other than gzip or identity throws`() {
        val handlers =
            mapOf(
                "/br" to respond(200, "x".encodeToByteArray(), "Content-Encoding" to "br"),
                "/twice" to respond(200, gzip(gzip("x".encodeToByteArray())), "Content-Encoding" to "gzip, gzip"),
                "/identity" to respond(200, "plain".encodeToByteArray(), "Content-Encoding" to "identity"),
            )
        val fetcher = fetcher()
        LoopbackHttps(handlers = handlers).use { server ->
            assertFailsWith<IOException> { fetcher.fetch(request(server.url("/br"))) }
            assertFailsWith<IOException> { fetcher.fetch(request(server.url("/twice"))) }
            assertContentEquals("plain".encodeToByteArray(), fetcher.fetch(request(server.url("/identity"))).body)
        }
    }

    @Test
    fun `data-path (g) a 401 on the OkHttp fetcher is returned with its status, its authenticator never asked`() {
        val asked = AtomicInteger()
        val answering = answering(asked, "Authorization")
        val fetcher = fetcher(base().authenticator(answering).build())
        val handlers =
            mapOf("/auth" to respond(401, "denied".encodeToByteArray(), "WWW-Authenticate" to "Basic realm=\"revokt\""))
        LoopbackHttps(handlers = handlers).use { server ->
            val response = fetcher.fetch(request(server.url("/auth")))
            assertEquals(401, response.status)
            assertEquals(listOf("Basic realm=\"revokt\""), response.header("WWW-Authenticate"))
            assertEquals(0, response.body.size, "a challenge's body is not read")
            assertEquals(0, asked.get(), "the base client's authenticator was asked")
            assertNull(server.seen.single().headers["authorization"], "credentials were sent")
        }
    }

    @Test
    fun `data-path (g) a 407 on the OkHttp fetcher is returned with its status, the proxy authenticator never asked`() {
        // OkHttp would throw a ProtocolException with no status for a 407 that no proxy sent.
        val asked = AtomicInteger()
        val fetcher = fetcher(base().proxyAuthenticator(answering(asked, "Proxy-Authorization")).build())
        val handlers =
            mapOf("/proxy-auth" to respond(407, ByteArray(0), "Proxy-Authenticate" to "Basic realm=\"revokt\""))
        LoopbackHttps(handlers = handlers).use { server ->
            val response = fetcher.fetch(request(server.url("/proxy-auth")))
            assertEquals(407, response.status)
            assertEquals(0, asked.get(), "the base client's proxy authenticator answered the origin")
            val seen = server.seen.single()
            assertNull(seen.headers["proxy-authorization"], "credentials were sent")
            assertNull(seen.headers["authorization"], "credentials were sent")
        }
    }

    @Test
    fun `a proxy's 407 to the CONNECT goes to the proxy authenticator, and is returned when it gives up`() {
        RefusingProxy().use { proxy ->
            // No proxy authenticator: OkHttp would throw an IOException with no status.
            val bare = fetcher(base().proxy(proxy.proxy).build())
            assertEquals(407, bare.fetch(request("https://127.0.0.1:9/x")).status)
            assertEquals(emptyList(), proxy.credentials())
            // A proxy authenticator that answers once (spec §4: proxy-authenticated fleets set one), then gives up.
            val asked = AtomicInteger()
            val answering =
                fetcher(base().proxy(proxy.proxy).proxyAuthenticator(answering(asked, "Proxy-Authorization")).build())
            assertEquals(407, answering.fetch(request("https://127.0.0.1:9/x")).status)
            assertEquals(listOf("Proxy-Authorization: Basic cmV2b2t0OnNlY3JldA=="), proxy.credentials())
        }
    }

    @Test
    fun `the base client's cookie jar is never used`() {
        val calls = Collections.synchronizedList(ArrayList<String>())
        val jar =
            object : CookieJar {
                override fun saveFromResponse(
                    url: HttpUrl,
                    cookies: List<Cookie>,
                ) {
                    calls.add("save")
                }

                override fun loadForRequest(url: HttpUrl): List<Cookie> {
                    calls.add("load")
                    return listOf(
                        Cookie
                            .Builder()
                            .name("session")
                            .value("secret")
                            .domain("127.0.0.1")
                            .build(),
                    )
                }
            }
        val fetcher = fetcher(base().cookieJar(jar).build())
        val handlers = mapOf("/ok" to respond(200, "x".encodeToByteArray(), "Set-Cookie" to "a=b"))
        LoopbackHttps(handlers = handlers).use { server ->
            fetcher.fetch(request(server.url("/ok")))
            fetcher.fetch(request(server.url("/ok")))
            assertEquals(emptyList(), calls)
            assertTrue(server.seen.none { it.headers.containsKey("cookie") }, "a cookie was sent")
        }
    }

    @Test
    fun `the base client's disk cache is never used`() {
        val dir = Files.createTempDirectory("revokt-okhttp-cache").toFile()
        try {
            val cache = Cache(dir, 1L shl 20)
            val base = base().cache(cache).build()
            val handlers = mapOf("/cs" to respond(200, "fresh".encodeToByteArray(), "Cache-Control" to "max-age=3600"))
            LoopbackHttps(handlers = handlers).use { server ->
                // The base client stores the response; a request through its cache would be served from it.
                base
                    .newCall(
                        Request.Builder().url(server.url("/cs")).build(),
                    ).execute()
                    .use { assertEquals(200, it.code) }
                assertEquals(1, cache.requestCount())
                fetcher(base).fetch(request(server.url("/cs")))
                assertEquals(2, server.hits("/cs"), "the fetch was served from the base client's cache")
                assertEquals(1, cache.requestCount())
            }
            cache.close()
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `the base client's dns, interceptors and certificate pinner are inherited`() {
        val loopback = InetAddress.getByAddress(TestPki.NAMED_HOST, byteArrayOf(127, 0, 0, 1))
        val looked = Collections.synchronizedList(ArrayList<String>())
        val dns =
            object : Dns {
                override fun lookup(hostname: String): List<InetAddress> {
                    looked.add(hostname)
                    return listOf(loopback)
                }
            }
        val application = AtomicInteger()
        val network = AtomicInteger()
        val base =
            base()
                .dns(dns)
                .addInterceptor(counting(application))
                .addNetworkInterceptor(counting(network))
                .build()
        LoopbackHttps(TestPki.named, mapOf("/ok" to respond(200, "x".encodeToByteArray()))).use { server ->
            // A DNS name the system resolver does not know, and a certificate that names only it.
            assertEquals(200, fetcher(base).fetch(request(server.url(TestPki.NAMED_HOST, "/ok"))).status)
            assertEquals(listOf(TestPki.NAMED_HOST), looked)
            assertEquals(1, application.get())
            assertEquals(1, network.get())
            val pinned =
                base
                    .newBuilder()
                    .certificatePinner(
                        CertificatePinner
                            .Builder()
                            .add(
                                TestPki.NAMED_HOST,
                                "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                            ).build(),
                    ).build()
            assertFailsWith<SSLPeerUnverifiedException> {
                fetcher(
                    pinned,
                ).fetch(request(server.url(TestPki.NAMED_HOST, "/ok")))
            }
            assertEquals(1, server.hits("/ok"), "the pinned fetch reached the server")
        }
    }

    @Test
    fun `the OkHttp fetcher fails against a certificate lacking the host's SAN (OkHttp's hostname verifier)`() {
        LoopbackHttps(TestPki.wrongHost, mapOf("/x" to respond(200, "x".encodeToByteArray()))).use { server ->
            assertFailsWith<SSLPeerUnverifiedException> { fetcher().fetch(request(server.url("/x"))) }
            assertEquals(0, server.hits("/x"))
        }
    }

    @Test
    fun `a wrapped fetcher over a replaced hostnameVerifier builds, and its fetches fail before any request`() {
        // build() sees only the wrapper, so the R rule cannot refuse it; the fetch refuses instead.
        val lax = OkHttpFetcher(base().hostnameVerifier(HostnameVerifier { _, _ -> true }).build())
        val wrapped = HttpFetcher { lax.fetch(it) }
        Revokt
            .builder()
            .seed(SeedSource.none())
            .http(wrapped)
            .build()
            .close()
        LoopbackHttps(TestPki.wrongHost, mapOf("/x" to respond(200, "x".encodeToByteArray()))).use { server ->
            assertFailsWith<IOException> { wrapped.fetch(request(server.url("/x"))) }
            assertEquals(0, server.hits("/x"))
        }
        // Refused whatever the certificate names: the client, not the host, breaks the rule.
        LoopbackHttps(handlers = mapOf("/ok" to respond(200, "ok".encodeToByteArray()))).use { server ->
            assertFailsWith<IOException> { wrapped.fetch(request(server.url("/ok"))) }
            assertEquals(0, server.hits("/ok"))
        }
    }

    @Test
    fun `a wrapped fetcher over a base client wired with revokt builds, and its fetches fail before any request`() {
        // build() sees only the wrapper, so the self-lockout R rule cannot refuse it; the fetch refuses instead.
        val revokt = Revokt.builder().seed(SeedSource.none()).build()
        try {
            val wired = base().revokt(revokt, trustManager).build()
            val bases =
                listOf(
                    wired,
                    // revokt's socket factory with a plain trust manager.
                    base().sslSocketFactory(wired.sslSocketFactory, trustManager).build(),
                    // A bare socket factory from revokt's sslContext() with a plain trust manager (#480).
                    base().sslSocketFactory(revokt.sslContext(trustManager).socketFactory, trustManager).build(),
                    // A RevoktTrustManager with the platform's socket factory.
                    base()
                        .sslSocketFactory(
                            TestPki.clientContext(trustManager).socketFactory,
                            wired.x509TrustManager!!,
                        ).build(),
                )
            for (client in bases) {
                val inner = fetcher(client)
                val wrapped = HttpFetcher { inner.fetch(it) }
                Revokt
                    .builder()
                    .seed(SeedSource.none())
                    .http(wrapped)
                    .build()
                    .close()
                LoopbackHttps(handlers = mapOf("/ok" to respond(200, "ok".encodeToByteArray()))).use { server ->
                    val e = assertFailsWith<IOException> { wrapped.fetch(request(server.url("/ok"))) }
                    assertEquals("OkHttpFetcher's base client is wired with revokt", e.message)
                    assertEquals(0, server.hits("/ok"))
                }
            }
        } finally {
            revokt.close()
        }
    }

    @Test
    fun `a wrapped fetcher over a bare sslContext() factory fails the sync, FAILED with CHANGESET_FETCH`() {
        // #480: the loader maps the refusal as it does JdkHttpFetcher's (JdkHttpFetcherLockoutTest). The refusal comes
        // before any request; the base client resolves no host either, so a regression fails here without the network.
        val other =
            Revokt
                .builder()
                .seed(SeedSource.none())
                .http(HttpFetcher { throw IOException("unused") })
                .build()
        try {
            val noDns =
                object : Dns {
                    override fun lookup(hostname: String): List<InetAddress> = throw UnknownHostException(hostname)
                }
            val inner =
                fetcher(base().sslSocketFactory(other.sslContext().socketFactory, trustManager).dns(noDns).build())
            val wrapped = HttpFetcher { inner.fetch(it) }
            Revokt
                .builder()
                .seed(SeedSource.none())
                .channel(CrliteChannel.COMPAT)
                .remoteSettings(MozillaRemoteSettings.DEFAULT)
                .enforcement(Enforcement.OBSERVE)
                .http(wrapped)
                .build()
                .use { revokt ->
                    // The start task's first sync is the one to read: a later one is held back by the backoff.
                    revokt.start()
                    val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30)
                    while (revokt.state.value.lastSync == null && System.nanoTime() < deadline) Thread.sleep(10)
                    val synced = checkNotNull(revokt.state.value.lastSync) { "no first sync" }
                    assertEquals(SyncOutcome.FAILED, synced.outcome, "$synced")
                    assertEquals(SyncStopReason.CHANGESET_FETCH, synced.stopReason, "$synced")
                    val cause = assertIs<IOException>(synced.cause, "$synced")
                    assertEquals("OkHttpFetcher's base client is wired with revokt", cause.message)
                }
        } finally {
            other.close()
        }
    }

    @Test
    fun `on OkHttp 5 a per-call hostnameVerifier is rechecked against OkHttp's default before any request`() {
        // Chain.withHostnameVerifier is OkHttp 5 API: the test compiles against 4.12 and calls it reflectively.
        val override =
            runCatching {
                Interceptor.Chain::class.java.getMethod(
                    "withHostnameVerifier",
                    HostnameVerifier::class.java,
                )
            }.getOrNull()
        assumeTrue(override != null, "OkHttp ${System.getProperty("revokt.okhttpVersion")} has no per-call overrides")
        val allowAll = HostnameVerifier { _, _ -> true }
        val perCall =
            Interceptor { chain ->
                val lax = checkNotNull(override).invoke(chain, allowAll) as Interceptor.Chain
                lax.proceed(chain.request())
            }
        val fetcher = fetcher(base().addInterceptor(perCall).build())
        LoopbackHttps(TestPki.wrongHost, mapOf("/x" to respond(200, "x".encodeToByteArray()))).use { server ->
            assertFailsWith<SSLPeerUnverifiedException> { fetcher.fetch(request(server.url("/x"))) }
            assertEquals(0, server.hits("/x"), "the request reached a server whose certificate does not name the host")
        }
        // The same override on a host the certificate names passes the recheck.
        LoopbackHttps(handlers = mapOf("/ok" to respond(200, "ok".encodeToByteArray()))).use { server ->
            assertEquals(200, fetcher.fetch(request(server.url("/ok"))).status)
        }
    }

    @Test
    fun `a base client over the platform's trust does not trust the test CA, and no other trust manager runs`() {
        LoopbackHttps(handlers = mapOf("/ok" to respond(200, "ok".encodeToByteArray()))).use { server ->
            assertFailsWith<SSLHandshakeException> { fetcher(OkHttpClient()).fetch(request(server.url("/ok"))) }
            assertEquals(0, server.hits("/ok"))
            assertEquals(emptyList(), trustManager.serverChecks)
        }
    }

    @Test
    fun `the base client keeps its own settings`() {
        val base = base().build()
        fetcher(base)
        assertTrue(base.followRedirects)
        assertTrue(base.followSslRedirects)
        assertEquals(emptyList(), base.networkInterceptors)
    }

    @Test
    fun `a non-https URL is refused before any connection`() {
        val fetcher = fetcher()
        ServerSocket(0, 1, InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))).use { listener ->
            assertFailsWith<IOException> { fetcher.fetch(request("http://127.0.0.1:${listener.localPort}/x")) }
            assertFailsWith<IOException> { fetcher.fetch(request("ftp://127.0.0.1:${listener.localPort}/x")) }
            // A connection the fetcher opened would wait in the backlog.
            listener.soTimeout = 300
            assertFailsWith<SocketTimeoutException>("the fetcher connected") { listener.accept().close() }
        }
        assertEquals(emptyList(), trustManager.serverChecks)
    }

    @Test
    fun `an x-gzip body is inflated too`() {
        // OkHttp inflates only `gzip` itself, so this one reaches the fetcher encoded.
        val plain = "x-gzip".encodeToByteArray()
        val handlers = mapOf("/xgz" to respond(200, gzip(plain), "Content-Encoding" to "x-gzip"))
        LoopbackHttps(handlers = handlers).use { server ->
            val response = fetcher().fetch(request(server.url("/xgz")))
            assertContentEquals(plain, response.body)
            assertEquals(emptyList(), response.header("Content-Encoding"))
        }
    }

    @Test
    fun `timeoutMillis bounds a server that never answers`() {
        val release = CountDownLatch(1)
        val handlers = mapOf("/hang" to { _: HttpExchange -> check(release.await(30, TimeUnit.SECONDS)) })
        LoopbackHttps(handlers = handlers).use { server ->
            try {
                val started = System.nanoTime()
                assertFailsWith<IOException> { fetcher().fetch(request(server.url("/hang"), timeoutMillis = 300)) }
                val elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started)
                assertTrue(elapsed < 5_000, "the call ran $elapsed ms past a 300 ms timeout")
            } finally {
                release.countDown()
            }
        }
    }

    @Test
    fun `timeoutMillis bounds a body that trickles in`() {
        // A read timeout alone would never fire: a byte arrives every 50 ms.
        val release = CountDownLatch(1)
        val handlers =
            mapOf(
                "/trickle" to { exchange: HttpExchange ->
                    exchange.sendResponseHeaders(200, 0)
                    val out = exchange.responseBody
                    try {
                        while (release.count > 0) {
                            out.write(ByteArray(8))
                            out.flush()
                            Thread.sleep(50)
                        }
                    } catch (ignored: IOException) {
                        // The client went away.
                    }
                },
            )
        LoopbackHttps(handlers = handlers).use { server ->
            try {
                val started = System.nanoTime()
                assertFailsWith<IOException> { fetcher().fetch(request(server.url("/trickle"), timeoutMillis = 500)) }
                val elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started)
                assertTrue(elapsed < 5_000, "the body read ran $elapsed ms past a 500 ms timeout")
            } finally {
                release.countDown()
            }
        }
    }

    @Test
    fun `an interrupted thread fetches nothing and keeps its interrupt flag`() {
        val fetcher = fetcher()
        LoopbackHttps(handlers = mapOf("/ok" to respond(200, "x".encodeToByteArray()))).use { server ->
            Thread.currentThread().interrupt()
            try {
                assertFailsWith<InterruptedIOException> { fetcher.fetch(request(server.url("/ok"))) }
                assertTrue(Thread.currentThread().isInterrupted)
            } finally {
                Thread.interrupted()
            }
            assertEquals(0, server.hits("/ok"))
        }
    }

    @Test
    fun `an interrupt during the body read ends the fetch and keeps the flag`() {
        val firstChunk = CountDownLatch(1)
        val release = CountDownLatch(1)
        val handlers =
            mapOf(
                "/slow" to { exchange: HttpExchange ->
                    exchange.sendResponseHeaders(200, 0)
                    val out = exchange.responseBody
                    try {
                        // A trickle that never ends while the test runs: each read returns, so the interrupt is seen.
                        while (release.count > 0) {
                            out.write(ByteArray(16))
                            out.flush()
                            firstChunk.countDown()
                            Thread.sleep(20)
                        }
                    } catch (ignored: IOException) {
                        // The client went away.
                    }
                },
            )
        val fetcher = fetcher()
        LoopbackHttps(handlers = handlers).use { server ->
            val thrown = AtomicReference<Throwable?>()
            val flagAfter = AtomicReference<Boolean>()
            val worker =
                Thread {
                    try {
                        fetcher.fetch(request(server.url("/slow")))
                    } catch (t: Throwable) {
                        thrown.set(t)
                    }
                    flagAfter.set(Thread.currentThread().isInterrupted)
                }
            worker.start()
            try {
                assertTrue(firstChunk.await(10, TimeUnit.SECONDS))
                worker.interrupt()
                worker.join(5_000)
                assertTrue(!worker.isAlive, "the fetch did not stop on interrupt")
                assertTrue(thrown.get() is InterruptedIOException, "threw ${thrown.get()}")
                assertEquals(true, flagAfter.get())
            } finally {
                release.countDown()
            }
        }
    }

    /** An authenticator that answers a first challenge with `revokt:secret` in [header] and gives up after. */
    private fun answering(
        asked: AtomicInteger,
        header: String,
    ): Authenticator =
        Authenticator { _, response ->
            // OkHttp's synthetic challenge before a CONNECT is not counted: it asks for preemptive credentials.
            val preemptive = response.header("Proxy-Authenticate") == "OkHttp-Preemptive"
            if (!preemptive) asked.incrementAndGet()
            if (preemptive || response.request.header(header) != null) {
                null
            } else {
                response.request
                    .newBuilder()
                    .header(header, "Basic cmV2b2t0OnNlY3JldA==")
                    .build()
            }
        }

    private fun counting(count: AtomicInteger): Interceptor =
        Interceptor { chain ->
            count.incrementAndGet()
            chain.proceed(chain.request())
        }

    private fun gzip(bytes: ByteArray): ByteArray =
        ByteArrayOutputStream()
            .also { out ->
                GZIPOutputStream(out).use {
                    it.write(bytes)
                }
            }.toByteArray()
}

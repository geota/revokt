// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.okhttp.fetch

import dev.revokt.CrliteChannel
import dev.revokt.DistrustCondition
import dev.revokt.Enforcement
import dev.revokt.FetchRequest
import dev.revokt.Finding
import dev.revokt.PathReason
import dev.revokt.RevoktCertificateException
import dev.revokt.RevoktEvent
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktListener
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.SeedSource
import dev.revokt.SignatureVerifier
import dev.revokt.UnevaluatedReason
import dev.revokt.Verdict
import dev.revokt.VerifyResult
import dev.revokt.jsse.JdkHttpFetcher
import dev.revokt.jsse.Revokt
import dev.revokt.okhttp.ContextSocketFactory
import dev.revokt.okhttp.revokt
import dev.revokt.okhttp.revoktTrustManager
import dev.revokt.okhttp.withRevokt
import okhttp3.CertificatePinner
import okhttp3.ConnectionPool
import okhttp3.ConnectionSpec
import okhttp3.Dispatcher
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.junit.jupiter.api.Timeout
import java.io.IOException
import java.lang.ref.Reference
import java.lang.ref.WeakReference
import java.net.InetAddress
import java.net.Socket
import java.security.cert.X509Certificate
import java.util.Collections
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.X509TrustManager
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * The OkHttp binding (spec §4 OkHttp lines, §5.1 "Shared connections"; test-plan.md `RevoktOkHttpTest`) over a loopback
 * `MockWebServer` presenting [TestPki]'s leaf and CA, and a delegate that trusts that CA alone. A rejecting
 * configuration is [refusing]: a verifier that verifies no signature and no PKIX fallback, so the honest chain the
 * platform accepts is `NO_ISSUER(PLATFORM_ONLY)`, which `STRICT` rejects; it stands for a revoked leaf, since no
 * revokt-okhttp test installs a generation (the `REVOKED` verdict itself is `HandshakeEvaluationTest`'s).
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class RevoktOkHttpTest {
    private val opened = ArrayList<AutoCloseable>()
    private val listenerThreads: ExecutorService =
        Executors.newSingleThreadExecutor { r -> Thread(r, "revokt-okhttp-test-listener").also { it.isDaemon = true } }

    @AfterTest
    fun closeAll() {
        opened.asReversed().forEach { it.close() }
        listenerThreads.shutdownNow()
    }

    /** No required dataset, so no `NO_DATA` and an `ENFORCE` start validates. */
    private val accepting: RevoktPolicy =
        RevoktPolicy.DEFAULT
            .newBuilder()
            .requiredDatasets(emptySet())
            .build()

    /** `STRICT` without data: it rejects `NO_ISSUER`, whatever the reason. */
    private val rejecting: RevoktPolicy =
        RevoktPolicy.STRICT
            .newBuilder()
            .requiredDatasets(emptySet())
            .build()

    private val refusingVerifier =
        object : SignatureVerifier {
            override fun verify(
                sigAlg: ByteArray,
                spki: ByteArray,
                message: ByteArray,
                signature: ByteArray,
            ): VerifyResult = VerifyResult.INVALID

            override fun unsupportedOids(): Set<String> = emptySet()
        }

    private fun builder(
        enforcement: Enforcement = Enforcement.ENFORCE,
        policy: RevoktPolicy = accepting,
    ): Revokt.Builder =
        Revokt
            .builder()
            .channel(CrliteChannel.COMPAT)
            .seed(SeedSource.none())
            .enforcement(enforcement)
            .policy(policy)

    private fun refusing(enforcement: Enforcement = Enforcement.ENFORCE): Revokt.Builder =
        builder(enforcement, rejecting).signatureVerifier(refusingVerifier).pkixFallback(false)

    private fun Revokt.Builder.started(): Revokt = build().also { opened += it }.also { it.start() }

    /** Every event [revokt] delivers, on a listener executor that is never a handshake thread. */
    private fun Revokt.events(): MutableList<RevoktEvent> {
        val events = Collections.synchronizedList(ArrayList<RevoktEvent>())
        addListener(
            object : RevoktListener {
                override fun onVerdict(event: RevoktEvent) {
                    events += event
                }
            },
            listenerThreads,
        )
        return events
    }

    /** Waits until the listener executor has run everything queued so far. */
    private fun drainListeners() {
        listenerThreads.submit {}.get(10, TimeUnit.SECONDS)
    }

    /** A loopback server presenting [leaf], the CA and [extra], speaking [protocols], answering 200 "ok" to anything. */
    private fun server(
        leaf: TestPki.Leaf = TestPki.loopback,
        vararg extra: X509Certificate,
        protocols: List<Protocol> = listOf(Protocol.HTTP_1_1),
    ): MockWebServer {
        val server = MockWebServer()
        server.useHttps(TestPki.serverContext(leaf, *extra).socketFactory, false)
        server.protocols = protocols
        repeat(8) { server.enqueue(MockResponse().setBody("ok")) }
        server.start(LOOPBACK, 0)
        opened += server
        return server
    }

    private fun OkHttpClient.get(url: String): String =
        newCall(Request.Builder().url(url).build()).execute().use { response ->
            assertEquals(200, response.code)
            response.body!!.string()
        }

    /** [get], over HTTP/2: over HTTP/1.1 no two hosts could share a connection anyway. */
    private fun OkHttpClient.getHttp2(url: String): String =
        newCall(Request.Builder().url(url).build()).execute().use { response ->
            assertEquals(Protocol.HTTP_2, response.protocol)
            response.body!!.string()
        }

    private fun revoktCause(t: Throwable?): RevoktCertificateException? =
        generateSequence(t) { it.cause }.filterIsInstance<RevoktCertificateException>().firstOrNull()

    private fun delegate(): X509TrustManager = TestPki.recordingTrustManager()

    /** `host.dns == [host]`. */
    private fun onHost(host: String): RevoktPolicy =
        accepting
            .newBuilder()
            .distrustWhen(
                DistrustCondition.parse(
                    """{"conditionFormat":1,"facts":1,"expression":"one host",""" +
                        """"axes":{"host.dns":[["$host"]]},"distrusts":"8"}""",
                ),
            ).build()

    /** The rule [t] was rejected by, and whether each of its findings rested on an unknown value. */
    private fun rejection(t: Throwable): Pair<Rule?, Set<Boolean>> {
        val verdict = assertNotNull(assertNotNull(revoktCause(t), "$t").verdict)
        val found = verdict.findings.filterIsInstance<Finding.DistrustedCertificate>()
        return verdict.rejectingRule to found.map { it.restedOnUnknown }.toSet()
    }

    /** A server for both hosts with one certificate, over HTTP/2. */
    private fun twoHostServer(): MockWebServer =
        server(TestPki.twoHosts, protocols = listOf(Protocol.HTTP_2, Protocol.HTTP_1_1))

    private fun twoHostBuilder(): OkHttpClient.Builder =
        OkHttpClient.Builder().dns(loopbackDns(TestPki.HOST_A, TestPki.HOST_B))

    /** The handshakes [revokt] judges when [client] asks the first host and [second] then asks the other. */
    private fun handshakes(
        revokt: Revokt,
        client: OkHttpClient,
        second: OkHttpClient = client,
    ): Int {
        val server = twoHostServer()
        val before = revokt.counters().evaluations
        assertEquals("ok", client.getHttp2("https://${TestPki.HOST_A}:${server.port}/a"))
        assertEquals("ok", second.getHttp2("https://${TestPki.HOST_B}:${server.port}/b"))
        return (revokt.counters().evaluations - before).toInt()
    }

    @Test
    fun `a condition on the host refuses that host while another host's connection to the same server is open`() {
        val server = twoHostServer()
        val revokt = builder(policy = onHost(TestPki.HOST_B)).started()
        val client = twoHostBuilder().revokt(revokt, delegate()).build()
        assertEquals("ok", client.getHttp2("https://${TestPki.HOST_A}:${server.port}/a"))
        val thrown = assertFailsWith<IOException> { client.get("https://${TestPki.HOST_B}:${server.port}/b") }
        assertEquals(Rule.DISTRUST_CONDITION to setOf(false), rejection(thrown))
        assertEquals(2L, revokt.counters().evaluations)
        assertEquals(1, server.requestCount, "nothing is sent to the refused host")
        assertEquals("ok", client.get("https://${TestPki.HOST_A}:${server.port}/a"))
        assertEquals(2L, revokt.counters().evaluations, "the first host's connection is still in use")
    }

    @Test
    fun `a condition on the host refuses a redirect to that host`() {
        val revokt = builder(policy = onHost(TestPki.HOST_B)).started()
        val server = MockWebServer()
        server.useHttps(TestPki.serverContext(TestPki.twoHosts).socketFactory, false)
        server.start(LOOPBACK, 0)
        opened += server
        val target = "https://${TestPki.HOST_B}:${server.port}/b"
        server.enqueue(MockResponse().setResponseCode(302).setHeader("Location", target))
        server.enqueue(MockResponse().setBody("ok"))
        val legs = Collections.synchronizedList(ArrayList<Protocol?>())
        val client =
            twoHostBuilder()
                .revokt(revokt, delegate())
                .addNetworkInterceptor { chain ->
                    legs += chain.connection()?.protocol()
                    chain.proceed(chain.request())
                }.build()
        val thrown = assertFailsWith<IOException> { client.get("https://${TestPki.HOST_A}:${server.port}/a") }
        assertEquals(Rule.DISTRUST_CONDITION to setOf(false), rejection(thrown))
        assertEquals(1, server.requestCount)
        assertEquals(listOf<Protocol?>(Protocol.HTTP_2), legs.toList(), "the redirect came over HTTP/2")
    }

    @Test
    fun `a rejected leaf fails the call under ENFORCE with RevoktCertificateException in the cause chain`() {
        val revokt = refusing().started()
        val server = server()
        val client = OkHttpClient.Builder().revokt(revokt, delegate()).build()
        val thrown = assertFailsWith<IOException> { client.get("https://127.0.0.1:${server.port}/") }
        val e = assertNotNull(revoktCause(thrown), "$thrown")
        assertEquals(Rule.NO_ISSUER, e.verdict?.rejectingRule)
        assertEquals(PathReason.PLATFORM_ONLY, e.verdict?.path?.reason)
        assertEquals(0, server.requestCount, "nothing is sent over a rejected handshake")
    }

    @Test
    fun `under OBSERVE the call succeeds with one event`() {
        val revokt = refusing(Enforcement.OBSERVE).started()
        val events = revokt.events()
        val server = server()
        val client = OkHttpClient.Builder().revokt(revokt, delegate()).build()
        assertEquals("ok", client.get("https://127.0.0.1:${server.port}/"))
        drainListeners()
        val event = events.single()
        assertEquals(Rule.NO_ISSUER, assertIs<Verdict.Rejected>(event.verdict).rejectingRule)
        assertEquals(1L, revokt.counters().wouldRejects.getValue(Rule.NO_ISSUER))
        assertEquals(1L, revokt.counters().evaluations)
    }

    @Test
    fun `a new connection resumes a TLS session until the enforcement changes, and a pooled one is not torn down`() {
        val revokt = refusing(Enforcement.OBSERVE).started()
        val server = server()
        val client = OkHttpClient.Builder().revokt(revokt, delegate()).build()
        val url = "https://127.0.0.1:${server.port}/"
        assertEquals("ok", client.get(url))
        client.connectionPool.evictAll()
        assertEquals("ok", client.get(url))
        assertEquals(1L, revokt.counters().evaluations, "the second connection resumed the first one's session")
        revokt.enforcement = Enforcement.ENFORCE
        assertEquals("ok", client.get(url), "the pooled connection is used until it closes")
        client.connectionPool.evictAll()
        assertNotNull(revoktCause(assertFailsWith<IOException> { client.get(url) }))
    }

    @Test
    fun `a later sslSocketFactory replaces revokt, evaluations stay 0 and revoktTrustManager is null`() {
        val revokt = builder().started()
        val server = server()
        val plain = TestPki.recordingTrustManager()
        val wired = OkHttpClient.Builder().revokt(revokt, delegate())
        assertNotNull(wired.build().revoktTrustManager(), "wired: revokt's")
        val replaced = wired.sslSocketFactory(TestPki.clientContext(plain).socketFactory, plain).build()
        assertEquals("ok", replaced.get("https://127.0.0.1:${server.port}/"))
        assertNull(replaced.revoktTrustManager())
        assertEquals(1, plain.serverChecks.size, "the later factory's trust manager handshook")
        assertEquals(0L, revokt.counters().evaluations)
        UnevaluatedReason.entries.forEach { assertEquals(0L, revokt.counters().unevaluated.getValue(it), "$it") }
        // withRevokt is the terminal form: it wires the client another module configured.
        assertSame(revokt.trustManager, replaced.withRevokt(revokt).revoktTrustManager())
    }

    @Test
    fun `revoktTrustManager is null once the socket factory is not the wired one, a consumer wrapper included`() {
        val revokt = builder().started()
        val wired = OkHttpClient.Builder().revokt(revokt, delegate()).build()
        val manager = assertNotNull(wired.revoktTrustManager())
        assertNotNull(wired.newBuilder().build().revoktTrustManager(), "a newBuilder() copy keeps the wiring")
        // The factory replaced, revokt's trust manager kept: no handshake runs revokt, so the assertion fails closed.
        val plain = TestPki.recordingTrustManager()
        val replaced = wired.newBuilder().sslSocketFactory(TestPki.clientContext(plain).socketFactory, manager).build()
        assertSame(manager, replaced.x509TrustManager)
        assertNull(replaced.revoktTrustManager())
        // A consumer wrapper around the wired factory, even one that delegates every socket to it.
        val wrapper = Wrapping(wired.sslSocketFactory)
        assertNull(
            wired
                .newBuilder()
                .sslSocketFactory(wrapper, manager)
                .build()
                .revoktTrustManager(),
        )
    }

    @Test
    fun `revoktTrustManager is null for a wired factory paired with another revokt trust manager`() {
        val revokt = builder().started()
        val wired = OkHttpClient.Builder().revokt(revokt, delegate()).build()
        val manager = assertNotNull(wired.revoktTrustManager())
        // Another instance's, and another delegate's of the same instance: the factory's handshakes run neither.
        for (other in listOf(builder().started().trustManager(delegate()), revokt.trustManager(delegate()))) {
            val mixed = wired.newBuilder().sslSocketFactory(wired.sslSocketFactory, other).build()
            assertSame(other, mixed.x509TrustManager)
            assertNull(mixed.revoktTrustManager())
        }
        val again = wired.newBuilder().sslSocketFactory(wired.sslSocketFactory, manager).build()
        assertSame(manager, again.revoktTrustManager(), "the pair as wired")
    }

    @Test
    fun `a wired client's socket factory as HttpsURLConnection's default fails JdkHttpFetcher's build() and fetch`() {
        // #480: ContextSocketFactory records itself, so the HttpsURLConnection fetchers refuse it too
        // (trust-managers.md).
        val revokt = builder().build().also { opened += it }
        val wired = OkHttpClient.Builder().revokt(revokt, delegate()).build()
        val previous = HttpsURLConnection.getDefaultSSLSocketFactory()
        HttpsURLConnection.setDefaultSSLSocketFactory(wired.sslSocketFactory)
        try {
            val fetcher = JdkHttpFetcher()
            val e =
                assertFailsWith<IllegalArgumentException> {
                    Revokt
                        .builder()
                        .seed(SeedSource.none())
                        .http(fetcher)
                        .build()
                }
            assertEquals(
                "http: JdkHttpFetcher's socket factory (HttpsURLConnection.getDefaultSSLSocketFactory()) is " +
                    "wired with revokt (revokt made it: a revokt instance's sslContext() or revokt-okhttp's " +
                    ".revokt(...)); revokt's own fetches must not run behind a revokt trust manager (spec §4, §10 " +
                    "\"No self-lockout\")",
                e.message,
            )
            val request =
                FetchRequest
                    .Builder()
                    .url("https://127.0.0.1:9/x")
                    .maxBodyBytes(1)
                    .timeoutMillis(10_000)
                    .build()
            val fetch = assertFailsWith<IOException> { fetcher.fetch(request) }
            assertEquals("JdkHttpFetcher's socket factory is wired with revokt", fetch.message)
        } finally {
            HttpsURLConnection.setDefaultSSLSocketFactory(previous)
        }
    }

    /** A consumer's socket factory that hands every call to [inner]. */
    private class Wrapping(
        private val inner: SSLSocketFactory,
    ) : SSLSocketFactory() {
        override fun getDefaultCipherSuites(): Array<String> = inner.defaultCipherSuites

        override fun getSupportedCipherSuites(): Array<String> = inner.supportedCipherSuites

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

    @Test
    fun `two clients over the default delegate count once, and each explicit delegate once more`() {
        val revokt = builder().started()
        val first = OkHttpClient.Builder().revokt(revokt).build()
        val second = OkHttpClient().withRevokt(revokt)
        assertSame(revokt.trustManager, first.revoktTrustManager())
        assertSame(revokt.trustManager, second.revoktTrustManager())
        assertEquals(1, revokt.counters().trustManagerCount)
        val delegate = delegate()
        val third = OkHttpClient.Builder().revokt(revokt, delegate).build()
        val fourth = OkHttpClient.Builder().revokt(revokt, delegate).build()
        assertSame(revokt.trustManager(delegate), third.revoktTrustManager())
        assertSame(third.revoktTrustManager(), fourth.revoktTrustManager())
        assertEquals(2, revokt.counters().trustManagerCount)
    }

    @Test
    fun `a second host on the same address and certificate gets a handshake, an evaluation and an event of its own`() {
        val revokt = builder().started()
        val events = revokt.events()
        val server = twoHostServer()
        val client = twoHostBuilder().revokt(revokt, delegate()).build()
        for (path in listOf("/1", "/2")) {
            for (host in listOf(TestPki.HOST_A, TestPki.HOST_B)) {
                assertEquals("ok", client.get("https://$host:${server.port}$path"))
            }
        }
        val requests = List(4) { assertNotNull(server.takeRequest(10, TimeUnit.SECONDS)) }
        assertEquals(listOf("/1" to 0, "/1" to 0, "/2" to 1, "/2" to 1), requests.map { it.path to it.sequenceNumber })
        assertEquals(2L, revokt.counters().evaluations, "one evaluation for each host")
        drainListeners()
        assertEquals(listOf<String?>(TestPki.HOST_A, TestPki.HOST_B), events.map { it.host })
    }

    @Test
    fun `calls to one host at the same time share one HTTP2 connection`() {
        val revokt = builder().started()
        val server = twoHostServer()
        val held = CountDownLatch(1)
        val release = CountDownLatch(1)
        server.dispatcher =
            object : okhttp3.mockwebserver.Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse {
                    if (request.path == "/held") {
                        held.countDown()
                        release.await(10, TimeUnit.SECONDS)
                    }
                    return MockResponse().setBody("ok")
                }
            }
        val client = twoHostBuilder().revokt(revokt, delegate()).build()
        val url = "https://${TestPki.HOST_A}:${server.port}"
        val first = CompletableFuture.supplyAsync { client.getHttp2("$url/held") }
        assertTrue(held.await(10, TimeUnit.SECONDS), "the first call's stream is open")
        assertEquals("ok", client.getHttp2("$url/second"))
        assertFalse(first.isDone, "the first call was still waiting for its answer")
        release.countDown()
        assertEquals("ok", first.get(10, TimeUnit.SECONDS))
        assertEquals(1L, revokt.counters().evaluations)
        assertEquals(1, client.connectionPool.connectionCount())
    }

    @Test
    fun `with OkHttp's own verifier set after revokt(), or wired by hand, the hosts share a connection`() {
        val revokt = builder().started()
        val wired = twoHostBuilder().revokt(revokt, delegate())
        assertEquals(2, handshakes(revokt, wired.build()))
        val shared = wired.hostnameVerifier(OkHttpClient().hostnameVerifier).build()
        assertEquals(1, handshakes(revokt, shared), "the second host rode the first one's connection")
        assertNotNull(shared.revoktTrustManager())
        val delegate = delegate()
        val byHand =
            twoHostBuilder()
                .sslSocketFactory(revokt.sslContext(delegate).socketFactory, revokt.trustManager(delegate))
                .build()
        assertEquals(1, handshakes(revokt, byHand))
    }

    @Test
    fun `a verifier the app set stays, before revokt() or after it, and the hosts share no connection`() {
        val revokt = builder().started()
        val default = OkHttpClient().hostnameVerifier
        val asked = Collections.synchronizedList(ArrayList<String>())
        val own =
            HostnameVerifier { host, session ->
                asked += host
                default.verify(host, session)
            }
        val clients =
            listOf(
                twoHostBuilder().hostnameVerifier(own).revokt(revokt, delegate()).build(),
                twoHostBuilder().revokt(revokt, delegate()).hostnameVerifier(own).build(),
                twoHostBuilder()
                    .hostnameVerifier(own)
                    .build()
                    .newBuilder()
                    .revokt(revokt, delegate())
                    .build(),
            )
        for (client in clients) {
            assertSame(own, client.hostnameVerifier)
            asked.clear()
            assertEquals(2, handshakes(revokt, client))
            assertEquals(listOf(TestPki.HOST_A, TestPki.HOST_B), asked.toList())
        }
        assertSame(
            own,
            OkHttpClient
                .Builder()
                .hostnameVerifier(own)
                .build()
                .withRevokt(revokt)
                .hostnameVerifier,
        )
    }

    @Test
    fun `newBuilder() keeps the hosts apart, and so does wiring twice or wiring a client another module made`() {
        val revokt = builder().started()
        val wired = twoHostBuilder().revokt(revokt, delegate()).build()
        val clients =
            listOf(
                wired.newBuilder().build(),
                wired.newBuilder().revokt(revokt, delegate()).build(),
                twoHostBuilder()
                    .build()
                    .newBuilder()
                    .revokt(revokt, delegate())
                    .build(),
            )
        for (client in clients) assertEquals(2, handshakes(revokt, client))
        // The derived client has the parent's pool and socket factory: only the verifier keeps it off the connection the
        // parent has open to the first host.
        val derived = wired.newBuilder().build()
        assertSame(wired.connectionPool, derived.connectionPool)
        assertEquals(2, handshakes(revokt, wired, second = derived))
        val sharing = wired.newBuilder().hostnameVerifier(OkHttpClient().hostnameVerifier).build()
        assertEquals(1, handshakes(revokt, sharing, second = sharing.newBuilder().build()), "the control")
        assertSame(wired.hostnameVerifier, OkHttpClient().withRevokt(revokt).hostnameVerifier, "one for all clients")
    }

    @Test
    fun `wiring leaves the builder's other settings, and later ones still apply`() {
        val revokt = builder().started()
        val plain = OkHttpClient()
        val derived = plain.withRevokt(revokt)
        assertSame(plain.connectionPool, derived.connectionPool)
        assertSame(plain.dispatcher, derived.dispatcher)
        val pool = ConnectionPool()
        val dispatcher = Dispatcher()
        val later =
            OkHttpClient
                .Builder()
                .revokt(revokt)
                .connectionPool(pool)
                .dispatcher(dispatcher)
                .addInterceptor { it.proceed(it.request()) }
                .build()
        assertSame(pool, later.connectionPool)
        assertSame(dispatcher, later.dispatcher)
        assertEquals(1, later.interceptors.size)
        // No TLS at all: nothing to wire, and nothing to fail on.
        val cleartext =
            OkHttpClient
                .Builder()
                .connectionSpecs(listOf(ConnectionSpec.CLEARTEXT))
                .revokt(revokt)
                .build()
        assertNull(cleartext.revoktTrustManager())
    }

    @Test
    fun `a certificate for another name or another address still fails, and the right one passes`() {
        val revokt = builder().started()
        val client =
            OkHttpClient
                .Builder()
                .revokt(revokt, delegate())
                .dns(loopbackDns(TestPki.NAMED_HOST))
                .build()
        val wrong =
            listOf(
                TestPki.wrongHost to TestPki.NAMED_HOST,
                TestPki.loopback to TestPki.NAMED_HOST,
                TestPki.wrongHost to "127.0.0.1",
                TestPki.named to "127.0.0.1",
            )
        for ((leaf, host) in wrong) {
            val server = server(leaf)
            val e = assertFailsWith<SSLPeerUnverifiedException> { client.get("https://$host:${server.port}/") }
            assertTrue("Hostname $host not verified" in e.message.orEmpty(), "${e.message}")
            assertEquals(0, server.requestCount)
        }
        assertEquals("ok", client.get("https://${TestPki.NAMED_HOST}:${server(TestPki.named).port}/"))
        assertEquals("ok", client.get("https://127.0.0.1:${server().port}/"))
    }

    @Test
    fun `each host's pins are checked on its own handshake`() {
        val revokt = builder().started()

        fun pinned(second: X509Certificate): OkHttpClient =
            twoHostBuilder()
                .revokt(revokt, delegate())
                .certificatePinner(
                    CertificatePinner
                        .Builder()
                        .add(TestPki.HOST_A, CertificatePinner.pin(TestPki.ca))
                        .add(TestPki.HOST_B, CertificatePinner.pin(second))
                        .build(),
                ).build()
        assertEquals(2, handshakes(revokt, pinned(TestPki.ca)))
        val e = assertFailsWith<SSLPeerUnverifiedException> { handshakes(revokt, pinned(TestPki.unrelated)) }
        assertTrue("Certificate pinning failure" in e.message.orEmpty(), "${e.message}")
    }

    @Test
    fun `a pin matching only an extra presented certificate fails the call, and one on the verified path passes`() {
        val revokt = builder().started()
        val server = server(TestPki.named, TestPki.unrelated)
        val url = "https://${TestPki.NAMED_HOST}:${server.port}/"

        fun pinned(certificate: X509Certificate): OkHttpClient =
            OkHttpClient
                .Builder()
                .revokt(revokt, delegate())
                .dns(loopbackDns(TestPki.NAMED_HOST))
                .certificatePinner(
                    CertificatePinner.Builder().add(TestPki.NAMED_HOST, CertificatePinner.pin(certificate)).build(),
                ).build()

        // The presented chain is leaf, CA, unrelated: the pinner sees the path cleaned over the client's trust
        // manager, leaf to the delegate's anchor, which the unrelated certificate is not on.
        val e = assertFailsWith<SSLPeerUnverifiedException> { pinned(TestPki.unrelated).get(url) }
        assertTrue("Certificate pinning failure" in e.message.orEmpty(), "${e.message}")
        assertEquals("ok", pinned(TestPki.ca).get(url))
        assertEquals("ok", pinned(TestPki.named.certificate).get(url))
    }

    @Test
    fun `the client holds its SSLContext, so sslContext(delegate) returns that context while the client lives`() {
        val revokt = builder().started()
        val delegate = delegate()
        val client = OkHttpClient.Builder().revokt(revokt, delegate).build()
        val context = WeakReference(revokt.sslContext(delegate))
        assertSame(context.get(), assertIs<ContextSocketFactory>(client.sslSocketFactory).context)
        collectGarbage { false }
        assertNotNull(context.get(), "the memo's weak entry outlived a collection: the client holds its context")
        assertSame(context.get(), revokt.sslContext(delegate))
        Reference.reachabilityFence(client)
        // The control: once no client holds it, the context goes.
        val dropped = droppedClientContext(revokt, delegate())
        assertTrue(collectGarbage { dropped.get() == null }, "a context no client holds is collected")
    }

    /** The context of a client wired over [delegate] and then dropped. */
    private fun droppedClientContext(
        revokt: Revokt,
        delegate: X509TrustManager,
    ): WeakReference<*> {
        val client = OkHttpClient.Builder().revokt(revokt, delegate).build()
        return WeakReference((client.sslSocketFactory as ContextSocketFactory).context)
    }

    /** Runs collections until [done] (at most about 5 s), and says whether it got there. */
    private fun collectGarbage(done: () -> Boolean): Boolean {
        repeat(50) {
            if (done()) return true
            System.gc()
            Thread.sleep(100)
        }
        return done()
    }

    private companion object {
        val LOOPBACK: InetAddress = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))

        /** A `Dns` that resolves [hosts] to `127.0.0.1` and nothing else. */
        fun loopbackDns(vararg hosts: String): Dns =
            object : Dns {
                override fun lookup(hostname: String): List<InetAddress> {
                    if (hostname !in hosts) throw IOException("unresolved")
                    return listOf(InetAddress.getByAddress(hostname, byteArrayOf(127, 0, 0, 1)))
                }
            }
    }
}

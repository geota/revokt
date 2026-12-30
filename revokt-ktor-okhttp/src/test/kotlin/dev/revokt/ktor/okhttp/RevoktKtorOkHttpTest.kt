// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.ktor.okhttp

import dev.revokt.CrliteChannel
import dev.revokt.DistrustCondition
import dev.revokt.Enforcement
import dev.revokt.FetchRequest
import dev.revokt.Finding
import dev.revokt.HttpFetcher
import dev.revokt.MozillaRemoteSettings
import dev.revokt.Outcome
import dev.revokt.PathReason
import dev.revokt.RevoktCertificateException
import dev.revokt.RevoktEvent
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktListener
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.SeedSource
import dev.revokt.SignatureVerifier
import dev.revokt.VerifyResult
import dev.revokt.jsse.Revokt
import dev.revokt.ktor.KtorHttpFetcher
import io.ktor.client.HttpClient
import io.ktor.client.engine.okhttp.OkHttp
import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpProtocolVersion
import kotlinx.coroutines.runBlocking
import okhttp3.CertificatePinner
import okhttp3.Dns
import okhttp3.Protocol
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.io.IOException
import java.lang.ref.Reference
import java.lang.ref.WeakReference
import java.net.InetAddress
import java.security.cert.X509Certificate
import java.util.Collections
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.X509TrustManager
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * The Ktor OkHttp engine adapter (spec §5.4 in ktor.md, §5.1 "Shared connections"; test-plan.md `RevoktKtorOkHttpTest`)
 * over a loopback `MockWebServer` presenting [TestPki]'s leaf and CA, and a delegate that trusts that CA alone. A
 * rejecting configuration is [refusing]: a verifier that verifies no signature and no PKIX fallback, so the honest chain
 * the platform accepts is `NO_ISSUER(PLATFORM_ONLY)`, which `STRICT` rejects; it stands for a revoked leaf, since no
 * adapter test installs a generation (the `REVOKED` verdict itself is `HandshakeEvaluationTest`'s), as in
 * `RevoktOkHttpTest`.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class RevoktKtorOkHttpTest {
    private val opened = ArrayList<AutoCloseable>()

    /** Latches tests hold a fetch on, released after each test so close() never waits on them. */
    private val holds = ArrayList<CountDownLatch>()
    private val listenerThreads: ExecutorService =
        Executors.newSingleThreadExecutor { r -> Thread(r, "revokt-ktor-okhttp-listener").also { it.isDaemon = true } }

    @AfterTest
    fun closeAll() {
        holds.forEach { it.countDown() }
        opened.asReversed().forEach { it.close() }
        listenerThreads.shutdownNow()
    }

    private fun <T : AutoCloseable> track(value: T): T = value.also { opened += it }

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

    /** `needsData` (spec §5.1 flow step 0) through `NO_ISSUER`, with `NO_DATA` allowed, as `ReadinessTest`'s. */
    private val needsData: RevoktPolicy =
        RevoktPolicy.DEFAULT
            .newBuilder()
            .rule(Rule.NO_DATA, Outcome.ALLOW)
            .rule(Rule.NO_ISSUER, Outcome.REJECT)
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

    private fun refusing(): Revokt.Builder =
        builder(Enforcement.ENFORCE, rejecting).signatureVerifier(refusingVerifier).pkixFallback(false)

    private fun Revokt.Builder.started(): Revokt = track(build()).also { it.start() }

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
        repeat(8) { server.enqueue(MockResponse().setBody(OK_TEXT)) }
        server.start(LOOPBACK, 0)
        return track(server)
    }

    private fun MockWebServer.at(
        path: String,
        host: String = "127.0.0.1",
    ): String = "https://$host:$port$path"

    private fun HttpClient.fetch(
        url: String,
        version: HttpProtocolVersion = HttpProtocolVersion.HTTP_1_1,
    ): String =
        runBlocking {
            val response = get(url)
            assertEquals(version, response.version)
            assertEquals(200, response.status.value)
            response.bodyAsText()
        }

    private fun revoktCause(t: Throwable?): RevoktCertificateException? =
        generateSequence(t) { it.cause }.filterIsInstance<RevoktCertificateException>().firstOrNull()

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

    @Test
    fun `a condition on the host refuses that host while another host's connection to the same server is open`() {
        val server = server(TestPki.twoHosts, protocols = listOf(Protocol.HTTP_2, Protocol.HTTP_1_1))
        val revokt = builder(policy = onHost(TestPki.HOST_B)).started()
        val client =
            track(
                HttpClient(OkHttp) {
                    engine { dns = loopbackDns(TestPki.HOST_A, TestPki.HOST_B) }
                    revokt(revokt, TestPki.recordingTrustManager())
                },
            )
        assertEquals(OK_TEXT, client.fetch(server.at("/a", TestPki.HOST_A), HttpProtocolVersion.HTTP_2_0))
        val thrown = assertFailsWith<IOException> { client.fetch(server.at("/b", TestPki.HOST_B)) }
        assertEquals(Rule.DISTRUST_CONDITION to setOf(false), rejection(thrown))
        assertEquals(2L, revokt.counters().evaluations)
        assertEquals(1, server.requestCount, "nothing is sent to the refused host")
    }

    @Test
    fun `a rejected leaf fails a request under ENFORCE, and nothing reaches the server`() {
        val revokt = refusing().started()
        val server = server()
        val client = track(HttpClient(OkHttp) { revokt(revokt, TestPki.recordingTrustManager()) })
        val thrown = assertFailsWith<IOException> { client.fetch(server.at("/")) }
        val e = assertNotNull(revoktCause(thrown), "$thrown")
        assertEquals(Rule.NO_ISSUER, e.verdict?.rejectingRule)
        assertEquals(PathReason.PLATFORM_ONLY, e.verdict?.path?.reason)
        assertEquals(0, server.requestCount, "nothing is sent over a rejected handshake")
    }

    @Test
    fun `a null delegate is revokt's trustManager and adds no trust manager`(
        @TempDir dir: File,
    ) {
        // The platform's default delegate is the JVM's default trust store, here the test CA's for this instance: its
        // JvmPlatformTrust reads the store when the default trust manager is first made, under the properties below.
        val revokt = withTestCaAsPlatformTrust(dir) { builder().build().also { track(it).trustManager } }
        revokt.start()
        val before = revokt.counters().trustManagerCount
        val client = track(HttpClient(OkHttp) { revokt(revokt) })
        assertEquals(OK_TEXT, client.fetch(server().at("/")))
        assertEquals(before, revokt.counters().trustManagerCount)
        assertEquals(1L, revokt.counters().evaluations, "revokt's trust manager decided the handshake")
    }

    @Test
    fun `an explicit delegate is one further trust manager, which decides the handshake`() {
        val revokt = builder().started()
        val before = revokt.counters().trustManagerCount
        val delegate = TestPki.recordingTrustManager()
        val client = track(HttpClient(OkHttp) { revokt(revokt, delegate) })
        assertEquals(before + 1, revokt.counters().trustManagerCount)
        assertEquals(OK_TEXT, client.fetch(server().at("/")))
        assertEquals(1, delegate.serverChecks.size, "revokt's flow step 1 ran the delegate")
        assertEquals(1L, revokt.counters().evaluations)
        // A second client over the same delegate shares that instance.
        track(HttpClient(OkHttp) { revokt(revokt, delegate) })
        assertEquals(before + 1, revokt.counters().trustManagerCount)
    }

    @Test
    fun `an earlier block's TLS and preconfigured's are replaced, and a later block's replaces revokt's`() {
        val revokt = builder().started()
        val server = server()
        val plain = TestPki.recordingTrustManager()
        val plainFactory = TestPki.clientContext(plain).socketFactory
        val earlier =
            track(
                HttpClient(OkHttp) {
                    engine {
                        preconfigured =
                            okhttp3.OkHttpClient
                                .Builder()
                                .sslSocketFactory(plainFactory, plain)
                                .build()
                        config { sslSocketFactory(plainFactory, plain) }
                    }
                    revokt(revokt, TestPki.recordingTrustManager())
                },
            )
        assertEquals(OK_TEXT, earlier.fetch(server.at("/")))
        assertEquals(0, plain.serverChecks.size, "revokt's TLS replaced the earlier one")
        assertEquals(1L, revokt.counters().evaluations)

        val later =
            track(
                HttpClient(OkHttp) {
                    revokt(revokt, TestPki.recordingTrustManager())
                    engine { config { sslSocketFactory(plainFactory, plain) } }
                },
            )
        assertEquals(OK_TEXT, later.fetch(server.at("/")))
        assertEquals(1, plain.serverChecks.size, "the later block's factory handshook")
        assertEquals(1L, revokt.counters().evaluations, "revokt evaluated nothing for the later client")
    }

    @Test
    fun `the engine reaches the socket overload`() {
        val revokt = builder().started()
        val delegate = TestPki.recordingTrustManager()
        val client = track(HttpClient(OkHttp) { revokt(revokt, delegate) })
        assertEquals(OK_TEXT, client.fetch(server().at("/")))
        // Flow step 1 calls the delegate's overload of the same shape (spec §5.1).
        assertEquals(listOf(RecordingTrustManager.SOCKET), delegate.overloads.toList())
    }

    @Test
    fun `under needsData with the start task held, a request waits at flow step 0 until the start task ends`() {
        val feed = HeldFetcher().also { holds += it.release }
        val revokt =
            track(
                builder(Enforcement.OBSERVE, needsData)
                    .initialDataWaitMillis(30_000)
                    .remoteSettings(MozillaRemoteSettings.DEFAULT)
                    .http(feed)
                    .build(),
            )
        val client = track(HttpClient(OkHttp) { revokt(revokt, TestPki.recordingTrustManager()) })
        val server = server()
        val starter = revokt.startInBackground()
        assertTrue(feed.entered.await(10, TimeUnit.SECONDS), "the start task's first sync is fetching")
        val request = CompletableFuture.supplyAsync { client.fetch(server.at("/")) }
        // The handshake waits at flow step 0: no HTTP request reaches the server while the start task is held.
        Thread.sleep(WAIT_PROBE_MILLIS)
        assertFalse(request.isDone, "the request waited for the held start task")
        assertEquals(0, server.requestCount)
        assertEquals(0L, revokt.counters().evaluations)
        feed.release.countDown()
        assertEquals(OK_TEXT, request.get(10, TimeUnit.SECONDS))
        assertEquals(1L, revokt.counters().dataWaits, "one wait at flow step 0")
        assertEquals(0L, revokt.counters().dataWaitTimeouts, "it ended with the start task, not at dataDeadline")
        starter.join(10_000)
    }

    @Test
    fun `a second host on the same address and certificate gets a handshake of its own, preconfigured or not`() {
        for (preconfigure in listOf(false, true)) {
            val revokt = builder().started()
            val events = revokt.events()
            val server = server(TestPki.twoHosts, protocols = listOf(Protocol.HTTP_2, Protocol.HTTP_1_1))
            val client =
                track(
                    HttpClient(OkHttp) {
                        engine {
                            if (preconfigure) preconfigured = okhttp3.OkHttpClient()
                            dns = loopbackDns(TestPki.HOST_A, TestPki.HOST_B)
                        }
                        revokt(revokt, TestPki.recordingTrustManager())
                    },
                )
            for (path in listOf("/1", "/2")) {
                for (host in listOf(TestPki.HOST_A, TestPki.HOST_B)) {
                    assertEquals(OK_TEXT, client.fetch(server.at(path, host), HttpProtocolVersion.HTTP_2_0))
                }
            }
            val requests = List(4) { assertNotNull(server.takeRequest(10, TimeUnit.SECONDS)) }
            assertEquals(
                listOf("/1" to 0, "/1" to 0, "/2" to 1, "/2" to 1),
                requests.map { it.path to it.sequenceNumber },
                "a connection for each host, used again",
            )
            assertEquals(2L, revokt.counters().evaluations, "one evaluation for each host")
            drainListeners()
            assertEquals(listOf<String?>(TestPki.HOST_A, TestPki.HOST_B), events.map { it.host })
        }
    }

    @Test
    fun `a wired client never rides a plain client's or another Revokt's pooled connection`() {
        // Ktor's OkHttp engines without a preconfigured client all build from one prototype, so they share its
        // ConnectionPool; OkHttp pools by Address, which compares the socket factory by identity.
        val server = server()
        val plain = TestPki.recordingTrustManager()
        val plainClient =
            track(
                HttpClient(
                    OkHttp,
                ) { engine { config { sslSocketFactory(TestPki.clientContext(plain).socketFactory, plain) } } },
            )
        val accepting = builder().started()
        val acceptingClient = track(HttpClient(OkHttp) { revokt(accepting, TestPki.recordingTrustManager()) })
        val refusing = refusing().started()
        val refusingClient = track(HttpClient(OkHttp) { revokt(refusing, TestPki.recordingTrustManager()) })

        assertEquals(OK_TEXT, plainClient.fetch(server.at("/plain")))
        assertEquals(OK_TEXT, acceptingClient.fetch(server.at("/accepting")))
        assertEquals(
            1L,
            accepting.counters().evaluations,
            "the wired client handshook anew after the plain client's request",
        )
        // A pooled connection reused here would skip the handshake and let the request through.
        val thrown = assertFailsWith<IOException> { refusingClient.fetch(server.at("/refusing")) }
        assertNotNull(revoktCause(thrown), "$thrown")
        assertEquals(2, server.requestCount, "the refused handshake sent nothing")
        assertEquals(1, plain.serverChecks.size, "the plain client handshook once, with its own trust manager")
    }

    @Test
    fun `a pin matching only an extra presented certificate fails, and one on the verified path passes`() {
        val revokt = builder().started()
        val server = server(TestPki.named, TestPki.unrelated)
        val url = server.at("/", TestPki.NAMED_HOST)

        fun pinned(certificate: X509Certificate): HttpClient =
            track(
                HttpClient(OkHttp) {
                    engine {
                        dns = loopbackDns(TestPki.NAMED_HOST)
                        config {
                            certificatePinner(
                                CertificatePinner
                                    .Builder()
                                    .add(TestPki.NAMED_HOST, CertificatePinner.pin(certificate))
                                    .build(),
                            )
                        }
                    }
                    revokt(revokt, TestPki.recordingTrustManager())
                },
            )

        // The presented chain is leaf, CA, unrelated: the pinner sees the path cleaned over the engine client's trust
        // manager, revokt's, leaf to the delegate's anchor, which the unrelated certificate is not on.
        val e = assertFailsWith<SSLPeerUnverifiedException> { pinned(TestPki.unrelated).fetch(url) }
        assertTrue("Certificate pinning failure" in e.message.orEmpty(), "${e.message}")
        assertEquals(OK_TEXT, pinned(TestPki.ca).fetch(url))
        assertEquals(OK_TEXT, pinned(TestPki.named.certificate).fetch(url))
    }

    @Test
    fun `KtorHttpFetcher over the adapter's client fails build(), also after a later block replaces the TLS`() {
        val revokt = builder().started()
        val wired = track(HttpClient(OkHttp) { revokt(revokt, TestPki.recordingTrustManager()) })
        val plain = TestPki.recordingTrustManager()
        val replaced =
            track(
                HttpClient(OkHttp) {
                    revokt(revokt, TestPki.recordingTrustManager())
                    engine { config { sslSocketFactory(TestPki.clientContext(plain).socketFactory, plain) } }
                },
            )
        val server = server()
        for (client in listOf(wired, replaced)) {
            val fetcher = KtorHttpFetcher(client)
            val e =
                assertFailsWith<IllegalArgumentException> {
                    Revokt
                        .builder()
                        .seed(SeedSource.none())
                        .http(fetcher)
                        .build()
                }
            assertTrue("self-lockout" in e.message.orEmpty(), "the message names the rule: ${e.message}")
            // Wrapped, it reaches build() unchecked; its fetch fails closed before any request.
            val wrapped = HttpFetcher { fetcher.fetch(it) }
            track(
                Revokt
                    .builder()
                    .seed(SeedSource.none())
                    .http(wrapped)
                    .build(),
            )
            assertFailsWith<IOException> { wrapped.fetch(request(server.at("/"))) }
        }
        assertEquals(0, server.requestCount)
    }

    @Test
    fun `a delegate the registry refuses throws, and the config is left unchanged`() {
        val revokt = builder().started()
        val plain = NotExtended(TestPki.recordingTrustManager())
        lateinit var thrown: Throwable
        val client =
            track(
                HttpClient(OkHttp) {
                    thrown = assertFailsWith<IllegalArgumentException> { revokt(revokt, plain) }
                },
            )
        assertTrue("X509ExtendedTrustManager" in thrown.message.orEmpty(), "${thrown.message}")
        // No engine block was added, so the engine is not marked and the fetcher accepts it.
        KtorHttpFetcher(client).requireBuildable()
    }

    @Test
    fun `the client holds its SSLContext, so sslContext(delegate) returns that context while the client lives`() {
        val revokt = builder().started()
        val delegate = TestPki.recordingTrustManager()
        val client = track(HttpClient(OkHttp) { revokt(revokt, delegate) })
        // Before any request, the engine has built no OkHttpClient yet: the adapter's block holds the context.
        val context = WeakReference(revokt.sslContext(delegate))
        collectGarbage { false }
        assertNotNull(context.get(), "the memo's weak entry outlived a collection: the client holds its context")
        assertSame(context.get(), revokt.sslContext(delegate))
        // After one, the engine's client holds it through its socket factory too.
        assertEquals(OK_TEXT, client.fetch(server().at("/")))
        collectGarbage { false }
        assertSame(context.get(), revokt.sslContext(delegate))
        Reference.reachabilityFence(client)
        // The control: once no client holds it, the context goes.
        val dropped = droppedClientContext(revokt, TestPki.recordingTrustManager())
        assertTrue(collectGarbage { dropped.get() == null }, "a context no client holds is collected")
    }

    private fun request(url: String): FetchRequest =
        FetchRequest
            .Builder()
            .url(url)
            .maxBodyBytes(1 shl 20)
            .timeoutMillis(10_000)
            .build()

    /** The context a client wired over [delegate] held, the client then dropped. */
    private fun droppedClientContext(
        revokt: Revokt,
        delegate: X509TrustManager,
    ): WeakReference<*> {
        val client = HttpClient(OkHttp) { revokt(revokt, delegate) }
        val context = WeakReference(revokt.sslContext(delegate))
        client.close()
        return context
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

    /**
     * [block] with the JVM's default trust store set to one holding the test CA alone, the properties restored after.
     * SunJSSE reads them each time a default `TrustManagerFactory` is initialised.
     */
    private fun <T> withTestCaAsPlatformTrust(
        dir: File,
        block: () -> T,
    ): T {
        val file = File(dir, "platform.p12").also { TestPki.trustStore(it) }
        val values =
            mapOf(
                "javax.net.ssl.trustStore" to file.absolutePath,
                "javax.net.ssl.trustStoreType" to "PKCS12",
                "javax.net.ssl.trustStorePassword" to TestPki.TRUST_STORE_PASSWORD,
            )
        val saved = values.keys.associateWith { System.getProperty(it) }
        try {
            values.forEach { (k, v) -> System.setProperty(k, v) }
            return block()
        } finally {
            saved.forEach { (k, v) -> if (v == null) System.clearProperty(k) else System.setProperty(k, v) }
        }
    }

    /**
     * [Revokt.start] on its own thread, which joins the start task up to `initialDataWait`; returns once the instance is
     * `STARTED`, so a handshake runs while the start task is held.
     */
    private fun Revokt.startInBackground(): Thread {
        val starter = thread(name = "revokt-ktor-okhttp-start", isDaemon = true) { start() }
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
        while (state.value.lifecycle != RevoktLifecycle.STARTED) {
            check(System.nanoTime() < deadline) { "start() did not flip" }
            Thread.sleep(1)
        }
        return starter
    }

    /**
     * A fetcher that holds every fetch, the start task's first sync included, until [release] opens, then fails it, so
     * the start task ends with no data; [entered] opens at the first fetch.
     */
    private class HeldFetcher : HttpFetcher {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)

        override fun fetch(request: FetchRequest): Nothing {
            entered.countDown()
            release.await(30, TimeUnit.SECONDS)
            throw IOException("held fetch released")
        }
    }

    /** A delegate that is not an `X509ExtendedTrustManager`, which the JVM's registry refuses (spec §5.3). */
    private class NotExtended(
        private val inner: X509TrustManager,
    ) : X509TrustManager {
        override fun checkClientTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
        ): Unit = inner.checkClientTrusted(chain, authType)

        override fun checkServerTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
        ): Unit = inner.checkServerTrusted(chain, authType)

        override fun getAcceptedIssuers(): Array<X509Certificate> = inner.acceptedIssuers
    }

    private companion object {
        const val OK_TEXT: String = "ok"

        /** How long the waiting request is watched for not having reached the server. */
        const val WAIT_PROBE_MILLIS: Long = 1_000

        val LOOPBACK: InetAddress = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))

        /** A `Dns` that resolves [hosts] to `127.0.0.1` and nothing else. */
        fun loopbackDns(vararg hosts: String): Dns =
            Dns { hostname ->
                if (hostname !in hosts) throw IOException("unresolved")
                listOf(InetAddress.getByAddress(hostname, byteArrayOf(127, 0, 0, 1)))
            }
    }
}

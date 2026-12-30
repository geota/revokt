// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.ktor.cio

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
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.SeedSource
import dev.revokt.SignatureVerifier
import dev.revokt.VerifyResult
import dev.revokt.jsse.Revokt
import dev.revokt.ktor.KtorHttpFetcher
import io.ktor.client.HttpClient
import io.ktor.client.engine.cio.CIO
import io.ktor.client.engine.cio.CIOEngineConfig
import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.io.IOException
import java.security.cert.X509Certificate
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.net.ssl.X509TrustManager
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * The Ktor CIO engine adapter (spec §5.4 in ktor.md; test-plan.md `RevoktKtorCioTest`, and the JVM half of
 * `KtorCioRefusalTest`) over a loopback HTTPS server presenting [TestPki]'s leaf and CA, and a delegate that trusts that
 * CA alone. A rejecting configuration is [refusing]: a verifier that verifies no signature and no PKIX fallback, so the
 * honest chain the platform accepts is `NO_ISSUER(PLATFORM_ONLY)`, which `STRICT` rejects; it stands for a revoked
 * leaf, since no adapter test installs a generation (the `REVOKED` verdict itself is `HandshakeEvaluationTest`'s), as
 * in `RevoktOkHttpTest`. CIO's TLS has no `SSLContext`, so the context row the other adapters run has no CIO
 * counterpart.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class RevoktKtorCioTest {
    private val opened = ArrayList<AutoCloseable>()

    /** Latches tests hold a fetch on, released after each test so close() never waits on them. */
    private val holds = ArrayList<CountDownLatch>()

    @AfterTest
    fun closeAll() {
        holds.forEach { it.countDown() }
        opened.asReversed().forEach { it.close() }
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

    private fun server(): LoopbackHttps = track(LoopbackHttps(handlers = mapOf("/ok" to respond(200, OK))))

    private fun HttpClient.fetch(url: String): String =
        runBlocking {
            val response = get(url)
            assertEquals(200, response.status.value)
            response.bodyAsText()
        }

    private val HttpClient.https get() = (engine.config as CIOEngineConfig).https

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
    fun `the engine names no host, so a condition on one refuses every server`() {
        val server = track(LoopbackHttps(TestPki.localhost, mapOf("/ok" to respond(200, OK))))
        for (named in listOf("localhost", "other.example")) {
            val revokt = builder(policy = onHost(named)).started()
            val client = track(HttpClient(CIO) { revokt(revokt, TestPki.recordingTrustManager()) })
            val thrown = assertFails(named) { client.fetch(server.url("localhost", "/ok")) }
            assertEquals(Rule.DISTRUST_CONDITION to setOf(true), rejection(thrown), named)
        }
        assertEquals(0, server.hits("/ok"))
    }

    @Test
    fun `a second host of the same server gets a handshake of its own`() {
        val server = track(LoopbackHttps(TestPki.bothLoopbacks, mapOf("/ok" to respond(200, OK))))
        val revokt = builder().started()
        val client = track(HttpClient(CIO) { revokt(revokt, TestPki.recordingTrustManager()) })
        assertEquals(OK_TEXT, client.fetch(server.url("127.0.0.1", "/ok")))
        assertEquals(1L, revokt.counters().evaluations)
        assertEquals(OK_TEXT, client.fetch(server.url("localhost", "/ok")))
        assertEquals(2L, revokt.counters().evaluations)
    }

    @Test
    fun `a rejected leaf fails a request under ENFORCE, and nothing reaches the server`() {
        val revokt = refusing().started()
        val server = server()
        val client = track(HttpClient(CIO) { revokt(revokt, TestPki.recordingTrustManager()) })
        val thrown = assertFails { client.fetch(server.url("/ok")) }
        val e = assertNotNull(revoktCause(thrown), "$thrown")
        assertEquals(Rule.NO_ISSUER, e.verdict?.rejectingRule)
        assertEquals(PathReason.PLATFORM_ONLY, e.verdict?.path?.reason)
        assertEquals(0, server.hits("/ok"), "nothing is sent over a rejected handshake")
    }

    @Test
    fun `the engine keeps ktor-network-tls's hostname check, so a certificate for another host fails`() {
        val revokt = builder().started()
        val server = track(LoopbackHttps(TestPki.wrongHost, mapOf("/ok" to respond(200, OK))))
        val delegate = TestPki.recordingTrustManager()
        val client = track(HttpClient(CIO) { revokt(revokt, delegate) })
        assertFails { client.fetch(server.url("/ok")) }
        assertEquals(1, delegate.serverChecks.size, "the chain itself was trusted; the host check refused it")
        assertEquals(0, server.hits("/ok"), "nothing is sent to the wrong host")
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
        val client = track(HttpClient(CIO) { revokt(revokt) })
        assertSame(revokt.trustManager, client.https.trustManager)
        assertEquals(OK_TEXT, client.fetch(server().url("/ok")))
        assertEquals(before, revokt.counters().trustManagerCount)
        assertEquals(1L, revokt.counters().evaluations, "revokt's trust manager decided the handshake")
    }

    @Test
    fun `an explicit delegate is one further trust manager, which decides the handshake`() {
        val revokt = builder().started()
        val before = revokt.counters().trustManagerCount
        val delegate = TestPki.recordingTrustManager()
        val client = track(HttpClient(CIO) { revokt(revokt, delegate) })
        assertEquals(before + 1, revokt.counters().trustManagerCount)
        assertSame(revokt.trustManager(delegate), client.https.trustManager)
        assertEquals(OK_TEXT, client.fetch(server().url("/ok")))
        assertEquals(1, delegate.serverChecks.size, "revokt's flow step 1 ran the delegate")
        assertEquals(1L, revokt.counters().evaluations)
        // A second client over the same delegate shares that instance.
        track(HttpClient(CIO) { revokt(revokt, delegate) })
        assertEquals(before + 1, revokt.counters().trustManagerCount)
    }

    @Test
    fun `an earlier engine block's trust manager is replaced, and a later block's replaces revokt's`() {
        val revokt = builder().started()
        val server = server()
        val plain = TestPki.recordingTrustManager()
        val earlier =
            track(
                HttpClient(CIO) {
                    engine { https { trustManager = plain } }
                    revokt(revokt, TestPki.recordingTrustManager())
                },
            )
        assertEquals(OK_TEXT, earlier.fetch(server.url("/ok")))
        assertEquals(0, plain.serverChecks.size, "revokt's trust manager replaced the earlier one")
        assertEquals(1L, revokt.counters().evaluations)

        val later =
            track(
                HttpClient(CIO) {
                    revokt(revokt, TestPki.recordingTrustManager())
                    engine { https { trustManager = plain } }
                },
            )
        assertEquals(OK_TEXT, later.fetch(server.url("/ok")))
        assertEquals(1, plain.serverChecks.size, "the later block's trust manager handshook")
        assertEquals(1L, revokt.counters().evaluations, "revokt evaluated nothing for the later client")
    }

    @Test
    fun `the engine reaches the 2-arg overload`() {
        val revokt = builder().started()
        val delegate = TestPki.recordingTrustManager()
        val client = track(HttpClient(CIO) { revokt(revokt, delegate) })
        assertEquals(OK_TEXT, client.fetch(server().url("/ok")))
        // Flow step 1 calls the delegate's overload of the same shape (spec §5.1).
        assertEquals(listOf(RecordingTrustManager.TWO_ARG), delegate.overloads.toList())
    }

    @Test
    fun `under needsData with the start task held, a request does not wait`() {
        val feed = HeldFetcher().also { holds += it.release }
        val revokt =
            track(
                builder(Enforcement.OBSERVE, needsData)
                    .initialDataWaitMillis(30_000)
                    .remoteSettings(MozillaRemoteSettings.DEFAULT)
                    .http(feed)
                    .build(),
            )
        val delegate = TestPki.recordingTrustManager()
        val client = track(HttpClient(CIO) { revokt(revokt, delegate) })
        val starter = revokt.startInBackground()
        assertTrue(feed.entered.await(10, TimeUnit.SECONDS), "the start task's first sync is fetching")
        assertEquals(OK_TEXT, client.fetch(server().url("/ok")))
        assertEquals(0L, revokt.counters().dataWaits, "the 2-arg overload never waits")
        assertEquals(1L, revokt.counters().evaluations)
        assertTrue(starter.isAlive, "the start task was still held during the request")
        feed.release.countDown()
        starter.join(10_000)
    }

    @Test
    fun `KtorHttpFetcher over the adapter's client fails build(), also after a later block replaces the TLS`() {
        val revokt = builder().started()
        val wired = track(HttpClient(CIO) { revokt(revokt, TestPki.recordingTrustManager()) })
        val replaced =
            track(
                HttpClient(CIO) {
                    revokt(revokt, TestPki.recordingTrustManager())
                    engine { https { trustManager = TestPki.recordingTrustManager() } }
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
            assertFailsWith<IOException> { wrapped.fetch(request(server.url("/ok"))) }
        }
        assertEquals(0, server.hits("/ok"))
    }

    @Test
    fun `a delegate the registry refuses throws, and the config is left unchanged`() {
        val revokt = builder().started()
        val plain = NotExtended(TestPki.recordingTrustManager())
        lateinit var thrown: Throwable
        val client =
            track(
                HttpClient(CIO) {
                    thrown = assertFailsWith<IllegalArgumentException> { revokt(revokt, plain) }
                },
            )
        assertTrue("X509ExtendedTrustManager" in thrown.message.orEmpty(), "${thrown.message}")
        // No engine block was added, so the engine is not marked and the fetcher accepts it.
        assertNull(client.https.trustManager)
        KtorHttpFetcher(client).requireBuildable()
    }

    @Test
    fun `on Android the adapter throws IllegalStateException naming CIO_ON_ANDROID, and changes nothing`() {
        val revokt = builder().started()
        val before = revokt.counters().trustManagerCount
        val delegate = TestPki.recordingTrustManager()
        lateinit var thrown: Throwable
        val client =
            track(
                HttpClient(CIO) {
                    thrown = assertFailsWith<IllegalStateException> { wireRevokt(revokt, delegate) { true } }
                },
            )
        assertTrue("CIO_ON_ANDROID" in thrown.message.orEmpty(), "${thrown.message}")
        // Refused before the delegate was resolved and before any engine block: no instance, no trust manager, no mark.
        assertEquals(before, revokt.counters().trustManagerCount)
        assertNull(client.https.trustManager)
        KtorHttpFetcher(client).requireBuildable()
    }

    @Test
    fun `on the JVM the adapter wires, and the fetcher over a CIO client builds`() {
        val revokt = builder().started()
        // The public form probes this JVM, which is not Android (KtorCioRefusalTest's JVM half).
        val client = track(HttpClient(CIO) { revokt(revokt) })
        assertSame(revokt.trustManager, client.https.trustManager)
        track(
            Revokt
                .builder()
                .seed(SeedSource.none())
                .http(KtorHttpFetcher(track(HttpClient(CIO))))
                .build(),
        )
    }

    private fun request(url: String): FetchRequest =
        FetchRequest
            .Builder()
            .url(url)
            .maxBodyBytes(1 shl 20)
            .timeoutMillis(10_000)
            .build()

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
     * `STARTED`, so a handshake on the caller's thread runs while the start task is held.
     */
    private fun Revokt.startInBackground(): Thread {
        val starter = thread(name = "revokt-ktor-cio-start", isDaemon = true) { start() }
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
        val OK: ByteArray = OK_TEXT.encodeToByteArray()
    }
}

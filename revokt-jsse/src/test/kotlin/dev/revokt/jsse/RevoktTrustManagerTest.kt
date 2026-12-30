// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.jsse

import dev.revokt.CrliteQueryResult
import dev.revokt.DiagnosticCode
import dev.revokt.Enforcement
import dev.revokt.EvaluationRequest
import dev.revokt.Exemption
import dev.revokt.JvmStorage
import dev.revokt.PathBuilderFallback
import dev.revokt.PathReason
import dev.revokt.PkixPathBuilderFallback
import dev.revokt.PlatformTrust
import dev.revokt.RevoktCertificateException
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktStorage
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.SeedSource
import dev.revokt.SignatureVerifier
import dev.revokt.UnevaluatedReason
import dev.revokt.Verdict
import dev.revokt.VerifyResult
import dev.revokt.WarningCode
import dev.revokt.engine.store.StorageBackend
import dev.revokt.jsse.fetch.RecordingTrustManager
import dev.revokt.jsse.fetch.TestPki
import dev.revokt.jsse.hidden.hiddenDelegate
import dev.revokt.testing.FakeRevokt
import dev.revokt.testing.RevokedSerial
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.Timeout
import java.io.IOException
import java.math.BigInteger
import java.net.InetAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.file.Files
import java.security.Principal
import java.security.PublicKey
import java.security.cert.CertPathValidatorException
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.Date
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLEngineResult
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509ExtendedTrustManager
import javax.net.ssl.X509TrustManager
import javax.security.auth.x500.X500Principal
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * `revokt.trustManager` (spec §4, §5.1 flow steps 1 to 4, "Anchor snapshot", lifecycle; §5.3) over SunJSSE: a local
 * `SSLServerSocket` presenting [TestPki]'s leaf and CA, and a delegate that trusts that CA alone. The trust-manager
 * invariants, the (h) wiring rows and the `RevoktTrustManagerTest` API row of `test-plan.md`. The revoked chain of that
 * row is [revoked]: a `FakeRevokt` (revokt-testing) whose published set lists the loopback leaf, so its engine answers
 * `REVOKED`; the verdict's decision matrix stays `HandshakeEvaluationTest`'s (revokt-engine). Every other rejecting
 * configuration here is [refusing]: a verifier that verifies no signature and no PKIX fallback, so the honest chain
 * the platform accepts is `NO_ISSUER(PLATFORM_ONLY)`, which the [rejecting] policy rejects.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class RevoktTrustManagerTest {
    private val opened = ArrayList<Revokt>()
    private val servers = ArrayList<AutoCloseable>()

    @AfterTest
    fun closeAll() {
        servers.forEach { it.close() }
        opened.forEach { it.close() }
    }

    /** The platform trust under test: [delegate], whose anchors are [anchors] (the trust store's state). */
    private class TestTrust(
        val delegate: X509TrustManager = TestPki.recordingTrustManager(),
        var anchors: () -> List<X509Certificate> = { delegate.acceptedIssuers.toList() },
        /** What `verifiedChain` answers: null, the JVM's, unless a test sets it. */
        var verified: (
            X509TrustManager,
            Array<X509Certificate>,
            String?,
        ) -> List<X509Certificate>? = { _, _, _ -> null },
    ) : PlatformTrust {
        private val fallback = PkixPathBuilderFallback()

        /** The JVM's answers for the 3-arg return and the trust-configuration question. */
        private val jvm = JvmPlatformTrust()

        override fun defaultDelegate(): X509TrustManager = delegate

        override fun requiresExtendedDelegate(): Boolean = true

        override fun verifiedChain(
            delegate: X509TrustManager,
            chain: Array<X509Certificate>,
            host: String?,
        ): List<X509Certificate>? = verified(delegate, chain, host)

        override fun cleanedChain(
            delegate: X509TrustManager,
            chain: Array<X509Certificate>,
            host: String?,
        ): List<X509Certificate> = jvm.cleanedChain(delegate, chain, host)

        override fun isSameTrustConfiguration(
            delegate: X509TrustManager,
            hostname1: String?,
            hostname2: String?,
        ): Boolean = jvm.isSameTrustConfiguration(delegate, hostname1, hostname2)

        override fun pathBuilder(): PathBuilderFallback = fallback

        override fun anchors(delegate: X509TrustManager): List<X509Certificate> = anchors()
    }

    /** No required dataset, so no `NO_DATA` (only [revoked] publishes data here) and an `ENFORCE` start validates. */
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

    /** A verifier that verifies no signature, so the walker finds no path. */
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

    private val chain: Array<X509Certificate> = arrayOf(TestPki.loopback.certificate, TestPki.ca)

    private fun builder(
        trust: PlatformTrust = TestTrust(),
        enforcement: Enforcement = Enforcement.ENFORCE,
        policy: RevoktPolicy = accepting,
    ): Revokt.Builder =
        bare().enforcement(enforcement).policy(policy).also {
            it.platformTrust = trust
            it.revocationEngine(StubEngine())
        }

    /** [builder] with the refusing verifier and no fallback, under [rejecting] unless told otherwise. */
    private fun refusing(
        trust: PlatformTrust = TestTrust(),
        enforcement: Enforcement = Enforcement.ENFORCE,
        policy: RevoktPolicy = rejecting,
    ): Revokt.Builder = builder(trust, enforcement, policy).signatureVerifier(refusingVerifier).pkixFallback(false)

    private fun Revokt.Builder.open(): Revokt = build().also { opened += it }

    private fun Revokt.unevaluated(reason: UnevaluatedReason): Long = counters().unevaluated.getValue(reason)

    /** A loopback TLS server presenting the leaf and the CA; each accepted connection handshakes and writes one byte. */
    private fun server(leaf: TestPki.Leaf = TestPki.loopback): Int {
        val socket =
            TestPki
                .serverContext(leaf)
                .serverSocketFactory
                .createServerSocket(0, 50, InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))) as SSLServerSocket
        val worker =
            thread(isDaemon = true, name = "revokt-tm-test-server") {
                while (!socket.isClosed) {
                    try {
                        (socket.accept() as SSLSocket).use {
                            it.soTimeout = 10_000
                            it.startHandshake()
                            it.outputStream.write(1)
                            it.outputStream.flush()
                        }
                    } catch (
                        @Suppress("SwallowedException") e: IOException,
                    ) {
                        // A client that refused the chain, or the server closing.
                    }
                }
            }
        servers +=
            AutoCloseable {
                socket.close()
                worker.join(5_000)
            }
        return socket.localPort
    }

    /** One TLS handshake to [port] with [manager] as the client's only trust manager: null, or what it threw. */
    private fun handshake(
        manager: X509TrustManager,
        port: Int,
        open: (SSLContext) -> SSLSocket = { it.socketFactory.createSocket("127.0.0.1", port) as SSLSocket },
        configure: (SSLSocket) -> Unit = {},
    ): IOException? {
        val context = SSLContext.getInstance("TLS").apply { init(null, arrayOf(manager), null) }
        return try {
            open(context).use {
                configure(it)
                it.soTimeout = 10_000
                it.startHandshake()
                assertEquals(1, it.inputStream.read())
            }
            null
        } catch (e: IOException) {
            e
        }
    }

    private fun revoktCause(t: Throwable?): RevoktCertificateException? =
        generateSequence(t) { it.cause }.filterIsInstance<RevoktCertificateException>().firstOrNull()

    @Test
    fun `an honest chain passes under ENFORCE, the platform's socket overload first`() {
        val trust = TestTrust()
        val revokt = builder(trust).open()
        revokt.start()
        val port = server()
        assertNull(handshake(revokt.trustManager, port))
        val recorded = assertIs<RecordingTrustManager>(trust.delegate)
        assertEquals(1, recorded.serverChecks.size, "flow step 1 ran once, on the delegate")
        UnevaluatedReason.entries.forEach { assertEquals(0, revokt.unevaluated(it), "$it") }
        assertEquals(0, revokt.handshakeGate.inFlight())
    }

    @Test
    fun `a rejected verdict throws RevoktCertificateException under ENFORCE, and OBSERVE and OFF let it through`() {
        val port = server()
        val enforced = refusing().open()
        enforced.start()
        val thrown = assertNotNull(handshake(enforced.trustManager, port))
        val e = assertNotNull(revoktCause(thrown), "$thrown")
        val verdict = assertNotNull(e.verdict)
        assertEquals(Rule.NO_ISSUER, verdict.rejectingRule)
        assertEquals(PathReason.PLATFORM_ONLY, verdict.path.reason, "the platform accepted it: PLATFORM_ONLY")
        val cause = assertIs<CertPathValidatorException>(e.cause)
        assertEquals(CertPathValidatorException.BasicReason.UNDETERMINED_REVOCATION_STATUS, cause.reason)
        assertEquals(0, enforced.handshakeGate.inFlight(), "a throwing handshake leaves the in-flight count")
        // The same verdict through a direct 2-arg call.
        val direct =
            assertFailsWith<RevoktCertificateException> { enforced.trustManager.checkServerTrusted(chain, "UNKNOWN") }
        assertEquals(Rule.NO_ISSUER, direct.verdict?.rejectingRule)

        val observed = refusing(enforcement = Enforcement.OBSERVE).open()
        observed.start()
        assertNull(handshake(observed.trustManager, port), "OBSERVE never throws")
        assertEquals(0, observed.unevaluated(UnevaluatedReason.OFF))

        val off = refusing(enforcement = Enforcement.OFF).open()
        off.start()
        assertNull(handshake(off.trustManager, port))
        assertEquals(1, off.unevaluated(UnevaluatedReason.OFF), "OFF returns after step 1")
    }

    /** A [FakeRevokt] preset over [TestTrust], started, whose published set revokes the loopback leaf (#405). */
    private fun revoked(enforcement: Enforcement): Revokt {
        val revokt =
            FakeRevokt
                .builder()
                .enforcement(enforcement)
                .also { it.platformTrust = TestTrust() }
                .open()
        revokt.start()
        FakeRevokt.setRevoked(revokt, listOf(RevokedSerial.of(TestPki.loopback.certificate, TestPki.ca)))
        return revokt
    }

    @Test
    fun `a revoked chain throws RevoktCertificateException carrying Rejected under ENFORCE, and OBSERVE passes it`() {
        val port = server()
        val enforced = revoked(Enforcement.ENFORCE)
        val thrown = assertNotNull(handshake(enforced.trustManager, port), "ENFORCE refuses the revoked chain")
        val e = assertNotNull(revoktCause(thrown), "$thrown")
        val verdict = assertIs<Verdict.Rejected>(e.verdict)
        assertEquals(Rule.REVOKED, verdict.rejectingRule)
        assertEquals(CrliteQueryResult.REVOKED, verdict.crlite?.result)
        val cause = assertIs<CertPathValidatorException>(e.cause)
        assertEquals(CertPathValidatorException.BasicReason.REVOKED, cause.reason)
        assertEquals(1L, enforced.counters().rejects[Rule.REVOKED])
        assertEquals(0, enforced.handshakeGate.inFlight(), "a throwing handshake leaves the in-flight count")

        val observed = revoked(Enforcement.OBSERVE)
        assertNull(handshake(observed.trustManager, port), "OBSERVE never throws")
        assertEquals(1L, observed.counters().wouldRejects[Rule.REVOKED], "OBSERVE evaluated it as a would-reject")
        assertEquals(0L, observed.counters().rejects[Rule.REVOKED])
    }

    @Test
    fun `trust-manager invariants ENFORCE after the start task found the sole seed unreadable is NO_DATA_AT_FLIP`() {
        // OBSERVE with DEFAULT (NO_DATA rejects, CRLITE required) over a seed the loader cannot load: start() succeeds.
        val revokt =
            builder(enforcement = Enforcement.OBSERVE, policy = RevoktPolicy.DEFAULT)
                .seed(ScriptedSeed({ headerSeed() }).source)
                .open()
        revokt.start()
        val state =
            runBlocking { withTimeout(10_000) { revokt.state.first { s -> s.dataStates.values.none { it.pending } } } }
        assertTrue(state.warnings.any { it.code == WarningCode.SEED_UNREADABLE }, "${state.warnings}")
        val e = assertFailsWith<IllegalStateException> { revokt.enforcement = Enforcement.ENFORCE }
        assertTrue(DiagnosticCode.NO_DATA_AT_FLIP.name in e.message.orEmpty(), e.message)
        assertEquals(Enforcement.OBSERVE, revokt.enforcement, "enforcement unchanged")
        assertEquals(Enforcement.OBSERVE, revokt.state.value.enforcement)
        // The handshake still runs under OBSERVE: NO_DATA is a would-reject, never thrown.
        revokt.trustManager.checkServerTrusted(chain, "UNKNOWN")
        assertEquals(1, revokt.counters().wouldRejects.getValue(Rule.NO_DATA))
        assertEquals(
            0,
            revokt
                .counters()
                .rejects.values
                .sum(),
        )
    }

    @Test
    fun `more than MAX_PRESENTED certificates the platform accepts is PATH_BUDGET_EXCEEDED, rejected under DEFAULT`() {
        val revokt = builder().open()
        revokt.start()
        val long: Array<X509Certificate> = arrayOf(TestPki.loopback.certificate) + Array(64) { TestPki.ca }
        // The platform accepts the chain (SunJSSE stops at the first trusted certificate).
        TestPki.recordingTrustManager().checkServerTrusted(long, "UNKNOWN")
        val e = assertFailsWith<RevoktCertificateException> { revokt.trustManager.checkServerTrusted(long, "UNKNOWN") }
        assertEquals(Rule.PATH_BUDGET_EXCEEDED, e.verdict?.rejectingRule)
        assertEquals(PathReason.EXPLORATION_BUDGET, e.verdict?.path?.reason)
    }

    @Test
    fun `a chain the platform rejects fails with the platform's own exception, in every state and enforcement`() {
        // The JDK's default trust store does not hold the test CA.
        val platform = JvmPlatformTrust().defaultDelegate() as X509ExtendedTrustManager
        val own = assertFailsWith<CertificateException> { platform.checkServerTrusted(chain, "UNKNOWN") }
        val port = server()
        for (enforcement in Enforcement.entries) {
            // A configuration that would reject the chain too: the platform's verdict still comes first.
            val revokt = refusing(TestTrust(platform), enforcement).open()
            val manager = revokt.trustManager
            for (step in listOf("CREATED", "STARTED", "CLOSED")) {
                if (step == "STARTED") revokt.start()
                if (step == "CLOSED") revokt.close()
                for (call in listOf<() -> Unit>(
                    { manager.checkServerTrusted(chain, "UNKNOWN") },
                    { manager.checkServerTrusted(chain, "UNKNOWN", "127.0.0.1") },
                )) {
                    val e = assertFailsWith<CertificateException>("$enforcement $step") { call() }
                    assertFalse(e is RevoktCertificateException, "$enforcement $step")
                    assertEquals(own.javaClass, e.javaClass)
                    assertEquals(own.message, e.message)
                }
                val tls = assertNotNull(handshake(manager, port), "$enforcement $step")
                assertNull(revoktCause(tls), "the platform's rejection, not revokt's: $tls")
                // A rejection at step 1 counts nothing: it never reached the lifecycle read.
                UnevaluatedReason.entries.forEach { assertEquals(0, revokt.unevaluated(it), "$enforcement $step $it") }
            }
        }
    }

    @Test
    fun `fixture h in CREATED and after close every handshake runs step 1 only, under STRICT`() {
        val port = server()
        val revokt = refusing().open()
        val manager = revokt.trustManager
        assertNull(handshake(manager, port), "CREATED: the platform verdict")
        assertEquals(1, revokt.unevaluated(UnevaluatedReason.NOT_STARTED))
        revokt.start()
        assertNotNull(revoktCause(handshake(manager, port)), "STARTED: the policy rejects")
        revokt.close()
        assertNull(handshake(manager, port), "CLOSED: the platform verdict")
        assertNull(handshake(revokt.trustManager, port))
        assertEquals(2, revokt.unevaluated(UnevaluatedReason.CLOSED))
        assertEquals(1, revokt.unevaluated(UnevaluatedReason.NOT_STARTED))
        assertSame(manager, revokt.trustManager, "one memoised instance in every state")
    }

    @Test
    fun `host' comes from the socket's peer host, the engine's and the 3-arg argument`() {
        val exempt127 = rejecting.newBuilder().exempt(Rule.NO_ISSUER, Exemption.hostIn(listOf("127.0.0.1"))).build()
        val port = server()
        val revokt = refusing(policy = exempt127).open()
        revokt.start()
        assertNull(handshake(revokt.trustManager, port), "the socket's peer host is exempt")
        // No host for the 2-arg overload, so the exemption does not match.
        assertFailsWith<RevoktCertificateException> { revokt.trustManager.checkServerTrusted(chain, "UNKNOWN") }

        val exempt = rejecting.newBuilder().exempt(Rule.NO_ISSUER, Exemption.hostIn(listOf("peer.example"))).build()
        val accepting = Accepting(TestPki.recordingTrustManager())
        val other = refusing(TestTrust(accepting), policy = exempt).open()
        other.start()
        val manager = other.trustManager
        val context = SSLContext.getInstance("TLS").apply { init(null, null, null) }
        manager.checkServerTrusted(chain, "UNKNOWN", context.createSSLEngine("PEER.Example.", 443))
        assertFailsWith<RevoktCertificateException> {
            manager.checkServerTrusted(chain, "UNKNOWN", context.createSSLEngine("other.example", 443))
        }
        assertFailsWith<RevoktCertificateException> { manager.checkServerTrusted(chain, "UNKNOWN", null as SSLEngine?) }
        assertEquals(chain.toList(), manager.checkServerTrusted(chain, "UNKNOWN", "peer.example."))
        assertFailsWith<RevoktCertificateException> { manager.checkServerTrusted(chain, "UNKNOWN", "other.example") }
        // A socket that is not an SSLSocket: no host, never an escape.
        assertFailsWith<RevoktCertificateException> { manager.checkServerTrusted(chain, "UNKNOWN", Socket()) }
        // An engine whose peer host throws: no host, never an escape (spec §5.1 flow step 2).
        assertFailsWith<RevoktCertificateException> { manager.checkServerTrusted(chain, "UNKNOWN", ThrowingPeerHost()) }
        assertEquals(listOf("engine", "engine", "engine", "two", "two", "socket", "engine"), accepting.calls)
    }

    @Test
    fun `the 3-arg host overload returns the presented chain on the JVM`() {
        val revokt = builder().open()
        revokt.start()
        val returned = revokt.trustManager.checkServerTrusted(chain, "UNKNOWN", "127.0.0.1")
        assertEquals(chain.toList(), returned)
        assertTrue(returned.zip(chain).all { (a, b) -> a === b })
    }

    @Test
    fun `isSameTrustConfiguration asks a delegate that declares it, and is true otherwise`() {
        assertTrue(builder().open().trustManager.isSameTrustConfiguration("a.example", "b.example"))
        val asked = ArrayList<Pair<String?, String?>>()
        val delegate =
            PerHost(TestPki.recordingTrustManager()) { a, b ->
                asked += a to b
                a == b
            }
        val manager = builder(TestTrust(delegate)).open().trustManager
        assertFalse(manager.isSameTrustConfiguration("a.example", "b.example"))
        assertTrue(manager.isSameTrustConfiguration("a.example", "a.example"))
        assertEquals(listOf<Pair<String?, String?>>("a.example" to "b.example", "a.example" to "a.example"), asked)
        val throwing = PerHost(TestPki.recordingTrustManager()) { _, _ -> throw IllegalStateException("domain") }
        val e =
            assertFailsWith<IllegalStateException> {
                builder(TestTrust(throwing)).open().trustManager.isSameTrustConfiguration("a", "b")
            }
        assertEquals("domain", e.message)
    }

    @Test
    fun `checkClientTrusted and getAcceptedIssuers delegate unchanged`() {
        val delegate = TestPki.recordingTrustManager()
        val manager = builder(TestTrust(delegate)).open().trustManager
        assertContentEquals(delegate.acceptedIssuers, manager.acceptedIssuers)
        val own =
            assertFailsWith<CertificateException> {
                delegate.checkClientTrusted(arrayOf(TestPki.loopback.certificate, TestPki.ca), "UNKNOWN")
            }
        val e =
            assertFailsWith<CertificateException> {
                manager.checkClientTrusted(arrayOf(TestPki.loopback.certificate, TestPki.ca), "UNKNOWN")
            }
        assertEquals(own.message, e.message)
    }

    @Test
    fun `a plain delegate throws IllegalArgumentException at wiring, every time`() {
        val revokt = builder(FakePlatformTrust { listOf(TestPki.ca) }).open()
        repeat(2) {
            val e = assertFailsWith<IllegalArgumentException> { revokt.trustManager }
            assertTrue("X509ExtendedTrustManager" in e.message.orEmpty(), e.message)
        }
        revokt.start()
        assertFailsWith<IllegalArgumentException> { revokt.trustManager }
    }

    @Test
    fun `an empty or throwing anchor set throws at wiring in STARTED, nothing kept, and a later read succeeds`() {
        for (broken in listOf<() -> List<X509Certificate>>({ emptyList() }, { error("store") })) {
            val trust = TestTrust()
            trust.anchors = broken
            val revokt = builder(trust, Enforcement.OBSERVE).open()
            revokt.start()
            repeat(2) { assertFailsWith<IllegalStateException> { revokt.trustManager } }
            trust.anchors = { listOf(TestPki.ca) }
            val manager = revokt.trustManager
            assertSame(manager, revokt.trustManager)
            manager.checkServerTrusted(chain, "UNKNOWN")
            assertEquals(0, revokt.unevaluated(UnevaluatedReason.NOT_STARTED), "it evaluated, so it has a snapshot")
            // start() built no index, so the evaluator has one only because the trust manager published its snapshot.
            revokt.evaluator.evaluate(request())
        }
    }

    @Test
    fun `a delegate that reads trustManager while its snapshot is built throws, and nothing loops`() {
        // start() builds no snapshot (an empty store), so the first read in STARTED builds one, and calls back.
        val trust = TestTrust().also { it.anchors = { emptyList() } }
        val revokt = builder(trust, Enforcement.OBSERVE).open()
        revokt.start()
        trust.anchors = { revokt.trustManager.let { listOf(TestPki.ca) } }
        val e = assertFailsWith<IllegalStateException> { revokt.trustManager }
        val chainOf = generateSequence<Throwable>(e) { it.cause }.mapNotNull { it.message }.toList()
        assertTrue(chainOf.any { "re-entrant trustManager()" in it }, "$chainOf")
    }

    @Test
    fun `fixture h a seed-only start over an empty trust store succeeds, but not once trustManager was read`() {
        for (broken in listOf<() -> List<X509Certificate>>({ emptyList() }, { error("store") })) {
            val unread = TestTrust().also { it.anchors = broken }
            val header = ScriptedSeed({ headerSeed() }).source
            builder(unread, Enforcement.OBSERVE).seed(header).open().start()
            val trust = TestTrust().also { it.anchors = broken }
            val revokt = builder(trust, Enforcement.OBSERVE).seed(ScriptedSeed({ headerSeed() }).source).open()
            val manager = revokt.trustManager
            assertFailsWith<IllegalStateException> { revokt.start() }
            assertEquals(RevoktLifecycle.CREATED, revokt.state.value.lifecycle)
            assertNull(manager.anchors, "a start() that throws keeps no snapshot")
            manager.checkServerTrusted(chain, "UNKNOWN")
            assertEquals(1, revokt.unevaluated(UnevaluatedReason.NOT_STARTED))
            // Retryable once the cause is fixed: start() then builds the snapshot first.
            trust.anchors = { listOf(TestPki.ca) }
            revokt.start()
            assertNotNull(manager.anchors)
            manager.checkServerTrusted(chain, "UNKNOWN")
            assertEquals(1, revokt.unevaluated(UnevaluatedReason.NOT_STARTED), "evaluated, not counted")
        }
    }

    @Test
    fun `fixture h a start that throws for a pre-start trust manager holds no store lock`() {
        val dir = Files.createTempDirectory("revokt-358")
        try {
            val root = dir.resolve("revokt")
            val trust = TestTrust().also { it.anchors = { emptyList() } }
            val first = builder(trust, Enforcement.OBSERVE).storage(JvmStorage.directory(root)).open()
            first.trustManager
            assertFailsWith<IllegalStateException> { first.start() }
            assertEquals(RevoktLifecycle.CREATED, first.state.value.lifecycle)
            val second = builder(enforcement = Enforcement.OBSERVE).storage(JvmStorage.directory(root)).open()
            second.start()
            assertFalse(second.state.value.storageFallback, "the second instance owns the store")
            second.close()
            first.close()
        } finally {
            opened.forEach { it.close() }
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun `a pre-start trust manager's snapshot is built before the registry and the store lock`() {
        val calls = ArrayList<String>()
        val backend =
            object : StorageBackend {
                private val files = HashMap<String, ByteArray>()

                override fun read(
                    name: String,
                    maxBytes: Long,
                ): ByteArray? = files[name]?.copyOf()

                override fun write(
                    name: String,
                    bytes: ByteArray,
                ) {
                    files[name] = bytes.copyOf()
                }

                override fun delete(name: String) {
                    files.remove(name)
                }

                override fun names(): Set<String> = files.keys.toSet()

                override fun identity(): Any = "revokt-358".also { calls += "identity" }

                override fun lock(): AutoCloseable {
                    calls += "lock"
                    return AutoCloseable { calls += "release" }
                }
            }
        val trust = TestTrust().also { it.anchors = { emptyList() } }
        val revokt = builder(trust, Enforcement.OBSERVE).also { it.storage = RevoktStorage.of(backend) }.open()
        revokt.trustManager
        assertFailsWith<IllegalStateException> { revokt.start() }
        assertEquals(emptyList(), calls, "nothing registered or locked")
        trust.anchors = { listOf(TestPki.ca) }
        revokt.start()
        assertEquals(listOf("identity", "lock"), calls)
    }

    @Test
    fun `a trust manager first read during start's seed step gets its snapshot before the flip`() {
        lateinit var revokt: Revokt
        var read: RevoktTrustManager? = null
        val seed = ScriptedSeed({ headerSeed() }, onOpen = { if (read == null) read = revokt.trustManager }).source
        revokt = builder(enforcement = Enforcement.OBSERVE).seed(seed).open()
        revokt.start()
        val manager = assertNotNull(read)
        assertNotNull(manager.anchors)
        assertSame(manager, revokt.trustManager)
        // And when that snapshot cannot be built, start() throws before the flip.
        val trust = TestTrust().also { it.anchors = { emptyList() } }
        lateinit var failing: Revokt
        val gap = ScriptedSeed({ headerSeed() }, onOpen = { failing.trustManager }).source
        failing = builder(trust, Enforcement.OBSERVE).seed(gap).open()
        assertFailsWith<IllegalStateException> { failing.start() }
        assertEquals(RevoktLifecycle.CREATED, failing.state.value.lifecycle)
    }

    @Test
    fun `a handshake counts itself in flight while it evaluates`() {
        lateinit var revokt: Revokt
        val seen = ArrayList<Int>()
        val policy =
            rejecting
                .newBuilder()
                .exempt(
                    Rule.NO_ISSUER,
                    Exemption {
                        seen += revokt.handshakeGate.inFlight()
                        true
                    },
                ).build()
        revokt = refusing(policy = policy).open()
        revokt.start()
        revokt.trustManager.checkServerTrusted(chain, "UNKNOWN")
        assertEquals(listOf(1), seen)
        assertEquals(0, revokt.handshakeGate.inFlight())
    }

    private fun request(): EvaluationRequest =
        EvaluationRequest
            .Builder()
            .presented(chain.map { it.encoded })
            .build()

    @Test
    fun `the socket overload hands the platform its socket, so endpoint identification fails a wrong host`() {
        val port = server(TestPki.wrongHost)
        val trust = TestTrust()
        val revokt = builder(trust).open()
        revokt.start()
        val https: (SSLSocket) -> Unit = {
            it.sslParameters =
                it.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
        }
        val e = assertNotNull(handshake(revokt.trustManager, port, configure = https), "the wrong host is refused")
        assertNull(revoktCause(e), "the platform's refusal, not revokt's: $e")
        assertNull(handshake(revokt.trustManager, port), "without endpoint identification the chain is valid")
    }

    @Test
    fun `the engine overload hands the platform its engine, which refuses one with no handshake session`() {
        val revokt = refusing().open()
        revokt.start()
        val context = SSLContext.getInstance("TLS").apply { init(null, null, null) }
        val e =
            assertFailsWith<CertificateException> {
                revokt.trustManager.checkServerTrusted(chain, "UNKNOWN", context.createSSLEngine("127.0.0.1", 443))
            }
        assertFalse(e is RevoktCertificateException, "$e")
        assertTrue("No handshake session" in e.message.orEmpty(), e.message)
    }

    @Test
    fun `host' is the socket's handshake peer host, not the address it dialled`() {
        val exempt = rejecting.newBuilder().exempt(Rule.NO_ISSUER, Exemption.hostIn(listOf("peer.example"))).build()
        val port = server()
        val revokt = refusing(policy = exempt).open()
        revokt.start()
        // A socket layered over a connection to 127.0.0.1 with the host peer.example: its session's peer host.
        val layered: (SSLContext) -> SSLSocket = {
            val plain = Socket(InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)), port)
            it.socketFactory.createSocket(plain, "peer.example", port, true) as SSLSocket
        }
        assertNull(handshake(revokt.trustManager, port, open = layered), "peer.example is exempt")
        assertNotNull(revoktCause(handshake(revokt.trustManager, port)), "127.0.0.1 is not")
    }

    @Test
    fun `reading the presented chain runs inside the catch boundary`() {
        for (thrown in listOf<() -> Throwable>(
            { AssertionError("getEncoded") },
            { NoClassDefFoundError("stripped") },
        )) {
            // OBSERVE under DEFAULT: the boundary's ENGINE_ERROR, never an escape.
            val observed =
                builder(
                    TestTrust(Arming(TestPki.recordingTrustManager(), thrown)),
                    Enforcement.OBSERVE,
                ).open()
            observed.start()
            observed.trustManager.checkServerTrusted(armed(), "UNKNOWN")
            // ENFORCE under STRICT, which rejects ENGINE_ERROR: revokt's exception, carrying it.
            val enforced =
                builder(
                    TestTrust(Arming(TestPki.recordingTrustManager(), thrown)),
                    policy = rejecting,
                ).open()
            enforced.start()
            val e =
                assertFailsWith<RevoktCertificateException> {
                    enforced.trustManager.checkServerTrusted(
                        armed(),
                        "UNKNOWN",
                    )
                }
            assertEquals(Rule.ENGINE_ERROR, e.verdict?.rejectingRule)
        }
        // A getEncoded() that throws a CertificateEncodingException is no bytes: the leaf is PARSE_FAILED.
        val encoding = Arming(TestPki.recordingTrustManager()) { java.security.cert.CertificateEncodingException("x") }
        val revokt = builder(TestTrust(encoding), policy = rejecting).open()
        revokt.start()
        val e =
            assertFailsWith<RevoktCertificateException> { revokt.trustManager.checkServerTrusted(armed(), "UNKNOWN") }
        assertEquals(Rule.PARSE_FAILED, e.verdict?.rejectingRule)
        assertEquals(PathReason.STRUCTURE, e.verdict?.path?.reason)
    }

    @Test
    fun `a snapshot built for a trust manager first read in start's seed step also reaches the evaluator`() {
        // The anchor step sees an empty store, the seed step's build a good one: start() keeps that snapshot.
        var calls = 0
        val trust = TestTrust().also { it.anchors = { if (calls++ == 0) emptyList() else listOf(TestPki.ca) } }
        lateinit var revokt: Revokt
        val seed = ScriptedSeed({ headerSeed() }, onOpen = { revokt.trustManager }).source
        revokt = builder(trust, Enforcement.OBSERVE).seed(seed).open()
        revokt.start()
        assertNotNull(revokt.trustManager.anchors)
        revokt.evaluator.evaluate(request())
    }

    @Test
    fun `isSameTrustConfiguration throws unchecked when the delegate's method cannot be invoked`() {
        val hidden = builder(TestTrust(hiddenDelegate(TestPki.recordingTrustManager()))).open().trustManager
        val e = assertFailsWith<IllegalStateException> { hidden.isSameTrustConfiguration("a", "b") }
        assertIs<IllegalAccessException>(e.cause)
        val checked = PerHost(TestPki.recordingTrustManager()) { _, _ -> throw java.io.IOException("checked") }
        val wrapped =
            assertFailsWith<IllegalStateException> {
                builder(TestTrust(checked)).open().trustManager.isSameTrustConfiguration("a", "b")
            }
        assertIs<java.io.IOException>(wrapped.cause)
    }

    /** The leaf, wrapped so that [Arming] can make its `getEncoded()` throw once the platform accepted it, and the CA. */
    private fun armed(): Array<X509Certificate> = arrayOf(Armable(TestPki.loopback.certificate), TestPki.ca)

    /** A delegate whose 2-arg check runs [inner]'s over the real certificates, then arms each [Armable] with [thrown]. */
    private class Arming(
        private val inner: X509ExtendedTrustManager,
        private val thrown: () -> Throwable,
    ) : X509ExtendedTrustManager() {
        override fun checkServerTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
        ) {
            val real = chain.orEmpty().map { (it as? Armable)?.real ?: it }.toTypedArray()
            inner.checkServerTrusted(real, authType)
            chain.orEmpty().filterIsInstance<Armable>().forEach { it.armed = thrown }
        }

        override fun checkServerTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
            socket: Socket?,
        ) = error("not used")

        override fun checkServerTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
            engine: SSLEngine?,
        ) = error("not used")

        override fun checkClientTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
            socket: Socket?,
        ) = error("not used")

        override fun checkClientTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
            engine: SSLEngine?,
        ) = error("not used")

        override fun checkClientTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
        ) = error("not used")

        override fun getAcceptedIssuers(): Array<X509Certificate> = inner.acceptedIssuers
    }

    /** A delegate that accepts whatever its PKIX [inner] accepts through its 2-arg call, recording each overload. */
    private class Accepting(
        private val inner: X509ExtendedTrustManager,
    ) : X509ExtendedTrustManager() {
        val calls = ArrayList<String>()

        override fun checkServerTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
            socket: Socket?,
        ) {
            calls += "socket"
            inner.checkServerTrusted(chain, authType)
        }

        override fun checkServerTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
            engine: SSLEngine?,
        ) {
            calls += "engine"
            inner.checkServerTrusted(chain, authType)
        }

        override fun checkServerTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
        ) {
            calls += "two"
            inner.checkServerTrusted(chain, authType)
        }

        override fun checkClientTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
            socket: Socket?,
        ) = error("not used")

        override fun checkClientTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
            engine: SSLEngine?,
        ) = error("not used")

        override fun checkClientTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
        ) = error("not used")

        override fun getAcceptedIssuers(): Array<X509Certificate> = inner.acceptedIssuers
    }
}

/** An extended delegate that also declares `isSameTrustConfiguration`, as Android's `RootTrustManager` does. */
class PerHost(
    private val inner: X509ExtendedTrustManager,
    private val same: (String?, String?) -> Boolean,
) : X509ExtendedTrustManager() {
    fun isSameTrustConfiguration(
        hostname1: String?,
        hostname2: String?,
    ): Boolean = same(hostname1, hostname2)

    override fun checkServerTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        socket: Socket?,
    ): Unit = inner.checkServerTrusted(chain, authType, socket)

    override fun checkServerTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        engine: SSLEngine?,
    ): Unit = inner.checkServerTrusted(chain, authType, engine)

    override fun checkServerTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
    ): Unit = inner.checkServerTrusted(chain, authType)

    override fun checkClientTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        socket: Socket?,
    ): Unit = inner.checkClientTrusted(chain, authType, socket)

    override fun checkClientTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
        engine: SSLEngine?,
    ): Unit = inner.checkClientTrusted(chain, authType, engine)

    override fun checkClientTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
    ): Unit = inner.checkClientTrusted(chain, authType)

    override fun getAcceptedIssuers(): Array<X509Certificate> = inner.acceptedIssuers
}

/** [real], whose `getEncoded()` throws what [armed] gives once it is set; every other member is [real]'s. */
@Suppress("TooManyFunctions")
private class Armable(
    val real: X509Certificate,
) : X509Certificate() {
    @Volatile
    var armed: (() -> Throwable)? = null

    override fun getEncoded(): ByteArray = armed?.let { throw it() } ?: real.encoded

    override fun getTBSCertificate(): ByteArray = real.tbsCertificate

    override fun getSignature(): ByteArray = real.signature

    override fun toString(): String = "Armable($real)"

    override fun verify(key: PublicKey?): Unit = real.verify(key)

    override fun verify(
        key: PublicKey?,
        sigProvider: String?,
    ): Unit = real.verify(key, sigProvider)

    override fun getPublicKey(): PublicKey = real.publicKey

    override fun hasUnsupportedCriticalExtension(): Boolean = real.hasUnsupportedCriticalExtension()

    override fun getCriticalExtensionOIDs(): MutableSet<String> = real.criticalExtensionOIDs

    override fun getNonCriticalExtensionOIDs(): MutableSet<String> = real.nonCriticalExtensionOIDs

    override fun getExtensionValue(oid: String?): ByteArray? = real.getExtensionValue(oid)

    override fun checkValidity(): Unit = real.checkValidity()

    override fun checkValidity(date: Date?): Unit = real.checkValidity(date)

    override fun getVersion(): Int = real.version

    override fun getSerialNumber(): BigInteger = real.serialNumber

    @Deprecated("delegated")
    override fun getIssuerDN(): Principal = real.issuerX500Principal

    @Deprecated("delegated")
    override fun getSubjectDN(): Principal = real.subjectX500Principal

    override fun getIssuerX500Principal(): X500Principal = real.issuerX500Principal

    override fun getSubjectX500Principal(): X500Principal = real.subjectX500Principal

    override fun getNotBefore(): Date = real.notBefore

    override fun getNotAfter(): Date = real.notAfter

    override fun getSigAlgName(): String = real.sigAlgName

    override fun getSigAlgOID(): String = real.sigAlgOID

    override fun getSigAlgParams(): ByteArray? = real.sigAlgParams

    override fun getIssuerUniqueID(): BooleanArray? = real.issuerUniqueID

    override fun getSubjectUniqueID(): BooleanArray? = real.subjectUniqueID

    override fun getKeyUsage(): BooleanArray? = real.keyUsage

    override fun getBasicConstraints(): Int = real.basicConstraints
}

/** An engine whose `getPeerHost()` throws; nothing else is used. */
@Suppress("TooManyFunctions")
private class ThrowingPeerHost : SSLEngine() {
    override fun getPeerHost(): String = throw UnsupportedOperationException("peer host")

    override fun wrap(
        srcs: Array<out ByteBuffer>?,
        offset: Int,
        length: Int,
        dst: ByteBuffer?,
    ): SSLEngineResult = error("not used")

    override fun unwrap(
        src: ByteBuffer?,
        dsts: Array<out ByteBuffer>?,
        offset: Int,
        length: Int,
    ): SSLEngineResult = error("not used")

    override fun getDelegatedTask(): Runnable? = null

    override fun closeInbound() = Unit

    override fun isInboundDone(): Boolean = false

    override fun closeOutbound() = Unit

    override fun isOutboundDone(): Boolean = false

    override fun getSupportedCipherSuites(): Array<String> = emptyArray()

    override fun getEnabledCipherSuites(): Array<String> = emptyArray()

    override fun setEnabledCipherSuites(suites: Array<out String>?) = Unit

    override fun getSupportedProtocols(): Array<String> = emptyArray()

    override fun getEnabledProtocols(): Array<String> = emptyArray()

    override fun setEnabledProtocols(protocols: Array<out String>?) = Unit

    override fun getSession(): SSLSession = error("not used")

    override fun beginHandshake() = Unit

    override fun getHandshakeStatus(): SSLEngineResult.HandshakeStatus = SSLEngineResult.HandshakeStatus.NOT_HANDSHAKING

    override fun setUseClientMode(mode: Boolean) = Unit

    override fun getUseClientMode(): Boolean = true

    override fun setNeedClientAuth(need: Boolean) = Unit

    override fun getNeedClientAuth(): Boolean = false

    override fun setWantClientAuth(want: Boolean) = Unit

    override fun getWantClientAuth(): Boolean = false

    override fun setEnableSessionCreation(flag: Boolean) = Unit

    override fun getEnableSessionCreation(): Boolean = true
}

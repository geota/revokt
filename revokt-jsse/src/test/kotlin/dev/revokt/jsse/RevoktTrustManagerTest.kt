// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.Enforcement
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
import dev.revokt.Rule
import dev.revokt.SeedSource
import dev.revokt.SignatureVerifier
import dev.revokt.VerifyResult
import dev.revokt.engine.store.StorageBackend
import dev.revokt.jsse.fetch.RecordingTrustManager
import dev.revokt.jsse.fetch.TestPki
import org.junit.jupiter.api.Timeout
import java.io.IOException
import java.net.InetAddress
import java.net.Socket
import java.nio.file.Files
import java.security.cert.CertPathValidatorException
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509ExtendedTrustManager
import javax.net.ssl.X509TrustManager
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
 * invariants, the (h) wiring rows and the `RevoktTrustManagerTest` API row of `test-plan.md`; the verdict itself
 * (`REVOKED` over a published generation, `PLATFORM_ONLY`) is `HandshakeEvaluationTest`'s (revokt-engine), since no
 * revokt-jsse test installs a generation. A rejecting configuration here is [refusing]: a verifier that verifies no
 * signature and no PKIX fallback, so the honest chain the platform accepts is `NO_ISSUER(PLATFORM_ONLY)`, which the
 * [rejecting] policy rejects.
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
    ) : PlatformTrust {
        private val fallback = PkixPathBuilderFallback()

        override fun defaultDelegate(): X509TrustManager = delegate

        override fun requiresExtendedDelegate(): Boolean = true

        override fun verifiedChain(
            delegate: X509TrustManager,
            chain: Array<X509Certificate>,
            host: String?,
        ): List<X509Certificate>? = null

        override fun pathBuilder(): PathBuilderFallback = fallback

        override fun anchors(delegate: X509TrustManager): List<X509Certificate> = anchors()
    }

    /** No required dataset, so no `NO_DATA` (no revokt-jsse test installs data) and an `ENFORCE` start validates. */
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

    private fun Revokt.unevaluated(reason: UnevaluatedReason): Long = handshakeGate.unevaluatedCount(reason)

    /** A loopback TLS server presenting the leaf and the CA; each accepted connection handshakes and writes one byte. */
    private fun server(): Int {
        val socket =
            TestPki
                .serverContext(TestPki.loopback)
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
    ): IOException? {
        val context = SSLContext.getInstance("TLS").apply { init(null, arrayOf(manager), null) }
        return try {
            (context.socketFactory.createSocket("127.0.0.1", port) as SSLSocket).use {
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
        assertEquals(0, revokt.handshakeGate.inFlight.get())
    }

    @Test
    fun `a rejected verdict throws RevoktCertificateException under ENFORCE, and OBSERVE and OFF let it through`() {
        val port = server()
        val enforced = refusing().open()
        enforced.start()
        val thrown = assertNotNull(handshake(enforced.trustManager, port))
        val e = assertNotNull(revoktCause(thrown), "$thrown")
        val verdict = assertNotNull(e.verdict)
        assertEquals(Rule.NO_ISSUER, verdict.rule)
        assertEquals(PathReason.PLATFORM_ONLY, verdict.path.reason, "the platform accepted it: PLATFORM_ONLY")
        val cause = assertIs<CertPathValidatorException>(e.cause)
        assertEquals(CertPathValidatorException.BasicReason.UNDETERMINED_REVOCATION_STATUS, cause.reason)
        assertEquals(0, enforced.handshakeGate.inFlight.get(), "a throwing handshake leaves the in-flight count")
        // The same verdict through a direct 2-arg call.
        val direct =
            assertFailsWith<RevoktCertificateException> { enforced.trustManager.checkServerTrusted(chain, "UNKNOWN") }
        assertEquals(Rule.NO_ISSUER, direct.verdict?.rule)

        val observed = refusing(enforcement = Enforcement.OBSERVE).open()
        observed.start()
        assertNull(handshake(observed.trustManager, port), "OBSERVE never throws")
        assertEquals(0, observed.unevaluated(UnevaluatedReason.OFF))

        val off = refusing(enforcement = Enforcement.OFF).open()
        off.start()
        assertNull(handshake(off.trustManager, port))
        assertEquals(1, off.unevaluated(UnevaluatedReason.OFF), "OFF returns after step 1")
    }

    @Test
    fun `more than MAX_PRESENTED certificates the platform accepts is PATH_BUDGET_EXCEEDED, rejected under DEFAULT`() {
        val revokt = builder().open()
        revokt.start()
        val long: Array<X509Certificate> = arrayOf(TestPki.loopback.certificate) + Array(64) { TestPki.ca }
        // The platform accepts the chain (SunJSSE stops at the first trusted certificate).
        TestPki.recordingTrustManager().checkServerTrusted(long, "UNKNOWN")
        val e = assertFailsWith<RevoktCertificateException> { revokt.trustManager.checkServerTrusted(long, "UNKNOWN") }
        assertEquals(Rule.PATH_BUDGET_EXCEEDED, e.verdict?.rule)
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
        // A plain socket, and one whose peer host throws: no host, never an escape.
        assertFailsWith<RevoktCertificateException> { manager.checkServerTrusted(chain, "UNKNOWN", Socket()) }
        assertEquals(listOf("engine", "engine", "engine", "two", "two", "socket"), accepting.calls)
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
            // The evaluator walks against the same snapshot.
            assertNotNull(manager.anchors)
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

                override fun read(name: String): ByteArray? = files[name]

                override fun write(
                    name: String,
                    bytes: ByteArray,
                ) {
                    files[name] = bytes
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
                        seen += revokt.handshakeGate.inFlight.get()
                        true
                    },
                ).build()
        revokt = refusing(policy = policy).open()
        revokt.start()
        revokt.trustManager.checkServerTrusted(chain, "UNKNOWN")
        assertEquals(listOf(1), seen)
        assertEquals(0, revokt.handshakeGate.inFlight.get())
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

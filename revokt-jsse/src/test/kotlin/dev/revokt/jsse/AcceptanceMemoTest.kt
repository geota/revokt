// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.Enforcement
import dev.revokt.PathBuilderFallback
import dev.revokt.PkixPathBuilderFallback
import dev.revokt.PlatformTrust
import dev.revokt.RevoktEvent
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktListener
import dev.revokt.RevoktPolicy
import dev.revokt.jsse.fetch.TestPki
import org.junit.jupiter.api.Timeout
import java.lang.reflect.Proxy
import java.net.Socket
import java.nio.ByteBuffer
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.Collections
import java.util.concurrent.Executor
import javax.net.ssl.HandshakeCompletedListener
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLEngineResult
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509ExtendedTrustManager
import javax.net.ssl.X509TrustManager
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertSame
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.TestTimeSource

/**
 * The acceptance memo and the 3-arg overload's null-host retry (spec §5.1 flow steps 1 and 2, §5.2, `android.md`
 * "`RevoktTrustManager` on Android"), the `AcceptanceMemoTest` row of test-plan.md and the trust-manager invariants'
 * 3-arg rows [JVM; a fake `X509TrustManagerExtensions` delegate]: a [platform trust][ExtensionsTrust] whose
 * `verifiedChain` stands for the extension call, counting every platform validation, over a [Delegate] that records
 * its own calls. A Socket or SSLEngine overload whose flow step 1 returned writes (chain hash, host'), in every lifecycle
 * state and under every `Enforcement`; only a hit lets a 3-arg call whose extension call threw retry it at no host.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class AcceptanceMemoTest {
    private val opened = ArrayList<Revokt>()

    @AfterTest
    fun closeAll() {
        opened.forEach { it.close() }
    }

    /** The extended delegate: accepts every chain unless [refuse] is set, recording each overload and its authType. */
    private class Delegate : X509ExtendedTrustManager() {
        val calls: MutableList<String> = Collections.synchronizedList(ArrayList())
        var refuse = false

        private fun check(call: String) {
            calls += call
            if (refuse) throw CertificateException("refused by the delegate")
        }

        override fun checkServerTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
        ) = check("two:$authType")

        override fun checkServerTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
            socket: Socket?,
        ) = check("socket:$authType")

        override fun checkServerTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
            engine: SSLEngine?,
        ) = check("engine:$authType")

        override fun checkClientTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
        ): Unit = throw CertificateException("no client certificates")

        override fun checkClientTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
            socket: Socket?,
        ): Unit = throw CertificateException("no client certificates")

        override fun checkClientTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
            engine: SSLEngine?,
        ): Unit = throw CertificateException("no client certificates")

        override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf(TestPki.ca)
    }

    /**
     * A platform trust whose `verifiedChain` is the extension call, as `AndroidPlatformTrust`'s over an extended
     * delegate: [answer] at each host (it may throw), each call recorded in [validations] as its host; null for every
     * delegate when [extended] is false (a plain delegate), whose 3-arg return is the presented chain.
     */
    private class ExtensionsTrust(
        val delegate: Delegate = Delegate(),
        private val requiresExtended: Boolean = true,
    ) : PlatformTrust {
        val validations: MutableList<String?> = Collections.synchronizedList(ArrayList())
        var extended = true
        var answer: (host: String?) -> List<X509Certificate>? = { listOf(TestPki.loopback.certificate, TestPki.ca) }
        private val fallback = PkixPathBuilderFallback()

        override fun defaultDelegate(): X509TrustManager = delegate

        override fun requiresExtendedDelegate(): Boolean = requiresExtended

        override fun verifiedChain(
            delegate: X509TrustManager,
            chain: Array<X509Certificate>,
            host: String?,
        ): List<X509Certificate>? {
            if (!extended) return null
            validations += host
            return answer(host)
        }

        override fun cleanedChain(
            delegate: X509TrustManager,
            chain: Array<X509Certificate>,
            host: String?,
        ): List<X509Certificate> = chain.toList()

        override fun isSameTrustConfiguration(
            delegate: X509TrustManager,
            hostname1: String?,
            hostname2: String?,
        ): Boolean = true

        override fun pathBuilder(): PathBuilderFallback = fallback

        override fun anchors(delegate: X509TrustManager): List<X509Certificate> = listOf(TestPki.ca)
    }

    private val chain: Array<X509Certificate> = arrayOf(TestPki.loopback.certificate, TestPki.ca)
    private val otherChain: Array<X509Certificate> = arrayOf(TestPki.wrongHost.certificate, TestPki.ca)

    /** The null-host retry's list, distinct from the host' answer so a test can tell which call returned. */
    private val retryList: List<X509Certificate> = listOf(TestPki.loopback.certificate)

    /** host' refused (the §5.2 CT gap), the null-host retry accepted with [retryList]. */
    private fun ExtensionsTrust.ctGap() {
        answer = { host -> if (host != null) throw CertificateException("CT at $host") else retryList }
    }

    private fun builder(
        trust: PlatformTrust,
        enforcement: Enforcement = Enforcement.ENFORCE,
    ): Revokt.Builder =
        bare()
            .enforcement(enforcement)
            .policy(
                RevoktPolicy.DEFAULT
                    .newBuilder()
                    .requiredDatasets(emptySet())
                    .build(),
            ).also {
                it.platformTrust = trust
                it.revocationEngine(StubEngine())
            }

    private fun Revokt.Builder.open(): Revokt = build().also { opened += it }

    private fun started(trust: ExtensionsTrust): Revokt = builder(trust).open().also { it.start() }

    // --- The two-validation cap and the retry -------------------------------------------------------------------------

    @Test
    fun `a memo hit takes the null-host retry after a throw - two validations, the retry's list returned`() {
        val trust = ExtensionsTrust()
        val manager = started(trust).trustManager
        manager.checkServerTrusted(chain, "RSA", PeerHostEngine("Leaf.Example."))
        trust.ctGap()
        assertSame(retryList, manager.checkServerTrusted(chain, "RSA", "leaf.example"))
        assertEquals(listOf<String?>("leaf.example", null), trust.validations)
    }

    @Test
    fun `a memo hit whose extension call returns runs one validation`() {
        val trust = ExtensionsTrust()
        val manager = started(trust).trustManager
        manager.checkServerTrusted(chain, "RSA", PeerHostEngine(HOST))
        val verified = listOf(TestPki.loopback.certificate, TestPki.ca)
        trust.answer = { verified }
        assertSame(verified, manager.checkServerTrusted(chain, "RSA", HOST))
        assertEquals(listOf<String?>(HOST), trust.validations)
    }

    @Test
    fun `when the retry throws too, two validations ran and the host' throw propagates with the retry's suppressed`() {
        val trust = ExtensionsTrust()
        val manager = started(trust).trustManager
        manager.checkServerTrusted(chain, "RSA", PeerHostEngine(HOST))
        trust.answer = { host -> throw CertificateException("refused at $host") }
        val e = assertFailsWith<CertificateException> { manager.checkServerTrusted(chain, "RSA", HOST) }
        assertEquals("refused at $HOST", e.message)
        assertEquals(listOf("refused at null"), e.suppressed.map { it.message })
        assertEquals(listOf<String?>(HOST, null), trust.validations)
    }

    @Test
    fun `a retry that finds no chain is a failed retry - the host' throw propagates`() {
        val trust = ExtensionsTrust()
        val manager = started(trust).trustManager
        manager.checkServerTrusted(chain, "RSA", PeerHostEngine(HOST))
        trust.answer = { host -> if (host != null) throw CertificateException("CT") else null }
        assertEquals(
            "CT",
            assertFailsWith<CertificateException> { manager.checkServerTrusted(chain, "RSA", HOST) }.message,
        )
        assertEquals(listOf<String?>(HOST, null), trust.validations)
    }

    @Test
    fun `the memo is written and read in CREATED, in STARTED, under OFF and after close(), by either overload`() {
        for (state in listOf("CREATED", "STARTED", "OFF", "CLOSED")) {
            for (overload in listOf("socket", "engine")) {
                val label = "$state, $overload"
                val trust = ExtensionsTrust()
                val revokt = builder(trust, if (state == "OFF") Enforcement.OFF else Enforcement.ENFORCE).open()
                if (state != "CREATED") revokt.start()
                val manager = revokt.trustManager
                if (state == "CLOSED") revokt.close()
                if (overload == "socket") {
                    manager.checkServerTrusted(chain, "RSA", PeerHostSocket(HOST))
                } else {
                    manager.checkServerTrusted(chain, "RSA", PeerHostEngine(HOST))
                }
                trust.ctGap()
                assertSame(retryList, manager.checkServerTrusted(chain, "RSA", HOST), label)
                assertEquals(listOf<String?>(HOST, null), trust.validations, label)
            }
        }
    }

    // --- No retry without an acceptance -------------------------------------------------------------------------------

    @Test
    fun `a direct 3-arg call for a chain and host no socket or engine overload accepted gets no retry`() {
        val trust = ExtensionsTrust()
        val manager = started(trust).trustManager
        trust.ctGap()
        assertEquals(
            "CT at $HOST",
            assertFailsWith<CertificateException> { manager.checkServerTrusted(chain, "RSA", HOST) }.message,
        )
        assertEquals(listOf<String?>(HOST), trust.validations)
    }

    @Test
    fun `the memo is keyed by chain hash and host' - another host or another chain gets no retry`() {
        val trust = ExtensionsTrust()
        val manager = started(trust).trustManager
        manager.checkServerTrusted(chain, "RSA", PeerHostEngine("a.example"))
        trust.ctGap()
        assertFailsWith<CertificateException> { manager.checkServerTrusted(chain, "RSA", "b.example") }
        assertFailsWith<CertificateException> { manager.checkServerTrusted(otherChain, "RSA", "a.example") }
        // The same certificates in another order are another chain hash.
        assertFailsWith<CertificateException> { manager.checkServerTrusted(chain.reversedArray(), "RSA", "a.example") }
        assertEquals(listOf<String?>("b.example", "a.example", "a.example"), trust.validations)
        // host' folds ASCII case and one trailing dot, so these meet the entry.
        trust.validations.clear()
        assertSame(retryList, manager.checkServerTrusted(chain, "RSA", "A.Example."))
        assertEquals(listOf<String?>("a.example", null), trust.validations)
    }

    @Test
    fun `the memo is per trust manager - an acceptance on one is no retry on another`() {
        val trust = ExtensionsTrust()
        val revokt = started(trust)
        val first = revokt.trustManager
        val second = revokt.trustManager(Delegate())
        first.checkServerTrusted(chain, "RSA", PeerHostEngine(HOST))
        trust.ctGap()
        assertFailsWith<CertificateException> { second.checkServerTrusted(chain, "RSA", HOST) }
        assertEquals(listOf<String?>(HOST), trust.validations)
        // And none across two instances over one delegate.
        val other = started(ExtensionsTrust(trust.delegate).also { it.ctGap() })
        assertFailsWith<CertificateException> { other.trustManager.checkServerTrusted(chain, "RSA", HOST) }
    }

    @Test
    fun `a 3-arg call never writes the memo`() {
        val trust = ExtensionsTrust()
        val manager = started(trust).trustManager
        // An accepted 3-arg call, on both its paths, writes nothing.
        manager.checkServerTrusted(chain, "RSA", HOST)
        trust.extended = false
        manager.checkServerTrusted(chain, "RSA", HOST)
        trust.extended = true
        trust.ctGap()
        assertFailsWith<CertificateException> { manager.checkServerTrusted(chain, "RSA", HOST) }
        assertEquals(listOf<String?>(HOST, HOST), trust.validations)
    }

    @Test
    fun `Revokt evaluate never writes the memo`() {
        val trust = ExtensionsTrust()
        val revokt = started(trust)
        revokt.evaluate(chain.toList(), HOST)
        revokt.evaluate(chain.toList(), HOST, trust.delegate)
        trust.ctGap()
        assertFailsWith<CertificateException> { revokt.trustManager.checkServerTrusted(chain, "RSA", HOST) }
        assertEquals(listOf<String?>(HOST), trust.validations)
    }

    @Test
    fun `the 2-arg overload never writes the memo, and a refused socket or engine overload writes nothing`() {
        val trust = ExtensionsTrust()
        val manager = started(trust).trustManager
        manager.checkServerTrusted(chain, "RSA")
        trust.delegate.refuse = true
        assertFailsWith<CertificateException> { manager.checkServerTrusted(chain, "RSA", PeerHostEngine(HOST)) }
        assertFailsWith<CertificateException> { manager.checkServerTrusted(chain, "RSA", PeerHostSocket(HOST)) }
        trust.delegate.refuse = false
        trust.ctGap()
        assertFailsWith<CertificateException> { manager.checkServerTrusted(chain, "RSA", HOST) }
        assertEquals(listOf<String?>(HOST), trust.validations)
    }

    @Test
    fun `a socket overload writes the memo under the socket's peer host`() {
        val trust = ExtensionsTrust()
        val manager = started(trust).trustManager
        manager.checkServerTrusted(chain, "RSA", PeerHostSocket("Leaf.Example"))
        trust.ctGap()
        assertSame(retryList, manager.checkServerTrusted(chain, "RSA", "leaf.example."))
        assertEquals(listOf<String?>("leaf.example", null), trust.validations)
    }

    @Test
    fun `with no host' there is no retry, even over an entry written with no peer host`() {
        val trust = ExtensionsTrust()
        val manager = started(trust).trustManager
        manager.checkServerTrusted(chain, "RSA", PeerHostEngine(null))
        manager.checkServerTrusted(chain, "RSA", Socket())
        trust.answer = { throw CertificateException("no host") }
        assertFailsWith<CertificateException> { manager.checkServerTrusted(chain, "RSA", null as String?) }
        assertFailsWith<CertificateException> { manager.checkServerTrusted(chain, "RSA", "") }
        assertEquals(listOf<String?>(null, null), trust.validations)
    }

    @Test
    fun `over a delegate that is not an X509ExtendedTrustManager the socket and engine overloads write nothing`() {
        // Android's platform trust takes a plain delegate; its 2-arg call binds no host (android.md).
        val trust = ExtensionsTrust(requiresExtended = false)
        val revokt = builder(trust).open().also { it.start() }
        val plain = PlainDelegate()
        val manager = revokt.trustManager(plain)
        manager.checkServerTrusted(chain, "RSA", PeerHostSocket(HOST))
        manager.checkServerTrusted(chain, "RSA", PeerHostEngine(HOST, sessionHost = HOST))
        assertEquals(listOf("two:RSA", "two:RSA"), plain.calls)
        trust.ctGap()
        assertEquals(
            "CT at $HOST",
            assertFailsWith<CertificateException> { manager.checkServerTrusted(chain, "RSA", HOST) }.message,
        )
        assertEquals(listOf<String?>(HOST), trust.validations)
    }

    @Test
    fun `the engine overload keys the memo by its handshake session's peer host, else the engine's`() {
        val trust = ExtensionsTrust()
        val manager = started(trust).trustManager
        manager.checkServerTrusted(chain, "RSA", PeerHostEngine("engine.example", sessionHost = "Session.Example."))
        trust.ctGap()
        assertFailsWith<CertificateException> { manager.checkServerTrusted(chain, "RSA", "engine.example") }
        assertSame(retryList, manager.checkServerTrusted(chain, "RSA", "session.example"))
        assertEquals(listOf<String?>("engine.example", "session.example", null), trust.validations)
        // A session whose peer host is null is no host; with no session the engine's own host keys it.
        trust.validations.clear()
        manager.checkServerTrusted(chain, "RSA", PeerHostEngine("nohost.example", sessionHost = null, session = true))
        assertFailsWith<CertificateException> { manager.checkServerTrusted(chain, "RSA", "nohost.example") }
        assertEquals(listOf<String?>("nohost.example"), trust.validations)
    }

    @Test
    fun `one exception instance thrown by both calls propagates unchanged, with no self-suppression`() {
        val trust = ExtensionsTrust()
        val manager = started(trust).trustManager
        manager.checkServerTrusted(chain, "RSA", PeerHostEngine(HOST))
        val cached = CertificateException("cached")
        trust.answer = { throw cached }
        assertSame(cached, assertFailsWith<CertificateException> { manager.checkServerTrusted(chain, "RSA", HOST) })
        assertEquals(0, cached.suppressed.size)
        assertEquals(listOf<String?>(HOST, null), trust.validations)
    }

    @Test
    fun `an Error from the host' call propagates at once, with no retry`() {
        val trust = ExtensionsTrust()
        val manager = started(trust).trustManager
        manager.checkServerTrusted(chain, "RSA", PeerHostEngine(HOST))
        trust.answer = { host -> if (host != null) throw AssertionError("host' error") else retryList }
        assertEquals(
            "host' error",
            assertFailsWith<AssertionError> { manager.checkServerTrusted(chain, "RSA", HOST) }.message,
        )
        assertEquals(listOf<String?>(HOST), trust.validations)
    }

    // --- Lifetime -----------------------------------------------------------------------------------------------------

    @Test
    fun `an entry lives ACCEPTANCE_MEMO_TTL from its insertion, absolute`() {
        val time = TestTimeSource()
        val trust = ExtensionsTrust()
        val revokt = builder(trust).also { it.timeSource = time }.open().also { it.start() }
        val manager = revokt.trustManager
        manager.checkServerTrusted(chain, "RSA", PeerHostEngine(HOST))
        trust.ctGap()
        time += 24.hours - 1.milliseconds
        assertSame(retryList, manager.checkServerTrusted(chain, "RSA", HOST))
        time += 1.milliseconds
        assertFailsWith<CertificateException> { manager.checkServerTrusted(chain, "RSA", HOST) }
        assertEquals(listOf<String?>(HOST, null, HOST), trust.validations)
    }

    @Test
    fun `the memo holds ACCEPTANCE_MEMO_ENTRIES entries, the least recently used evicted`() {
        val trust = ExtensionsTrust()
        val manager = builder(trust).open().trustManager
        for (i in 0 until ENTRIES) manager.checkServerTrusted(chain, "RSA", PeerHostEngine("h$i.example"))
        // A 3-arg call reads h0's entry, so h1 is now the least recently used.
        manager.checkServerTrusted(chain, "RSA", "h0.example")
        manager.checkServerTrusted(chain, "RSA", PeerHostEngine("h$ENTRIES.example"))
        trust.ctGap()
        assertFailsWith<CertificateException> { manager.checkServerTrusted(chain, "RSA", "h1.example") }
        assertSame(retryList, manager.checkServerTrusted(chain, "RSA", "h0.example"))
        assertSame(retryList, manager.checkServerTrusted(chain, "RSA", "h2.example"))
        assertSame(retryList, manager.checkServerTrusted(chain, "RSA", "h$ENTRIES.example"))
    }

    // --- authType, and the events ----------------------------------------------------------------------------------

    @Test
    fun `an authType of x reaches the delegate unvalidated`() {
        val trust = ExtensionsTrust()
        val manager = started(trust).trustManager
        manager.checkServerTrusted(chain, "x", PeerHostSocket(HOST))
        manager.checkServerTrusted(chain, "x", PeerHostEngine(HOST))
        // The extension call has no authType (B58); over a plain delegate the 3-arg's 2-arg call takes it as given.
        manager.checkServerTrusted(chain, "x", HOST)
        trust.extended = false
        manager.checkServerTrusted(chain, "x", HOST)
        assertEquals(listOf("socket:x", "engine:x", "two:x"), trust.delegate.calls)
    }

    @Test
    fun `the socket overload then the 3-arg call within the verdict TTL emit one event`() {
        val trust = ExtensionsTrust()
        val revokt = started(trust)
        val events = ArrayList<RevoktEvent>()
        val held = Held()
        revokt.addListener(
            object : RevoktListener {
                override fun onVerdict(event: RevoktEvent) {
                    events += event
                }
            },
            held,
        )
        val manager = revokt.trustManager
        manager.checkServerTrusted(chain, "RSA", PeerHostSocket(HOST))
        trust.ctGap()
        assertSame(retryList, manager.checkServerTrusted(chain, "RSA", HOST))
        held.runAll()
        assertEquals(1, events.size)
        assertEquals(2L, revokt.status().evaluations)
    }

    /** An executor that queues each task until [runAll] runs them, on the test thread. */
    private class Held : Executor {
        private val tasks = ArrayDeque<Runnable>()

        override fun execute(command: Runnable) {
            synchronized(tasks) { tasks.addLast(command) }
        }

        fun runAll() {
            while (true) (synchronized(tasks) { tasks.removeFirstOrNull() } ?: return).run()
        }
    }

    private companion object {
        const val HOST = "leaf.example"

        /** `ACCEPTANCE_MEMO_ENTRIES` (spec §5.1 limits). */
        const val ENTRIES = 1_024
    }
}

/** An `SSLSocket` whose handshake session answers [peerHost]; nothing else is used. */
@Suppress("TooManyFunctions")
private class PeerHostSocket(
    private val peerHost: String?,
) : SSLSocket() {
    override fun getHandshakeSession(): SSLSession = sessionAnswering(peerHost)

    override fun getSupportedCipherSuites(): Array<String> = emptyArray()

    override fun getEnabledCipherSuites(): Array<String> = emptyArray()

    override fun setEnabledCipherSuites(suites: Array<out String>?) = Unit

    override fun getSupportedProtocols(): Array<String> = emptyArray()

    override fun getEnabledProtocols(): Array<String> = emptyArray()

    override fun setEnabledProtocols(protocols: Array<out String>?) = Unit

    override fun getSession(): SSLSession = error("not used")

    override fun addHandshakeCompletedListener(listener: HandshakeCompletedListener?) = Unit

    override fun removeHandshakeCompletedListener(listener: HandshakeCompletedListener?) = Unit

    override fun startHandshake() = Unit

    override fun setUseClientMode(mode: Boolean) = Unit

    override fun getUseClientMode(): Boolean = true

    override fun setNeedClientAuth(need: Boolean) = Unit

    override fun getNeedClientAuth(): Boolean = false

    override fun setWantClientAuth(want: Boolean) = Unit

    override fun getWantClientAuth(): Boolean = false

    override fun setEnableSessionCreation(flag: Boolean) = Unit

    override fun getEnableSessionCreation(): Boolean = true
}

/**
 * An `SSLEngine` whose `getPeerHost()` answers [peerHost], with a handshake session answering [sessionHost] when
 * [session] is true (by default, when [sessionHost] is given) and none otherwise; nothing else is used.
 */
@Suppress("TooManyFunctions")
private class PeerHostEngine(
    private val peerHost: String?,
    private val sessionHost: String? = null,
    private val session: Boolean = sessionHost != null,
) : SSLEngine() {
    override fun getPeerHost(): String? = peerHost

    override fun getHandshakeSession(): SSLSession? = if (session) sessionAnswering(sessionHost) else null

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

/** A handshake session whose `getPeerHost()` answers [peerHost]; nothing else is used. */
private fun sessionAnswering(peerHost: String?): SSLSession =
    Proxy.newProxyInstance(SSLSession::class.java.classLoader, arrayOf(SSLSession::class.java)) { _, method, _ ->
        if (method.name == "getPeerHost") peerHost else throw UnsupportedOperationException(method.name)
    } as SSLSession

/** A plain delegate, not an `X509ExtendedTrustManager`: accepts every chain, recording each 2-arg call's authType. */
private class PlainDelegate : X509TrustManager {
    val calls: MutableList<String> = Collections.synchronizedList(ArrayList())

    override fun checkServerTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
    ) {
        calls += "two:$authType"
    }

    override fun checkClientTrusted(
        chain: Array<out X509Certificate>?,
        authType: String?,
    ): Unit = throw CertificateException("no client certificates")

    override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf(TestPki.ca)
}

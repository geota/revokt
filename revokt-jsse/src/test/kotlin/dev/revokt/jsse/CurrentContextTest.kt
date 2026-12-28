// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.jsse

import org.junit.jupiter.api.Timeout
import java.lang.reflect.InvocationHandler
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Method
import java.lang.reflect.Proxy
import java.security.Provider
import java.security.SecureRandom
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import javax.net.ssl.KeyManager
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLContextSpi
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLServerSocketFactory
import javax.net.ssl.SSLSessionContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotSame
import kotlin.test.assertNull
import kotlin.test.assertSame

/**
 * [CurrentContext], the replacement behind [Revokt.sslContext]'s façade (spec trust-managers.md "Resumed sessions"), over
 * a provider that records what is asked of it; `ResumedSessionTest` has the handshakes.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class CurrentContextTest {
    private val probe = ProbeProvider()

    @Volatile
    private var view = "first"

    private fun contexts(): CurrentContext {
        val first = SSLContext.getInstance("TLS", probe).apply { init(null, null, null) }
        return CurrentContext(first, null, null) { view }
    }

    @Test
    fun `another thread opens a connection while the provider makes a context, so no lock is held`() {
        val contexts = contexts()
        view = "second"
        probe.onNextInit = {
            CompletableFuture.supplyAsync { contexts.context() }.get(10, TimeUnit.SECONDS)
            CompletableFuture.runAsync { contexts.init(null, null, null) }.get(10, TimeUnit.SECONDS)
        }
        val made = contexts.context()
        assertNull(probe.onNextInit, "the provider ran the callback")
        assertSame(made, contexts.context())
    }

    @Test
    fun `a context made under an older view never replaces a newer one's`() {
        val contexts = contexts()
        view = "old"
        var newer: SSLContext? = null
        probe.onNextInit = {
            view = "new"
            newer = contexts.context()
        }
        assertSame(contexts.context(), newer)
        assertSame(contexts.context(), newer)
    }

    @Test
    fun `init during a replacement gives the context in use its managers`() {
        val contexts = contexts()
        val keys = arrayOf<KeyManager>(object : KeyManager {})
        view = "second"
        probe.onNextInit = { contexts.init(keys, null, null) }
        contexts.context()
        assertSame(keys[0], probe.keysOf(contexts.context()))
        view = "third"
        assertSame(keys[0], probe.keysOf(contexts.context()))
    }

    @Test
    fun `a session limit nobody set is not written to the new context, and one set is, change after change`() {
        val contexts = contexts()
        view = "second"
        val untouched = contexts.context()
        assertEquals(emptyList(), probe.writes)
        untouched.clientSessionContext.sessionTimeout = 600
        for (next in listOf("third", "fourth")) {
            probe.writes.clear()
            view = next
            val context = contexts.context()
            assertNotSame(untouched, context)
            assertEquals(listOf("setSessionTimeout(600)"), probe.writes)
            assertEquals(600, context.clientSessionContext.sessionTimeout)
        }
    }

    @Test
    fun `a provider with no server session context still gets its context replaced`() {
        probe.serverSessions = false
        val contexts = contexts()
        val first = contexts.context()
        view = "second"
        assertNotSame(first, contexts.context())
        assertNull(RevoktSslContext(contexts).serverSessionContext)
    }

    /** The default provider's `TLS` context, each call recorded or answered as a row needs. */
    private class ProbeProvider : Provider("Probe", "1", "a test's") {
        /** Runs once, inside the next context's `init`. */
        var onNextInit: (() -> Unit)? = null
        var serverSessions = true
        val writes = ArrayList<String>()
        private val made = ArrayList<Spi>()

        init {
            putService(
                object : Service(this, "SSLContext", "TLS", Spi::class.java.name, null, null) {
                    override fun newInstance(constructorParameter: Any?): Any =
                        Spi(this@ProbeProvider).also { made += it }
                },
            )
        }

        /** The key manager [context] was last given. */
        fun keysOf(context: SSLContext): KeyManager? =
            made.single { it.context.clientSessionContext == unwrapped(context.clientSessionContext) }.keys

        private fun unwrapped(sessions: SSLSessionContext): SSLSessionContext =
            (Proxy.getInvocationHandler(sessions) as Recording).of

        fun recording(of: SSLSessionContext): SSLSessionContext =
            Proxy.newProxyInstance(
                javaClass.classLoader,
                arrayOf(SSLSessionContext::class.java),
                Recording(of, writes),
            ) as SSLSessionContext
    }

    private class Recording(
        val of: SSLSessionContext,
        private val writes: MutableList<String>,
    ) : InvocationHandler {
        override fun invoke(
            proxy: Any,
            method: Method,
            args: Array<out Any?>?,
        ): Any? {
            if (method.name.startsWith("set")) writes += "${method.name}(${args?.single()})"
            return try {
                method.invoke(of, *args.orEmpty())
            } catch (e: InvocationTargetException) {
                throw e.targetException
            }
        }
    }

    private class Spi(
        private val probe: ProbeProvider,
    ) : SSLContextSpi() {
        val context: SSLContext = SSLContext.getInstance("TLS")
        var keys: KeyManager? = null

        override fun engineInit(
            km: Array<KeyManager>?,
            tm: Array<TrustManager>?,
            sr: SecureRandom?,
        ) {
            context.init(null, tm, sr)
            keys = km?.single()
            probe.onNextInit?.let {
                probe.onNextInit = null
                it()
            }
        }

        override fun engineGetSocketFactory(): SSLSocketFactory = context.socketFactory

        override fun engineGetServerSocketFactory(): SSLServerSocketFactory = context.serverSocketFactory

        override fun engineCreateSSLEngine(): SSLEngine = context.createSSLEngine()

        override fun engineCreateSSLEngine(
            host: String?,
            port: Int,
        ): SSLEngine = context.createSSLEngine(host, port)

        override fun engineGetServerSessionContext(): SSLSessionContext? =
            context.serverSessionContext.takeIf { probe.serverSessions }?.let(probe::recording)

        override fun engineGetClientSessionContext(): SSLSessionContext = probe.recording(context.clientSessionContext)

        override fun engineGetDefaultSSLParameters(): SSLParameters = context.defaultSSLParameters
    }
}

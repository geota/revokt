// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.Enforcement
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.jsse.fetch.JdkOnly
import java.io.InputStream
import java.lang.ref.ReferenceQueue
import java.lang.ref.WeakReference
import java.net.InetAddress
import java.net.Socket
import java.security.GeneralSecurityException
import java.security.KeyManagementException
import java.security.Provider
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.KeyManager
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLContextSpi
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLServerSocketFactory
import javax.net.ssl.SSLSessionContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import kotlin.concurrent.withLock

/**
 * The `SSLContext` that [Revokt.sslContext] returns (spec trust-managers.md "The fetcher over a wired client", "Resumed
 * sessions"): a façade that forwards every call but `init` to the provider's context [contexts] holds at that call, and
 * records each socket factory it hands out in [RevoktSocketFactories], so the `HttpsURLConnection` fetchers can recognise
 * a factory a revokt instance made. `init` throws: the context is initialised already, and shared by every client over
 * the same delegate and key managers, so another trust manager would replace revokt's for all of them. The provider and
 * protocol are the provider's context's, so a check on either reads as before. The engines and sockets are the
 * provider's own; the socket factory is a [CurrentSocketFactory].
 */
internal class RevoktSslContext(
    contexts: CurrentContext,
) : SSLContext(Spi(contexts), contexts.provider, contexts.protocol) {
    private class Spi(
        private val contexts: CurrentContext,
    ) : SSLContextSpi() {
        override fun engineInit(
            km: Array<KeyManager>?,
            tm: Array<TrustManager>?,
            sr: SecureRandom?,
        ): Unit =
            throw KeyManagementException(
                "this SSLContext is revokt's: it is already initialised, and every client over its trust manager " +
                    "shares it; pass key managers to revokt.sslContext(delegate, keyManagers), or make your own with " +
                    "SSLContext.getInstance",
            )

        override fun engineGetSocketFactory(): SSLSocketFactory =
            CurrentSocketFactory(contexts).also(RevoktSocketFactories::record)

        override fun engineGetServerSocketFactory(): SSLServerSocketFactory = contexts.context().serverSocketFactory

        override fun engineCreateSSLEngine(): SSLEngine = contexts.context().createSSLEngine()

        override fun engineCreateSSLEngine(
            host: String?,
            port: Int,
        ): SSLEngine = contexts.context().createSSLEngine(host, port)

        override fun engineGetServerSessionContext(): SSLSessionContext? = contexts.context().serverSessionContext

        override fun engineGetClientSessionContext(): SSLSessionContext? = contexts.context().clientSessionContext

        override fun engineGetDefaultSSLParameters(): SSLParameters = contexts.context().defaultSSLParameters

        override fun engineGetSupportedSSLParameters(): SSLParameters = contexts.context().supportedSSLParameters
    }
}

/** The default provider's `TLS` context over [manager]; an [IllegalStateException] when the platform cannot make one. */
internal fun platformContext(
    keyManagers: Array<KeyManager>?,
    manager: TrustManager,
): SSLContext {
    try {
        val context = SSLContext.getInstance("TLS")
        context.init(keyManagers, arrayOf(manager), null)
        return context
    } catch (e: GeneralSecurityException) {
        throw IllegalStateException("the platform cannot make a TLS context", e)
    }
}

/** A new façade over [delegate]'s trust manager, in no memo. Called with the factory lock held. */
internal fun Revokt.newSslContextLocked(
    delegate: X509TrustManager,
    keyManagers: Array<KeyManager>?,
): SSLContext {
    val manager = factory.trustManagerLocked(delegate)
    val keys = keyManagers?.copyOf()
    val provided = platformContext(keys, manager)
    // The façade records its socket factories, so the HttpsURLConnection fetchers refuse them (§10), and drops the TLS
    // sessions accepted under an older view (§8 "Resumed sessions").
    return RevoktSslContext(CurrentContext(provided, keys, arrayOf(manager)) { sessionView() })
}

/**
 * [Revokt.sslContext], but a new context at each call, whose TLS sessions no other client sees (trust-managers.md "A
 * session another client accepted"): for a binding whose client checks the host only in the handshake. A resumed
 * handshake checks nothing, and a client that checks the host afterwards, as OkHttp does, can leave the session of a
 * server it refused in its context. SunJSSE does not resume that one for an engine with an endpoint identification
 * algorithm; Conscrypt does.
 */
@RevoktInternalApi
public fun Revokt.separateSslContext(
    delegate: X509TrustManager?,
    keyManagers: Array<KeyManager>?,
): SSLContext =
    lock.withLock {
        factory.purgeLocked()
        newSslContextLocked(delegate ?: config.defaultDelegate, keyManagers)
    }

/** [sessionView]'s answer: equal while neither the published [settings] object nor the data has changed. */
internal data class SessionView(
    val settings: Settings,
    val generationEpoch: Long,
    val preloadGenerationId: String?,
)

/**
 * What a full handshake would be decided under now (spec §8 "Resumed sessions"): the published settings, a new object at
 * each setter call, the runtime's `generationEpoch`, which every publish advances, and the preload set the candidate
 * indexes hold, which a reset drops only after its publish (spec §7.4 "The preload set"). Null outside `STARTED` and
 * under `OFF`, where revokt evaluates nothing: a change there turns no accept into a reject.
 */
internal fun Revokt.sessionView(): SessionView? {
    if (lifecycleState != RevoktLifecycle.STARTED) return null
    val current = settingsNow
    if (current.enforcement == Enforcement.OFF) return null
    return SessionView(current, runtime.generationEpoch(), preloadIndexes.publication.published?.generationId)
}

/**
 * The provider's context behind one [RevoktSslContext], replaced when what revokt decides with has changed (spec §8
 * "Resumed sessions", trust-managers.md). A resumed handshake never calls the trust manager, so a session accepted
 * before the change must not be offered after it, and a provider's session cache lives in its context: a new context has
 * none. Nothing is invalidated, so it does not matter what a provider's `SSLSession.invalidate()` does (Conscrypt's
 * cached sessions throw), nor that a handshake under way, or a TLS 1.3 ticket read later on an open connection, still
 * caches a session: it goes to the replaced context, which no new connection uses.
 *
 * [view] is what a handshake would be decided under now, compared with `==`, or null while revokt evaluates nothing
 * ([sessionView]). It is read at each [context] call, on the thread that opens a connection: never on the loader, never
 * in a handshake. No lock is held while the provider makes a context, since that runs the provider's code: two threads
 * may each make one, and one of them is dropped. Each is initialised with [first]'s own [keyManagers] and
 * [trustManagers].
 */
internal class CurrentContext(
    first: SSLContext,
    private val keyManagers: Array<KeyManager>?,
    private val trustManagers: Array<TrustManager>?,
    private val view: () -> Any?,
) {
    /** One provider context, the [view] it was made under, and its socket factory. */
    private class Live(
        val view: Any?,
        val context: SSLContext,
    ) {
        val sockets: SSLSocketFactory = context.socketFactory
    }

    val provider: Provider = first.provider
    val protocol: String = first.protocol

    /** [first] has no session yet, so the view read here is right for it. */
    private val live = AtomicReference(Live(view(), first))

    /** The context a connection opened now uses. */
    fun context(): SSLContext = current().context

    /** [context]'s socket factory. */
    fun sockets(): SSLSocketFactory = current().sockets

    /** The view is read after the context held, so a replacement that wins was made under no older view than it. */
    private fun current(): Live {
        while (true) {
            val held = live.get()
            val now = view()
            if (now == null || now == held.view) return held
            val next = Live(now, replacement(held))
            if (live.compareAndSet(held, next)) return next
        }
    }

    private fun replacement(held: Live): SSLContext {
        val next = SSLContext.getInstance(protocol, provider)
        next.init(keyManagers, trustManagers, null)
        next.clientSessionContext?.limitsOf(held.context.clientSessionContext)
        next.serverSessionContext?.limitsOf(held.context.serverSessionContext)
        return next
    }

    /**
     * Takes [other]'s timeout and cache size where a consumer changed them: where they are not what this, a new context's,
     * starts with. Writing an untouched one back is no no-op: Conscrypt's getter says 8 h, while the native lifetime of a
     * TLS 1.2 session is 2 h until the setter is called. A provider may have no such context ([other] null).
     */
    private fun SSLSessionContext.limitsOf(other: SSLSessionContext?) {
        if (other == null) return
        if (sessionTimeout != other.sessionTimeout) sessionTimeout = other.sessionTimeout
        if (sessionCacheSize != other.sessionCacheSize) sessionCacheSize = other.sessionCacheSize
    }
}

/**
 * The socket factory a [RevoktSslContext] hands out: each call goes to the factory of the provider's context
 * [contexts] holds then, so a client that keeps one factory for its lifetime, as every client does, follows a
 * replacement. The sockets are the provider's own.
 */
private class CurrentSocketFactory(
    private val contexts: CurrentContext,
) : SSLSocketFactory() {
    override fun getDefaultCipherSuites(): Array<String> = contexts.sockets().defaultCipherSuites

    override fun getSupportedCipherSuites(): Array<String> = contexts.sockets().supportedCipherSuites

    override fun createSocket(): Socket = contexts.sockets().createSocket()

    override fun createSocket(
        s: Socket?,
        host: String?,
        port: Int,
        autoClose: Boolean,
    ): Socket = contexts.sockets().createSocket(s, host, port, autoClose)

    /** The server-side form, which Android's `SSLSocketFactory` does not have, so nothing calls it there. */
    @JdkOnly
    override fun createSocket(
        s: Socket?,
        consumed: InputStream?,
        autoClose: Boolean,
    ): Socket = contexts.sockets().createSocket(s, consumed, autoClose)

    override fun createSocket(
        host: String?,
        port: Int,
    ): Socket = contexts.sockets().createSocket(host, port)

    override fun createSocket(
        host: String?,
        port: Int,
        localHost: InetAddress?,
        localPort: Int,
    ): Socket = contexts.sockets().createSocket(host, port, localHost, localPort)

    override fun createSocket(
        host: InetAddress?,
        port: Int,
    ): Socket = contexts.sockets().createSocket(host, port)

    override fun createSocket(
        address: InetAddress?,
        port: Int,
        localAddress: InetAddress?,
        localPort: Int,
    ): Socket = contexts.sockets().createSocket(address, port, localAddress, localPort)
}

/**
 * The socket factories every [RevoktSslContext] has handed out, from any revokt instance of this copy of revokt-jsse
 * (one record per class loader that loaded it, so a shaded copy or another webapp's keeps its own), matched by identity
 * and held weakly: a factory its client dropped is forgotten. Every `getSocketFactory()` returns a new factory, so the
 * factory itself is recorded, not its context. revokt-okhttp's `ContextSocketFactory`, the
 * factory `.revokt(...)` wires, records itself too.
 *
 * `@RevoktInternalApi`: the fetchers read it for the self-lockout R (spec §4 `http`, §10 "No self-lockout",
 * trust-managers.md): `JdkHttpFetcher`, `AndroidHttpFetcher`, `OkHttpFetcher` and `KtorHttpFetcher`'s OkHttp engine
 * check. A consumer has nothing to record.
 */
@RevoktInternalApi
public object RevoktSocketFactories {
    private val made = WeakIdentitySet<SSLSocketFactory>()

    /** Records [factory] as one a revokt context made, or a wrapper revokt made around one. */
    public fun record(factory: SSLSocketFactory) {
        made.add(factory)
    }

    /** Whether a revokt context made [factory], or revokt wrapped one in it (identity, not `equals`). */
    public fun isRevokts(factory: SSLSocketFactory): Boolean = factory in made
}

/**
 * The hostname verifiers revokt sets on a client (revokt-okhttp's, which makes OkHttp's default check; spec §5.1 "Shared
 * connections"), recorded as [RevoktSocketFactories] records socket factories.
 *
 * `@RevoktInternalApi`: `KtorHttpFetcher`, whose module does not depend on revokt-okhttp, takes such a verifier for
 * OkHttp's default (spec §4 `http`). A consumer has nothing to record.
 */
@RevoktInternalApi
public object RevoktHostnameVerifiers {
    private val made = WeakIdentitySet<HostnameVerifier>()

    /** Records [verifier] as revokt's: one that makes the client's default check and no weaker one. */
    public fun record(verifier: HostnameVerifier) {
        made.add(verifier)
    }

    /** Whether [verifier] is one revokt recorded (identity, not `equals`). */
    public fun isRevokts(verifier: HostnameVerifier): Boolean = verifier in made
}

/** Objects matched by identity and held weakly. */
private class WeakIdentitySet<T : Any> {
    /** A member, with the identity hash that names its bucket once the member is collected. */
    private class Ref<T : Any>(
        member: T,
        queue: ReferenceQueue<T>,
        val hash: Int,
    ) : WeakReference<T>(member, queue)

    private val queue = ReferenceQueue<T>()
    private val buckets = HashMap<Int, MutableList<Ref<T>>>()

    fun add(member: T) {
        synchronized(this) {
            purge()
            val hash = System.identityHashCode(member)
            buckets.getOrPut(hash) { ArrayList(1) }.add(Ref(member, queue, hash))
        }
    }

    operator fun contains(member: T): Boolean =
        synchronized(this) {
            purge()
            buckets[System.identityHashCode(member)]?.any { it.get() === member } == true
        }

    /** Drops the entries whose member was collected, under the lock. */
    private fun purge() {
        var ref = queue.poll()
        while (ref != null) {
            val hash = (ref as Ref<*>).hash
            val bucket = buckets[hash]
            if (bucket != null && bucket.removeIf { it === ref } && bucket.isEmpty()) buckets.remove(hash)
            ref = queue.poll()
        }
    }
}

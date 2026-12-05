// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.RevoktInternalApi
import java.lang.ref.ReferenceQueue
import java.lang.ref.WeakReference
import java.security.SecureRandom
import javax.net.ssl.KeyManager
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLContextSpi
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLServerSocketFactory
import javax.net.ssl.SSLSessionContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager

/**
 * The `SSLContext` that [Revokt.sslContext] returns (spec trust-managers.md "The fetcher over a wired client"):
 * [delegate], the provider's own context, behind a façade that forwards every call to it unchanged and records each
 * socket factory it hands out in [RevoktSocketFactories], so the `HttpsURLConnection` fetchers can recognise a factory
 * a revokt instance made. The provider and protocol are [delegate]'s, so a check on either reads as before; the
 * factories, engines and sockets are the provider's own, never wrappers.
 */
internal class RevoktSslContext(
    delegate: SSLContext,
) : SSLContext(Spi(delegate), delegate.provider, delegate.protocol) {
    private class Spi(
        private val delegate: SSLContext,
    ) : SSLContextSpi() {
        override fun engineInit(
            km: Array<KeyManager>?,
            tm: Array<TrustManager>?,
            sr: SecureRandom?,
        ) = delegate.init(km, tm, sr)

        override fun engineGetSocketFactory(): SSLSocketFactory =
            delegate.socketFactory.also(RevoktSocketFactories::record)

        override fun engineGetServerSocketFactory(): SSLServerSocketFactory = delegate.serverSocketFactory

        override fun engineCreateSSLEngine(): SSLEngine = delegate.createSSLEngine()

        override fun engineCreateSSLEngine(
            host: String?,
            port: Int,
        ): SSLEngine = delegate.createSSLEngine(host, port)

        override fun engineGetServerSessionContext(): SSLSessionContext = delegate.serverSessionContext

        override fun engineGetClientSessionContext(): SSLSessionContext = delegate.clientSessionContext

        override fun engineGetDefaultSSLParameters(): SSLParameters = delegate.defaultSSLParameters

        override fun engineGetSupportedSSLParameters(): SSLParameters = delegate.supportedSSLParameters
    }
}

/**
 * The socket factories every [RevoktSslContext] has handed out, from any revokt instance of this copy of revokt-jsse
 * (one record per class loader that loaded it, so a shaded copy or another webapp's keeps its own), matched by identity
 * and held weakly: a factory its client dropped is forgotten. The providers return a new factory on every
 * `getSocketFactory()`, so the factory itself is recorded, not its context. revokt-okhttp's `ContextSocketFactory`, the
 * factory `.revokt(...)` wires, records itself too.
 *
 * `@RevoktInternalApi`: the fetchers read it for the self-lockout R (spec §4 `http`, §10 "No self-lockout",
 * trust-managers.md): `JdkHttpFetcher`, `AndroidHttpFetcher`, `OkHttpFetcher` and `KtorHttpFetcher`'s OkHttp engine
 * check. A consumer has nothing to record.
 */
@RevoktInternalApi
public object RevoktSocketFactories {
    /** A recorded factory, with the identity hash that names its bucket once the factory is collected. */
    private class Ref(
        factory: SSLSocketFactory,
        queue: ReferenceQueue<SSLSocketFactory>,
        val hash: Int,
    ) : WeakReference<SSLSocketFactory>(factory, queue)

    private val queue = ReferenceQueue<SSLSocketFactory>()
    private val buckets = HashMap<Int, MutableList<Ref>>()

    /** Records [factory] as one a revokt context made, or a wrapper revokt made around one. */
    public fun record(factory: SSLSocketFactory) {
        synchronized(this) {
            purge()
            val hash = System.identityHashCode(factory)
            buckets.getOrPut(hash) { ArrayList(1) }.add(Ref(factory, queue, hash))
        }
    }

    /** Whether a revokt context made [factory], or revokt wrapped one in it (identity, not `equals`). */
    public fun isRevokts(factory: SSLSocketFactory): Boolean =
        synchronized(this) {
            purge()
            buckets[System.identityHashCode(factory)]?.any { it.get() === factory } == true
        }

    /** Drops the entries whose factory was collected, under the lock. */
    private fun purge() {
        var ref = queue.poll()
        while (ref != null) {
            val hash = (ref as Ref).hash
            val bucket = buckets[hash]
            if (bucket != null && bucket.removeIf { it === ref } && bucket.isEmpty()) buckets.remove(hash)
            ref = queue.poll()
        }
    }
}

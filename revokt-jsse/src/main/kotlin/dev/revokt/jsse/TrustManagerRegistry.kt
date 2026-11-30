// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.jsse

import java.lang.ref.ReferenceQueue
import java.lang.ref.WeakReference
import javax.net.ssl.KeyManager
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager

/** Spec §5.1 limits table: `MAX_TRUST_MANAGERS`, the default of `limits { maxTrustManagers }`. */
internal const val MAX_TRUST_MANAGERS: Int = 16

/** Spec §5.1 limits table: `PATH_CACHE_ENTRIES`, the default of `caches { pathEntries }`. */
internal const val PATH_CACHE_ENTRIES: Int = 256

/** Spec §5.1 limits table: `VERDICT_CACHE_ENTRIES`, the default of `caches { verdictEntries }`. */
internal const val VERDICT_CACHE_ENTRIES: Int = 1_024

/**
 * How the registry references its trust managers (spec trust-managers.md): a [WeakReference] registered on the queue
 * by default. A test seam: a test's factory keeps the references it made, so it can clear one without the queue ever
 * delivering it, or enqueue one while its delegate stays strongly reachable.
 */
internal fun interface ReferenceFactory {
    fun reference(
        manager: RevoktTrustManager,
        queue: ReferenceQueue<RevoktTrustManager>,
    ): WeakReference<RevoktTrustManager>

    companion object {
        val WEAK = ReferenceFactory { manager, queue -> WeakReference(manager, queue) }
    }
}

/**
 * One `Revokt`'s trust managers, one per delegate (spec §5.1 "Trust managers per delegate", trust-managers.md), each
 * held through a [WeakReference] registered on [queue], so a dropped client's instance is collected. Every call but
 * [liveCount]'s is made under the factory lock; [liveCount] reads a copy published under it, so `status()` never
 * waits for the lock.
 */
internal class TrustManagerRegistry(
    private val max: Int,
) {
    /** The reference seam ([ReferenceFactory]); set by a test before the first registration. */
    @Volatile
    var references: ReferenceFactory = ReferenceFactory.WEAK

    private val queue = ReferenceQueue<RevoktTrustManager>()

    /** The entries in creation order: the trust managers' references, some perhaps cleared and not yet purged. */
    private val entries = ArrayList<WeakReference<RevoktTrustManager>>()

    /** [entries] as last published, for [liveCount] without the lock. */
    @Volatile
    private var published: List<WeakReference<RevoktTrustManager>> = emptyList()

    /** Drains [queue] and removes every entry it delivered (spec trust-managers.md): the first step of a factory call. */
    fun purge() {
        var removed = false
        while (true) {
            val ref = queue.poll() ?: break
            removed = entries.removeIf { it === ref } || removed
        }
        if (removed) publish()
    }

    /** The live instance whose delegate is `===` [delegate], or null. */
    fun find(delegate: X509TrustManager): RevoktTrustManager? =
        entries.firstNotNullOfOrNull { ref -> ref.get()?.takeIf { it.platformDelegate === delegate } }

    /**
     * The cap (spec §5.1 `MAX_TRUST_MANAGERS`), before a new instance is created, once [purge] ran: when the entries
     * reach [max], every entry whose reference has cleared is evicted, whether or not the queue has delivered it, and
     * only when the live ones still reach it does this throw [IllegalStateException].
     */
    fun checkCap() {
        if (entries.size < max) return
        if (entries.removeIf { it.get() == null }) publish()
        check(entries.size < max) { "${entries.size} live trust managers; close clients or reuse delegates" }
    }

    /** Registers [manager], once its creation succeeded: against the cap and the queue. */
    fun register(manager: RevoktTrustManager) {
        entries += references.reference(manager, queue)
        publish()
    }

    /** The live instances, in creation order, for `start()`'s snapshots. */
    fun live(): List<RevoktTrustManager> = entries.mapNotNull { it.get() }

    /** `RevoktStatus.trustManagerCount`: the live referents, read without the lock. */
    fun liveCount(): Int = published.count { it.get() != null }

    /** The entries held, cleared ones not yet purged included: what a test reads to see a purge. */
    fun size(): Int = published.size

    private fun publish() {
        published = ArrayList(entries)
    }
}

/**
 * The `sslContext(delegate, keyManagers)` memo (spec trust-managers.md): bucketed on the delegate's identity hash and
 * matched by identity, the delegate and each key manager, `null` and an empty key-manager array being distinct keys. Each context is held through a [WeakReference],
 * so the client's own reference keeps a context, and the trust manager it holds, live. Every call is made under the
 * factory lock.
 */
internal class SslContextMemo {
    private class Entry(
        val delegate: X509TrustManager,
        val keyManagers: Array<KeyManager>?,
        val context: WeakReference<SSLContext>,
    )

    private val queue = ReferenceQueue<SSLContext>()
    private val buckets = HashMap<Int, MutableList<Entry>>()

    /** Drains [queue] and removes the entries whose context it delivered: on every factory call and loader task. */
    fun purge() {
        while (true) {
            val ref = queue.poll() ?: break
            val iterator = buckets.values.iterator()
            while (iterator.hasNext()) {
                val bucket = iterator.next()
                if (bucket.removeIf { it.context === ref } && bucket.isEmpty()) iterator.remove()
            }
        }
    }

    /** The memoised context for ([delegate], [keyManagers]), matched by identity, or null. */
    fun find(
        delegate: X509TrustManager,
        keyManagers: Array<KeyManager>?,
    ): SSLContext? =
        buckets[hash(delegate)]
            ?.firstOrNull { it.delegate === delegate && sameKeyManagers(keyManagers, it.keyManagers) }
            ?.context
            ?.get()

    /** Memoises [context] for ([delegate], [keyManagers]), the caller's array copied. */
    fun put(
        delegate: X509TrustManager,
        keyManagers: Array<KeyManager>?,
        context: SSLContext,
    ) {
        buckets
            .getOrPut(hash(delegate)) { ArrayList(1) }
            .add(Entry(delegate, keyManagers?.copyOf(), WeakReference(context, queue)))
    }

    /** Drops every context (spec trust-managers.md: `close()`). */
    fun clear() {
        buckets.values.forEach { bucket -> bucket.forEach { it.context.clear() } }
        buckets.clear()
    }

    /** The entries held, cleared ones not yet purged included: what a test reads. */
    fun size(): Int = buckets.values.sumOf { it.size }

    /** The bucket: the delegate's identity hash. The match, not the bucket, tells key-manager arrays apart. */
    private fun hash(delegate: X509TrustManager): Int = System.identityHashCode(delegate)

    private fun sameKeyManagers(
        a: Array<KeyManager>?,
        b: Array<KeyManager>?,
    ): Boolean {
        if (a == null || b == null) return a == null && b == null
        return a.size == b.size && a.indices.all { a[it] === b[it] }
    }
}

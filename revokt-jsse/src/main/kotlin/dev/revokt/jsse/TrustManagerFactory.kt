// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.Dataset
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.engine.walker.AnchorSnapshots
import dev.revokt.engine.walker.IndexedSnapshot
import dev.revokt.engine.walker.ShippedRoots
import java.util.concurrent.locks.ReentrantLock
import javax.net.ssl.X509ExtendedTrustManager
import javax.net.ssl.X509TrustManager

/**
 * [owner]'s trust-manager factory (spec §5.1 "Trust managers per delegate", "Anchor snapshot", trust-managers.md): the
 * `===` lookup, the cap and the creation over [Revokt.registry], the default delegate's memo, and the strict anchor
 * snapshots that creation and [Revokt.start] build. Every `…Locked` function runs under [owner]'s factory lock, which
 * its caller takes, as on [Revokt]; [purgeContextsFromLoader] only tries it.
 */
internal class TrustManagerFactory(
    private val owner: Revokt,
) {
    private val lock: ReentrantLock get() = owner.lock
    private val config: RevoktConfig get() = owner.config
    private val lifecycle: RevoktLifecycle get() = owner.lifecycleState
    private val registry: TrustManagerRegistry get() = owner.registry
    private val contexts: SslContextMemo get() = owner.contexts
    private var indexed: IndexedSnapshot?
        get() = owner.indexed
        set(value) {
            owner.indexed = value
        }

    /**
     * The memoised trust manager over the default delegate ([Revokt.trustManager]); null until the first read. Written under
     * [Revokt.lock], read without it. It also sits in [Revokt.registry], where it counts toward the cap, and is held strongly here,
     * so it is the same instance for the life of the instance.
     */
    @Volatile
    var defaultTrustManager: RevoktTrustManager? = null
        private set(value) {
            checkGuard("TrustManagerFactory.defaultTrustManager written") { lock.isHeldByCurrentThread }
            field = value
        }

    /** The thread building a trust manager's anchor snapshot under [Revokt.lock], so a delegate calling back throws. */
    private var factoryThread: Thread? = null
        set(value) {
            checkGuard("TrustManagerFactory.factoryThread written") { lock.isHeldByCurrentThread }
            field = value
        }

    /**
     * `trustManager(delegate)` under [Revokt.lock] (spec trust-managers.md): the queues drained and cleared entries purged, then
     * the `===` instance, else a new one, checked, capped, given its snapshot in `STARTED` and only then registered.
     */
    fun trustManagerLocked(delegate: X509TrustManager): RevoktTrustManager {
        checkGuard("TrustManagerFactory.trustManagerLocked") { lock.isHeldByCurrentThread }
        purgeLocked()
        registry.find(delegate)?.let { return it }
        check(factoryThread !== Thread.currentThread()) { "re-entrant trustManager() from a delegate" }
        require(!config.platformTrust.requiresExtendedDelegate() || delegate is X509ExtendedTrustManager) {
            "the delegate ${delegate.javaClass.name} is not an X509ExtendedTrustManager: fronting it would " +
                "drop the platform's algorithm constraints and endpoint identification (spec §5.3)"
        }
        registry.checkCap()
        val manager = RevoktTrustManager.over(owner, delegate)
        val isDefault = delegate === config.defaultDelegate
        val started = lifecycle == RevoktLifecycle.STARTED
        // The strict snapshot first, outside the preload lock (it calls the delegate); the default delegate's reuses
        // the evaluator's index when there is one.
        val built = if (started && !(isDefault && indexed != null)) trustManagerAnchors(delegate) else null
        // Given the published set and registered under the preload lock: a republication either ran before, and the
        // set is published, or runs after and finds this instance registered (spec §7.4 "The preload set").
        synchronized(owner.preloadIndexes.publication.lock) {
            if (started) {
                manager.anchors =
                    if (isDefault) {
                        owner.preloadIndexes.publication
                            .holding(indexed ?: checkNotNull(built))
                            .also { indexed = it }
                    } else {
                        owner.preloadIndexes.publication.holding(checkNotNull(built))
                    }
            }
            registry.register(manager)
        }
        if (isDefault) defaultTrustManager = manager
        return manager
    }

    /** Both factory queues drained (spec trust-managers.md: on every factory call), under [Revokt.lock]. */
    fun purgeLocked() {
        checkGuard("TrustManagerFactory.purgeLocked") { lock.isHeldByCurrentThread }
        registry.purge()
        contexts.purge()
    }

    /**
     * The [Revokt.sslContext] memo's queue drained on a loader task (spec trust-managers.md), under a `tryLock` that skips when
     * the factory lock is contended, so the loader never blocks on it.
     */
    fun purgeContextsFromLoader() {
        if (!lock.tryLock()) return
        try {
            contexts.purge()
        } finally {
            lock.unlock()
        }
    }

    /**
     * The strict anchor snapshot over [delegate] (spec §5.1 "Anchor snapshot"), under [Revokt.lock]: an empty, null or
     * throwing anchor set, or none that parses, throws [IllegalStateException]. A call back into [Revokt.trustManager] from the delegate
     * throws too.
     */
    private fun trustManagerAnchors(delegate: X509TrustManager): IndexedSnapshot {
        factoryThread = Thread.currentThread()
        try {
            return AnchorSnapshots.build(
                config.platformTrust,
                delegate,
                nowMillis(),
                shippedRoots = shippedRoots,
            )
        } finally {
            factoryThread = null
        }
    }

    /**
     * [Revokt.start]'s snapshots, under [Revokt.lock]: one per live trust manager that [snapshots] does not hold yet, in creation order,
     * the default delegate's being [defaultIndex] when there is one (spec §5.1 "Anchor snapshot"). The first that cannot
     * be built throws [IllegalStateException]; none is set on its instance here, only at the flip.
     */
    fun snapshotsLocked(
        snapshots: MutableMap<RevoktTrustManager, IndexedSnapshot>,
        defaultIndex: IndexedSnapshot?,
    ) {
        checkGuard("TrustManagerFactory.snapshotsLocked") { lock.isHeldByCurrentThread }
        for (manager in registry.live()) {
            if (manager in snapshots) continue
            val reused = if (manager === defaultTrustManager) defaultIndex else null
            snapshots[manager] = reused ?: trustManagerAnchors(manager.platformDelegate)
        }
    }

    /**
     * The roots the platform ships, read by a snapshot build when either policy has a distrust condition (spec §4.1), and
     * always with a source of the log list: CT excuses a root only when it is known to be added (§5.7).
     */
    val shippedRoots =
        ShippedRoots(owner.config.platformTrust) {
            owner.config.hasFetchingSource(Dataset.CT_LOGS) ||
                owner.policy.distrustCondition != null || owner.shadowPolicy?.distrustCondition != null
        }

    /** The evaluator's index over the default delegate, which no trust manager fronts; null when it cannot be built. */
    fun evaluatorIndex(): IndexedSnapshot? =
        owner.runtime.anchorIndex(config.platformTrust, config.defaultDelegate, nowMillis(), shippedRoots)

    private fun nowMillis(): Long = owner.nowMillis()
}

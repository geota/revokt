// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)
@file:Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `refreshAnchors(): CompletableFuture<Void>`.

package dev.revokt.engine.runtime

import dev.revokt.NoIssuerReason
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLimits
import dev.revokt.TrustManagerStatus
import dev.revokt.engine.walker.IndexedSnapshot
import dev.revokt.engine.walker.PathDetail
import dev.revokt.engine.walker.isFatal
import java.util.concurrent.CompletableFuture
import java.util.concurrent.atomic.AtomicLong
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.TimeMark
import kotlin.time.TimeSource

/**
 * When one trust manager rebuilds its anchor snapshot (spec §4 `refreshAnchors`, §5.1 "Anchor snapshot", the
 * walker-reason trigger of trust-managers.md "Caches"), and what its failed rebuilds left on its status. A rebuild
 * starts at most once per `ANCHOR_REFRESH_MIN_INTERVAL` on [timeSource], the monotonic `TimeSource`, and never while
 * another of this trust manager's is in flight: [request] joins the one in flight, or within the interval one rebuild
 * deferred to the interval's end; [trigger] starts nothing then. The rebuild itself is [launcher]'s, on the loader, and
 * ends with [finish]. `@RevoktInternalApi`: the JVM binding's
 * plumbing.
 */
@RevoktInternalApi
public class AnchorRefresh(
    private val timeSource: TimeSource,
    private val launcher: Launcher,
) {
    /** Starts one rebuild (the binding's, on its loader), which ends by calling [finish] with the same future. */
    @RevoktInternalApi
    public interface Launcher {
        /** Starts the rebuild that completes [future] through [finish]; throws when it cannot start one (closed). */
        public fun launch(future: CompletableFuture<Void>)

        /**
         * Runs [task] after [delayMillis] on the loader's timer, for the deferred rebuild [future] (which the binding
         * fails with `IllegalStateException("closed")` when it closes first); throws when it cannot (closed).
         */
        public fun defer(
            delayMillis: Long,
            future: CompletableFuture<Void>,
            task: Runnable,
        )
    }

    private val lock = Any()

    /** The rebuild in flight, until [finish]; under [lock]. */
    private var inFlight: CompletableFuture<Void>? = null

    /** When the last rebuild started, on [timeSource]; null before the first. Under [lock]. */
    private var lastStart: TimeMark? = null

    private val failures = AtomicLong()

    @Volatile
    private var lastFailedAtMillis: Long? = null

    /**
     * The walker-reason trigger (trust-managers.md "Caches"): a flow step 3 result whose walker reason, the walk's own,
     * read before any `PLATFORM_ONLY` promotion ([PathDetail.walkerReason]), is `NO_CANDIDATE` or `UNANCHORED` starts a
     * rebuild, unless one is in flight or one started within `ANCHOR_REFRESH_MIN_INTERVAL`. It never throws a non-fatal
     * error: the triggering verdict stands whatever the launch does.
     */
    internal fun trigger(detail: PathDetail?) {
        val reason = detail?.walkerReason
        if (reason != NoIssuerReason.NO_CANDIDATE && reason != NoIssuerReason.UNANCHORED) return
        try {
            synchronized(lock) { if (inFlight == null && windowOpen()) start(CompletableFuture()) }
        } catch (
            // A launcher that cannot start one (the loader stopped): nothing to schedule, the verdict stands.
            @Suppress("TooGenericExceptionCaught", "SwallowedException") t: Throwable,
        ) {
            if (isFatal(t)) throw t
        }
    }

    /**
     * `refreshAnchors()` (spec §4, trust-managers.md "Caches"): the rebuild in flight when there is one; else a new one,
     * when none started within `ANCHOR_REFRESH_MIN_INTERVAL`; else the one rebuild deferred to the interval's end, which
     * every request until then shares. A launcher that cannot start or defer one throws here.
     */
    public fun request(): CompletableFuture<Void> =
        synchronized(lock) {
            inFlight ?: deferred ?: if (windowOpen()) start(CompletableFuture()) else defer()
        }

    /** The rebuild deferred to the interval's end, until it starts; under [lock]. */
    private var deferred: CompletableFuture<Void>? = null

    /** A rebuild deferred to the end of the interval; under [lock]. A launcher that throws leaves nothing deferred. */
    private fun defer(): CompletableFuture<Void> {
        val future = CompletableFuture<Void>()
        val elapsed = checkNotNull(lastStart).elapsedNow().inWholeMilliseconds
        val delay = (RevoktLimits.ANCHOR_REFRESH_MIN_INTERVAL - elapsed).coerceAtLeast(0)
        launcher.defer(delay, future) { fire(future) }
        deferred = future
        return future
    }

    /**
     * The deferred rebuild's timer, at the interval's end: [future]'s rebuild starts, or, when one started meanwhile (the
     * walker-reason trigger, at the same instant), [future] completes as that one does. A launcher that cannot start it
     * fails [future].
     */
    private fun fire(future: CompletableFuture<Void>) {
        val failure =
            synchronized(lock) {
                if (deferred !== future) return
                deferred = null
                val running = inFlight
                if (running != null) {
                    running.whenComplete { _, e ->
                        if (e ==
                            null
                        ) {
                            future.complete(null)
                        } else {
                            future.completeExceptionally(e)
                        }
                    }
                    return
                }
                try {
                    start(future)
                    null
                } catch (
                    // A launcher that cannot start it (closed): the deferred future fails with its throw.
                    @Suppress("TooGenericExceptionCaught") t: Throwable,
                ) {
                    if (isFatal(t)) throw t
                    t
                }
            }
        failure?.let(future::completeExceptionally)
    }

    /**
     * Ends [future]'s rebuild: no longer in flight, and, when [failedAtMillis] is set (a rebuild that threw, which kept
     * the snapshot), counted on [status]; then [future] completed, normally when [failure] is null, so a caller that
     * joins it reads the status the rebuild left.
     */
    public fun finish(
        future: CompletableFuture<Void>,
        failure: Throwable?,
        failedAtMillis: Long?,
    ) {
        synchronized(lock) {
            if (inFlight === future) inFlight = null
            if (failedAtMillis != null) {
                failures.incrementAndGet()
                lastFailedAtMillis = failedAtMillis
            }
        }
        if (failure == null) future.complete(null) else future.completeExceptionally(failure)
    }

    /**
     * `RevoktTrustManager.status()` over [anchors], the trust manager's one read of its snapshot, and [caches], at
     * [nowMillis] on the wall clock that stamped the snapshot.
     */
    public fun status(
        anchors: IndexedSnapshot?,
        caches: TrustManagerCaches,
        nowMillis: Long,
    ): TrustManagerStatus =
        TrustManagerStatus
            .Builder()
            .also {
                val snapshot = anchors?.snapshot
                it.anchorCount = snapshot?.platformEncodings?.size ?: 0
                it.anchorSnapshotId = snapshot?.id
                it.anchorSnapshotAgeMillis = snapshot?.let { s -> (nowMillis - s.createdMillis).coerceAtLeast(0) }
                it.pathCacheHits = caches.pathCacheHits
                it.verdictCacheHits = caches.verdictCacheHits
                it.anchorRefreshFailures = failures.get()
                it.lastAnchorRefreshFailedAtMillis = lastFailedAtMillis
            }.build()

    /** Whether no rebuild started within `ANCHOR_REFRESH_MIN_INTERVAL`; under [lock]. */
    private fun windowOpen(): Boolean =
        lastStart?.let { it.elapsedNow() >= RevoktLimits.ANCHOR_REFRESH_MIN_INTERVAL.milliseconds } ?: true

    /** [future]'s rebuild, in flight from now; under [lock]. A launcher that throws leaves nothing started. */
    private fun start(future: CompletableFuture<Void>): CompletableFuture<Void> {
        launcher.launch(future)
        inFlight = future
        lastStart = timeSource.markNow()
        return future
    }
}

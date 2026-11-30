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
 * another of this trust manager's is in flight: [request] then gets one deferred rebuild, shared, which starts at the
 * later of the in-flight rebuild's end and the interval's end; [trigger] starts nothing then. The rebuild itself is
 * [launcher]'s, on the loader, and ends with [finish]. `@RevoktInternalApi`: the JVM binding's plumbing.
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
         * Registers the deferred rebuild [future] the moment it is created, so the binding fails it with
         * `IllegalStateException("closed")` when it closes first, whatever it waits for; throws when it is closed.
         */
        public fun track(future: CompletableFuture<Void>)

        /** Runs [task] after [delayMillis] on the loader's timer; throws when it cannot (closed). */
        public fun defer(
            delayMillis: Long,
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
     * rebuild, unless one is in flight or deferred, or one started within `ANCHOR_REFRESH_MIN_INTERVAL`: then it drops
     * its request. It never throws a non-fatal error: the triggering verdict stands whatever the launch does.
     */
    internal fun trigger(detail: PathDetail?) {
        val reason = detail?.walkerReason
        if (reason != NoIssuerReason.NO_CANDIDATE && reason != NoIssuerReason.UNANCHORED) return
        try {
            synchronized(lock) {
                if (inFlight == null && deferred == null && windowOpen()) start(CompletableFuture())
            }
        } catch (
            // A launcher that cannot start one (the loader stopped): nothing to schedule, the verdict stands.
            @Suppress("TooGenericExceptionCaught", "SwallowedException") t: Throwable,
        ) {
            if (isFatal(t)) throw t
        }
    }

    /**
     * `refreshAnchors()` (spec §4, trust-managers.md "Caches"): a new rebuild when none is in flight or deferred and
     * none started within `ANCHOR_REFRESH_MIN_INTERVAL`; else the one deferred rebuild, which every request until it
     * starts shares, and which starts at the later of the in-flight rebuild's end and the interval's end, so a rebuild
     * that may have read the store before this request never answers it. A launcher that cannot start or defer one
     * throws here.
     */
    public fun request(): CompletableFuture<Void> =
        synchronized(lock) {
            deferred ?: if (inFlight == null && windowOpen()) start(CompletableFuture()) else defer()
        }

    /** The deferred rebuild, until it starts; under [lock]. */
    private var deferred: CompletableFuture<Void>? = null

    /** Whether [deferred]'s timer is set; until then it waits for the rebuild in flight to [finish]. Under [lock]. */
    private var deferredTimed = false

    /** A deferred rebuild; its timer set now when nothing is in flight. Under [lock]; a launcher that throws defers none. */
    private fun defer(): CompletableFuture<Void> {
        val future = CompletableFuture<Void>()
        launcher.track(future)
        if (inFlight == null) {
            try {
                time(future)
            } catch (
                // Closed between the two calls: the tracked future ends here, and the caller gets the throw.
                @Suppress("TooGenericExceptionCaught") t: Throwable,
            ) {
                future.completeExceptionally(IllegalStateException("closed", t))
                throw t
            }
        }
        deferred = future
        return future
    }

    /** Sets [future]'s timer at the end of the interval since the last start; under [lock]. */
    private fun time(future: CompletableFuture<Void>) {
        val elapsed = checkNotNull(lastStart).elapsedNow().inWholeMilliseconds
        val delay = (RevoktLimits.ANCHOR_REFRESH_MIN_INTERVAL - elapsed).coerceAtLeast(0)
        launcher.defer(delay) { fire(future) }
        deferredTimed = true
    }

    /**
     * The deferred rebuild's timer: [future]'s rebuild starts. A launcher that cannot start it (closed) fails [future]
     * with `IllegalStateException("closed")`.
     */
    private fun fire(future: CompletableFuture<Void>) {
        val failure =
            synchronized(lock) {
                if (deferred !== future) return
                deferred = null
                deferredTimed = false
                try {
                    start(future)
                    null
                } catch (
                    // The launcher refuses only once the binding closed.
                    @Suppress("TooGenericExceptionCaught") t: Throwable,
                ) {
                    if (isFatal(t)) throw t
                    IllegalStateException("closed", t)
                }
            }
        failure?.let(future::completeExceptionally)
    }

    /**
     * Ends [future]'s rebuild: no longer in flight, the deferred rebuild's timer set if it waited for this one, and, when
     * [failedAtMillis] is set (a rebuild that threw, which kept the snapshot), counted on [status]; then [future]
     * completed, normally when [failure] is null, so a caller that joins it reads the status the rebuild left.
     */
    public fun finish(
        future: CompletableFuture<Void>,
        failure: Throwable?,
        failedAtMillis: Long?,
    ) {
        var untimed: Pair<CompletableFuture<Void>, Throwable>? = null
        synchronized(lock) {
            if (inFlight === future) {
                inFlight = null
                val waiting = deferred
                if (waiting != null && !deferredTimed) {
                    try {
                        time(waiting)
                    } catch (
                        // The launcher refuses only once the binding closed: the deferred rebuild fails "closed".
                        @Suppress("TooGenericExceptionCaught") t: Throwable,
                    ) {
                        if (isFatal(t)) throw t
                        deferred = null
                        untimed = waiting to IllegalStateException("closed", t)
                    }
                }
            }
            if (failedAtMillis != null) {
                failures.incrementAndGet()
                lastFailedAtMillis = failedAtMillis
            }
        }
        untimed?.let { (waiting, closed) -> waiting.completeExceptionally(closed) }
        if (failure == null) future.complete(null) else future.completeExceptionally(failure)
    }

    /**
     * Ends [future]'s rebuild for a trust manager that is gone (collected): no longer in flight, and the deferred
     * rebuild, if any, failed with [cause] too instead of being timed, since no rebuild can serve it; then [future]
     * failed with [cause].
     */
    public fun abandon(
        future: CompletableFuture<Void>,
        cause: Throwable,
    ) {
        val waiting =
            synchronized(lock) {
                if (inFlight === future) inFlight = null
                deferred.also {
                    deferred = null
                    deferredTimed = false
                }
            }
        waiting?.completeExceptionally(cause)
        future.completeExceptionally(cause)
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

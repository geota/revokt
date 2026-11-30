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
 * another of this trust manager's is in flight: [request] joins the one in flight, [trigger] starts nothing then. The
 * rebuild itself is [launcher]'s, on the loader, and ends with [finish]. `@RevoktInternalApi`: the JVM binding's
 * plumbing.
 */
@RevoktInternalApi
public class AnchorRefresh(
    private val timeSource: TimeSource,
    private val launcher: Launcher,
) {
    /** Starts one rebuild (the binding's, on its loader), which ends by calling [finish] with the same future. */
    @RevoktInternalApi
    public fun interface Launcher {
        /** Starts the rebuild that completes [future] through [finish]; throws when it cannot start one (closed). */
        public fun launch(future: CompletableFuture<Void>)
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
            synchronized(lock) { if (inFlight == null && windowOpen()) start() }
        } catch (
            // A launcher that cannot start one (the loader stopped): nothing to schedule, the verdict stands.
            @Suppress("TooGenericExceptionCaught", "SwallowedException") t: Throwable,
        ) {
            if (isFatal(t)) throw t
        }
    }

    /**
     * `refreshAnchors()` (spec §4): the rebuild in flight when there is one; else a new one, when the last started at
     * least `ANCHOR_REFRESH_MIN_INTERVAL` ago; else the last rebuild's future, already complete, so requests within the
     * interval are coalesced into it. A launcher that cannot start one throws here.
     */
    public fun request(): CompletableFuture<Void> =
        synchronized(lock) {
            inFlight ?: if (windowOpen()) start() else checkNotNull(last)
        }

    /** The last rebuild's future; under [lock]. */
    private var last: CompletableFuture<Void>? = null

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

    /** A new rebuild, in flight from now; under [lock]. A launcher that throws leaves nothing started. */
    private fun start(): CompletableFuture<Void> {
        val future = CompletableFuture<Void>()
        launcher.launch(future)
        inFlight = future
        last = future
        lastStart = timeSource.markNow()
        return future
    }
}

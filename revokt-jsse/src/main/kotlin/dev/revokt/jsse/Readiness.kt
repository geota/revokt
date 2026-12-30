// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.Outcome
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.engine.runtime.StatusCounters
import java.security.cert.CertificateException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.TimeMark
import kotlin.time.TimeSource

/**
 * One [Revokt]'s two readiness futures (spec §4 `readyFuture`, §5.1 "Readiness", flow step 0), on [timeSource], the
 * instance's monotonic time source, with `initialDataWait` [initialDataWaitMillis]; its waits count on [counters].
 *
 * - `dataReady`, which flow step 0 waits on: completed normally, in `STARTED`, by the first publish after a generation
 *   snapshot that leaves no dataset but `CT_LOGS` `pending` was published ([published]; never before, so a handshake it
 *   wakes reads that snapshot), by the loader at `dataDeadline` ([flipped]), and by `close()` ([closed]); never
 *   exceptionally, and never handed to a caller.
 * - [ready], behind `readyFuture()`: completed once the published state is first `ready`, or exceptionally with
 *   `IllegalStateException("closed")` by `close()` when no `ready` state was published by then ([closed]). Never handed to a
 *   caller either, who gets a dependent future.
 */
internal class Readiness(
    private val timeSource: TimeSource,
    private val initialDataWaitMillis: Long,
    private val counters: StatusCounters,
) {
    private val dataReady = CompletableFuture<Unit>()

    /** `dataDeadline` (spec §5.1): the flip to `STARTED` plus `initialDataWait`, written before the flip; null before it. */
    @Volatile
    private var dataDeadline: TimeMark? = null

    // The Java-facing type of spec §4 `readyFuture(): CompletableFuture<Void>`.
    @Suppress("ForbiddenVoid")
    val ready: CompletableFuture<Void> = CompletableFuture()

    /** Whether a `ready` state was published and has since been replaced ([replacing]). */
    @Volatile
    private var wasReady = false

    /**
     * At the flip to `STARTED`, marked [at] (spec §5.1 lifecycle: `dataDeadline` is measured from it): the deadline set,
     * and the loader's completion of `dataReady` scheduled at it on [loader]'s monotonic timer. Each handshake's own
     * bound ends its wait whatever the loader is running then.
     */
    fun flipped(
        at: TimeMark,
        loader: ScheduledExecutorService,
    ) {
        dataDeadline = at + initialDataWaitMillis.milliseconds
        loader.schedule({ dataReady.complete(Unit) }, initialDataWaitMillis, TimeUnit.MILLISECONDS)
    }

    /**
     * At each publish: `dataReady` completed once [dataSettled] (in `STARTED`, the published snapshot leaves no dataset
     * but `CT_LOGS` `pending`, whatever the policy, so a later policy whose `needsData` is true still finds it incomplete while data is
     * pending), and [ready] once the published state is [isReady].
     */
    fun published(
        dataSettled: Boolean,
        isReady: Boolean,
    ) {
        if (dataSettled) dataReady.complete(Unit)
        if (isReady) ready.complete(null)
    }

    /**
     * Before each publish replaces the published state, which was ready when [isReady]. A publisher that an inline
     * collector holds has published its state but not yet called [published]; so that [closed] still knows of it, a ready
     * state is either the current one or noted here, never neither.
     */
    fun replacing(isReady: Boolean) {
        if (isReady) wasReady = true
    }

    /**
     * At `close()`, once the loader has stopped and `pending` is cleared (spec §5.1): a waiting handshake proceeds, and a
     * pending [ready] fails, unless a ready state was published by now: the current one ([isReady], read before this
     * call, so before [wasReady]) or an earlier one, whose publisher has not completed [ready] yet. One that a publisher
     * past its lifecycle check published after the flip to `CLOSED` counts too.
     */
    fun closed(isReady: Boolean) {
        dataReady.complete(Unit)
        if (isReady || wasReady) {
            ready.complete(null)
        } else {
            ready.completeExceptionally(IllegalStateException("closed"))
        }
    }

    /**
     * Flow step 0 (spec §5.1 "Readiness"), on a waiting overload once step 1 returned, in `STARTED` and not under `OFF`,
     * under [policy], the handshake's one read of the policy pair: under [needsData], while `dataReady` is incomplete and
     * `dataDeadline` is ahead, a wait on `dataReady` for at most what remains of it. A timeout proceeds. An interrupt
     * restores the thread's flag and throws `CertificateException("interrupted")`, with no verdict. Each wait counts
     * `dataWaits` and its time, and a timeout `dataWaitTimeouts`.
     */
    @Throws(CertificateException::class)
    fun waitForData(policy: RevoktPolicy) {
        if (!needsData(policy) || dataReady.isDone) return
        val deadline = checkNotNull(dataDeadline) { "flow step 0 in STARTED without dataDeadline" }
        val remaining = -deadline.elapsedNow()
        if (!remaining.isPositive()) return
        val waited = timeSource.markNow()
        var timedOut = false
        try {
            dataReady.get(remaining.inWholeNanoseconds, TimeUnit.NANOSECONDS)
        } catch (
            // dataDeadline: the handshake proceeds.
            @Suppress("SwallowedException") e: TimeoutException,
        ) {
            timedOut = true
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw CertificateException("interrupted", e)
        } finally {
            counters.dataWait(waited.elapsedNow().inWholeNanoseconds, timedOut)
        }
    }

    /** Flow step 0's `needsData` (spec §5.1) for [policy]: a required dataset, and `NO_DATA` or `NO_ISSUER` rejecting. */
    private fun needsData(policy: RevoktPolicy): Boolean =
        policy.requiredDatasets.isNotEmpty() &&
            (policy.outcome(Rule.NO_DATA) == Outcome.REJECT || policy.outcome(Rule.NO_ISSUER) == Outcome.REJECT)
}

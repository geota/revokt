// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.CrliteChannel
import dev.revokt.Enforcement
import dev.revokt.Evaluator
import dev.revokt.HttpFetcher
import dev.revokt.LogLevel
import dev.revokt.MozillaRemoteSettings
import dev.revokt.Outcome
import dev.revokt.PlatformTrust
import dev.revokt.PolicyDiagnostic
import dev.revokt.RevocationEngine
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktLimits
import dev.revokt.RevoktListener
import dev.revokt.RevoktLogger
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktState
import dev.revokt.RevoktStatus
import dev.revokt.RevoktStorage
import dev.revokt.Rule
import dev.revokt.SeedSource
import dev.revokt.Severity
import dev.revokt.SignatureVerifier
import dev.revokt.SyncResult
import dev.revokt.Verdict
import dev.revokt.engine.runtime.AnchorRefresh
import dev.revokt.engine.runtime.CrliteRuntime
import dev.revokt.engine.runtime.Handshakes
import dev.revokt.engine.runtime.PolicyPair
import dev.revokt.engine.runtime.ResetEnd
import dev.revokt.engine.runtime.StatusCounters
import dev.revokt.engine.runtime.TestDataEngine
import dev.revokt.engine.runtime.TrustManagerCaches
import dev.revokt.engine.runtime.publishTestGeneration
import dev.revokt.engine.runtime.testDataEngine
import dev.revokt.engine.walker.AnchorSnapshots
import dev.revokt.engine.walker.IndexedSnapshot
import dev.revokt.verify.JcaSignatureVerifier
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.asExecutor
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.updateAndGet
import kotlinx.coroutines.future.await
import java.lang.ref.WeakReference
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executor
import java.util.concurrent.ForkJoinPool
import java.util.concurrent.Future
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import javax.net.ssl.KeyManager
import javax.net.ssl.SSLContext
import javax.net.ssl.X509ExtendedTrustManager
import javax.net.ssl.X509TrustManager
import kotlin.concurrent.withLock
import kotlin.random.Random
import kotlin.time.Clock
import kotlin.time.Instant
import kotlin.time.TimeMark
import kotlin.time.TimeSource

/**
 * The JVM facade (spec §4): one configured revokt instance. Built by [builder] in Java, or by `Revokt { }` in Kotlin,
 * whose block, `sources { }`, `limits { }` and assignment-style properties are `@JvmSynthetic` sugar over the same
 * [Builder]. Final, with no public constructor.
 *
 * [Builder.build] runs the spec §4 R checks and throws [IllegalArgumentException] on the first that fails;
 * [validate] returns the V diagnostics for an enforcement. The lifecycle is `CREATED → STARTED → CLOSED` (spec §5.1):
 * [start] loads the data and [close] releases it, both idempotent; [trustManager] checks each handshake's chain once
 * the platform accepted it, [evaluator] evaluates in `STARTED`, [sync], [syncAsync] and [syncBlocking] sync on demand,
 * [state] publishes what changed, and [status] counts the verdicts.
 */
@Suppress("TooManyFunctions", "LargeClass") // One member per spec §4 `Revokt` member and §5.1 loader step.
public class Revokt private constructor(
    internal val config: RevoktConfig,
) : AutoCloseable {
    private val runtime = config.runtime

    /**
     * The factory lock (spec §5.1, trust-managers.md): serialises [start]'s synchronous part, [close]'s flip and
     * [trustManager]'s creation, which reads the lifecycle under it, so a trust manager is built by exactly one of
     * [start] and its own creation. [start] releases it around the sole-seed decode only, with [starting] set.
     */
    private val lock = ReentrantLock()

    /** `STARTING` and the cancel flag (spec §5.1 lifecycle), under [lock]. */
    private val starting = Starting(lock)

    @Volatile
    private var lifecycle: RevoktLifecycle = RevoktLifecycle.CREATED

    /**
     * The default delegate's anchor snapshot and its index, which [evaluator] and [trustManager] share: published by
     * [start], or by [trustManager]'s creation in `STARTED` when [start] could build none; null before, after [close],
     * or while none could be built.
     */
    @Volatile
    private var indexed: IndexedSnapshot? = null

    /** The thread running [start]'s seed steps, so a call back into [start] or [close] from it throws. */
    @Volatile
    private var startThread: Thread? = null

    /**
     * The loader (spec §5.1): one daemon thread, created by [start], which also runs the sync schedule; written under
     * [lock], and read without it only by [launchRefresh], which a handshake thread runs and so never takes the lock.
     */
    @Volatile
    private var loader: ScheduledExecutorService? = null

    /**
     * The `refreshAnchors()` rebuilds and the test-data publishes ([publishTestGeneration]) queued or running on the
     * loader ([launchRefresh]), so [close] fails the ones the loader's stop dropped. Each holds no trust manager: a
     * queued rebuild never keeps one live.
     */
    @Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `refreshAnchors(): CompletableFuture<Void>`.
    private val refreshes: MutableSet<CompletableFuture<Void>> = ConcurrentHashMap.newKeySet()

    @Volatile
    private var loaderThread: Thread? = null

    /** Counted down when the start task ends, or by [close]: what [start]'s join waits on. Guarded by [lock]. */
    private var startTaskDone: CountDownLatch? = null

    /**
     * The sync queued or running on the loader (spec §4 `sync`), the start task's first sync included: a `sync()` that
     * arrives while it is set gets its result and queues no sync of its own. Completed by the loader, or exceptionally by
     * [close]; never handed to a caller, who gets a dependent future. It completes with null when the due-time gate
     * skipped it (spec §5.1), which only an automatic sync can be. Guarded by [lock].
     */
    private var current: CompletableFuture<SyncResult?>? = null

    /**
     * Whether an explicit `sync()` queued or joined [current], which lifts the due-time gate for it (spec §5.1 "The
     * due-time gate"). Guarded by [lock].
     */
    private var currentExplicit = false

    /**
     * The reset queued or running on the loader (spec §4 `resetState`): a `resetState()` that arrives while it is set gets
     * its end. Completed by the loader, or exceptionally by [close]; never handed to a caller. Guarded by [lock].
     */
    @Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `resetStateAsync(): CompletableFuture<Void>`.
    private var currentReset: CompletableFuture<Void>? = null

    /**
     * The next scheduled sync's timer task, cancelled when a sync reschedules, and its token: a scheduled sync that
     * starts with an older token was superseded by a later sync's reschedule, and runs nothing. Guarded by [lock].
     */
    private var scheduled: Future<*>? = null
    private var scheduleToken = 0L

    /** Where `syncAsync()`'s futures are completed (spec §4): the configured I/O dispatcher, never the loader. */
    private val ioExecutor: Executor = config.ioDispatcher.asExecutor()

    /**
     * The published (enforcement, policy, policyEpoch) and the `validate()` `WARNING`s of that pair for [state]'s
     * diagnostics (spec §4): one `@Volatile` reference, replaced whole under [setterLock] by [start] and the [enforcement]
     * and [policy] setters, so a handshake, which reads it once, and a [publish] never see a combination that was not
     * published. The builder's pair at epoch 0, with no diagnostics until [start] copies them in.
     */
    @Volatile
    private var settings: Settings = Settings(config.enforcement, PolicyPair(config.policy, 0), emptyList())

    /** The last reading of the wall clock ([nowMillis]); null before the first. */
    @Volatile
    private var lastNowMillis: Long? = null

    /** When the scheduled sync runs, on the wall clock ([reschedule]); null when none is scheduled. */
    @Volatile
    private var nextSyncAtMillis: Long? = null

    private val published: MutableStateFlow<RevoktState> =
        MutableStateFlow(runtime.state(RevoktLifecycle.CREATED, config.enforcement, emptyList(), null, null))

    /**
     * The instance's slow-changing state (spec §4 `revokt.state`): conflated and distinct, as a `StateFlow` is, so a
     * slow collector gets the latest state and may skip intermediate ones. `CREATED` until [start]; then published by
     * [start] once its lock is released, by the loader once the start task's store step has installed or served what it
     * could and at the end of each sync (before the `sync()` calls that joined it complete), and by [close] once it is
     * done. Never published under the start lock; a collector resumes on its own dispatcher, and one that runs inline
     * (`Dispatchers.Unconfined`) runs on the publishing thread, which may be the loader. The Java alternative is
     * [RevoktListener.onStateChanged] ([addListener]), delivered the same way.
     */
    public val state: StateFlow<RevoktState> = published.asStateFlow()

    /**
     * Registers [listener] (spec §4 `addListener`, §5.1 "Listeners"), allowed in every lifecycle state. Its calls run on
     * [executor], whose `execute` the handshake thread calls: it must hand the task off and not block, since a direct
     * executor or `CallerRunsPolicy` runs listener code on the handshake thread. The calls are
     * [RevoktListener.onVerdict] for each verdict a trust manager computes under `ENFORCE` or `OBSERVE` after this call,
     * in sequence order, and [RevoktListener.onStateChanged] with the current [state], then each later one, conflated
     * and distinct. A listener that falls behind misses the events the ring of
     * `EVENT_RING_CAPACITY` dropped before it read them (`status().droppedEvents`; `Rejected` and exempted ones overflow
     * to a side queue first, `droppedRejectedEvents`) and sees a sequence jump. A throw from either method counts
     * `status().listenerFailures` and delivery goes on; an [executor] that refuses a task (a shut-down one) counts it too
     * and removes the listener. A second call with a listener already registered (the same instance) does nothing, so
     * no event is delivered or counted twice. [evaluator] emits nothing.
     */
    public fun addListener(
        listener: RevoktListener,
        executor: Executor,
    ) {
        runtime.listeners.add(listener, executor)
    }

    /** Removes [listener] (spec §4), if registered; a drain running on its executor stops at its next event. */
    public fun removeListener(listener: RevoktListener) {
        runtime.listeners.remove(listener)
    }

    /** The thread running [close], and the latch it counts down when done, so a second [close] waits for the first. */
    @Volatile
    private var closing: Thread? = null
    private val closed = CountDownLatch(1)

    /** The readiness futures and flow step 0 (spec §4 `readyFuture`, §5.1 "Readiness"). */
    internal val readiness = Readiness(config.timeSource, config.awaitDataMillis, runtime.counters)

    /**
     * A future that completes once `RevoktState.ready` first becomes true (spec §4 `readyFuture`), with no deadline of
     * its own: a fresh one per call, completed on the I/O executor (`ioExecutor`), never on the loader, so its dependent
     * stages do not run there. Cancelling or completing it touches only this future. [close] completes a pending one
     * exceptionally with `IllegalStateException("closed")`, and one returned after [close] has failed already, unless the
     * instance was ready before. Allowed in every lifecycle state. Call it once and keep the result: each call adds a
     * stage to the internal future that stays until it completes, so polling it on an instance that never becomes ready
     * grows without bound.
     */
    @Suppress("ForbiddenVoid") // The Java-facing type of spec §4 `readyFuture(): CompletableFuture<Void>`.
    public fun readyFuture(): CompletableFuture<Void> = dependent(readiness.ready)

    /**
     * Suspends until `RevoktState.ready` first becomes true (spec §4 `awaitReady`), with no deadline of its own; throws
     * [CancellationException] when [close] runs first, or ran before. Cancelling the caller's coroutine stops its wait
     * only.
     */
    @JvmSynthetic
    // It suspends in kotlinx.coroutines.future.await, which detekt's type resolution does not resolve.
    @Suppress("RedundantSuspendModifier")
    public suspend fun awaitReady() {
        val future = readyFuture()
        try {
            future.await()
        } catch (e: IllegalStateException) {
            // The one exceptional completion is close()'s (spec §4: the suspend form throws CancellationException).
            throw CancellationException("closed").apply { initCause(e) }
        }
    }

    /**
     * Evaluates outside any trust manager (spec §4 `revokt.evaluator`) over the anchor index [start] built and the
     * published generation. Available in every state; `evaluate` throws [IllegalStateException] outside `STARTED`, and in
     * `STARTED` while no anchor index exists (a default trust store that is empty, throws, or holds no anchor revokt
     * parses: §11's 0.2 row).
     */
    public val evaluator: Evaluator

    /** The trust managers' evaluation (spec §5.1 flow steps 2 and 3), sharing [evaluator]'s engine and memo. */
    internal val handshakes: Handshakes

    /**
     * The setters' lock (spec §4): the [enforcement], [policy] and [shadowPolicy] setters take it, so the three
     * serialise, each validating and publishing its pair under it; [start] takes it to read and validate the pair it
     * starts with, inside the factory lock and never the other way round.
     */
    private val setterLock = Any()

    /**
     * The (shadowPolicy, shadowPolicyEpoch) pair (spec §4), one `@Volatile` reference that a handshake reads once at flow
     * step 2: the builder's shadow policy at epoch 0, then one pair per [shadowPolicy] setter call.
     */
    @Volatile
    private var shadow: PolicyPair<RevoktPolicy?> = PolicyPair(config.shadowPolicy, 0)

    init {
        // The runtime's evaluator, start task and diagnostics read the policy this instance publishes.
        runtime.policySource = { settings.policy }
        // The initial state, which a listener registered in CREATED gets first.
        runtime.listeners.publishState { published.value }
        val both =
            runtime.evaluators({ lifecycle }, { indexed }, config.pathBuilder, { shadow }) {
                config.clock.now().toEpochMilliseconds()
            }
        evaluator = both.evaluator
        handshakes = both.handshakes
        warnShadow(config.shadowPolicy)
    }

    /**
     * The policy measured beside the enforced one (spec §4 `shadowPolicy`, §8 "What `shadowPolicy` yields"); null, the
     * default, measures nothing. On each verdict a trust manager computes under `ENFORCE` or `OBSERVE` (never `OFF`),
     * once the enforced verdict is final, decision steps 7 and 8 run again under it over the same path, CRLite results
     * and generation: its own required datasets, staleness map, outcomes and exemptions apply. Its verdict is
     * `RevoktEvent.shadowVerdict` and its rejects `status().shadowWouldRejects`; it never throws, never waits and never
     * changes the enforced verdict, and it is skipped when the enforced evaluation's boundary caught a throw.
     *
     * The setter is allowed in every lifecycle state and takes effect at the next handshake. It validates the new policy
     * under `OBSERVE` semantics, with the V codes that depend on a policy: every diagnostic is a `WARNING`, logged at
     * `WARN` and never thrown or added to `state`'s diagnostics, so a shadow can measure what the fleet's data cannot yet
     * support.
     * Every call, `null` included, publishes the policy with a new epoch.
     */
    public var shadowPolicy: RevoktPolicy?
        get() = shadow.policy
        set(value) {
            synchronized(setterLock) {
                warnShadow(value)
                shadow = PolicyPair(value, shadow.epoch + 1)
            }
        }

    /**
     * The enforcement (spec §4 `revokt.enforcement`), read once per handshake, after flow step 1: it drives step 4,
     * `RevoktEvent.enforcement` and which counters a verdict advances. Default [Enforcement.ENFORCE], or the builder's.
     *
     * The setter validates the (new enforcement, current [policy]) pair as `validate(enforcement)` does and throws
     * [IllegalStateException] on an `ERROR`, with [validateOrThrow]'s message, leaving the enforcement unchanged. In
     * `STARTED` that includes `NO_DATA_AT_FLIP`: a flip to `ENFORCE` while `NO_DATA` rejects and a required dataset has
     * no generation, is not pending and has its local source unreadable is refused; while the dataset is pending the
     * flip is accepted. Under [Enforcement.OFF] every diagnostic is a `WARNING`, so the switch to `OFF` always succeeds.
     * Allowed in every lifecycle state; it takes effect at the next handshake, which reads the enforcement and the policy
     * pair together. It replaces `state`'s copied diagnostics with the new pair's `WARNING`s and publishes [state]. The
     * enforcement, policy and shadow policy setters serialise. A call from [start]'s own thread (consumer code [start]
     * calls) throws [IllegalStateException], as a call back into [start] or [close] does. A setter call that completes
     * while [start] runs in another thread is seen by [start] before its flip: one that changes whether the seed must
     * load synchronously (spec §4 S bullet) makes [start] throw, and the instance stays `CREATED`.
     */
    public var enforcement: Enforcement
        get() = settings.enforcement
        set(value) {
            checkNotFromStart("enforcement setter")
            synchronized(setterLock) {
                val current = settings
                val warnings = checkValid(validatePair(current.policy.policy, value), value)
                settings = Settings(value, current.policy, warnings)
            }
            publish()
        }

    /**
     * The enforced policy (spec §4 `revokt.policy`): [RevoktPolicy.DEFAULT], or the builder's; the per-rule kill switch
     * for the rules no exemption reaches.
     *
     * The setter has the [enforcement] setter's contract, for the (current enforcement, new policy) pair: validated as
     * `validate(enforcement)` does, `NO_DATA_AT_FLIP` included in `STARTED`, with an `ERROR` thrown as
     * [IllegalStateException] and the policy left unchanged. Under `pkixFallback(false)` a policy whose `NO_ISSUER`
     * outcome is `ALLOW` throws [IllegalStateException] too, under every enforcement, as [Builder.build] refuses it.
     * Allowed in every lifecycle state; it takes effect at the
     * next handshake. Each call publishes the policy with a new `policyEpoch` (`RevoktEvent.policyEpoch`), one
     * `@Volatile` pair that a handshake reads once at flow step 2, then recomputes [state]: `ready` (a policy that
     * requires no dataset is ready at once), the data states, and the diagnostics of the new pair, among them
     * `SEED_PAST_REJECT_THRESHOLD` under the new policy. A call from [start]'s own thread throws, as the [enforcement]
     * setter's does.
     */
    public var policy: RevoktPolicy
        get() = settings.policy.policy
        set(value) {
            checkNotFromStart("policy setter")
            synchronized(setterLock) {
                // The build() R check, under every enforcement (spec §4 `policy`, §10 item 1).
                fallbackRefusal(config.pkixFallback, value)?.let { error(it) }
                val current = settings
                val warnings = checkValid(validatePair(value, current.enforcement), current.enforcement)
                settings = Settings(current.enforcement, PolicyPair(value, current.policy.epoch + 1), warnings)
            }
            publish()
        }

    /** The epoch of [policy] (spec §4 `policyEpoch`): 0 at `build()`, one more per policy setter call. */
    internal val policyEpoch: Long get() = settings.policy.epoch

    /** What a handshake reads, once, after flow step 1: the enforcement and the policy pair together (spec §4). */
    internal val settingsNow: Settings get() = settings

    /**
     * The V diagnostics of [policy] under [enforcement] (spec §4 `validate`): in `STARTED` with the state the instance
     * holds now, which `NO_DATA_AT_FLIP` reads.
     */
    private fun validatePair(
        policy: RevoktPolicy,
        enforcement: Enforcement,
    ): List<PolicyDiagnostic> {
        val started =
            if (lifecycle == RevoktLifecycle.STARTED) {
                runtime
                    .state(RevoktLifecycle.STARTED, enforcement, emptyList(), null, lastNowMillis, policy)
                    // Read again after the state: close() flips before it clears the data, so a state taken while
                    // close() runs is never read as STARTED's.
                    .takeIf { lifecycle == RevoktLifecycle.STARTED }
            } else {
                null
            }
        return validateConfiguration(config, policy, enforcement, started)
    }

    /** The epoch of [shadowPolicy] (spec §4 `shadowPolicyEpoch`): 0 at `build()`, one more per setter call. */
    internal val shadowPolicyEpoch: Long get() = shadow.epoch

    /** What a handshake reads, once, beside [settingsNow]: the (shadowPolicy, shadowPolicyEpoch) pair (spec §4). */
    internal val shadowNow: PolicyPair<RevoktPolicy?> get() = shadow

    /** Logs [policy]'s own diagnostics under `OBSERVE` at `WARN` (spec §4 `shadowPolicy`; [validateShadow]). */
    private fun warnShadow(policy: RevoktPolicy?) {
        if (policy == null) return
        for (d in validateShadow(config, policy)) {
            runtime.log(LogLevel.WARN, "shadowPolicy: ${d.severity} ${d.code}: ${d.message}")
        }
    }

    /** The in-flight count every trust manager of this instance shares (spec §5.1). */
    internal val handshakeGate = HandshakeGate()

    /** The counters behind [status], which every trust manager of this instance applies to (spec §4, §5.1 step 3a). */
    internal val counters: StatusCounters get() = runtime.counters

    /**
     * A cheap snapshot of this instance's counters (spec §4 `revokt.status()`), not atomic across counters, every map
     * zero-filled over its key set. `unevaluated` is monotonic since `build()` and advances in every state: a handshake
     * that returned after the platform call in `CREATED`, after [close] or under `OFF`. Every other counter is monotonic
     * since [start] and frozen once [close] returns: verdicts applied by the trust managers, once per handshake that
     * reached flow step 3 (`rejects` under `ENFORCE` only, `wouldRejects` under `OBSERVE` only), and the store failures
     * the data path counted, and the listener ring's drops and the listeners' throws ([addListener]). [evaluator] counts
     * nothing. `shadowWouldRejects` counts the [shadowPolicy]'s rejects by rule under `ENFORCE` and `OBSERVE`.
     * `readinessWaits`, `readinessTimeouts` and `readinessWaitNanosTotal` count flow step 0's waits ([readyFuture]'s
     * internal sibling, spec §5.1 "Readiness"), and `pendingAllows` the verdicts computed while a dataset was pending.
     * `verdictCacheHits` counts the verdicts served from a trust manager's verdict cache, which every counter but
     * `pendingAllows` counts as a computed verdict. `trustManagerCount` is the live trust managers ([trustManager]),
     * read without the factory lock.
     */
    public fun status(): RevoktStatus = counters.status(trustManagerCount = registry.liveCount())

    /** The lifecycle as it is, for a read outside a handshake (`RevoktTrustManager.status()`). */
    internal val lifecycleState: RevoktLifecycle get() = lifecycle

    /**
     * Whether [close] has flipped the instance to `CLOSED`, read from the lifecycle itself rather than [state], which
     * `close()` publishes last: for revokt-android-work's worker, which cancels its work for a closed instance (spec §3)
     * and would otherwise retry a run that met a `close()` still in progress.
     */
    @RevoktInternalApi
    public val isClosed: Boolean get() = lifecycle == RevoktLifecycle.CLOSED

    /** The lifecycle a handshake reads, once, after flow step 1 (spec §5.1). */
    internal val lifecycleNow: RevoktLifecycle
        get() {
            handshakeGate.probe(HandshakeGate.Point.LIFECYCLE_READ)
            return lifecycle
        }

    /**
     * The memoised trust manager over the default delegate ([trustManager]); null until the first read. Written under
     * [lock], read without it. It also sits in [registry], where it counts toward the cap, and is held strongly here,
     * so it is the same instance for the life of the instance.
     */
    @Volatile
    private var defaultTrustManager: RevoktTrustManager? = null

    /** The trust managers per delegate (spec §5.1 "Trust managers per delegate"), under [lock]. */
    internal val registry = TrustManagerRegistry(config.maxTrustManagers)

    /** The [sslContext] memo (spec trust-managers.md), under [lock]; emptied by [close]. */
    internal val contexts = SslContextMemo()

    /** The thread building a trust manager's anchor snapshot under [lock], so a delegate calling back throws. */
    private var factoryThread: Thread? = null

    /**
     * The single trust manager over the platform's default delegate, captured at `build()` (spec §4
     * `revokt.trustManager`, §5.1): `trustManager(delegate)` for that delegate, created on the first read and the same
     * instance afterwards. Wire it as an `SSLContext`'s only trust manager:
     * `SSLContext.getInstance("TLS").init(null, arrayOf(revokt.trustManager), null)`, or take [sslContext].
     */
    public val trustManager: RevoktTrustManager
        get() = defaultTrustManager ?: lock.withLock { trustManagerLocked(config.defaultDelegate) }

    /**
     * The trust manager over [delegate] (spec §4 `trustManager(delegate)`, §5.1 "Trust managers per delegate"): one
     * instance per delegate, matched by identity (`===`), so the same delegate always gets the same instance and only
     * distinct delegates create further ones; the default delegate's is [trustManager]. Creation, lookup and the cap run
     * under the factory lock, the one [start] takes. Each instance is held weakly: one whose clients are dropped is
     * collected, and stops counting toward the cap.
     *
     * - **In `STARTED`** a new instance gets its anchor snapshot before it is returned and registered: the one [start]
     *   built over the same delegate, else one built now. A throwing `getAcceptedIssuers()`, an empty or null anchor
     *   set, a null anchor or no anchor that parses throws [IllegalStateException], and nothing is registered or
     *   memoised: the next call builds again.
     * - **In `CREATED`** (the recommended main-thread pattern) it has none until [start], which builds it first, before
     *   the store is touched, and throws [IllegalStateException] when it cannot. Until then it runs step 1 only.
     * - **After [close]**, existing instances included, it runs step 1 only: the platform verdict alone.
     *
     * A new instance while `limits { maxTrustManagers }` live ones exist throws
     * `IllegalStateException("<n> live trust managers; close clients or reuse delegates")`; the instances whose clients
     * were dropped and collected are evicted first. A [delegate] that is not an `X509ExtendedTrustManager` throws
     * [IllegalArgumentException] on the JVM, where fronting it would drop SunJSSE's algorithm constraints and endpoint
     * identification (spec §5.3). A delegate whose `getAcceptedIssuers()` calls back here for a delegate with no
     * instance yet throws `IllegalStateException("re-entrant trustManager() from a delegate")`.
     */
    public fun trustManager(delegate: X509TrustManager): RevoktTrustManager =
        if (delegate === config.defaultDelegate) trustManager else lock.withLock { trustManagerLocked(delegate) }

    /**
     * An `SSLContext` (`TLS`, the default provider) whose only trust manager is `trustManager(delegate)` (spec §4
     * `sslContext`), with [keyManagers] for client authentication; a null [delegate] is the default delegate, so
     * [trustManager]. Memoised: the same delegate and the same key managers (the same array length, and `===` at every
     * index; `null` and an empty array are distinct) return the same context while a client holds it, since the memo
     * holds each context weakly. [close] drops every context, and a context created after it is not memoised. A
     * [trustManager] that cannot be created throws here, as it does there, and memoises nothing.
     */
    @JvmOverloads
    public fun sslContext(
        delegate: X509TrustManager? = null,
        keyManagers: Array<KeyManager>? = null,
    ): SSLContext =
        lock.withLock {
            val resolved = delegate ?: config.defaultDelegate
            purgeLocked()
            contexts.find(resolved, keyManagers)?.let { return it }
            val manager = trustManagerLocked(resolved)
            val context = SSLContext.getInstance("TLS")
            context.init(keyManagers, arrayOf(manager), null)
            if (lifecycle != RevoktLifecycle.CLOSED) contexts.put(resolved, keyManagers, context)
            context
        }

    /**
     * Evaluates [chain] as a handshake on `trustManager(delegate)` would, outside any handshake (spec §4
     * `Revokt.evaluate`): flow step 1 always runs, as the delegate's 2-arg `checkServerTrusted(chain, "UNKNOWN")`
     * (SunJSSE's own TLS 1.3 authType: a signature-capable key-usage check, and no endpoint identification, there being
     * no peer), and a reject there propagates the delegate's [CertificateException] unchanged, with no verdict. Then
     * flow steps 2 to 3b over that trust manager's snapshot: [host] is used for host' only; the verdict is counted on
     * [status], emitted to the listeners and measured under [shadowPolicy] as a handshake's is; it is returned, never
     * thrown. It never waits for data. A null [delegate] is the default delegate, so [trustManager]; another delegate
     * uses, and if needed creates (counting toward `maxTrustManagers`), its registry instance, as [trustManager] does,
     * with that method's throws, which come before step 1. The registry holds its instances weakly, so a caller that
     * evaluates repeatedly with a [delegate] holds `trustManager(delegate)` while it does; otherwise each call may
     * rebuild the instance and its anchor snapshot. [evaluator] shares nothing with it but the engine.
     *
     * Outside `STARTED` and under `Enforcement.OFF` there is no verdict: once step 1 returned, the call counts
     * `unevaluated[reason]` as a handshake does and throws [IllegalStateException].
     */
    @Throws(CertificateException::class)
    @JvmOverloads
    public fun evaluate(
        chain: List<X509Certificate>,
        host: String? = null,
        delegate: X509TrustManager? = null,
    ): Verdict = (if (delegate == null) trustManager else trustManager(delegate)).evaluateDirect(chain, host)

    /**
     * `trustManager(delegate)` under [lock] (spec trust-managers.md): the queues drained and cleared entries purged, then
     * the `===` instance, else a new one, checked, capped, given its snapshot in `STARTED` and only then registered.
     */
    private fun trustManagerLocked(delegate: X509TrustManager): RevoktTrustManager {
        purgeLocked()
        registry.find(delegate)?.let { return it }
        check(factoryThread !== Thread.currentThread()) { "re-entrant trustManager() from a delegate" }
        require(!config.platformTrust.requiresExtendedDelegate() || delegate is X509ExtendedTrustManager) {
            "the delegate ${delegate.javaClass.name} is not an X509ExtendedTrustManager: fronting it would " +
                "drop the platform's algorithm constraints and endpoint identification (spec §5.3)"
        }
        registry.checkCap()
        val manager = RevoktTrustManager(this, delegate)
        val isDefault = delegate === config.defaultDelegate
        if (lifecycle == RevoktLifecycle.STARTED) {
            manager.anchors =
                if (isDefault) {
                    indexed ?: trustManagerAnchors(
                        delegate,
                    ).also { indexed = it }
                } else {
                    trustManagerAnchors(delegate)
                }
        }
        registry.register(manager)
        if (isDefault) defaultTrustManager = manager
        return manager
    }

    /** Both factory queues drained (spec trust-managers.md: on every factory call), under [lock]. */
    private fun purgeLocked() {
        registry.purge()
        contexts.purge()
    }

    /**
     * The [sslContext] memo's queue drained on a loader task (spec trust-managers.md), under a `tryLock` that skips when
     * the factory lock is contended, so the loader never blocks on it.
     */
    private fun purgeContextsFromLoader() {
        if (!lock.tryLock()) return
        try {
            contexts.purge()
        } finally {
            lock.unlock()
        }
    }

    /**
     * The strict anchor snapshot over [delegate] (spec §5.1 "Anchor snapshot"), under [lock]: an empty, null or throwing
     * anchor set, or none that parses, throws [IllegalStateException]. A call back into [trustManager] from the delegate
     * throws too.
     */
    private fun trustManagerAnchors(delegate: X509TrustManager): IndexedSnapshot {
        factoryThread = Thread.currentThread()
        try {
            return AnchorSnapshots.build(config.platformTrust, delegate, nowMillis())
        } finally {
            factoryThread = null
        }
    }

    /**
     * `manager.refreshAnchors()` (spec §4): in `STARTED`, a new rebuild or [manager]'s one deferred rebuild
     * ([AnchorRefresh.request]), as a future completed on the I/O executor. Throws [IllegalStateException] in `CREATED`
     * and `CLOSED`.
     */
    @Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `refreshAnchors(): CompletableFuture<Void>`.
    internal fun refreshAnchors(manager: RevoktTrustManager): CompletableFuture<Void> {
        when (lifecycle) {
            RevoktLifecycle.CREATED -> error("refreshAnchors() before start() (spec §4)")
            RevoktLifecycle.CLOSED -> error("closed: refreshAnchors() after close() (spec §5.1)")
            RevoktLifecycle.STARTED -> Unit
        }
        return dependent(manager.refresh.request())
    }

    /**
     * Queues one anchor-snapshot rebuild on the loader (spec §5.1 "Anchor snapshot"), holding the trust manager only
     * through [manager], a [WeakReference] (trust-managers.md), so neither the task nor [future] keeps it live. Throws
     * [IllegalStateException] when no loader takes it: before `start()` or once [close] stopped it.
     */
    @Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `refreshAnchors(): CompletableFuture<Void>`.
    internal fun launchRefresh(
        manager: WeakReference<RevoktTrustManager>,
        refresh: AnchorRefresh,
        future: CompletableFuture<Void>,
    ) {
        val executor = loader ?: error("closed: no loader to rebuild the anchor snapshot on (spec §5.1)")
        // Before the task is queued, so close(), which sweeps this set after the loader stopped, sees every task the
        // stop dropped; a task queued after the stop is refused below.
        refreshes += future
        try {
            executor.execute { refreshTask(manager, refresh, future) }
        } catch (e: RejectedExecutionException) {
            refreshes -= future
            throw IllegalStateException("closed: the loader is stopped (spec §5.1)", e)
        }
    }

    /**
     * Registers a deferred `refreshAnchors()` rebuild's [future] the moment it is created (trust-managers.md "Caches"),
     * so [close] fails it with `IllegalStateException("closed")` whatever it is waiting for: its timer, or a rebuild in
     * flight that the loader's stop may drop. Throws [IllegalStateException] once [close] has cleared the loader.
     */
    @Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `refreshAnchors(): CompletableFuture<Void>`.
    internal fun trackRefresh(future: CompletableFuture<Void>) {
        // Added first, then the loader read: close() clears the loader before it sweeps this set, so a future added
        // after the sweep finds no loader here and is refused.
        refreshes += future
        if (loader == null) {
            refreshes -= future
            error("closed: no loader to rebuild the anchor snapshot on (spec §5.1)")
        }
        future.whenComplete { _, _ -> refreshes -= future }
    }

    /**
     * Sets a deferred rebuild's timer (trust-managers.md "Caches"): [task] runs on the loader's timer after
     * [delayMillis]; the loader's stop drops it, and [close] fails the future [trackRefresh] registered. Throws
     * [IllegalStateException] when no loader takes it.
     */
    internal fun deferRefresh(
        delayMillis: Long,
        task: Runnable,
    ) {
        val executor = loader ?: error("closed: no loader to rebuild the anchor snapshot on (spec §5.1)")
        try {
            config.refreshTimer.schedule(executor, delayMillis, task)
        } catch (e: RejectedExecutionException) {
            throw IllegalStateException("closed: the loader is stopped (spec §5.1)", e)
        }
    }

    /**
     * One rebuild on the loader (spec §5.1 "Anchor snapshot"): the trust manager [get][WeakReference.get] from its
     * reference, its delegate's anchors read and indexed with the factory lock not held, then the new snapshot published
     * as one reference, on the instance and, for [trustManager], for [evaluator] too, unless its `sha256` equals the
     * current one's: then the current snapshot and its id stay, so the caches are not flushed. A failed build keeps the
     * current snapshot, is logged at `WARN` and counted on the instance's status. A build that ends once [close] has
     * flipped the lifecycle publishes nothing; one that read `STARTED` just before the flip may still publish, which
     * nothing reads: handshakes in `CLOSED` stop at flow step 1, and [close] clears [indexed] only after the loader
     * stopped. The [sslContext] memo's queue is drained first, as on every loader task.
     */
    @Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `refreshAnchors(): CompletableFuture<Void>`.
    private fun refreshTask(
        manager: WeakReference<RevoktTrustManager>,
        refresh: AnchorRefresh,
        future: CompletableFuture<Void>,
    ) {
        val tm = manager.get()
        // How the rebuild ends, settled in the finally on every exit path: "closed" unless a step below says otherwise.
        var outcome: Throwable? = IllegalStateException("closed")
        var failedAtMillis: Long? = null
        try {
            if (tm == null) {
                outcome = IllegalStateException("the trust manager was collected")
                return
            }
            purgeContextsFromLoader()
            val built =
                try {
                    if (lifecycle != RevoktLifecycle.STARTED) {
                        null
                    } else {
                        AnchorSnapshots.build(config.platformTrust, tm.platformDelegate, nowMillis())
                    }
                } catch (e: VirtualMachineError) {
                    throw e
                } catch (
                    // AnchorSnapshots.build throws IllegalStateException for every non-fatal failure; anything else
                    // (a fault of revokt's own) keeps the snapshot all the same.
                    @Suppress("TooGenericExceptionCaught") t: Throwable,
                ) {
                    // A build that close() interrupted is not a failure: it ends "closed".
                    if (lifecycle == RevoktLifecycle.STARTED) {
                        runtime.log(
                            LogLevel.WARN,
                            "anchor snapshot rebuild failed; the snapshot is kept (spec §5.1)",
                            t,
                        )
                        outcome = t
                        failedAtMillis = nowMillis()
                    }
                    return
                }
            // Refresh is disabled after close() (spec §5.1): close() stops this loader before it clears anything.
            if (built == null || lifecycle != RevoktLifecycle.STARTED) return
            // The same anchor set: the current snapshot and id stay, so the caches keep their entries.
            if (tm.anchors
                    ?.snapshot
                    ?.sha256
                    ?.contentEquals(built.snapshot.sha256) != true
            ) {
                // One reference each: a handshake reads either the old snapshot and index or the new ones, never a mix.
                tm.anchors = built
                if (tm === defaultTrustManager) indexed = built
            }
            outcome = null
        } catch (
            // A fault of revokt's own (the memo purge included): the future still ends, with it.
            @Suppress("TooGenericExceptionCaught") t: Throwable,
        ) {
            outcome = t
            throw t
        } finally {
            refreshes -= future
            // Through refresh, never tm: a collected trust manager's deferred rebuild fails with this one.
            if (tm == null) {
                refresh.abandon(future, checkNotNull(outcome))
            } else {
                refresh.finish(future, outcome, failedAtMillis)
            }
        }
    }

    /**
     * Starts the instance (spec §4, §5.1 "Lifecycle"), synchronously: call it off the main thread. In order, under the
     * factory lock (the one [trustManager] takes), with `STARTING` set:
     * 1. `validate(enforcement)`: an `ERROR` throws [IllegalStateException], as [validateOrThrow] does;
     * 2. the anchor snapshot over the default delegate and its index: when [trustManager] was read before, one that
     *    cannot be built (an empty, null or throwing anchor set, or none that parses) throws [IllegalStateException]
     *    here, holding nothing; otherwise `start()` goes on with none, and [evaluator] throws until one exists (spec
     *    §5.1 "Anchor snapshot", §4 "(not a diagnostic) [0.3]"). A [trustManager] first read during steps 3 to 5 (consumer
     *    code on this thread) gets its snapshot before the flip, or `start()` throws;
     * 3. the store (§5.1, §6.5): its identity registered, where a second instance on one store in this process throws
     *    [IllegalStateException], its lock taken and held until [close], and `store.version` read; a lock another
     *    process holds, a store that cannot be opened or one of a newer layout runs the instance in memory for the life
     *    of the process, with the warning logged (`STORE_LOCKED`, `STORE_UNREADABLE`, `STORE_NEWER_LAYOUT`);
     * 4. the seed's `seed.json` header: a seed for another channel throws [IllegalStateException]
     *    (`SEED_CHANNEL_MISMATCH`);
     * 5. under `ENFORCE` with `NO_DATA` rejecting, where the seed is the only local data source and the store has no
     *    pointer and `live` that pass Load's steps 1 and 2, the seed's whole load on this thread, **with the factory lock
     *    released**, so a [trustManager] read meanwhile waits only for the lock's short holds: a seed that is absent,
     *    unreadable, or does not install throws [IllegalStateException] (`SEED_UNREADABLE`) instead of every handshake
     *    being rejected. Then the lock is taken again, and a [trustManager] created meanwhile gets its snapshot;
     * 6. the flip to `STARTED`, and one task on the loader thread `revokt-loader-<n>`: the seed's load unless step 5 ran
     *    it, then, with a fetching source, the first sync, then the data's `pending` cleared. The loader then syncs on
     *    its schedule (spec §5.1, §7.1, #147): 6 h plus a jitter of up to 36 min after a poll that did not fail, the
     *    source's backoff after one that did, every wait between 60 s and 24 h.
     *
     * A `start()` that throws leaves the instance `CREATED`, holding nothing, and may be called again; one that throws
     * after its loader started (only an `Error` can) leaves the store to the loader, and [close] releases it; a `start()`
     * before that [close] throws [IllegalStateException]. Then `start()` publishes [state] and waits for that task up to `awaitData` (a bounded wait on the task, not a readiness future).
     * It returns nothing: the start diagnostics are on [state] (spec §4), `validate()`'s `WARNING`s then the S
     * diagnostics (`SEED_PAST_REJECT_THRESHOLD` once a seed generation is live, `UNVERIFIED_REJECTS_WITH_CLASSICAL_GAP`,
     * `RULE_FLIPPED_THIS_MINOR`) on `diagnostics`, and the runtime warnings (`STORE_*`, `SEED_UNREADABLE` where it does
     * not throw) on `warnings`, each also logged.
     *
     * Idempotent: in `STARTED` it returns at once, without waiting. A second `start()` while one is in progress waits
     * for it, uninterruptibly, and then returns, or throws [IllegalStateException] with the first's throwable as its
     * cause; it never decodes the seed a second time. After [close] it throws [IllegalStateException]; one whose wait
     * sees [close] returns normally, and one whose seed decode a [close] interrupted throws `IllegalStateException
     * ("closed")`, `CLOSED`. Called from the thread of steps 1 to 5 (an engine, a seed source, a verifier or a delegate
     * calling back) or from any thread holding the factory lock, it throws [IllegalStateException].
     */
    public fun start() {
        checkNotFromStart()
        check(!lock.isHeldByCurrentThread) { "start() from a thread holding the factory lock (spec §4)" }
        val begun =
            lock.withLock {
                // STARTING: the first start() has released the lock around its seed decode. This one waits for it and
                // ends as it ended, never registering, locking or decoding a second time (spec §5.1 lifecycle).
                if (starting.awaitOther()) return
                when (lifecycle) {
                    RevoktLifecycle.CLOSED -> error("closed: start() after close() (spec §5.1)")
                    RevoktLifecycle.STARTED -> return
                    RevoktLifecycle.CREATED -> Unit
                }
                // A start() that threw after its loader started (only an Error can) left the store to that loader.
                check(loader == null) { "start() threw after its loader started: close() it (spec §5.1)" }
                val attempt = starting.begin()
                // Every step below may call consumer code (the logger, the trust store, the seed source, the engine),
                // and the lock is re-entrant: a call back into start() or close() from this thread throws instead.
                startThread = Thread.currentThread()
                var failure: Throwable? = null
                try {
                    startLocked()
                } catch (
                    // Kept for a second start() waiting on STARTING, which ends as this one did.
                    @Suppress("TooGenericExceptionCaught") t: Throwable,
                ) {
                    failure = t
                    throw t
                } finally {
                    startThread = null
                    // STARTING ends: a second start() and a close() waiting on it wake (spec §5.1 lifecycle).
                    starting.end(attempt, failure)
                }
            }
        // After the lock is released, never under it (spec §5.1).
        publish()
        join(begun.first, begun.second)
    }

    /**
     * [start]'s steps under [lock], `STARTING` set, up to the flip: the start task's latch and the flip's mark. A
     * `start()` that throws before its loader runs holds nothing: the store's lock released and its identity
     * deregistered.
     */
    private fun startLocked(): Pair<CountDownLatch, TimeMark> {
        // Once the loader runs it owns the store: only close(), after stopping the loader, releases it (spec §5.1).
        var loaderOwnsStore = false
        try {
            // The published pair, read and validated under the setters' lock: an ERROR throws, as validateOrThrow
            // does; the WARNINGs are copied in for state before the loader can publish (spec §4).
            val soleSeed =
                synchronized(setterLock) {
                    val current = settings
                    val enforcement = current.enforcement
                    val warnings =
                        checkValid(
                            validateConfiguration(config, current.policy.policy, enforcement, null),
                            enforcement,
                        )
                    settings = Settings(enforcement, current.policy, warnings)
                    soleSeed(current)
                }
            // The trust managers created before start() get their snapshots first, before the registry and the store
            // lock: one it cannot get throws here, holding nothing, and the snapshots built for the others are dropped
            // (spec §5.1 "Anchor snapshot"). Without the default one, a default trust store that yields none leaves
            // the evaluator without an index (§11's 0.2 row).
            val snapshots = LinkedHashMap<RevoktTrustManager, IndexedSnapshot>()
            snapshotsLocked(snapshots, null)
            val index =
                defaultTrustManager?.let(snapshots::get)
                    ?: runtime.anchorIndex(config.platformTrust, config.defaultDelegate, nowMillis())
            // The registry, the store lock and store.version (spec §5.1); released below if start() throws after.
            runtime.openStore()
            val step = runtime.startSeedHeader(soleSeed)
            if (step == CrliteRuntime.SeedStep.DECODE) decodeUnlocked()
            val loadSeed = step == CrliteRuntime.SeedStep.LOADER
            // A trust manager first created during the steps above (consumer code on this thread, or any thread during
            // the decode) saw CREATED and has no snapshot: it gets one before the flip, or start() throws (spec §5.1
            // lifecycle). The default delegate's reuses the evaluator's index when there is one.
            snapshotsLocked(snapshots, index)
            val evaluatorIndex = index ?: defaultTrustManager?.let(snapshots::get)
            // From here to the flip under the setters' lock: a setter that completed during the steps above, in
            // another thread, is seen here, and one after the flip validates in STARTED.
            return synchronized(setterLock) {
                check(soleSeed(settings) == soleSeed) {
                    "the enforcement or policy changed during start() so that the seed's synchronous load is now " +
                        "${if (soleSeed) "not " else ""}required (spec §4 S bullet): start() again"
                }
                val done = CountDownLatch(1)
                // The start task's first sync is queued from the flip on: a sync() then joins it (spec §4 `sync`).
                val first = if (runtime.polls) CompletableFuture<SyncResult?>() else null
                val executor = newLoader()
                try {
                    executor.execute { startTask(executor, loadSeed, done, first) }
                } catch (
                    // A loader that cannot start (no thread): start() throws, the instance stays CREATED. Under the
                    // sole-seed path the engine already holds the seed then, and the stored seed generation: a retry
                    // finds it live (storedLive), keeps serving it, and its start task skips the chain.
                    @Suppress("TooGenericExceptionCaught") t: Throwable,
                ) {
                    // A worker the refused execute started must be gone before the store is released below.
                    executor.shutdownNow()
                    awaitUninterruptibly { executor.awaitTermination(Long.MAX_VALUE, TimeUnit.NANOSECONDS) }
                    throw t
                }
                // First, so that close() stops this loader whatever throws below.
                loader = executor
                current = first
                currentExplicit = false
                loaderOwnsStore = true
                indexed = evaluatorIndex
                // Before the flip: a handshake that reads STARTED finds each instance's snapshot.
                for ((manager, snapshot) in snapshots) manager.anchors = snapshot
                startTaskDone = done
                // dataDeadline before the flip (spec §5.1 "Readiness"): a handshake that reads STARTED finds it.
                val flipped = config.timeSource.markNow()
                readiness.flipped(flipped, executor)
                lifecycle = RevoktLifecycle.STARTED
                done to flipped
            }
        } finally {
            // After the flip the loader may be writing, so close() releases the store once it has stopped.
            if (!loaderOwnsStore) releaseStore()
        }
    }

    /**
     * [start]'s snapshots, under [lock]: one per live trust manager that [snapshots] does not hold yet, in creation order,
     * the default delegate's being [defaultIndex] when there is one (spec §5.1 "Anchor snapshot"). The first that cannot
     * be built throws [IllegalStateException]; none is set on its instance here, only at the flip.
     */
    private fun snapshotsLocked(
        snapshots: MutableMap<RevoktTrustManager, IndexedSnapshot>,
        defaultIndex: IndexedSnapshot?,
    ) {
        for (manager in registry.live()) {
            if (manager in snapshots) continue
            val reused = if (manager === defaultTrustManager) defaultIndex else null
            snapshots[manager] = reused ?: trustManagerAnchors(manager.platformDelegate)
        }
    }

    /**
     * The sole-seed decode (spec §4 S bullet, §5.1 lifecycle), on [start]'s thread with the factory lock released, so a
     * [trustManager] read meanwhile blocks only for the lock's short holds, then the lock taken again. `STARTING` stays
     * set throughout. A [close] that ran meanwhile flipped the lifecycle to `CLOSED` and set the cancel flag, which the
     * install reads between `prepare` and `activate`: whether the decode stopped there (outcome (i), the prepared
     * generation closed) or had activated (outcome (ii), the generation published and left on disk), this throws
     * `IllegalStateException("closed")` once the lock is taken again, with any throw of the decode suppressed in it.
     */
    private fun decodeUnlocked() {
        var failure: Throwable? = null
        lock.unlock()
        try {
            runtime.decodeSeed(nowMillis()) { starting.cancelled }
        } catch (
            // Rethrown below, once the lock is held again, unless close() ran meanwhile.
            @Suppress("TooGenericExceptionCaught") t: Throwable,
        ) {
            failure = t
        } finally {
            lock.lock()
        }
        if (lifecycle == RevoktLifecycle.CLOSED) {
            // Not check(): the decode's own throw rides along, suppressed.
            @Suppress("UseCheckOrError")
            throw IllegalStateException("closed").also { e -> failure?.let(e::addSuppressed) }
        }
        failure?.let { throw it }
    }

    /**
     * Closes the instance (spec §5.1 `close()`); it blocks. Idempotent: a second `close()` returns once the first has
     * finished. In order: the flip to `CLOSED` (under the factory lock, so a `close()` racing [start] waits for its
     * synchronous part; one that finds [start] decoding the seed with the lock released cancels that decode and waits,
     * unconditionally, for it to end, and that [start] throws `IllegalStateException("closed")`); a pending [sync],
     * [syncAsync] or [syncBlocking] call, and a pending [resetState], [resetStateAsync] or [resetStateBlocking] call,
     * failed with `IllegalStateException("closed")`; the loader cancelled, and an in-flight install and the loader
     * thread's exit awaited, without a deadline, so the engine is never closed while it prepares or activates a generation
     * and no loader thread outlives `close()`; every dataset still `pending` published as not pending; the readiness
     * futures completed, so a handshake waiting at flow step 0 proceeds, under `ENFORCE` with no data meeting `NO_DATA`, and a
     * pending [readyFuture] fails with `IllegalStateException("closed")`; the in-flight handshakes drained, uninterruptibly; the store's lock released and its identity deregistered; the generation reference cleared; then
     * `engine.close()`,
     * always, last, in `CREATED` too (`Revokt` owns the engine). A throw from `engine.close()` is rethrown once every
     * other step has run, so an engine that did not close is never hidden (`try`-with-resources and `use {}` attach it
     * as suppressed when their body threw); a second `close()` is then a no-op. Then [status]'s counters other than
     * `unevaluated` are frozen, and [state] is published `CLOSED`, before a second `close()` waiting on this one
     * returns. Throws [IllegalStateException] on the loader thread, from [start]'s own thread, from a thread holding the
     * factory lock and from a thread with a handshake in flight (a listener on a direct executor), before doing anything.
     */
    override fun close() {
        val thread = Thread.currentThread()
        check(thread !== loaderThread) { "close() on the revokt loader thread, which it would wait for (spec §5.1)" }
        checkNotFromStart()
        check(!lock.isHeldByCurrentThread) { "close() from a thread holding the factory lock (spec §5.1)" }
        check(!handshakeGate.heldByCurrentThread()) { "close() from a thread with a handshake in flight (spec §5.1)" }
        val executor: ScheduledExecutorService?
        val first: Boolean
        val pending: List<CompletableFuture<*>>
        lock.withLock {
            first = lifecycle != RevoktLifecycle.CLOSED
            if (first) {
                lifecycle = RevoktLifecycle.CLOSED
                closing = thread
                // Every memoised context dropped; one created after this is not memoised (spec trust-managers.md).
                contexts.clear()
            }
            // STARTING (spec §5.1 lifecycle): start() has released the lock around its seed decode. Cancel it and wait,
            // unconditionally, until the decoding thread has taken the lock again and left, so that no store lock this
            // close() did not take is released and engine.close() never runs while prepare or activate does.
            if (first) starting.cancel()
            executor = loader
            loader = null
            if (first) startTaskDone?.countDown()
            pending = if (first) takePendingLocked() else emptyList()
        }
        if (!first) {
            // The closing thread itself (an engine's close() calling back) returns at once: it cannot wait for itself.
            if (thread !== closing) awaitUninterruptibly { closed.await() }
            return
        }
        // Before the loader is cancelled (spec §5.1 close()): a sync that then ends at the interrupt completes nothing.
        pending.forEach { it.completeExceptionally(IllegalStateException("closed")) }
        var failure: Throwable? = null
        try {
            try {
                executor?.let(::stop)
                // The loader has stopped, so close() is the reference's one writer: a start task it dropped before it
                // ran left every dataset pending, and a step-0 waiter woken while pending would be allowed even under
                // ENFORCE. Cleared first, it meets NO_DATA (spec §5.1 close()).
                runtime.clearPending()
            } finally {
                // Then the readiness futures, once the loader has stopped: a handshake waiting at flow step 0 proceeds,
                // and readyFuture() fails (spec §5.1). Even when stopping the loader threw, so the drain below never
                // waits out a waiter's dataDeadline.
                readiness.closed()
                // Then the in-flight handshakes, a step-0 waiter the readiness completion woke included, so none
                // evaluates after the store is released or the reference cleared, and none overlaps engine.close(),
                // even when stopping the loader threw (spec §5.1 close()).
                handshakeGate.drain()
                // The rebuilds the loader's stop dropped never run: their futures fail as a pending sync's does.
                refreshes.forEach { it.completeExceptionally(IllegalStateException("closed")) }
                refreshes.clear()
            }
            // Once the loader has stopped, so nothing writes after (spec §5.1 close()): then the reference is cleared.
            try {
                runtime.closeStore()
            } finally {
                runtime.clear()
                indexed = null
            }
        } catch (
            // Rethrown below, after engine.close(), which always runs; with engine.close()'s own throw suppressed in it.
            @Suppress("TooGenericExceptionCaught") t: Throwable,
        ) {
            failure = t
        }
        try {
            runtime.closeEngine()
        } catch (
            @Suppress("TooGenericExceptionCaught") t: Throwable,
        ) {
            failure?.addSuppressed(t) ?: run { failure = t }
        } finally {
            nextSyncAtMillis = null
            // Once the loader has stopped, so its last store failures are in: every counter but unevaluated stays here.
            counters.freeze()
            try {
                publish()
            } finally {
                closed.countDown()
            }
        }
        failure?.let { throw it }
    }

    /** [close]'s pending calls, under [lock]: the sync and the reset queued or running, each detached. */
    private fun takePendingLocked(): List<CompletableFuture<*>> =
        listOfNotNull(current, currentReset).also {
            current = null
            currentReset = null
        }

    /**
     * Syncs now (spec §4 `sync`, §5.1), ignoring the poll interval and the due-time gate, and returns how the sync
     * ended. The sync queues on the loader behind the start task and any in-flight install; under the source's
     * persisted backoff it ends `SKIPPED` with `BACKOFF`, fetching nothing. A call that arrives while a sync is queued
     * or running, the start task's first sync included, gets that sync's [SyncResult], lifting the gate for it, and
     * queues no sync of its own. The next scheduled sync is rescheduled from this one's outcome, as after a scheduled
     * sync. With no fetching source the result is `UNCHANGED`.
     *
     * Throws [IllegalStateException] in `CREATED`, after [close], and when [close] runs before the sync ends.
     * Cancelling the caller's coroutine stops its wait, never the sync.
     */
    @JvmSynthetic
    // It suspends in kotlinx.coroutines.future.await, which detekt's type resolution does not resolve.
    @Suppress("RedundantSuspendModifier")
    public suspend fun sync(): SyncResult = dependent(requestExplicit()).await()

    /**
     * [sync] as a future: a fresh one per call, completed on the I/O executor (`ioExecutor`), never on the loader, so
     * its dependent stages do not run there. Cancelling or completing it touches only this future, never the sync or
     * another call's future. [close] completes a pending one exceptionally with [IllegalStateException]. Throws
     * [IllegalStateException] at once in `CREATED` and after [close].
     */
    public fun syncAsync(): CompletableFuture<SyncResult> = dependent(requestExplicit())

    /**
     * The gated sync of the WorkManager worker and the foreground observer (spec §5.1 "The due-time gate", §3): as
     * [syncAsync], with its state checks, joining and completion, but the sync it queues is an automatic trigger, so
     * it completes with null, fetching and writing nothing, when the last success is younger than `POLL_INTERVAL` − 1 h.
     * A call that joins a queued or running sync gets that sync's end, null when the gate skipped it. A skip does not
     * move the in-process schedule. Throws [IllegalStateException] at once in `CREATED` and after [close].
     */
    @RevoktInternalApi
    public fun syncIfDue(): CompletableFuture<SyncResult?> = dependent(request(explicit = false))

    /**
     * [sync], blocking the calling thread until the sync ends. Throws [IllegalStateException] in `CREATED`, after
     * [close], when [close] runs before the sync ends, and on the loader thread, where it would wait for itself; an
     * interrupt throws [InterruptedException] and leaves the sync running.
     */
    @Throws(InterruptedException::class)
    public fun syncBlocking(): SyncResult {
        check(Thread.currentThread() !== loaderThread) {
            "syncBlocking() on the revokt loader thread, which it would wait for (spec §4)"
        }
        val future = requestExplicit()
        return try {
            future.get()
        } catch (e: ExecutionException) {
            throw e.cause ?: e
        }
    }

    /**
     * Resets the local state (spec §4 `resetState`): in `STARTED` only, on the loader after any in-flight install. Every
     * key the store lists but `store.version` is deleted (never `.lock`), `updater.json` included, so the rollback
     * watermark restarts from the seed's timestamp, or from nothing without a seed (§10). While the published generation
     * and the engine's stay live, the loader's start task runs again (the seed), then the new generation replaces the
     * old in one write, `generationEpoch++`; only when no local source yields a generation is the empty snapshot
     * published and the engine then cleared, in that order. A handshake during the reset is never `NO_DATA` while the
     * previous generation is published. With a fetching source the first sync is queued before the call completes, as
     * the start task's: an automatic trigger, which the due-time gate finds due since the success it reads was deleted,
     * and which a `sync()` from then on joins. Anchor snapshots are untouched, so the path caches keep their entries,
     * while the verdict caches miss on the new epoch. A call that arrives while a reset is queued or running gets that
     * reset's end and queues none of its own.
     *
     * Throws [IllegalStateException] in `CREATED`, after [close], when [close] runs before the reset ends, and when a
     * delete threw (nothing is then re-run and the live generation is kept). Cancelling the caller's coroutine stops
     * its wait, never the reset.
     */
    @JvmSynthetic
    // It suspends in kotlinx.coroutines.future.await, which detekt's type resolution does not resolve.
    @Suppress("RedundantSuspendModifier")
    public suspend fun resetState() {
        dependent(requestReset()).await()
    }

    /**
     * [resetState] as a future: a fresh one per call, completed on the I/O executor (`ioExecutor`), never on the loader,
     * so its dependent stages do not run there. Cancelling or completing it touches only this future. [close] completes
     * a pending one exceptionally with `IllegalStateException("closed")`. Throws [IllegalStateException] at once in
     * `CREATED` and after [close].
     */
    @Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `resetStateAsync(): CompletableFuture<Void>`.
    public fun resetStateAsync(): CompletableFuture<Void> = dependent(requestReset())

    /**
     * [resetState], blocking the calling thread until the reset ends. Throws [IllegalStateException] as [resetState]
     * does, and on the loader thread, where it would wait for itself; an interrupt throws [InterruptedException] and
     * leaves the reset running.
     */
    @Throws(InterruptedException::class)
    public fun resetStateBlocking() {
        check(Thread.currentThread() !== loaderThread) {
            "resetStateBlocking() on the revokt loader thread, which it would wait for (spec §4)"
        }
        val future = requestReset()
        try {
            future.get()
        } catch (e: ExecutionException) {
            throw e.cause ?: e
        }
    }

    /**
     * The reset a `resetState()` call gets (spec §4): in `STARTED`, the reset queued or running, or else a new one queued
     * on the loader, behind the start task and any in-flight install. Throws [IllegalStateException] in `CREATED` and
     * `CLOSED`.
     */
    @Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `resetStateAsync(): CompletableFuture<Void>`.
    private fun requestReset(): CompletableFuture<Void> =
        lock.withLock {
            when (lifecycle) {
                RevoktLifecycle.CREATED -> error("resetState() before start() (spec §4)")
                RevoktLifecycle.CLOSED -> error("closed: resetState() after close() (spec §4)")
                RevoktLifecycle.STARTED -> Unit
            }
            currentReset ?: run {
                val executor = checkNotNull(loader) { "no loader in STARTED" }
                val future = CompletableFuture<Void>()
                executor.execute { resetTask(executor, future) }
                currentReset = future
                future
            }
        }

    /**
     * One reset on the loader (spec §4 `resetState`): the runtime's ([CrliteRuntime.reset]), then, with a fetching
     * source, the first sync queued ([queueFirstSync]), [state] published and [future] completed, in `finally`s, so a
     * fatal error, rethrown last, never leaves a caller waiting. Another `resetState()` from the moment [future] is
     * detached queues a reset of its own.
     */
    @Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `resetStateAsync(): CompletableFuture<Void>`.
    private fun resetTask(
        executor: ScheduledExecutorService,
        future: CompletableFuture<Void>,
    ) {
        var end: ResetEnd? = null
        var fatal: Throwable? = null
        purgeContextsFromLoader()
        try {
            end = runtime.reset(::nowMillis)
            fatal = end.fatal
        } catch (e: VirtualMachineError) {
            fatal = e
        } finally {
            try {
                if (runtime.polls) queueFirstSync(executor)
            } finally {
                finishReset(future, end, fatal)
            }
        }
        fatal?.let {
            // The loader's task swallows what it throws: this line is the error's only trace.
            runtime.log(LogLevel.ERROR, "the reset task threw a fatal error, rethrown", it)
            throw it
        }
    }

    /**
     * A reset's end on the loader: [future] detached, so a `resetState()` from here on queues a reset of its own, then
     * [state] published, then [future] completed, in a `finally`: normally when the runtime reset ([end] with no
     * failure), else with the failure, or the [fatal] error, or an `IllegalStateException` when the reset never ended.
     */
    @Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `resetStateAsync(): CompletableFuture<Void>`.
    private fun finishReset(
        future: CompletableFuture<Void>,
        end: ResetEnd?,
        fatal: Throwable?,
    ) {
        lock.withLock { if (currentReset === future) currentReset = null }
        try {
            publish()
        } finally {
            val failure = end?.failure ?: fatal
            when {
                end != null && end.failure == null -> {
                    future.complete(null)
                }

                failure != null -> {
                    future.completeExceptionally(failure)
                }

                else -> {
                    future.completeExceptionally(
                        IllegalStateException("the reset did not end; the cause is logged"),
                    )
                }
            }
        }
    }

    /**
     * The reset's first sync (spec §4 `resetState`: "schedules the first sync before completing"), queued on the loader
     * as the start task's is: an automatic trigger, so the due-time gate reads it (§5.1), and a `sync()` joins it. A sync
     * already queued is that first sync; nothing is queued after [close].
     */
    private fun queueFirstSync(executor: ScheduledExecutorService) {
        lock.withLock {
            if (lifecycle == RevoktLifecycle.CLOSED || current != null) return
            val future = CompletableFuture<SyncResult?>()
            try {
                executor.execute { queuedSync(executor, future) }
            } catch (
                // close() shut the loader down: nothing runs after close() (spec §5.1).
                @Suppress("SwallowedException") e: RejectedExecutionException,
            ) {
                return
            }
            current = future
            currentExplicit = false
        }
    }

    /**
     * The test-data hook (spec testing.md, `FakeRevokt.setRevoked`): on the loader, after any in-flight task, [install]
     * replaces the engine's own data and returns its generation id, which is then published as the `CRLITE` generation
     * at the clock's reading with `generationEpoch++` (the runtime's `publishTestGeneration`), and [state] is published
     * again; returns once both are. Nothing else moves: no store write, seed, pin, rollback floor or `updater.json`, no
     * `SyncResult` and no event. No production path calls it.
     *
     * The checks run in this order: [IllegalArgumentException] first, before any lifecycle check, when the engine is not
     * revokt-testing's ([TestDataEngine]) or reads a filter format, so a production instance never takes test data; then
     * [IllegalStateException] outside `STARTED` and on the loader thread. A check [install] itself makes runs on the
     * loader, after those. [IllegalStateException] also when [close] runs before the publish; what [install] throws
     * propagates, with nothing published. An interrupt while waiting throws [InterruptedException] and leaves the task
     * queued: the generation may still be published after the call threw.
     */
    @RevoktInternalApi
    @Suppress("ForbiddenVoid") // The loader task's future: CompletableFuture<Void>, as a rebuild's.
    @Throws(InterruptedException::class)
    public fun publishTestGeneration(install: (TestDataEngine) -> String) {
        runtime.testDataEngine(config.engineFormats)
        check(Thread.currentThread() !== loaderThread) {
            "publishTestGeneration() on the revokt loader thread, which it would wait for (spec testing.md)"
        }
        val future = CompletableFuture<Void>()
        lock.withLock {
            when (lifecycle) {
                RevoktLifecycle.CREATED -> error("test data before start() (spec testing.md)")
                RevoktLifecycle.CLOSED -> error("closed: test data after close() (spec testing.md)")
                RevoktLifecycle.STARTED -> Unit
            }
            val executor = checkNotNull(loader) { "no loader in STARTED" }
            // As a rebuild's: close() fails it once the loader's stop has dropped it.
            refreshes += future
            future.whenComplete { _, _ -> refreshes -= future }
            try {
                executor.execute { testGenerationTask(install, future) }
            } catch (e: RejectedExecutionException) {
                refreshes -= future
                throw IllegalStateException("closed: the loader is stopped (spec §5.1)", e)
            }
        }
        try {
            future.get()
        } catch (e: ExecutionException) {
            throw e.cause ?: e
        }
    }

    /**
     * [publishTestGeneration]'s task on the loader: the memo's queue drained, as on every loader task, then the engine's
     * data replaced and its generation published at one clock reading, then [state]; [future] completes either way, a
     * fatal error rethrown after it.
     */
    @Suppress("ForbiddenVoid", "TooGenericExceptionCaught") // Any throwable goes to the caller through [future].
    private fun testGenerationTask(
        install: (TestDataEngine) -> String,
        future: CompletableFuture<Void>,
    ) {
        try {
            purgeContextsFromLoader()
            runtime.publishTestGeneration(config.engineFormats, nowMillis(), install)
            publish()
            future.complete(null)
        } catch (e: VirtualMachineError) {
            future.completeExceptionally(e)
            throw e
        } catch (t: Throwable) {
            future.completeExceptionally(t)
        }
    }

    /**
     * The V diagnostics of spec §4 for [enforcement] and the current [policy]: the configuration's, then, in `STARTED`,
     * `NO_DATA_AT_FLIP`, then the policy's, then the I/O dispatcher's. An `ERROR` is possible only under
     * [Enforcement.ENFORCE]; under [Enforcement.OFF] every diagnostic is a `WARNING`. Tests and consumers match on the
     * code, never on the message.
     */
    public fun validate(enforcement: Enforcement): List<PolicyDiagnostic> = validatePair(policy, enforcement)

    /**
     * [validate], throwing [IllegalStateException] when any diagnostic is an `ERROR`, with every `ERROR` in the message;
     * `WARNING`s alone return normally.
     */
    public fun validateOrThrow(enforcement: Enforcement) {
        checkValid(validate(enforcement), enforcement)
    }

    /** Throws as [validateOrThrow] does when [diagnostics] hold an `ERROR`; returns their `WARNING`s. */
    private fun checkValid(
        diagnostics: List<PolicyDiagnostic>,
        enforcement: Enforcement,
    ): List<PolicyDiagnostic> {
        val errors = diagnostics.filter { it.severity == Severity.ERROR }
        check(errors.isEmpty()) {
            "the configuration is invalid under $enforcement: " +
                errors.joinToString("; ") { "${it.code}: ${it.message}" }
        }
        return diagnostics.filter { it.severity == Severity.WARNING }
    }

    /**
     * Publishes [state] (spec §4) from what the runtime and this instance hold now, the published (enforcement, policy)
     * pair included; in `CREATED` only a setter calls it. The ages and the time-based conditions are at the last clock reading ([lastNowMillis], the
     * step's own: a publish reads no clock of its own). Never under the start lock: [updateAndGet] recomputes until no other
     * publish raced it, so a state computed earlier never replaces a later one, and a collector that runs inline holds
     * no lock of revokt's. A throw is logged, and a fatal error rethrown.
     */
    private fun publish() {
        var ready = false
        try {
            ready =
                published
                    .updateAndGet {
                        val current = settings
                        runtime.state(
                            lifecycle,
                            current.enforcement,
                            current.configuration,
                            nextSyncAtMillis,
                            lastNowMillis,
                            current.policy.policy,
                        )
                    }.ready
            // The listeners get the value the flow holds now: a later publish that raced this one stays last.
            runtime.listeners.publishState { published.value }
        } catch (e: VirtualMachineError) {
            throw e
        } catch (
            // The state stays as it was; the caller's step (a sync's result, close()) must still complete.
            @Suppress("TooGenericExceptionCaught") t: Throwable,
        ) {
            runtime.log(LogLevel.ERROR, "publishing the state threw", t)
        }
        // On its own, so neither it nor the state's publish skips the other: flow step 0's future once the published
        // snapshot leaves no dataset pending, so a handshake it wakes reads that snapshot, and readyFuture()'s once the
        // state is first ready (spec §5.1 "Readiness", §4).
        try {
            readiness.published(lifecycle == RevoktLifecycle.STARTED && !runtime.anyPending(), ready)
        } catch (e: VirtualMachineError) {
            throw e
        } catch (
            @Suppress("TooGenericExceptionCaught") t: Throwable,
        ) {
            runtime.log(LogLevel.ERROR, "completing the readiness futures threw", t)
        }
    }

    /**
     * The store's lock released and its identity deregistered after a `start()` that threw (spec §5.1: it holds
     * nothing); a release that throws is logged, so the start's own throwable is the one that propagates.
     */
    private fun releaseStore() {
        try {
            runtime.closeStore()
        } catch (
            @Suppress("TooGenericExceptionCaught") e: Exception,
        ) {
            runtime.log(LogLevel.WARN, "releasing the store after a failed start() threw", e)
        }
    }

    /**
     * The sole-seed `ENFORCE` configuration (spec §4 S bullet) for [settings]' pair: `ENFORCE`, `NO_DATA` rejecting,
     * and a seed, which in 0.2 is always the only local data source (the store is in memory, fresh at every build).
     */
    private fun soleSeed(settings: Settings): Boolean =
        settings.enforcement == Enforcement.ENFORCE &&
            settings.policy.policy.outcome(Rule.NO_DATA) == Outcome.REJECT &&
            config.seed != null

    /** [start]'s wait for the start task: up to `awaitData` from the flip, measured on the configured time source. */
    private fun join(
        done: CountDownLatch,
        flipped: TimeMark,
    ) {
        val remaining = config.awaitDataMillis - flipped.elapsedNow().inWholeMilliseconds
        if (remaining <= 0) return
        try {
            done.await(remaining, TimeUnit.MILLISECONDS)
        } catch (
            // The caller asked to stop waiting: start() returns, STARTED, with its interrupt kept.
            @Suppress("SwallowedException") e: InterruptedException,
        ) {
            Thread.currentThread().interrupt()
        }
    }

    /**
     * The next sync on [executor], at [atMillis] (a wall-clock time the runtime returned; null after a sync step that
     * threw, which retries in 15 min), as a delay clamped to 60 s to 24 h and waited on the loader's monotonic timer
     * ([PollTimer]). Nothing is scheduled after [close]: its flip is read here, and a timer it has already shut down
     * refuses the task, which is dropped. A clock that throws here retries in 15 min too; a fatal error from it is
     * rethrown once the next sync is scheduled.
     */
    private fun reschedule(
        executor: ScheduledExecutorService,
        atMillis: Long?,
    ) {
        if (lifecycle == RevoktLifecycle.CLOSED) return
        var fatal: Throwable? = null
        // A consumer clock that throws: retry in 15 min, as after a sync that threw.
        val retry = runtime.delayMillis(runtime.retryAtMillis(0), 0)
        // The wall-clock time of the next sync, for state; null when the clock threw.
        var at: Long? = null
        val delay =
            try {
                val now = nowMillis()
                runtime.delayMillis(atMillis ?: runtime.retryAtMillis(now), now).also { at = saturatedAdd(now, it) }
            } catch (e: VirtualMachineError) {
                fatal = e
                retry
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                runtime.log(LogLevel.ERROR, "the clock was interrupted", e)
                retry
            } catch (
                @Suppress("TooGenericExceptionCaught") t: Throwable,
            ) {
                runtime.log(LogLevel.ERROR, "the clock threw", t)
                retry
            }
        lock.withLock {
            // Read again under the lock that close() flips it under: nothing is scheduled after close() (spec §5.1).
            if (lifecycle != RevoktLifecycle.CLOSED) {
                // One sync scheduled at a time: an explicit sync's reschedule supersedes the one it found.
                val token = ++scheduleToken
                scheduled?.cancel(false)
                scheduled =
                    try {
                        config.pollTimer.schedule(executor, delay) { scheduledSync(executor, token) }.also {
                            nextSyncAtMillis = at
                        }
                    } catch (
                        // close() shut the loader down after the flip was read: nothing runs after close() (spec §5.1).
                        @Suppress("SwallowedException") e: RejectedExecutionException,
                    ) {
                        // Dropped.
                        nextSyncAtMillis = null
                        null
                    }
            }
        }
        fatal?.let { throw it }
    }

    /**
     * The loader's start task (spec §5.1 "one loader task"): the runtime's, publishing [state] after its store step,
     * then the next sync scheduled, [state] published, [start]'s join released ([done]) and the first sync's result
     * delivered to the `sync()` calls that joined it ([first]), in `finally`s, so that a fatal error, rethrown last, never ends the schedule (#147, §6.5) or
     * leaves a caller waiting.
     */
    private fun startTask(
        executor: ScheduledExecutorService,
        loadSeed: Boolean,
        done: CountDownLatch,
        first: CompletableFuture<SyncResult?>?,
    ) {
        var end: CrliteRuntime.StartTaskEnd? = null
        var fatal: Throwable? = null
        purgeContextsFromLoader()
        try {
            end = runtime.startTaskWithSync(loadSeed, ::publish, { gateHolds(first) }, ::nowMillis)
            fatal = end.fatal
        } catch (e: VirtualMachineError) {
            fatal = e
        } finally {
            try {
                if (runtime.polls) reschedule(executor, end?.nextAtMillis)
            } finally {
                // start()'s join ends once the task's final state is published, so start() then reads it on state.
                publishThenFinish(first, end?.firstSync, end?.notRun ?: fatal, done::countDown, end?.skipped == true)
            }
        }
        fatal?.let {
            // The loader's task swallows what it throws: this line is the error's only trace.
            runtime.log(LogLevel.ERROR, "the start task threw a fatal error, rethrown", it)
            throw it
        }
    }

    /**
     * A scheduled sync, when its timer fires (spec §5.1 "The sync schedule"): it runs as the sync a `sync()` call has
     * queued, if one has, so the call gets its result ([current]), and runs nothing when a later sync's reschedule
     * superseded it ([token]) or after [close].
     */
    private fun scheduledSync(
        executor: ScheduledExecutorService,
        token: Long,
    ) {
        val future =
            lock.withLock {
                if (token != scheduleToken || lifecycle == RevoktLifecycle.CLOSED) return
                current ?: CompletableFuture<SyncResult?>().also {
                    current = it
                    currentExplicit = false
                }
            }
        runSync(executor, future, scheduled = true)
    }

    /**
     * The sync a `sync()` or `syncIfDue()` call queued ([request]); nothing when a sync that started first ran it, or
     * [close] completed it.
     */
    private fun queuedSync(
        executor: ScheduledExecutorService,
        future: CompletableFuture<SyncResult?>,
    ) {
        if (lock.withLock { current !== future }) return
        runSync(executor, future, scheduled = false)
    }

    /**
     * Whether the due-time gate's skip of [future] stands (spec §5.1): false when an explicit `sync()` queued or joined
     * it, which lifts the gate; otherwise [future] is detached first, under the lock an explicit call joins under, so a
     * `sync()` from here on queues a sync of its own.
     */
    private fun gateHolds(future: CompletableFuture<SyncResult?>?): Boolean =
        lock.withLock {
            if (future != null && current === future) {
                if (currentExplicit) return false
                current = null
            }
            true
        }

    /**
     * One sync on the loader (spec §5.1, #147), scheduled or explicit, then the next one scheduled from its outcome,
     * [state] published and its result delivered to [future], in `finally`s, so that a fatal error, which the runtime
     * returns and this rethrows last, never ends the schedule; the runtime restores an interrupt it absorbed. A clock
     * that throws before the sync is a logged failure, retried in 15 min, and [future] fails with its throwable (no
     * sync ran, so there is no result); a fatal error is logged and rethrown. The due-time gate is read first, at the
     * sync's clock read, and lifted when an explicit `sync()` queued or joined [future] ([gateHolds]): a skip runs
     * nothing and completes [future] with null; a [scheduled] one is rescheduled at the success + `POLL_INTERVAL` plus
     * the jitter, while a `syncIfDue()` one leaves the schedule as it is.
     */
    private fun runSync(
        executor: ScheduledExecutorService,
        future: CompletableFuture<SyncResult?>,
        scheduled: Boolean,
    ) {
        var step: CrliteRuntime.SyncStep? = null
        var failure: Throwable? = null
        var skipUntil: Long? = null
        purgeContextsFromLoader()
        try {
            val now = nowMillis()
            skipUntil = runtime.skipUntilMillis(now) { gateHolds(future) }
            if (skipUntil == null) step = runtime.syncStep(now)
        } catch (e: VirtualMachineError) {
            // The loader's task swallows what it throws: this line is the error's only trace.
            runtime.log(LogLevel.ERROR, "the sync task threw a fatal error, rethrown", e)
            failure = e
        } catch (e: InterruptedException) {
            // A consumer clock's: logged, the interrupt restored, retried in 15 min.
            Thread.currentThread().interrupt()
            runtime.log(LogLevel.ERROR, "the clock was interrupted before the sync", e)
            // Not an InterruptedException: the callers' threads were not interrupted.
            failure = IllegalStateException("the clock was interrupted before the sync", e)
        } catch (
            // A consumer clock that throws: logged and retried in 15 min (the runtime catches the sync's own).
            @Suppress("TooGenericExceptionCaught") t: Throwable,
        ) {
            runtime.log(LogLevel.ERROR, "the clock threw before the sync", t)
            failure = t
        } finally {
            try {
                when {
                    !runtime.polls -> Unit
                    skipUntil == null -> reschedule(executor, step?.nextAtMillis)
                    scheduled -> reschedule(executor, skipUntil)
                }
            } finally {
                publishThenFinish(future, step?.result, failure, skipped = skipUntil != null)
            }
        }
        (step?.fatal ?: failure as? VirtualMachineError)?.let { throw it }
    }

    /**
     * A sync's end on the loader: [future] detached, so a `sync()` from here on queues a sync of its own, then [state]
     * published, then [released] and [finish], in a `finally`: a caller of `sync()`, or of `start()` whose join
     * [released] ends, reads the result on [state] once the call returns. Only [state] is published when nothing joined
     * ([future] null). A sync the due-time gate [skipped] completes [future] with null.
     */
    private fun publishThenFinish(
        future: CompletableFuture<SyncResult?>?,
        result: SyncResult?,
        error: Throwable?,
        released: () -> Unit = {},
        skipped: Boolean = false,
    ) {
        future?.let(::detach)
        try {
            publish()
        } finally {
            released()
            future?.let { finish(it, result, error, skipped) }
        }
    }

    /**
     * Delivers a sync's [result] to [future], null when the due-time gate [skipped] it, or [error] when no sync ran;
     * first, [future] stops being the sync a `sync()` call joins. On the loader: [future] is internal, and every
     * caller's future is completed on the I/O executor ([dependent]).
     */
    private fun finish(
        future: CompletableFuture<SyncResult?>,
        result: SyncResult?,
        error: Throwable?,
        skipped: Boolean,
    ) {
        detach(future)
        if (skipped && result == null && error == null) {
            future.complete(null)
        } else if (result != null) {
            future.complete(result)
        } else {
            future.completeExceptionally(error ?: IllegalStateException("the sync did not run; the cause is logged"))
        }
    }

    /** [future] stops being the sync a `sync()` call joins: the sync has ended, and a later call queues its own. */
    private fun detach(future: CompletableFuture<SyncResult?>) {
        lock.withLock { if (current === future) current = null }
    }

    /**
     * The sync a `sync()` call gets (spec §4 `sync`, §5.1): in `STARTED`, the sync queued or running, the start task's
     * first sync included, or else a new one queued on the loader, behind the start task and any in-flight install.
     * An [explicit] call lifts the due-time gate for the sync it queues or joins; `syncIfDue()`'s does not. Throws
     * [IllegalStateException] in `CREATED` and `CLOSED`.
     */
    private fun request(explicit: Boolean): CompletableFuture<SyncResult?> =
        lock.withLock {
            when (lifecycle) {
                RevoktLifecycle.CREATED -> error("sync() before start() (spec §4)")
                RevoktLifecycle.CLOSED -> error("closed: sync() after close() (spec §4)")
                RevoktLifecycle.STARTED -> Unit
            }
            current?.also { if (explicit) currentExplicit = true } ?: run {
                val executor = checkNotNull(loader) { "no loader in STARTED" }
                val future = CompletableFuture<SyncResult?>()
                executor.execute { queuedSync(executor, future) }
                current = future
                currentExplicit = explicit
                future
            }
        }

    /**
     * An explicit sync's [request]: never gated, so it ends with a [SyncResult] or the internal future's own exception,
     * passed on unwrapped.
     */
    private fun requestExplicit(): CompletableFuture<SyncResult> {
        val future = CompletableFuture<SyncResult>()
        request(explicit = true).whenComplete { result, error ->
            when {
                error != null -> future.completeExceptionally(error)
                result == null -> future.completeExceptionally(IllegalStateException("an explicit sync was gated"))
                else -> future.complete(result)
            }
        }
        return future
    }

    /**
     * A fresh future completed from [inner] on the I/O executor (spec §4: `ioExecutor.execute { future.complete(v) }`),
     * so its dependent stages never run on the loader, and a caller's `cancel()` or `complete()` touches only its own.
     */
    private fun <T> dependent(inner: CompletableFuture<T>): CompletableFuture<T> {
        val future = CompletableFuture<T>()
        inner.whenComplete { result, error ->
            onIo { if (error == null) future.complete(result) else future.completeExceptionally(error) }
        }
        return future
    }

    /**
     * Runs [task] on the I/O executor, never on the loader (spec §4): an executor that runs it inline on the loader
     * (`Dispatchers.Unconfined`, which `validate()` warns of) hands it to the common pool, and so does one that throws,
     * a refusal or kotlinx's `DispatchException` alike, which is logged. A fatal error from the executor propagates.
     */
    private fun onIo(task: Runnable) {
        val offLoader = Runnable { if (Thread.currentThread() === loaderThread) commonPool(task) else task.run() }
        try {
            ioExecutor.execute(offLoader)
        } catch (e: VirtualMachineError) {
            throw e
        } catch (
            // Any non-fatal throw: the caller's future must still complete, so the task goes to the common pool.
            @Suppress("TooGenericExceptionCaught") t: Throwable,
        ) {
            runtime.log(LogLevel.WARN, "the I/O executor threw on a sync() completion; it runs on the common pool", t)
            commonPool(task)
        }
    }

    /** [task] on the common pool, or, if even that refuses it, on this thread: a caller's future always completes. */
    private fun commonPool(task: Runnable) {
        try {
            ForkJoinPool.commonPool().execute(task)
        } catch (
            @Suppress("SwallowedException") e: RejectedExecutionException,
        ) {
            task.run()
        }
    }

    /**
     * Cancels [executor] and waits for it, uninterruptibly: an in-flight install ends before the engine closes. Then
     * waits for the loader thread to exit, which a pool that has terminated has signalled before its worker leaves, so
     * no loader thread outlives [close] (spec §5.1).
     */
    private fun stop(executor: ScheduledExecutorService) {
        executor.shutdownNow()
        awaitUninterruptibly { executor.awaitTermination(Long.MAX_VALUE, TimeUnit.NANOSECONDS) }
        loaderThread?.let { thread -> awaitUninterruptibly { thread.join() } }
    }

    /**
     * The loader: one daemon thread `revokt-loader-<build sequence>` (spec §5.1), started by its first task, which also
     * waits the schedule's delays. A cancelled sync leaves its queue, and `shutdownNow()` drops the queued one.
     */
    private fun newLoader(): ScheduledExecutorService {
        val probe = config.loaderProbe
        lateinit var pool: ScheduledThreadPoolExecutor
        pool =
            ScheduledThreadPoolExecutor(1) { worker ->
                val body =
                    if (probe == null) {
                        worker
                    } else {
                        // shutdownNow() does not interrupt a worker whose runWorker has not begun (its state is still -1).
                        // The worker runs even if the probe throws, or the pool would never terminate.
                        Runnable {
                            try {
                                probe(pool)
                            } finally {
                                worker.run()
                            }
                        }
                    }
                Thread(body, "revokt-loader-${config.sequence}").also {
                    it.isDaemon = true
                    loaderThread = it
                }
            }.apply {
                removeOnCancelPolicy = true
                executeExistingDelayedTasksAfterShutdownPolicy = false
                continueExistingPeriodicTasksAfterShutdownPolicy = false
            }
        return pool
    }

    private fun checkNotFromStart(what: String = "start()/close()") {
        check(Thread.currentThread() !== startThread) { "re-entrant $what from the start() thread" }
    }

    /** The wall clock, kept as [lastNowMillis] for [publish]. */
    private fun nowMillis(): Long =
        config.clock
            .now()
            .toEpochMilliseconds()
            .also { lastNowMillis = it }

    override fun toString(): String =
        "Revokt(channel=${config.channel}, enforcement=${settings.enforcement}, engine=${config.engineName})"

    public companion object {
        /** A builder with every default of spec §4. */
        @JvmStatic
        public fun builder(): Builder = Builder()
    }

    /**
     * Supplies the instance a background trigger syncs (spec §4 `Revokt.Provider`): the §5.2 lifecycle observer
     * (`RevoktAndroid.observeLifecycle`) and the WorkManager worker call [revokt] at each run. It may return a `CREATED`
     * instance, which the trigger starts itself, or a `STARTED` one; a direct `sync()` in `CREATED` or after [close]
     * throws [IllegalStateException]. It must return the same instance on every call, the app's one per store: a new
     * instance per call fails to start on a persistent store, which one started instance already holds, and on
     * `inMemory()` starts one more instance and loader thread at every run, none of them closed.
     */
    public fun interface Provider {
        /** The instance to sync, `CREATED` or `STARTED`. */
        public fun revokt(): Revokt
    }

    /**
     * The configuration surface of spec §4. Every method returns this builder; arguments are checked when [build] runs,
     * except a negative duration, which throws [IllegalArgumentException] at once.
     *
     * Defaults: no channel, no fetching source (a library never opens the network unasked), the seed
     * `SeedSource.bundled()` resolved for the channel at [build], `JcaSignatureVerifier()`, the Kotlin revocation
     * engine, `Clock.System`, `RevoktLoggers.jul()` (`RevoktAndroid.logger()` where revokt-android resolves),
     * [RevoktPolicy.DEFAULT], [Enforcement.ENFORCE], a 2 s readiness deadline (spec §5.1: fixed on the JVM),
     * `Dispatchers.IO`, the `RevoktLimits` caps, `JdkHttpFetcher()` (on Android `OkHttpFetcher` or `AndroidHttpFetcher`,
     * [http]) and the PKIX fallback enabled, and a fresh `RevoktStorage.inMemory()` store at each [build].
     */
    @Suppress("TooManyFunctions") // One method per spec §4 builder member.
    public class Builder internal constructor() {
        /** The CRLite channel (spec §4, §7.2); mandatory whenever a CRLite source, a seed included, is configured. */
        @get:JvmSynthetic @set:JvmSynthetic
        public var channel: CrliteChannel? = null

        internal var remoteSettings: MozillaRemoteSettings? = null
            private set

        /** The configured seed; null means the default, `SeedSource.bundled()`, created at [build]. */
        internal var seed: SeedSource? = null
            private set

        private var verifier: SignatureVerifier? = null

        /** Verifies certificate signatures; default `JcaSignatureVerifier()`, created at the first read or at [build]. */
        @get:JvmSynthetic @set:JvmSynthetic
        public var signatureVerifier: SignatureVerifier
            get() = verifier ?: JcaSignatureVerifier().also { verifier = it }
            set(value) {
                verifier = value
            }

        /** The injected engine (spec §3.2 "Seam"); null means a fresh Kotlin engine at each [build]. */
        @RevoktInternalApi
        @get:JvmSynthetic
        @set:JvmSynthetic
        public var revocationEngine: RevocationEngine? = null

        /** The wall clock: staleness, the sync schedule and `nowMillis` when a request has none. */
        @get:JvmSynthetic @set:JvmSynthetic
        public var clock: Clock = Clock.System

        /** The monotonic source for deadlines; internal, a test seam. */
        internal var timeSource: TimeSource = TimeSource.Monotonic

        /** Where the loader waits for its next sync (#147): the loader's own timer; internal, a test seam. */
        internal var pollTimer: PollTimer = PollTimer.LOADER

        /** Where a deferred `refreshAnchors()` rebuild waits (spec trust-managers.md): the loader's timer; a test seam. */
        internal var refreshTimer: PollTimer = PollTimer.LOADER

        /** The sync schedule's jitter source (#147); internal, a test seam. */
        internal var random: Random = Random.Default

        /**
         * Run on the loader thread, with the loader, before the thread takes its first task; null outside tests. A test
         * seam: a probe that holds the thread until the loader is shut down lets `close()` drop the start task unrun.
         */
        internal var loaderProbe: ((ScheduledExecutorService) -> Unit)? = null

        /**
         * Where the instance keeps its store (spec §3, §6.5): `JvmStorage.directory(…)` for a durable one. Null, the
         * default, means a fresh `RevoktStorage.inMemory()` at each [build], so two builds never share a store; with a
         * fetching source, `validate()` warns for any in-memory store (`IN_MEMORY_STORE_WITH_FETCHING_SOURCE`). One
         * storage serves one started instance at a time: a second `start()` on it in the process throws.
         */
        @get:JvmSynthetic @set:JvmSynthetic
        public var storage: RevoktStorage? = null

        private var trust: PlatformTrust? = null

        /**
         * The platform's TLS stack as revokt reads it (spec §3, §4, §5.2, §5.3). Default: auto-detected at the first read
         * or at [build], `AndroidPlatformTrust()` on an Android runtime (`android.os.Build` resolving with
         * `Build.VERSION.SDK_INT > 0`), else `JvmPlatformTrust()`. On an Android runtime [build] throws
         * `IllegalArgumentException` naming `PLATFORM_TRUST_MISMATCH` for any other, the default included when
         * revokt-android is not on the class path, and `STORAGE_UNSET` when [storage] is not set.
         */
        @get:JvmSynthetic @set:JvmSynthetic
        public var platformTrust: PlatformTrust
            get() = trust ?: AndroidRuntime.detect().also { trust = it }
            set(value) {
                trust = value
                // A default http chosen for the previous platform trust is chosen again; an explicit one stays.
                if (!explicitHttp) fetcher = null
            }

        private var log: RevoktLogger? = null

        /**
         * Where revokt logs (spec §3 `RevoktLogger`). Default: chosen at the first read or at [build],
         * `RevoktAndroid.logger()` (`android.util.Log`, tag `revokt`) when revokt-android resolves by class name, else
         * `RevoktLoggers.jul()`.
         */
        @get:JvmSynthetic @set:JvmSynthetic
        public var logger: RevoktLogger
            get() = log ?: AndroidRuntime.defaultLogger().also { log = it }
            set(value) {
                log = value
            }

        @get:JvmSynthetic @set:JvmSynthetic
        public var policy: RevoktPolicy = RevoktPolicy.DEFAULT

        @get:JvmSynthetic @set:JvmSynthetic
        public var enforcement: Enforcement = Enforcement.ENFORCE

        /** The policy measured beside [policy], never enforced (spec §4 `shadowPolicy`); default null, none. */
        @get:JvmSynthetic @set:JvmSynthetic
        public var shadowPolicy: RevoktPolicy? = null

        internal var awaitDataMillis: Long = AWAIT_DATA_MILLIS
            private set

        /**
         * Where fetches run (spec §4). It must not run tasks inline: an inline dispatcher runs each fetch on the loader
         * thread, before the per-fetch timeout can apply, and `validate()` warns for `Dispatchers.Unconfined`.
         */
        @get:JvmSynthetic @set:JvmSynthetic
        @Suppress("InjectDispatcher") // The builder is the injection point; Dispatchers.IO is §4's default.
        public var ioDispatcher: CoroutineDispatcher = Dispatchers.IO

        private var fetcher: HttpFetcher? = null

        /** Whether [http] was set, so a [platformTrust] change keeps it. */
        private var explicitHttp = false

        /**
         * The transport every fetching source fetches through (spec §3 `HttpFetcher`, §4 `http`). Default: chosen at the
         * first read or at [build] from [platformTrust], and again after a [platformTrust] change; with `AndroidPlatformTrust`, `OkHttpFetcher` over a fresh
         * `OkHttpClient()` when revokt-okhttp resolves by class name, else `AndroidHttpFetcher()` from revokt-android;
         * otherwise `JdkHttpFetcher()`.
         */
        @get:JvmSynthetic @set:JvmSynthetic
        public var http: HttpFetcher
            get() = fetcher ?: AndroidRuntime.defaultHttp(platformTrust).also { fetcher = it }
            set(value) {
                fetcher = value
                explicitHttp = true
            }

        internal var maxFilterBytes: Long = RevoktLimits.MAX_FILTER_BYTES
            private set
        internal var maxJsonBytes: Long = RevoktLimits.MAX_JSON_BYTES
            private set
        internal var maxX5uBytes: Long = RevoktLimits.MAX_X5U_BYTES
            private set
        internal var maxChangesetRecords: Int = RevoktLimits.MAX_CHANGESET_RECORDS
            private set
        internal var maxTrustManagers: Int = MAX_TRUST_MANAGERS
            private set

        internal var pathCacheEntries: Int = TrustManagerCaches.DEFAULT_PATH_ENTRIES
            private set

        internal var verdictCacheEntries: Int = TrustManagerCaches.DEFAULT_VERDICT_ENTRIES
            private set

        internal var pkixFallback: Boolean = true
            private set

        public fun channel(c: CrliteChannel): Builder = apply { channel = c }

        /**
         * The Mozilla Remote Settings source (spec §4, §7.1), the fetching source; replaces an earlier one. Its
         * `baseUrl` and a pinned `attachmentBaseUrl` are checked at [build].
         */
        public fun remoteSettings(source: MozillaRemoteSettings): Builder = apply { remoteSettings = source }

        /** The seed (spec §6.5), the local data source; replaces an earlier one. `SeedSource.none()` opts out. */
        public fun seed(source: SeedSource): Builder = apply { seed = source }

        public fun signatureVerifier(verifier: SignatureVerifier): Builder = apply { signatureVerifier = verifier }

        /** Where the instance keeps its store (Kotlin: the `storage` property); see it for the rules. */
        public fun storage(storage: RevoktStorage): Builder = apply { this.storage = storage }

        /** The platform trust (Kotlin: the `platformTrust` property); see it for the default and the rules. */
        public fun platformTrust(platformTrust: PlatformTrust): Builder = apply { this.platformTrust = platformTrust }

        /**
         * Injects the revocation engine (spec §3.2 "Seam"), which the built `Revokt` then owns and closes. An instance
         * goes into one `Revokt` only: a second [build] with it throws.
         */
        @RevoktInternalApi
        public fun revocationEngine(engine: RevocationEngine): Builder = apply { revocationEngine = engine }

        /** The wall clock, from a `java.time.Clock` (Kotlin: the `clock` property, a `kotlin.time.Clock`). */
        public fun clock(clock: java.time.Clock): Builder = apply { this.clock = JavaClock(clock) }

        public fun logger(logger: RevoktLogger): Builder = apply { this.logger = logger }

        public fun policy(policy: RevoktPolicy): Builder = apply { this.policy = policy }

        public fun enforcement(enforcement: Enforcement): Builder = apply { this.enforcement = enforcement }

        /** The shadow policy (Kotlin: the `shadowPolicy` property); [build] logs its diagnostics as the setter does. */
        public fun shadowPolicy(policy: RevoktPolicy?): Builder = apply { shadowPolicy = policy }

        /**
         * How long `start()` waits for the first data (spec §4, §5.1), a deadline; default 2 s on the JVM. Kept in
         * whole milliseconds, truncated toward zero. Throws [IllegalArgumentException] for any negative duration, a
         * sub-millisecond one included, and for one beyond `Long` milliseconds; the Kotlin `kotlin.time.Duration` form
         * takes the same rule, so `Duration.INFINITE` throws too.
         */
        public fun awaitData(d: java.time.Duration): Builder {
            require(!d.isNegative) { "awaitData is non-negative, got $d" }
            return awaitDataMillis(
                try {
                    d.toMillis()
                } catch (
                    // The message says why; the ArithmeticException adds nothing.
                    @Suppress("SwallowedException") e: ArithmeticException,
                ) {
                    throw IllegalArgumentException("awaitData does not fit in Long milliseconds: $d")
                },
            )
        }

        /** [awaitData] in milliseconds; a negative value throws [IllegalArgumentException]. */
        public fun awaitDataMillis(millis: Long): Builder =
            apply {
                require(millis >= 0) { "awaitData is non-negative, got $millis ms" }
                awaitDataMillis = millis
            }

        /** Where fetches run, from an `Executor` (Kotlin: the `ioDispatcher` property); it must not run tasks inline. */
        public fun ioExecutor(executor: Executor): Builder = apply { ioDispatcher = executor.asCoroutineDispatcher() }

        public fun http(fetcher: HttpFetcher): Builder = apply { http = fetcher }

        /** The filter download cap, raisable only: [build] throws below `RevoktLimits.MAX_FILTER_BYTES`. */
        public fun maxFilterBytes(bytes: Long): Builder = apply { maxFilterBytes = bytes }

        /** The JSON body cap, raisable only: [build] throws below `RevoktLimits.MAX_JSON_BYTES`. */
        public fun maxJsonBytes(bytes: Long): Builder = apply { maxJsonBytes = bytes }

        /** The x5u chain cap, raisable only: [build] throws below `RevoktLimits.MAX_X5U_BYTES`. */
        public fun maxX5uBytes(bytes: Long): Builder = apply { maxX5uBytes = bytes }

        /** The changeset record cap, raisable only: [build] throws below `RevoktLimits.MAX_CHANGESET_RECORDS`. */
        public fun maxChangesetRecords(records: Int): Builder = apply { maxChangesetRecords = records }

        /**
         * The cap on live trust managers (spec §5.1 `MAX_TRUST_MANAGERS`, default 16), overridable in both directions:
         * [build] throws below 1. It counts delegates, the default one's [Revokt.trustManager] included once read: at
         * 1, that instance leaves no slot for another delegate.
         */
        public fun maxTrustManagers(count: Int): Builder = apply { maxTrustManagers = count }

        /**
         * The path-cache entries per trust manager (spec §4 `caches { pathEntries }`, §5.1 `PATH_CACHE_ENTRIES`, default
         * 256); [build] throws below 1.
         */
        public fun pathCacheEntries(count: Int): Builder = apply { pathCacheEntries = count }

        /**
         * The verdict-cache entries per trust manager (spec §4 `caches { verdictEntries }`, §5.1
         * `VERDICT_CACHE_ENTRIES`, default 1,024); [build] throws below 1.
         */
        public fun verdictCacheEntries(count: Int): Builder = apply { verdictCacheEntries = count }

        /** Sizes each trust manager's caches (Kotlin DSL; Java: [pathCacheEntries] and [verdictCacheEntries]). */
        @JvmSynthetic
        public fun caches(block: Caches.() -> Unit): Builder = apply { Caches(this).block() }

        /**
         * Whether the PKIX fallback runs when the walker finds no path (spec §5.1 decision step 6); default true. The
         * fallback is load-bearing where `NO_ISSUER` allows, as under [RevoktPolicy.DEFAULT]: [build] throws when it is
         * disabled and the policy's `NO_ISSUER` outcome is `ALLOW`.
         */
        public fun pkixFallback(enabled: Boolean): Builder = apply { pkixFallback = enabled }

        /** Configures the sources (Kotlin DSL; Java: [remoteSettings] and [seed]). */
        @JvmSynthetic
        public fun sources(block: Sources.() -> Unit): Builder = apply { Sources(this).block() }

        /**
         * Raises the download and record caps and sets the trust-manager cap (Kotlin DSL; Java: [maxFilterBytes] and the
         * other cap methods).
         */
        @JvmSynthetic
        public fun limits(block: Limits.() -> Unit): Builder = apply { Limits(this).block() }

        /**
         * Runs the spec §4 R checks, then builds the `Revokt`. Throws [IllegalArgumentException], naming the rule, when:
         * - a CRLite source (a seed counts, the default `SeedSource.bundled()` included) is configured with no channel
         *   (`CHANNEL_UNSET`);
         * - the Remote Settings `baseUrl`, or a pinned `attachmentBaseUrl`, is not an `https` URL with a host, no
         *   userinfo, no query or fragment, and a port from 1 to 65535 or none: what the default fetch path accepts;
         * - a download or record cap is below its `RevoktLimits` constant, or `maxTrustManagers` is below 1;
         * - a cache size (`caches { }`) is below 1;
         * - the PKIX fallback is disabled while the policy's `NO_ISSUER` outcome is `ALLOW`;
         * - the [http] fetcher refuses its own client, as `OkHttpFetcher` does over a base client whose
         *   `hostnameVerifier` is not OkHttp's default;
         * - the injected revocation engine already went into another `Revokt`.
         *
         * A [build] that throws leaves an injected engine with the caller. Each [build] without an injected engine
         * creates a fresh one.
         */
        public fun build(): Revokt = Revokt(RevoktConfig(this))
    }

    /** The `sources { }` scope (spec §4): each call sets the builder's source of that kind, replacing an earlier one. */
    public class Sources internal constructor(
        private val builder: Builder,
    ) {
        @JvmSynthetic
        public fun remoteSettings(source: MozillaRemoteSettings) {
            builder.remoteSettings(source)
        }

        @JvmSynthetic
        public fun seed(source: SeedSource) {
            builder.seed(source)
        }
    }

    /**
     * The `limits { }` scope (spec §4): the download and record caps, each raisable only, and [maxTrustManagers], in
     * both directions.
     */
    public class Limits internal constructor(
        private val builder: Builder,
    ) {
        @get:JvmSynthetic @set:JvmSynthetic
        public var maxFilterBytes: Long
            get() = builder.maxFilterBytes
            set(value) {
                builder.maxFilterBytes(value)
            }

        @get:JvmSynthetic @set:JvmSynthetic
        public var maxJsonBytes: Long
            get() = builder.maxJsonBytes
            set(value) {
                builder.maxJsonBytes(value)
            }

        @get:JvmSynthetic @set:JvmSynthetic
        public var maxX5uBytes: Long
            get() = builder.maxX5uBytes
            set(value) {
                builder.maxX5uBytes(value)
            }

        @get:JvmSynthetic @set:JvmSynthetic
        public var maxChangesetRecords: Int
            get() = builder.maxChangesetRecords
            set(value) {
                builder.maxChangesetRecords(value)
            }

        @get:JvmSynthetic @set:JvmSynthetic
        public var maxTrustManagers: Int
            get() = builder.maxTrustManagers
            set(value) {
                builder.maxTrustManagers(value)
            }
    }

    /** The `caches { }` scope (spec §4): each trust manager's path- and verdict-cache sizes, each at least 1. */
    public class Caches internal constructor(
        private val builder: Builder,
    ) {
        @get:JvmSynthetic @set:JvmSynthetic
        public var pathEntries: Int
            get() = builder.pathCacheEntries
            set(value) {
                builder.pathCacheEntries(value)
            }

        @get:JvmSynthetic @set:JvmSynthetic
        public var verdictEntries: Int
            get() = builder.verdictCacheEntries
            set(value) {
                builder.verdictCacheEntries(value)
            }
    }
}

/** [a] + [b] for a non-negative [b], [Long.MAX_VALUE] where it would overflow: a clock far ahead never wraps. */
private fun saturatedAdd(
    a: Long,
    b: Long,
): Long = if (a > Long.MAX_VALUE - b) Long.MAX_VALUE else a + b

/** Spec §5.1 limits table: `AWAIT_DATA_<CHANNEL>` is a fixed 2 s on the JVM (measured on Android, 0.3). */
internal const val AWAIT_DATA_MILLIS: Long = 2_000L

/**
 * Runs [wait] until it returns without being interrupted, then restores the interrupt it absorbed: [Revokt.close] keeps
 * its order whatever the caller's thread is told.
 */
private inline fun awaitUninterruptibly(wait: () -> Any?) {
    var interrupted = false
    while (true) {
        try {
            wait()
            break
        } catch (
            // Kept: restored below, once the wait is over.
            @Suppress("SwallowedException") e: InterruptedException,
        ) {
            interrupted = true
        }
    }
    if (interrupted) Thread.currentThread().interrupt()
}

/**
 * Where the loader waits for its next sync (spec §5.1, #147): [schedule] runs [task] on [loader] after [delayMillis].
 * [LOADER] is the loader's monotonic timer; a test's timer records the delays and runs the task when it chooses. A
 * timer whose loader is shut down throws `RejectedExecutionException`.
 */
internal fun interface PollTimer {
    /** Returns the task's handle, cancelled when a later sync reschedules, or null where it cannot be cancelled. */
    fun schedule(
        loader: ScheduledExecutorService,
        delayMillis: Long,
        task: Runnable,
    ): Future<*>?

    companion object {
        val LOADER = PollTimer { loader, delay, task -> loader.schedule(task, delay, TimeUnit.MILLISECONDS) }
    }
}

/** A `java.time.Clock` as a `kotlin.time.Clock`, at millisecond precision. */
internal class JavaClock(
    val clock: java.time.Clock,
) : Clock {
    override fun now(): Instant = Instant.fromEpochMilliseconds(clock.millis())
}

/**
 * What [Revokt]'s setters publish as one `@Volatile` reference (spec §4): the [enforcement], the (policy, policyEpoch)
 * pair [policy], and the [configuration] `WARNING`s `validate()` returns for that pair, which `state` copies in.
 */
internal class Settings(
    val enforcement: Enforcement,
    val policy: PolicyPair<RevoktPolicy>,
    val configuration: List<PolicyDiagnostic>,
)

/**
 * `STARTING` (spec §5.1 lifecycle) under the factory lock [lock]: the [start][Revokt.start] in progress, set for its whole
 * synchronous part, the released sole-seed decode included, and the cancel flag a `close()` sets during it. Every call
 * but [cancelled]'s read is made with [lock] held.
 */
internal class Starting(
    lock: ReentrantLock,
) {
    /** Signalled when a `start()` ends, so a second `start()` and a `close()` waiting on it wake. */
    private val ended = lock.newCondition()

    private var current: Attempt? = null

    /** The cancel flag: set by a `close()` during `STARTING`; the decoding thread reads it between `prepare` and `activate`. */
    @Volatile
    var cancelled = false
        private set

    /** One `start()`'s `STARTING`: whether it has ended, and what it threw. */
    class Attempt {
        var done = false
        var failure: Throwable? = null
    }

    /**
     * A second `start()`: when one is in progress, waits for it, uninterruptibly (an interrupt is kept on the thread),
     * and returns true, or throws [IllegalStateException] with its throwable as the cause; false when none is.
     */
    fun awaitOther(): Boolean {
        val first = current ?: return false
        while (!first.done) ended.awaitUninterruptibly()
        first.failure?.let { throw IllegalStateException("start() threw on another thread: ${it.message}", it) }
        return true
    }

    fun begin(): Attempt = Attempt().also { current = it }

    fun end(
        attempt: Attempt,
        failure: Throwable?,
    ) {
        attempt.failure = failure
        attempt.done = true
        current = null
        ended.signalAll()
    }

    /**
     * A `close()` that finds `STARTING`: sets the cancel flag and waits, unconditionally, until the decoding thread has
     * taken the lock again and left; nothing when no `start()` is in progress.
     */
    fun cancel() {
        val decoding = current ?: return
        cancelled = true
        while (!decoding.done) ended.awaitUninterruptibly()
    }
}

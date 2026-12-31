// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.ChromeCrlSet
import dev.revokt.CrliteChannel
import dev.revokt.Dataset
import dev.revokt.DiagnosticCode
import dev.revokt.Enforcement
import dev.revokt.Evaluator
import dev.revokt.HttpFetcher
import dev.revokt.LogLevel
import dev.revokt.MozillaRemoteSettings
import dev.revokt.Outcome
import dev.revokt.PlatformTrust
import dev.revokt.PolicyDiagnostic
import dev.revokt.PreparedGeneration
import dev.revokt.RevocationEngine
import dev.revokt.RevoktCounters
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktLimits
import dev.revokt.RevoktListener
import dev.revokt.RevoktLogger
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktState
import dev.revokt.RevoktStorage
import dev.revokt.Rule
import dev.revokt.SeedSource
import dev.revokt.Severity
import dev.revokt.SignatureVerifier
import dev.revokt.SyncResult
import dev.revokt.Verdict
import dev.revokt.engine.runtime.CrliteRuntime
import dev.revokt.engine.runtime.Handshakes
import dev.revokt.engine.runtime.LiveCounters
import dev.revokt.engine.runtime.PolicyPair
import dev.revokt.engine.runtime.TestDataEngine
import dev.revokt.engine.runtime.awaitsData
import dev.revokt.engine.runtime.preloadPublication
import dev.revokt.engine.runtime.startBundledFiles
import dev.revokt.engine.walker.IndexedSnapshot
import dev.revokt.verify.JcaSignatureVerifier
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.updateAndGet
import kotlinx.coroutines.future.await
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.concurrent.CancellationException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executor
import java.util.concurrent.Future
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import javax.net.ssl.KeyManager
import javax.net.ssl.SSLContext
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
 * [start] (or [startAsync], on a thread of its own) loads the data and [close] releases it, both idempotent;
 * [trustManager] checks each handshake's chain once the platform accepted it, [evaluator] evaluates in `STARTED`, [sync],
 * [syncAsync] and [syncBlocking] sync on demand, [state] publishes what changed, and [counters] counts the verdicts.
 */
@Suppress("TooManyFunctions") // One member per spec §4 `Revokt` member and §5.1 loader step.
public class Revokt private constructor(
    internal val config: RevoktConfig,
) : AutoCloseable {
    internal val runtime = config.runtime

    /**
     * The factory lock (spec §5.1, trust-managers.md): serialises [start]'s synchronous part, [close]'s flip and
     * [trustManager]'s creation, which reads the lifecycle under it, so a trust manager is built by exactly one of
     * [start] and its own creation. [start] releases it around the sole-seed decode only, with [starting] set.
     */
    internal val lock = ReentrantLock()

    /** `STARTING` and the cancel flag (spec §5.1 lifecycle), under [lock]. */
    private val starting = Starting(lock)

    /** The lifecycle (spec §5.1), read without the lock and flipped under [lock] by [start] and [close]. */
    @Volatile
    private var lifecycle: RevoktLifecycle = RevoktLifecycle.CREATED
        set(value) {
            checkGuard("Revokt.lifecycle written") { lock.isHeldByCurrentThread }
            field = value
        }

    /**
     * The default delegate's anchor snapshot and its index, which [evaluator] and [trustManager] share: published by
     * [start], or by [trustManager]'s creation in `STARTED` when [start] could build none; null before, after [close],
     * or while none could be built. Written under [lock] ([start], [TrustManagerFactory.trustManagerLocked]), on the
     * loader ([LoaderRebuilds]' rebuild and preload republication), and by [close] once the loader has stopped
     * ([closingAfterStop]). The rebuild's write needs no lock: it writes only for [TrustManagerFactory.defaultTrustManager],
     * which exists only after the factory's one write (its `@Volatile` write orders that one first), and the factory never
     * writes it again; so this holds only while [TrustManagerFactory.defaultTrustManager] is held strongly and never reset.
     * The republication replaces only a non-null value, and the factory writes only a null one. The guard's loader
     * allowance ([onLoader]) is thread-wide: it lets any loader task write, not only the rebuild.
     */
    @Volatile
    internal var indexed: IndexedSnapshot? = null
        set(value) {
            checkGuard("Revokt.indexed written") { lock.isHeldByCurrentThread || onLoader() || closingAfterStop() }
            field = value
        }

    /** The thread running [start]'s seed steps, so a call back into [start] or [close] from it throws. */
    @Volatile
    private var startThread: Thread? = null

    /**
     * The loader (spec §5.1): one daemon thread, created by [start], which also runs the sync schedule; written under
     * [lock], and read without it only by [LoaderRebuilds.launchRefresh], which a handshake thread runs and so never
     * takes the lock.
     */
    @Volatile
    internal var loader: ScheduledExecutorService? = null
        private set(value) {
            checkGuard("Revokt.loader written") { lock.isHeldByCurrentThread }
            field = value
        }

    /** The `refreshAnchors()` rebuilds and the test-data publishes on the loader (spec §5.1, testing.md). */
    internal val rebuilds = LoaderRebuilds(this)

    /** The preload set every candidate index holds, and its republication (spec §7.4 "The preload set"). */
    internal val preloadIndexes = PreloadIndexes(this)

    @Volatile
    internal var loaderThread: Thread? = null
        private set

    /** Counted down when the start task ends, or by [close]: what [start]'s join waits on. Guarded by [lock]. */
    private var startTaskDone: CountDownLatch? = null
        set(value) {
            checkGuard("Revokt.startTaskDone written") { lock.isHeldByCurrentThread }
            field = value
        }

    /** The sync schedule and its request plumbing (spec §4 `sync`, §5.1 "The sync schedule"). */
    internal val schedule = SyncSchedule(this)

    /** The reset path (spec §4 `resetStoredData`). */
    private val resets = StoredDataReset(this)

    /** The `startAsync()` attempts and their start threads (spec §4 `startAsync`). */
    private val starts = AsyncStart(this)

    /** Where the futures handed to callers complete (spec §4): the configured I/O dispatcher, never the loader. */
    internal val io = IoCompletion(this)

    /**
     * The published (enforcement, policy, policyEpoch) and the `validate()` `WARNING`s of that pair for [state]'s
     * diagnostics (spec §4): one `@Volatile` reference, replaced whole under [setterLock] by [start] and the [enforcement]
     * and [policy] setters, so a handshake, which reads it once, and a [publish] never see a combination that was not
     * published. The builder's pair at epoch 0, with no diagnostics until [start] copies them in.
     */
    @Volatile
    private var settings: Settings = Settings(config.enforcement, PolicyPair(config.policy, 0), emptyList())
        set(value) {
            checkGuard("Revokt.settings written") { Thread.holdsLock(setterLock) }
            field = value
        }

    /** The last reading of the wall clock ([nowMillis]); null before the first. */
    @Volatile
    private var lastNowMillis: Long? = null

    private val published: MutableStateFlow<RevoktState> =
        MutableStateFlow(runtime.state(RevoktLifecycle.CREATED, config.enforcement, emptyList(), null, null))

    /** Test seam between the lifecycle and settings reads in [publish], null outside tests. */
    @Volatile
    @get:JvmSynthetic
    @set:JvmSynthetic
    internal var publicationProbe: (() -> Unit)? = null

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
     * `EVENT_RING_CAPACITY` dropped before it read them (`counters().droppedEvents`; `Rejected` and exempted ones overflow
     * to a side queue first, `droppedRejectedEvents`) and sees a sequence jump. A throw from either method counts
     * `counters().listenerFailures` and delivery goes on; an [executor] that refuses a task (a shut-down one) counts it too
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

    /**
     * The thread running [close], and the latch it counts down once all but the start threads' end is done, which a
     * second [close] waits for first.
     */
    @Volatile
    private var closing: Thread? = null
    private val closed = CountDownLatch(1)

    /** The readiness futures and flow step 0 (spec §4 `readyFuture`, §5.1 "Readiness"). */
    internal val readiness = Readiness(config.timeSource, config.initialDataWaitMillis, runtime.counters)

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
    public fun readyFuture(): CompletableFuture<Void> = io.dependent(readiness.ready)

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
     * serialise. The first two validate and publish their pair under it; [shadowPolicy]'s publishes under it, and
     * validates and logs after. [start] takes it to read and validate the pair it
     * starts with, inside the factory lock and never the other way round.
     */
    private val setterLock = Any()

    /**
     * One shadow policy reference, read once per handshake beside the enforced settings (spec §4).
     */
    @Volatile
    private var shadow: RevoktPolicy? = config.shadowPolicy
        set(value) {
            checkGuard("Revokt.shadow written") { Thread.holdsLock(setterLock) }
            field = value
        }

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
     * `RevoktEvent.shadowVerdict` and its rejects `counters().shadowWouldRejects`; it never throws, never waits and never
     * changes the enforced verdict, and it is skipped when the enforced evaluation's boundary caught a throw.
     *
     * The setter is allowed in every lifecycle state and takes effect at the next handshake. It validates the new policy
     * under `OBSERVE` semantics, with the V codes that depend on a policy: every diagnostic is a `WARNING`, logged at
     * `WARN` and never thrown or added to `state`'s diagnostics, so a shadow can measure what the fleet's data cannot yet
     * support.
     */
    public var shadowPolicy: RevoktPolicy?
        get() = shadow
        set(value) {
            synchronized(setterLock) { shadow = value }
            // Not under the lock: the logger is consumer code, and one that takes the factory lock would wait for a
            // start() that waits for this one.
            warnShadow(value)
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
     * The enforced policy (spec §4 `revokt.policy`): [RevoktPolicy.DEFAULT], or the builder's. Setting it
     * turns one rule off at runtime, also one that takes no exemption. Under `ENFORCE` that is not possible for a rule of
     * class `EVIDENCE` that the preset rejects (`EVIDENCE_LOWERED_BELOW_PRESET`): [enforcement] is the switch for those.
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

    /** What a handshake reads, once, beside [settingsNow]: the shadow policy (spec §4). */
    internal val shadowNow: RevoktPolicy? get() = shadow

    /** Logs [policy]'s own diagnostics under `OBSERVE` at `WARN` (spec §4 `shadowPolicy`; [validateShadow]). */
    private fun warnShadow(policy: RevoktPolicy?) {
        if (policy == null) return
        for (d in validateShadow(config, policy)) {
            runtime.log(LogLevel.WARN, "shadowPolicy: ${d.severity} ${d.code}: ${d.message}")
        }
    }

    /** The in-flight count every trust manager of this instance shares (spec §5.1). */
    internal val handshakeGate = HandshakeGate()

    /** The counters behind [counters], which every trust manager of this instance applies to (spec §4, §5.1 step 3a). */
    internal val liveCounters: LiveCounters get() = runtime.counters

    /**
     * A cheap snapshot of this instance's counters (spec §4 `revokt.counters()`), not atomic across counters, every map
     * zero-filled over its key set. `unevaluated` is monotonic since `build()` and advances in every state: a handshake
     * or an [evaluate] call that passed the platform's checks in `CREATED`, after [close] or under `OFF`. Every other
     * counter is monotonic since [start] and frozen once [close] returns: verdicts applied by the trust managers, once per
     * handshake that reached flow step 3 (`rejects` under `ENFORCE` only, `wouldRejects` under `OBSERVE` only), and the store failures
     * the data path counted, and the listener ring's drops and the listeners' throws ([addListener]). [evaluator] counts
     * nothing. `shadowWouldRejects` counts the [shadowPolicy]'s rejects by rule under `ENFORCE` and `OBSERVE`.
     * `dataWaits`, `dataWaitTimeouts` and `dataWaitNanosTotal` count flow step 0's waits ([readyFuture]'s
     * internal sibling, spec §5.1 "Readiness"), and `evaluationsWhilePending` the verdicts computed while a dataset was pending.
     * `trustManagerCount` is the live trust managers ([trustManager]),
     * read without the factory lock.
     */
    public fun counters(): RevoktCounters = liveCounters.snapshot(trustManagerCount = registry.liveCount())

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

    /** The trust-manager factory (spec §5.1 "Trust managers per delegate", trust-managers.md), under [lock]. */
    internal val factory = TrustManagerFactory(this)

    /** The trust managers per delegate (spec §5.1 "Trust managers per delegate"), under [lock]. */
    internal val registry: TrustManagerRegistry get() = config.trustManagers

    /** The [sslContext] memo (spec trust-managers.md), under [lock]; emptied by [close]. */
    internal val contexts = SslContextMemo()

    /**
     * The single trust manager over the platform's default delegate, captured at `build()` (spec §4
     * `revokt.trustManager`, §5.1): `trustManager(delegate)` for that delegate, created on the first read and the same
     * instance afterwards. Wire it as an `SSLContext`'s only trust manager:
     * `SSLContext.getInstance("TLS").init(null, arrayOf(revokt.trustManager), null)`, or take [sslContext].
     *
     * Reading it does not start revokt. Before [start] and after [close], revokt does not evaluate a handshake that passes
     * the platform's checks, and nothing fails to show it: `counters().unevaluated` counts it.
     */
    public val trustManager: RevoktTrustManager
        get() = factory.defaultTrustManager ?: lock.withLock { factory.trustManagerLocked(config.defaultDelegate) }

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
     * So making one does not start revokt, and nothing fails to show it: `counters().unevaluated` counts the handshakes
     * that passed step 1 and ran nothing else.
     *
     * A new instance while `limits { maxTrustManagers }` live ones exist throws
     * `IllegalStateException("<n> live trust managers; close clients or reuse delegates")`; the instances whose clients
     * were dropped and collected are evicted first. A [delegate] that is not an `X509ExtendedTrustManager` throws
     * [IllegalArgumentException] on the JVM, where fronting it would drop SunJSSE's algorithm constraints and endpoint
     * identification (spec §5.3). A delegate whose `getAcceptedIssuers()` calls back here for a delegate with no
     * instance yet throws `IllegalStateException("re-entrant trustManager() from a delegate")`.
     *
     * On Android, a [delegate] with a 3-argument `checkServerTrusted` must return the path it verified, the root last, never
     * the list the server sent: a server could then choose the root that a distrust condition, the distrust dates or an
     * exemption sees (trust-managers.md "What a delegate returns").
     */
    public fun trustManager(delegate: X509TrustManager): RevoktTrustManager =
        if (delegate === config.defaultDelegate) {
            trustManager
        } else {
            lock.withLock { factory.trustManagerLocked(delegate) }
        }

    /**
     * An `SSLContext` (`TLS`, the default provider) whose only trust manager is `trustManager(delegate)` (spec §4
     * `sslContext`), with [keyManagers] for client authentication; a null [delegate] is the default delegate, so
     * [trustManager]. Memoised: the same delegate and the same key managers (the same array length, and `===` at every
     * index; `null` and an empty array are distinct) return the same context while a client holds it, since the memo
     * holds each context weakly. [close] drops every context, and a context created after it is not memoised. A
     * [trustManager] that cannot be created throws here, as it does there, and memoises nothing. `JdkHttpFetcher`,
     * `AndroidHttpFetcher` and `OkHttpFetcher` refuse a socket factory this context hands out, and so does
     * `KtorHttpFetcher` in an OkHttp engine's `preconfigured` client (spec §10 "No self-lockout"). It is initialised, and
     * its clients share it, so `init` on it throws `KeyManagementException`. Throws [IllegalStateException], with the
     * cause, when the platform cannot make a TLS context or refuses [keyManagers]; Java need not catch a checked exception.
     *
     * A resumed TLS session skips the trust manager, so this context resumes none across a change of what revokt decides
     * with (spec §8 "Resumed sessions"): after new data, an [enforcement] or [policy] setter call or [start], its next
     * connection to each host makes a full handshake, which is evaluated. A context you build yourself around a
     * [trustManager] does not do this. A timeout or cache size set on its `clientSessionContext` is kept across later
     * changes: set it before you connect, since one set during a change can be lost.
     *
     * Making a context does not start revokt. Before [start] and after [close], revokt does not evaluate a handshake that
     * passes the platform's checks, and nothing fails to show it: `counters().unevaluated` counts it.
     */
    @JvmOverloads
    public fun sslContext(
        delegate: X509TrustManager? = null,
        keyManagers: Array<KeyManager>? = null,
    ): SSLContext =
        lock.withLock {
            val resolved = delegate ?: config.defaultDelegate
            factory.purgeLocked()
            contexts.find(resolved, keyManagers)?.let { return it }
            val manager = factory.trustManagerLocked(resolved)
            val keys = keyManagers?.copyOf()
            val provided = platformContext(keys, manager)
            // The façade records its socket factories, so the HttpsURLConnection fetchers refuse them (§10), and drops
            // the TLS sessions accepted under an older view (§8 "Resumed sessions").
            val context: SSLContext =
                RevoktSslContext(CurrentContext(provided, keys, arrayOf(manager)) { sessionView() })
            if (lifecycle != RevoktLifecycle.CLOSED) contexts.put(resolved, keyManagers, context)
            context
        }

    /**
     * Evaluates [chain] outside any handshake, **without checking that it is for [host]**: a certificate of another host is
     * not refused for that. [host] serves the policy's exemptions and conditions, the event and, on Android, the platform's
     * choice of the path.
     *
     * The rest is as a handshake on `trustManager(delegate)` would do it (spec §4 `Revokt.evaluate`): flow step 1 always
     * runs, as the delegate's 2-arg `checkServerTrusted(chain, "UNKNOWN")`
     * (SunJSSE's own TLS 1.3 authType: a signature-capable key-usage check, and no endpoint identification, there being
     * no peer), and a reject there propagates the delegate's [CertificateException] unchanged, with no verdict. Then
     * flow steps 2 to 3b over that trust manager's snapshot: the verdict is counted on [counters],
     * emitted to the listeners as `EvaluationOrigin.DIRECT`, and measured under [shadowPolicy] as a handshake's is; it is
     * returned, never thrown. It never waits for data. A null [delegate] is the default delegate, so [trustManager]; another delegate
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
     *    (`SEED_CHANNEL_MISMATCH`). Its `seedFormat` decides whether the seed is a local `ONECRL` source (2 only), so
     *    `validate()`'s `NO_DATA_REJECTS_WITHOUT_LOCAL_DATA` for `ONECRL` is checked again here: an `ERROR` throws;
     * 5. under `ENFORCE` with `NO_DATA` rejecting and `CRLITE` required, where the seed is the only local data source
     *    and the store has no pointer and `live` that pass Load's steps 1 and 2, the seed's whole load on this thread,
     *    **with the factory lock released**, so a [trustManager] read meanwhile waits only for the lock's short holds:
     *    a seed that is absent, unreadable, or does not install throws [IllegalStateException] (`SEED_UNREADABLE`)
     *    instead of every handshake being rejected. Likewise with `ONECRL` required, the seed's `ONECRL` part when the
     *    `ONECRL` store has no such `live` (onecrl.md §2): a seed that is absent or unreadable, or a part that leaves no
     *    `ONECRL` generation, throws. Then the lock is taken again, and a [trustManager] created meanwhile gets its
     *    snapshot;
     * 6. the flip to `STARTED`, and one task on the loader thread `revokt-loader-<n>`: the seed's load, of each part step
     *    5 did not run, then, with a fetching source, the first sync, then the data's `pending` cleared. The loader then syncs on
     *    its schedule (spec §5.1, §7.1, #147): 6 h plus a jitter of up to 36 min after a poll that did not fail, the
     *    source's backoff after one that did, every wait between 60 s and 24 h.
     *
     * A `start()` that throws leaves the instance `CREATED`, holding nothing, and may be called again; one that throws
     * after its loader started (only an `Error` can) leaves the store to the loader, and [close] releases it; a `start()`
     * before that [close] throws [IllegalStateException]. Then `start()` publishes [state] and waits for that task up to `initialDataWait` (a bounded wait on the task, not a readiness future).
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
     * [start] on revokt's own start thread (spec §4 `startAsync`): it returns at once, so it may be called on the
     * Android main thread. [start]'s own caller checks run first, on the calling thread: from [start]'s own thread (a
     * seed source, logger, trust store, verifier or delegate calling back) or from a thread holding the factory lock it
     * returns a future failed with the `IllegalStateException` [start] would throw, starting no thread. Otherwise a call
     * in `CREATED` with no attempt in flight starts one daemon thread `revokt-start-<build sequence>`, never the caller's
     * nor a pool's, which runs [start] and ends; every call while that attempt is in flight, concurrent first calls
     * included, gets a future of the same attempt. The future completes on the I/O executor (`ioExecutor`) as
     * [syncAsync]'s does: normally when [start] returns, exceptionally with what [start] throws (`SEED_CHANNEL_MISMATCH`,
     * a validate() `ERROR`, `IllegalStateException("closed")` when [close] cancelled the sole-seed decode, ...), or with
     * what starting the thread threw; nothing the thread throws reaches the default uncaught-exception handler, and each
     * failed attempt is logged once at `WARN` (the caller checks' failures are not), so a call nobody waits on leaves a
     * trace. In `STARTED` it returns a
     * completed future and starts no thread, and after [close] a failed one, with `IllegalStateException`.
     *
     * A [close] meets the attempt as it meets a blocking [start]: one while [start] waits for the start task lets it
     * complete normally, on a `CLOSED` instance whose [readyFuture] has failed; and [close] then also waits for the start
     * thread to end, which by then holds no lock, store or loader and ends without I/O. A `get()` on the future from the
     * only thread of a single-thread `ioExecutor` deadlocks, as it does for [syncAsync]: the completion is queued behind
     * it. Cancelling or completing the future touches only it, never the start.
     */
    @Suppress("ForbiddenVoid") // CompletableFuture<Void>, as readyFuture() and resetStoredDataAsync() (spec §4).
    public fun startAsync(): CompletableFuture<Void> {
        // start()'s caller checks, here on the calling thread: on the start thread the new thread would wait for the
        // caller's own start(), and a get() on the future would never return.
        if (Thread.currentThread() === startThread) {
            return failedStart(IllegalStateException("re-entrant start()/close() from the start() thread"))
        }
        if (lock.isHeldByCurrentThread) {
            return failedStart(IllegalStateException("start() from a thread holding the factory lock (spec §4)"))
        }
        return starts.request()
    }

    /**
     * A [startAsync] future failed by a caller check with [e]. Not logged: the caller is consumer code on the start
     * thread or under the factory lock, the logger among them, and a log line could call back into it.
     */
    @Suppress("ForbiddenVoid")
    private fun failedStart(e: Throwable): CompletableFuture<Void> =
        CompletableFuture<Void>().apply { completeExceptionally(e) }

    /**
     * [start]'s steps under [lock], `STARTING` set, up to the flip: the start task's latch and the flip's mark. A
     * `start()` that throws before its loader runs holds nothing: the store's lock released and its identity
     * deregistered.
     */
    private fun startLocked(): Pair<CountDownLatch, TimeMark> {
        checkGuard("Revokt.startLocked") { lock.isHeldByCurrentThread }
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
            factory.snapshotsLocked(snapshots, null)
            val index =
                factory.defaultTrustManager?.let(snapshots::get)
                    ?: factory.evaluatorIndex()
            // The registry, the store lock and store.version (spec §5.1); released below if start() throws after.
            runtime.openStore()
            // The bundled files (onecrl.md §3 "Loading"): read once, on this thread, before the flip.
            runtime.startBundledFiles()
            val step = runtime.startSeedHeader(soleSeed.crlite, soleSeed.oneCrl)
            // The header has named the seed's format, so whether it is a local ONECRL source is known now: a required
            // ONECRL whose seed carries no OneCRL part fails here under ENFORCE, before any decode (spec §4 V, onecrl.md
            // §2), as validate() would have failed at step 1 had it known.
            synchronized(setterLock) {
                val current = settings
                checkValid(
                    validateConfiguration(config, current.policy.policy, current.enforcement, null).filter {
                        it.code == DiagnosticCode.NO_DATA_REJECTS_WITHOUT_LOCAL_DATA && it.dataset == Dataset.ONECRL
                    },
                    current.enforcement,
                )
            }
            val loadSeed =
                when (step) {
                    CrliteRuntime.SeedStep.DECODE -> decodeUnlocked()
                    CrliteRuntime.SeedStep.LOADER -> true
                    CrliteRuntime.SeedStep.NONE -> false
                }
            // A trust manager first created during the steps above (consumer code on this thread, or any thread during
            // the decode) saw CREATED and has no snapshot: it gets one before the flip, or start() throws (spec §5.1
            // lifecycle). The default delegate's reuses the evaluator's index when there is one.
            factory.snapshotsLocked(snapshots, index)
            val evaluatorIndex = index ?: factory.defaultTrustManager?.let(snapshots::get)
            // From here to the flip under the setters' lock: a setter that completed during the steps above, in
            // another thread, is seen here, and one after the flip validates in STARTED.
            return synchronized(setterLock) {
                check(soleSeed(settings) == soleSeed) {
                    "the enforcement or policy changed during start() so that which parts of the seed load " +
                        "synchronously changed (spec §4 S bullet): start() again"
                }
                // onecrl.md §3: the completed read of the bundled files is authoritative. Reconcile warnings for the
                // latest settings, without a second throwing gate if a source vanished during start().
                val current = settings
                val warnings =
                    validateConfiguration(config, current.policy.policy, current.enforcement, null)
                        .filter { it.severity == Severity.WARNING }
                settings = Settings(current.enforcement, current.policy, warnings)
                val done = CountDownLatch(1)
                // The start task's first sync is queued from the flip on: a sync() then joins it (spec §4 `sync`).
                val first = if (runtime.polls) CompletableFuture<SyncResult?>() else null
                val executor = newLoader()
                try {
                    executor.execute { schedule.startTask(executor, loadSeed, done, first) }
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
                schedule.firstQueuedLocked(first)
                loaderOwnsStore = true
                // Before the flip: a handshake that reads STARTED finds each instance's snapshot.
                preloadIndexes.firstSnapshots(evaluatorIndex, snapshots)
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
     * The sole-seed decode (spec §4 S bullet, §5.1 lifecycle), on [start]'s thread with the factory lock released, so a
     * [trustManager] read meanwhile blocks only for the lock's short holds, then the lock taken again. `STARTING` stays
     * set throughout. A [close] that ran meanwhile flipped the lifecycle to `CLOSED` and set the cancel flag, which the
     * install reads between `prepare` and the publish: whether the decode stopped there (outcome (i), the prepared
     * generation closed) or had published (outcome (ii), the generation left on disk), this throws
     * `IllegalStateException("closed")` once the lock is taken again, with any throw of the decode suppressed in it.
     */
    private fun decodeUnlocked(): Boolean {
        var failure: Throwable? = null
        var loadSeed = false
        lock.unlock()
        try {
            loadSeed = runtime.decodeSeed(nowMillis()) { starting.cancelled }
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
        return loadSeed
    }

    /**
     * Closes the instance (spec §5.1 `close()`); it blocks. Idempotent: a second `close()` returns once the first has
     * finished, the wait for a [startAsync] thread included; one called on that thread, which the first waits for,
     * returns once the first has done everything else. In order: the flip to `CLOSED` (under the factory lock, so a `close()` racing [start] waits for its
     * synchronous part; one that finds [start] decoding the seed with the lock released cancels that decode and waits,
     * unconditionally, for it to end, and that [start] throws `IllegalStateException("closed")`); a pending [sync],
     * [syncAsync] or [syncBlocking] call, and a pending [resetStoredData], [resetStoredDataAsync] or [resetStoredDataBlocking] call,
     * failed with `IllegalStateException("closed")`; the loader cancelled, and an in-flight install and the loader
     * thread's exit awaited, without a deadline, so the engine is never closed while it prepares a generation
     * and no loader thread outlives `close()`; every dataset still `pending` published as not pending; the readiness
     * futures completed, so a handshake waiting at flow step 0 proceeds, under `ENFORCE` with no data meeting `NO_DATA`, and a
     * pending [readyFuture] fails with `IllegalStateException("closed")` unless a `ready` [state] was published by then; the in-flight handshakes drained, uninterruptibly; the store's lock released and its identity deregistered; the generation reference cleared; then
     * `engine.close()`,
     * always, last, in `CREATED` too (`Revokt` owns the engine). A throw from `engine.close()` is rethrown once every
     * other step has run, so an engine that did not close is never hidden (`try`-with-resources and `use {}` attach it
     * as suppressed when their body threw); a second `close()` is then a no-op. Then [counters]'s counters other than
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
            // close() did not take is released and engine.close() never runs while prepare does.
            if (first) starting.cancel()
            executor = loader
            loader = null
            if (first) startTaskDone?.countDown()
            pending = if (first) takePendingLocked() else emptyList()
        }
        if (!first) {
            // The closing thread itself (an engine's close() calling back) returns at once: it cannot wait for itself.
            if (thread === closing) return
            awaitUninterruptibly { closed.await() }
            // Then the start threads, as the first does, but never from one: the first may be waiting for it.
            if (!starts.onStartThread()) starts.awaitThreads()
            return
        }
        // Before the loader is cancelled (spec §5.1 close()): a sync that then ends at the interrupt completes nothing.
        pending.forEach { it.completeExceptionally(IllegalStateException("closed")) }
        var failure: Throwable? = null
        try {
            try {
                // The lifecycle signal first: an inline I/O executor can swallow the loader's interrupt (spec §5.1).
                runtime.cancelSyncs()
                executor?.let(::stop)
                // The loader has stopped, so close() is the reference's one writer: a start task it dropped before it
                // ran left every dataset pending, and a step-0 waiter woken while pending would be allowed even under
                // ENFORCE. Cleared first, it meets NO_DATA (spec §5.1 close()).
                runtime.clearPending()
            } finally {
                // Then the readiness futures, once the loader has stopped: a handshake waiting at flow step 0 proceeds,
                // and readyFuture() fails (spec §5.1). Even when stopping the loader threw, so the drain below never
                // waits out a waiter's dataDeadline.
                readiness.closed(published.value.ready)
                // Then the in-flight handshakes, a step-0 waiter the readiness completion woke included, so none
                // evaluates after the store is released or the reference cleared, and none overlaps engine.close(),
                // even when stopping the loader threw (spec §5.1 close()).
                handshakeGate.drain()
                // The rebuilds the loader's stop dropped never run: their futures fail as a pending sync's does.
                rebuilds.failAll()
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
            schedule.nextSyncAtMillis = null
            // Once the loader has stopped, so its last store failures are in: every counter but unevaluated stays here.
            liveCounters.freeze()
            try {
                publish()
            } finally {
                closed.countDown()
                // After the latch, so a start thread inside a second close() is released first (spec §4 startAsync).
                starts.awaitThreads()
            }
        }
        failure?.let { throw it }
    }

    /** [close]'s pending calls, under [lock]: the sync and the reset queued or running, each detached. */
    private fun takePendingLocked(): List<CompletableFuture<*>> {
        checkGuard("Revokt.takePendingLocked") { lock.isHeldByCurrentThread }
        return listOfNotNull(schedule.takeLocked(), resets.takeLocked())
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
    public suspend fun sync(): SyncResult = io.dependent(schedule.requestExplicit()).await()

    /**
     * [sync] as a future: a fresh one per call, completed on the I/O executor (`ioExecutor`), never on the loader, so
     * its dependent stages do not run there. Cancelling or completing it touches only this future, never the sync or
     * another call's future. [close] completes a pending one exceptionally with [IllegalStateException]. Throws
     * [IllegalStateException] at once in `CREATED` and after [close].
     */
    public fun syncAsync(): CompletableFuture<SyncResult> = io.dependent(schedule.requestExplicit())

    /**
     * The gated sync of the WorkManager worker and the foreground observer (spec §5.1 "The due-time gate", §3): as
     * [syncAsync], with its state checks, joining and completion, but the sync it queues is an automatic trigger, so
     * it completes with null, fetching and writing nothing, when the last success is younger than `POLL_INTERVAL` − 1 h.
     * A call that joins a queued or running sync gets that sync's end, null when the gate skipped it. A skip does not
     * move the in-process schedule. Throws [IllegalStateException] at once in `CREATED` and after [close].
     */
    @RevoktInternalApi
    public fun syncIfDue(): CompletableFuture<SyncResult?> = io.dependent(schedule.request(explicit = false))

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
        val future = schedule.requestExplicit()
        return try {
            future.get()
        } catch (e: ExecutionException) {
            throw e.cause ?: e
        }
    }

    /**
     * Deletes the stored data and loads the seed again, so rollback protection starts again from the seed, or from
     * nothing without one (spec §4 `resetStoredData`, §10). In `STARTED` only, on the loader after any in-flight install.
     * Every key the store lists but `store.version` is deleted (never `.lock`), `updater.json` with the rollback
     * watermark included. While the published generation
     * stays served, the loader's start task runs again (the seed), then the new generation replaces the old in one
     * write, `generationEpoch++`; only when no local source yields a generation is the empty snapshot published. An
     * evaluation that read the old generation finishes on it. A handshake during the reset is never `NO_DATA` while the
     * previous generation is published. With a fetching source the first sync is queued before the call completes, as
     * the start task's: an automatic trigger, which the due-time gate finds due since the success it reads was deleted,
     * and which a `sync()` from then on joins. Anchor snapshots are untouched; the next evaluation sees the new generation. A call that arrives while a reset is queued or running gets that
     * reset's end and queues none of its own.
     *
     * Throws [IllegalStateException] in `CREATED`, after [close], when [close] runs before the reset ends, when a
     * delete threw (nothing is then re-run and the live generation is kept), and when publishing the new generation
     * threw. Cancelling the caller's coroutine stops
     * its wait, never the reset.
     */
    @JvmSynthetic
    // It suspends in kotlinx.coroutines.future.await, which detekt's type resolution does not resolve.
    @Suppress("RedundantSuspendModifier")
    public suspend fun resetStoredData() {
        io.dependent(resets.requestReset()).await()
    }

    /**
     * [resetStoredData] as a future: the stored data is deleted, and rollback protection starts again from the seed. A
     * fresh future per call, completed on the I/O executor (`ioExecutor`), never on the loader, so its dependent stages
     * do not run there. Cancelling or completing it touches only this future. [close] completes
     * a pending one exceptionally with `IllegalStateException("closed")`. Throws [IllegalStateException] at once in
     * `CREATED` and after [close].
     */
    @Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `resetStoredDataAsync(): CompletableFuture<Void>`.
    public fun resetStoredDataAsync(): CompletableFuture<Void> = io.dependent(resets.requestReset())

    /**
     * [resetStoredData], blocking the calling thread until the reset ends: the stored data is deleted, and rollback
     * protection starts again from the seed. Throws [IllegalStateException] as [resetStoredData]
     * does, and on the loader thread, where it would wait for itself; an interrupt throws [InterruptedException] and
     * leaves the reset running.
     */
    @Throws(InterruptedException::class)
    public fun resetStoredDataBlocking() {
        check(Thread.currentThread() !== loaderThread) {
            "resetStoredDataBlocking() on the revokt loader thread, which it would wait for (spec §4)"
        }
        val future = resets.requestReset()
        try {
            future.get()
        } catch (e: ExecutionException) {
            throw e.cause ?: e
        }
    }

    /**
     * The test-data hook (spec testing.md, `FakeRevokt.setRevoked`): on the loader, after any in-flight task, [install]
     * returns a new prepared generation of the engine's, which is then published as the `CRLITE` generation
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
    @Throws(InterruptedException::class)
    public fun publishTestGeneration(install: (TestDataEngine) -> PreparedGeneration) {
        rebuilds.publishTestGeneration(install)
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
    internal fun publish() {
        var ready = false
        try {
            val probe = publicationProbe
            ready =
                published
                    .updateAndGet { replaced ->
                        readiness.replacing(replaced.ready)
                        // start() writes the reconciled diagnostics before the volatile STARTED flip (onecrl.md §3).
                        var currentLifecycle: RevoktLifecycle
                        var candidate: RevoktState
                        do {
                            currentLifecycle = lifecycle
                            probe?.invoke()
                            val current = settings
                            candidate =
                                runtime.state(
                                    currentLifecycle,
                                    current.enforcement,
                                    current.configuration,
                                    schedule.nextSyncAtMillis,
                                    lastNowMillis,
                                    current.policy.policy,
                                )
                            // A policy installed after close() must not make an earlier STARTED snapshot ready (§4).
                        } while (lifecycle != currentLifecycle)
                        candidate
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
        // snapshot leaves no dataset but CT_LOGS pending, so a handshake it wakes reads that snapshot, and readyFuture()'s once the
        // state is first ready (spec §5.1 "Readiness", §4).
        try {
            // The CAS result determines public readiness even if close() flips while an inline collector runs (§4).
            readiness.published(lifecycle == RevoktLifecycle.STARTED && !runtime.awaitsData(), ready)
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
        // The attempt's header read with it (#567): a retry reads the seed afresh, a repaired one included.
        runtime.forgetSeedHeader()
        try {
            runtime.closeStore()
        } catch (
            @Suppress("TooGenericExceptionCaught") e: Exception,
        ) {
            runtime.log(LogLevel.WARN, "releasing the store after a failed start() threw", e)
        }
    }

    /**
     * The sole-seed `ENFORCE` configuration (spec §4 S bullet) for [settings]' pair, per dataset a seed carries: `ENFORCE`,
     * `NO_DATA` rejecting, the dataset required, and a seed, the only local data source of `CRLITE` and, when the header
     * names `seedFormat` 2, of `ONECRL` (onecrl.md §2). A dataset that is not required never produces `NO_DATA`, so its
     * unreadable seed is a warning, as V `NO_DATA_AT_FLIP` reads it.
     */
    private fun soleSeed(settings: Settings): SoleSeed {
        val policy = settings.policy.policy
        val sole =
            settings.enforcement == Enforcement.ENFORCE && policy.outcome(Rule.NO_DATA) == Outcome.REJECT &&
                config.seed != null
        return SoleSeed(
            sole && Dataset.CRLITE in policy.requiredDatasets,
            sole && Dataset.ONECRL in policy.requiredDatasets,
        )
    }

    /** [soleSeed]'s answer: whether `start()` loads the seed's `CRLITE` part, and its `ONECRL` part, as the sole seed. */
    private data class SoleSeed(
        val crlite: Boolean,
        val oneCrl: Boolean,
    )

    /** [start]'s wait for the start task: up to `initialDataWait` from the flip, measured on the configured time source. */
    private fun join(
        done: CountDownLatch,
        flipped: TimeMark,
    ) {
        val remaining = config.initialDataWaitMillis - flipped.elapsedNow().inWholeMilliseconds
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

    /** Whether this thread is the loader's (by identity, never by name): a guard's writer on the loader (#462). */
    internal fun onLoader(): Boolean = Thread.currentThread() === loaderThread

    /**
     * Whether this thread is [close]'s, past the flip to `CLOSED`: a guard's writer once nothing else writes (#462).
     * [close] writes [SyncSchedule.nextSyncAtMillis] in a `finally` that runs even when stopping the loader threw.
     */
    internal fun closingThread(): Boolean = lifecycle == RevoktLifecycle.CLOSED && closing === Thread.currentThread()

    /** [closingThread], once the loader thread has ended: [close] is then [indexed]'s one writer (#462). */
    private fun closingAfterStop(): Boolean = closingThread() && loaderThread?.isAlive != true

    private fun checkNotFromStart(what: String = "start()/close()") {
        check(Thread.currentThread() !== startThread) { "re-entrant $what from the start() thread" }
    }

    /** The wall clock, kept as [lastNowMillis] for [publish]. */
    internal fun nowMillis(): Long =
        config.clock
            .now()
            .toEpochMilliseconds()
            .also { lastNowMillis = it }

    override fun toString(): String =
        "Revokt(channel=${config.channel}, enforcement=${settings.enforcement}, engine=${config.engineName})"

    public companion object {
        /** A builder with every default of spec §4. */
        @JvmStatic
        public fun builder(): Builder = Builder.create()
    }

    /**
     * Supplies the instance a background trigger syncs (spec §4 `Revokt.Provider`): the §5.2 lifecycle observer
     * (`RevoktAndroid.syncOnForeground`) and the WorkManager worker call [revokt] at each run. It may return a `CREATED`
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
    public class Builder private constructor() {
        /** The CRLite channel (spec §4, §7.2); mandatory whenever a CRLite source, a seed included, is configured. */
        @get:JvmSynthetic @set:JvmSynthetic
        public var channel: CrliteChannel? = null

        internal var remoteSettings: MozillaRemoteSettings? = null
            private set

        /** The configured seed; null means the default, `SeedSource.bundled()`, created at [build]. */
        internal var seed: SeedSource? = null
            private set

        /** The opt-in Chrome CRLSet source (crlset.md); null, the default, fetches no CRLSet. */
        internal var crlSet: ChromeCrlSet? = null
            private set

        private var verifier: SignatureVerifier? = null

        /**
         * Verifies the links of a certificate path, SCTs, the Remote Settings signature and its signer's chain, and the
         * proofs of a CRLSet's CRX; must be thread-safe. Default `JcaSignatureVerifier()`, created at the first read or at
         * [build].
         */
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
         * The platform's TLS stack as revokt reads it (spec §3, §4, §5.2, §5.3). An app passes its own trust manager to
         * [Revokt.trustManager] or [Revokt.sslContext] instead. Default: auto-detected at the first read
         * or at [build], `AndroidPlatformTrust()` on an Android runtime (`android.os.Build` resolving with
         * `Build.VERSION.SDK_INT > 0`), else `JvmPlatformTrust()`. On an Android runtime [build] throws
         * `IllegalArgumentException` naming `PLATFORM_TRUST_MISMATCH` for any other, the default included when
         * revokt-android is not on the class path, and `STORAGE_UNSET` when [storage] is not set.
         */
        @get:JvmSynthetic @set:JvmSynthetic
        @RevoktInternalApi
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

        internal var initialDataWaitMillis: Long = INITIAL_DATA_WAIT_MILLIS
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
         * first read or at [build]: on Android, `OkHttpFetcher` over a fresh `OkHttpClient()` when revokt-okhttp resolves by class name, else `AndroidHttpFetcher()` from revokt-android;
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
        internal var maxPreloadRecords: Int = RevoktLimits.MAX_PRELOAD_RECORDS
            private set
        internal var maxCrxBytes: Long = RevoktLimits.MAX_CRX_BYTES
            private set
        internal var maxTrustManagers: Int = MAX_TRUST_MANAGERS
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

        /**
         * The Chrome CRLSet source (crlset.md), opt-in: `ChromeCrlSet.FULL` for backends, `ANDROID_LOW_MEMORY` for
         * Android apps; replaces an earlier one. Its `updateUrl` is checked at [build].
         */
        public fun crlSet(source: ChromeCrlSet): Builder = apply { crlSet = source }

        /** The verifier (Kotlin: the `signatureVerifier` property); see it for what it verifies and the default. */
        public fun signatureVerifier(verifier: SignatureVerifier): Builder = apply { signatureVerifier = verifier }

        /** Where the instance keeps its store (Kotlin: the `storage` property); see it for the rules. */
        public fun storage(storage: RevoktStorage): Builder = apply { this.storage = storage }

        /** The platform trust (Kotlin: the `platformTrust` property); see it for the default and the rules. */
        @RevoktInternalApi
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
        public fun initialDataWait(d: java.time.Duration): Builder {
            require(!d.isNegative) { "initialDataWait is non-negative, got $d" }
            return initialDataWaitMillis(
                try {
                    d.toMillis()
                } catch (
                    // The message says why; the ArithmeticException adds nothing.
                    @Suppress("SwallowedException") e: ArithmeticException,
                ) {
                    throw IllegalArgumentException("initialDataWait does not fit in Long milliseconds: $d")
                },
            )
        }

        /** [initialDataWait] in milliseconds; a negative value throws [IllegalArgumentException]. */
        public fun initialDataWaitMillis(millis: Long): Builder =
            apply {
                require(millis >= 0) { "initialDataWait is non-negative, got $millis ms" }
                initialDataWaitMillis = millis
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
         * The intermediates record cap (spec §7.4), raisable only: [build] throws below `RevoktLimits.MAX_PRELOAD_RECORDS`.
         */
        public fun maxPreloadRecords(records: Int): Builder = apply { maxPreloadRecords = records }

        /** The CRLSet CRX cap, raisable only: [build] throws below `RevoktLimits.MAX_CRX_BYTES` (crlset.md). */
        public fun maxCrxBytes(bytes: Long): Builder = apply { maxCrxBytes = bytes }

        /**
         * The cap on live trust managers (spec §5.1 `MAX_TRUST_MANAGERS`, default 16), overridable in both directions:
         * [build] throws below 1. It counts delegates, the default one's [Revokt.trustManager] included once read: at
         * 1, that instance leaves no slot for another delegate.
         */
        public fun maxTrustManagers(count: Int): Builder = apply { maxTrustManagers = count }

        /**
         * Whether the PKIX fallback runs when the walker finds no path (spec §5.1 decision step 6); default true. The
         * fallback is load-bearing where `NO_ISSUER` allows, as under [RevoktPolicy.DEFAULT]: [build] throws when it is
         * disabled and the policy's `NO_ISSUER` outcome is `ALLOW`.
         */
        public fun pkixFallback(enabled: Boolean): Builder = apply { pkixFallback = enabled }

        /** Configures the sources (Kotlin DSL; Java: [remoteSettings], [seed] and [crlSet]). */
        @JvmSynthetic
        public fun sources(block: Sources.() -> Unit): Builder = apply { Sources.of(this).block() }

        /**
         * Raises the download and record caps and sets the trust-manager cap (Kotlin DSL; Java: [maxFilterBytes] and the
         * other cap methods).
         */
        @JvmSynthetic
        public fun limits(block: Limits.() -> Unit): Builder = apply { Limits.of(this).block() }

        /**
         * Runs the spec §4 R checks, then builds the `Revokt`. Throws [IllegalArgumentException], naming the rule, when:
         * - a CRLite source (a seed counts, the default `SeedSource.bundled()` included) is configured with no channel
         *   (`CHANNEL_UNSET`);
         * - the Remote Settings `baseUrl`, a pinned `attachmentBaseUrl` or the CRLSet's `updateUrl` is not an `https` URL
         *   with a host, no userinfo, no query or fragment, and a port from 1 to 65535 or none: what the default fetch
         *   path accepts;
         * - a download or record cap is below its `RevoktLimits` constant, or `maxTrustManagers` is below 1;
         * - the PKIX fallback is disabled while the policy's `NO_ISSUER` outcome is `ALLOW`;
         * - the [http] fetcher refuses its own client, as `OkHttpFetcher` does over a base client whose
         *   `hostnameVerifier` is not OkHttp's default;
         * - on Android, revokt-android is not on the class path (`PLATFORM_TRUST_MISMATCH`), [storage] is not set
         *   (`STORAGE_UNSET`), or the [http] fetcher is a `KtorHttpFetcher` on the CIO engine (`CIO_ON_ANDROID`);
         * - the injected revocation engine already went into another `Revokt`.
         *
         * Throws [IllegalStateException], with the cause, when the platform cannot make its default trust manager.
         *
         * A [build] that throws leaves an injected engine with the caller. Each [build] without an injected engine
         * creates a fresh one.
         */
        public fun build(): Revokt = Revokt(RevoktConfig(this))

        internal companion object {
            /** The constructor is private because Java can call an `internal` one. */
            @JvmSynthetic
            internal fun create(): Builder = Builder()
        }
    }

    /** The `sources { }` scope (spec §4): each call sets the builder's source of that kind, replacing an earlier one. */
    public class Sources private constructor(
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

        @JvmSynthetic
        public fun crlSet(source: ChromeCrlSet) {
            builder.crlSet(source)
        }

        internal companion object {
            @JvmSynthetic
            internal fun of(builder: Builder): Sources = Sources(builder)
        }
    }

    /**
     * The `limits { }` scope (spec §4): the download and record caps, each raisable only, and [maxTrustManagers], in
     * both directions.
     */
    public class Limits private constructor(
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
        public var maxPreloadRecords: Int
            get() = builder.maxPreloadRecords
            set(value) {
                builder.maxPreloadRecords(value)
            }

        @get:JvmSynthetic @set:JvmSynthetic
        public var maxCrxBytes: Long
            get() = builder.maxCrxBytes
            set(value) {
                builder.maxCrxBytes(value)
            }

        @get:JvmSynthetic @set:JvmSynthetic
        public var maxTrustManagers: Int
            get() = builder.maxTrustManagers
            set(value) {
                builder.maxTrustManagers(value)
            }

        internal companion object {
            @JvmSynthetic
            internal fun of(builder: Builder): Limits = Limits(builder)
        }
    }
}

/** Spec §5.1 limits table: `INITIAL_DATA_WAIT_<CHANNEL>` is a fixed 2 s on the JVM (measured on Android, 0.3). */
internal const val INITIAL_DATA_WAIT_MILLIS: Long = 2_000L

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

    /** The cancel flag: set by a `close()` during `STARTING`; the decode reads it between `prepare` and the publish. */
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

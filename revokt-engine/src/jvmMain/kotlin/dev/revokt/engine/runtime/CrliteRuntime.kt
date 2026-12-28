// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.engine.runtime

import dev.revokt.ChromeCrlSet
import dev.revokt.CrliteChannel
import dev.revokt.Dataset
import dev.revokt.Enforcement
import dev.revokt.Evaluator
import dev.revokt.HttpFetcher
import dev.revokt.LogLevel
import dev.revokt.MozillaRemoteSettings
import dev.revokt.PathBuilderFallback
import dev.revokt.PlatformTrust
import dev.revokt.PolicyDiagnostic
import dev.revokt.RevocationEngine
import dev.revokt.RevoktEvaluator
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktLimits
import dev.revokt.RevoktLogger
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktState
import dev.revokt.RevoktStorage
import dev.revokt.SeedSource
import dev.revokt.SignatureVerifier
import dev.revokt.SyncFailure
import dev.revokt.SyncOutcome
import dev.revokt.SyncResult
import dev.revokt.WarningCode
import dev.revokt.canonicalSubject
import dev.revokt.engine.crlset.CrlSetSync
import dev.revokt.engine.denylist.BundledLoader
import dev.revokt.engine.denylist.DenylistLoader
import dev.revokt.engine.distrust.DistrustLoader
import dev.revokt.engine.evaluate.dataStates
import dev.revokt.engine.fetch.FetchLimits
import dev.revokt.engine.fetch.RemoteSettingsClient
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.policy.PolicyForm
import dev.revokt.engine.policy.startDiagnostics
import dev.revokt.engine.seed.PassedHeader
import dev.revokt.engine.seed.SeedLoad
import dev.revokt.engine.seed.SeedLoader
import dev.revokt.engine.seed.SeedPolicy
import dev.revokt.engine.seed.SeedRead
import dev.revokt.engine.seed.fatalSeen
import dev.revokt.engine.store.OpenedStore
import dev.revokt.engine.store.StorageBackend
import dev.revokt.engine.store.StoreLayout
import dev.revokt.engine.store.StoreOpen
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.store.UpdaterRecord
import dev.revokt.engine.update.DatasetSync
import dev.revokt.engine.update.InstallCancelled
import dev.revokt.engine.update.IntermediatesDatasetSync
import dev.revokt.engine.update.OneCrlDatasetSync
import dev.revokt.engine.update.PollSchedule
import dev.revokt.engine.update.RemoteSettingsSync
import dev.revokt.engine.update.SnapshotRef
import dev.revokt.engine.update.StoredServe
import dev.revokt.engine.update.SyncRun
import dev.revokt.engine.update.UpdaterTransitions
import dev.revokt.engine.update.serveStored
import dev.revokt.engine.update.servedFile
import dev.revokt.engine.update.stored
import dev.revokt.engine.walker.AnchorSnapshots
import dev.revokt.engine.walker.DecideInputs
import dev.revokt.engine.walker.IndexedSnapshot
import dev.revokt.engine.walker.ShippedRoots
import dev.revokt.engine.walker.absorb
import dev.revokt.engine.walker.afterThrow
import dev.revokt.engine.walker.firstFatal
import dev.revokt.engine.walker.isFatal
import dev.revokt.engine.walker.keepFirst
import dev.revokt.engine.walker.lruMap
import dev.revokt.engine.walker.restoreInterrupt
import dev.revokt.safeLog
import kotlinx.coroutines.CoroutineDispatcher
import okio.ByteString
import javax.net.ssl.X509TrustManager
import kotlin.random.Random

/**
 * The data side of one `Revokt` (spec §4, §5.1 "Lifecycle", §11's 0.2 row): the store over [storage], the one published
 * generation reference, the seed's start steps, the S diagnostics, the anchor index build, the [Evaluator] and what
 * [state] reads. The JVM binding (revokt-jsse) keeps the lifecycle, the start lock, the loader thread, the join and the
 * published `RevoktState`, and calls these in the order §5.1 gives: [openStore] and [startSeed] under its lock on the
 * `start()` caller, [startTask] and each scheduled [sync] on the loader, [clearPending] (once the loader has stopped),
 * [closeStore], [clear] and [closeEngine] from `close()`. Never two of them at once, so the reference has one writer at a
 * time (spec §3 "Purity gate"). `@RevoktInternalApi`: the binding's plumbing, outside the public API.
 *
 * - [seed] is the resolved seed (null: no local data source), [channel] the configured one (set whenever a CRLite
 *   source is, `Revokt.Builder.build()`'s `CHANNEL_UNSET`), [fetchingSource] whether a fetching source serves CRLite.
 * - The seed's x5u chain must end in [pinnedRootSpkis]: the configured Remote Settings source's pins, else
 *   `MozillaRemoteSettings.DEFAULT`'s ([of]); the seed is Mozilla's signed collection either way (spec §6.5).
 * - [client] is the Remote Settings client of the fetching source (null: none, so nothing syncs), and [random] the
 *   schedule's jitter source (#147).
 */
@RevoktInternalApi
// One parameter per configuration value the data side reads (`of` is the binding's entry), one function per step of
// spec §5.1 the binding drives.
@Suppress("LongParameterList", "TooManyFunctions")
public class CrliteRuntime internal constructor(
    private val seed: SeedSource?,
    channel: CrliteChannel?,
    private val crlite: Boolean,
    private val fetchingSource: Boolean,
    internal val engine: RevocationEngine,
    private val verifier: SignatureVerifier,
    policy: RevoktPolicy,
    pinnedRootSpkis: Set<ByteString>,
    private val storage: StorageBackend,
    private val logger: RevoktLogger,
    client: RemoteSettingsClient? = null,
    private val random: Random = Random.Default,
    datasets: (RemoteSettingsClient, StorageBackend, SnapshotRef) -> List<DatasetSync> = { _, _, _ -> emptyList() },
    crlSet: ((SnapshotRef, StorageBackend, () -> Boolean) -> CrlSetSync)? = null,
) {
    /**
     * Where the (policy, policyEpoch) pair is published (spec §4 `policy`, §5.1 flow step 2): by default the built
     * policy at epoch 0; the binding points it at its own `@Volatile` holder, which its setters replace whole. A
     * handshake reads it once and threads it through the evaluation and its event; the evaluator, the start task and
     * [diagnostics] read the pair published when they run.
     */
    @Volatile
    public var policySource: () -> PolicyPair<RevoktPolicy> = PolicyPair(policy, 0).let { built -> { built } }

    /** The published pair, one read of [policySource]. */
    public val policyPair: PolicyPair<RevoktPolicy> get() = policySource()

    /** The published pair's policy, read once by each caller. */
    private val policy: RevoktPolicy get() = policyPair.policy

    /** What the store's layout reads and writes: [storage] until [openStore] falls back to a fresh in-memory store. */
    private val active = ActiveStorage(storage)

    private val store: StoreLayout? =
        channel?.let {
            val limits = client?.limits ?: FetchLimits()
            StoreLayout(active, Dataset.CRLITE, it, limits.maxJsonBytes, limits.maxChangesetRecords)
        }

    /** The store [openStore] opened, held until [closeStore]; a fallback is kept, so it is never retried. */
    @Volatile
    private var opened: OpenedStore? = null

    /** What handshakes and the evaluator read (spec §3): before the start task ends, every configured dataset pending. */
    internal val snapshot: SnapshotRef = SnapshotRef(emptySnapshot(crlite, pending = true, epoch = 0))

    private val seedPolicy = SeedPolicy(pinnedRootSpkis, fetchingSource)

    private val loader: SeedLoader? = seedLoader(snapshot)

    /** A seed loader that reads and publishes through [ref]; null when no seed or no store is configured. */
    private fun seedLoader(ref: SnapshotRef): SeedLoader? =
        if (seed != null && store != null) SeedLoader(seed, store, engine, ref, verifier, seedPolicy, logger) else null

    /**
     * The updater of the Remote Settings source over [client] (spec §11's 0.2 row, §7.1 "Datasets in one sync"), its
     * datasets in sync order, `CRLITE` first; null when no fetching source serves CRLite.
     */
    private val updater: RemoteSettingsSync? =
        RemoteSettingsSync.of(client, store, engine, snapshot, verifier, logger) { datasets(it, active, snapshot) }

    /** The opt-in Chrome CRLSet source (crlset.md), synced after Remote Settings in each sync step (B168). */
    private val crlSetSync: CrlSetSync? = crlSet?.invoke(snapshot, active) { cancelledByClose }

    /** Set by `close()` before it stops the loader ([cancelSyncs]); the interrupt alone can be lost (an inline executor). */
    @Volatile
    private var cancelledByClose = false

    /** Whether `close()` has cancelled the loader's syncs: its signal, or the loader's interrupt. */
    private fun syncsCancelled(): Boolean = cancelledByClose || Thread.currentThread().isInterrupted

    /**
     * `close()`'s cancellation of the loader's syncs (spec §5.1), called before it interrupts the loader: no further
     * source of a sync step starts, and a CRLSet install before its commit point stops.
     */
    public fun cancelSyncs() {
        cancelledByClose = true
    }

    /** Whether CRLite takes part in a sync step (Remote Settings syncs it, or `sync()` re-checks its seed): the gate's. */
    private val crliteSyncs: Boolean = updater != null || loader != null

    /**
     * The source's datasets other than `CRLITE` (spec §7.1), then `CRLSET` when the CRLSet source is configured, each
     * pending until the start task's end too (§8). `ONECRL` when only the seed supplies it is none of them: it is a
     * dataset of the snapshot once its seed part loads.
     */
    private val others: List<Dataset> =
        crlSetDatasets(
            updater?.others.orEmpty(),
            crlSetSync,
        ).also { snapshot.publish(emptySnapshot(crlite, true, 0, it)) }

    /** The fetching source's id, for its entry in `updater.json`. */
    private val sourceId: String? = client?.source?.sourceId

    /**
     * Whether a fetching source is configured (Remote Settings or the CRLSet), so the loader schedules a [sync] after
     * the start task (#147).
     */
    public val polls: Boolean get() = updater != null || crlSetSync != null

    /** The verifier's startup probe (spec §3 "Verifier contract"), read once, here, for the walk and the S diagnostics. */
    private val probe: Set<String> = verifier.unsupportedOids().toSet()

    /**
     * Whether the start task's store step did not resolve (the #273 review on #143, spec §7.1 "no sync runs after a
     * stored-generation read that threw until that read resolves"): a store read of the recovery chain threw, or the
     * seed's install failed before the publish. No generation is live then, although the store may hold one, so a sync
     * would wrongly treat it as "none loaded" and ignore the watermark. While it is set, every sync re-runs the chain
     * first and syncs only once it resolves ([sync], #147). A chain that serves a stored generation, or installs the
     * seed, resolves it (#287). Set until the store step has run (fail closed: a sync before it, after a fatal error in
     * it, re-reads first, so it never ignores a watermark it did not read).
     */
    @Volatile
    public var storeReadUnresolved: Boolean = true
        private set

    /**
     * The consecutive re-reads by [sync] that left [storeReadUnresolved] set, for the backoff before the next one
     * ([PollSchedule.unresolvedRetryAtMillis]); 0 once the read resolves. Held in memory only.
     */
    private var unresolvedReReads = 0

    /** The current `start()` attempt's seed state, published whole ([SeedAttempt]; #567). */
    @Volatile
    private var attempt: SeedAttempt = SeedAttempt.NONE

    /** Whether `start()`'s sole-seed step left the seed live, so the start task's chain has nothing to load. */
    @Volatile
    private var seededSynchronously = false

    /**
     * The counters behind `revokt.status()` (spec §4 `RevoktStatus`): the trust managers apply verdicts and the
     * unevaluated handshakes to it, and this runtime adds the store failures each step counted.
     */
    public val counters: StatusCounters = StatusCounters()

    /** The listeners and their event ring (spec §5.1 "Listeners"): the trust managers emit to it, on [counters]. */
    public val listeners: Listeners = Listeners(counters)

    /**
     * The store failures the last run of the start task's store step counted, each once (spec §5.1, §6.5); each run
     * also adds them to [counters].
     */
    @Volatile
    internal var startStoreFailures: Int = 0
        private set

    internal val sticky = StickyWarnings()

    /** The served seed generations' ages, per dataset, for `SEED_PAST_REJECT_THRESHOLD` (spec §4, B24). */
    private val seedAges = SeedAges(logger) { policy.form }

    /** The seed's `ONECRL` part (onecrl.md §2), loaded by its own loader on its own store; its warnings kept (§4). */
    private val oneCrlSeed =
        OneCrlSeedStep(seed, store, updater, active, engine, verifier, seedPolicy, snapshot, logger, sticky, seedAges)

    /** The due-time gate over the stored `updater.json`s and the schedule's jitter source (spec §5.1). */
    private val gate = SyncGate(store.takeIf { crliteSyncs }, random, logger, updater, crlSetSync, oneCrlSeed)

    /** The bundled files' steps and the generations they loaded (onecrl.md §3); [reset]'s empty swap keeps both. */
    internal val denylist = bundled(DenylistLoader)
    internal val distrust = bundled(DistrustLoader)

    private fun <T> bundled(loader: BundledLoader<T>): BundledStep<T> =
        BundledStep(loader, snapshot, logger, { emptySnapshot(crlite, pending = false, epoch = it, others = others) }) {
            sticky.add(WarningCode.SEED_UNREADABLE, loader.dataset, it)
        }

    /** How the last sync ended ([syncStep]), for `RevoktState.lastSync`; null before the first. */
    @Volatile
    private var lastSync: SyncResult? = null

    /**
     * The last `updater.json` a sync wrote, for `RevoktState.signedSourceFailing` (§7.1); before one, what the stored
     * files said at the start task's store step ([RemoteSettingsSync.storedRecord]), so the condition survives a restart
     * whose first sync the due-time gate skips; null with neither.
     */
    @Volatile
    private var updaterRecord: UpdaterRecord? = null

    /**
     * The anchor snapshot over [delegate] and its index (spec §5.1 "Anchor snapshot"), or null when it cannot be built:
     * an empty, null or throwing `getAcceptedIssuers()`, or no anchor that parses. In 0.2 `start()` then succeeds and
     * [Evaluator.evaluate] throws until an index exists (§11's 0.2 row); the failure is logged. A fatal error propagates.
     */
    @Suppress("TooGenericExceptionCaught") // §11's 0.2 row: any non-fatal failure of the build leaves no index.
    public fun anchorIndex(
        platformTrust: PlatformTrust,
        delegate: X509TrustManager,
        nowMillis: Long,
        shippedRoots: ShippedRoots,
    ): IndexedSnapshot? =
        try {
            AnchorSnapshots.build(platformTrust, delegate, nowMillis, shippedRoots = shippedRoots)
        } catch (t: Throwable) {
            absorb(t)
            logger.safeLog(LogLevel.WARN, "no anchor snapshot: Evaluator.evaluate throws until one exists", t)
            null
        }

    /**
     * `start()`'s store step (spec §5.1, §6.5), on the caller's thread after the anchor snapshot and before [startSeed]:
     * the identity registered, the lock taken and held until [closeStore], then `store.version` read ([StoreOpen]). A
     * second instance on one store in this process throws [IllegalStateException], with nothing held. On
     * `STORE_LOCKED`, `STORE_UNREADABLE` or `STORE_NEWER_LAYOUT` under `IN_MEMORY` the instance runs on a fresh
     * in-memory store for the life of the process: the lock is released, the identity deregistered, and the warning
     * logged and kept for `RevoktState.warnings`, as `STORE_MIGRATED` is; a later call keeps that store, so the lock is
     * never tried again.
     */
    public fun openStore() {
        val previous = opened
        if (previous != null) {
            check(previous.fallback) { "the store is already open" }
            return
        }
        val open = StoreOpen.open(storage, logger)
        active.target = open.storage
        opened = open
        open.warning?.let { sticky.add(it, null, open.message ?: it.name) }
    }

    /**
     * Releases the store's lock, then deregisters its identity (spec §5.1 `close()`, and a `start()` that throws after
     * [openStore]); a no-op when nothing is held. A fallback stays in place.
     */
    public fun closeStore() {
        val open = opened ?: return
        if (open.fallback) return
        opened = null
        open.close()
    }

    /** Whether the instance runs in memory instead of on its storage (spec §4 `RevoktState.storageFallback`). */
    internal val storageFallback: Boolean get() = opened?.fallback == true

    /**
     * The synchronous seed steps of `start()` (spec §4 S bullet, §5.1), on the caller's thread, before the flip:
     * [startSeedHeader], then, when it returns [SeedStep.DECODE], [decodeSeed]. Returns whether the loader's start task
     * still has the `CRLITE` seed to load. The binding runs the two itself, so that it can release its factory lock
     * around the decode.
     */
    public fun startSeed(
        soleSeed: Boolean,
        nowMillis: Long,
        soleOneCrl: Boolean = false,
    ): Boolean =
        when (startSeedHeader(soleSeed, soleOneCrl)) {
            SeedStep.NONE -> {
                false
            }

            SeedStep.LOADER -> {
                true
            }

            SeedStep.DECODE -> {
                decodeSeed(nowMillis)
            }
        }

    /**
     * What `start()` does with the seed (spec §4 S bullet, §5.1): [NONE] when there is none to load, [LOADER] when the
     * loader's start task loads it, [DECODE] when `start()` verifies and installs a part on its own thread
     * ([decodeSeed], which says whether the start task still loads `CRLITE`'s).
     */
    @RevoktInternalApi
    public enum class SeedStep { NONE, LOADER, DECODE }

    /**
     * Whether the seed is a local data source of `ONECRL` (spec §4 V, onecrl.md §2): null before `start()` has read the
     * seed's header, then whether that header named `seedFormat` 2. A seed that is absent, or whose header does not
     * read, is none (fail closed); the read is the instance's answer for its life, unless that `start()` throws
     * ([forgetSeedHeader]).
     */
    public fun seedCarriesOneCrl(): Boolean? = attempt.carriesOneCrl

    /**
     * A `start()` that threw forgets its attempt whole (#567): its header result and the reads its load would have
     * continued from, so its retry opens and reads the seed afresh. A generation it published stays.
     */
    public fun forgetSeedHeader() {
        attempt = SeedAttempt.NONE
    }

    /**
     * `start()`'s seed header step (spec §4 S bullet, §5.1), on the caller's thread under the binding's factory lock:
     * 1. the `seed.json` header, read in every configuration: a channel mismatch throws `IllegalStateException`
     *    (`SEED_CHANNEL_MISMATCH`); its `seedFormat` is kept ([seedCarriesOneCrl]);
     * 2. per dataset in its sole-seed configuration (`ENFORCE`, `NO_DATA` rejecting, the dataset required, the seed its
     *    only local data source: [soleSeed] for `CRLITE`, [soleOneCrl] for `ONECRL`, whose part a `seedFormat` 2 seed
     *    carries), the dataset's pointer and its `live` generation file through Load's steps 1 and 2: one that passes
     *    leaves the dataset to the start task, so the common cold start never decodes on the calling thread and a
     *    readable store masks a bad seed; none leaves its part to `start()` ([SeedStep.DECODE]); else [SeedStep.LOADER].
     *
     * Elsewhere an absent or unreadable seed is a logged `SEED_UNREADABLE` ([SeedStep.NONE]), and the instance runs
     * without it; under [soleSeed] or [soleOneCrl] it throws `IllegalStateException` (`SEED_UNREADABLE`). The messages
     * name the code and never the seed's contents, a path or an exception's text: [SeedLoader] has logged the detail.
     */
    public fun startSeedHeader(
        soleSeed: Boolean,
        soleOneCrl: Boolean = false,
    ): SeedStep {
        var passed: PassedHeader? = null
        val header = loader?.checkHeader { passed = it }
        oneCrlSeed.beginAttempt(enabled = header == null, carries = passed?.seedFormat == 2)
        val ok = loader != null && header == null
        // The header's result first, before the store probes below, which a backend may hold: validation meanwhile
        // already reads this attempt's format (#580 review); then the decode decisions, as a copy of it.
        val read = SeedAttempt(true, passed?.seedFormat, passed, soleCrlite = soleSeed, soleOneCrl = soleOneCrl)
        attempt = read
        attempt =
            read.copy(
                decodeCrlite = ok && soleSeed && !storedLive(store),
                decodeOneCrl = ok && soleOneCrl && passed?.seedFormat == 2 && !oneCrlSeed.hasStoredLive(),
            )
        if (loader == null) return SeedStep.NONE
        check(header !is SeedLoad.ChannelMismatch) { CHANNEL_MISMATCH }
        if (header != null) {
            check(!soleSeed && !soleOneCrl) { unreadable(header) }
            noteSeed(header)
            return SeedStep.NONE
        }
        return if (attempt.decodeCrlite || attempt.decodeOneCrl) SeedStep.DECODE else SeedStep.LOADER
    }

    /**
     * The sole-seed decode (spec §4 S bullet, §5.1), on `start()`'s thread with the binding's factory lock released,
     * after [startSeedHeader] returned [SeedStep.DECODE], over one read of the seed that the start task's parts then
     * share (onecrl.md §2). For `CRLITE`, the seed's whole load, which must leave the seed live: a seed that is absent,
     * unreadable, or whose install failed before the publish throws `IllegalStateException` (`SEED_UNREADABLE`), since
     * every handshake would otherwise be rejected without a word (spec §2 goal 3). For `ONECRL`, the part's store step
     * (the seed-load rule on its own store), written between `CRLITE`'s `prepare` and its publish when `CRLITE` decodes
     * too, so one publish carries both, else published alone: one that leaves no `ONECRL` generation throws
     * `IllegalStateException` (`SEED_UNREADABLE`). [cancelled] is read between `prepare` and the publish (a `close()`
     * during the decode, outcome (i)): true closes the prepared generation, publishes nothing and returns normally, the
     * seed not live; the binding then throws. Returns whether the start task still loads `CRLITE`'s seed: true when only
     * the `ONECRL` part decoded here.
     */
    public fun decodeSeed(
        nowMillis: Long,
        cancelled: () -> Boolean = { false },
    ): Boolean {
        val loader = checkNotNull(loader) { "no seed to decode" }
        val a = attempt
        // The header's archive, read once for the attempt; the start task loads the other part from this same read.
        val read = loader.read(a.header).also { attempt = a.copy(header = null, read = it) }
        // The ONECRL part writes between CRLite's prepare and its publish when CRLite decodes too (write everything,
        // then publish once), else here alone. close()'s cancellation and the read's fatal slot win only before the
        // first write of that commit; once one is admitted it finishes as a unit (spec §5.1 outcomes (i) and (ii)).
        val boundary = CommitBoundary { cancelled() || read.fatalSeen() != null }
        val staged = if (a.decodeOneCrl) oneCrlSeed.staging({ nowMillis }, read, snapshot, boundary) else null
        try {
            if (a.decodeCrlite) {
                val load = loader.load(nowMillis, cancelled = boundary::stopped, read = read)
                counters.storeFailures(load.storeFailures)
                if (!soleSeedLive(load, read)) return false
                // The seed's <ts>, or an adopted seed generation's, from what the decode left served.
                seedAges.noteServed(Dataset.CRLITE, snapshot) { nowMillis }
                seededSynchronously = true
                // The sole-seed install read the store and left the seed live: the read is resolved, as the chain's.
                storeReadUnresolved = false
            }
        } finally {
            staged?.release()
        }
        if (a.decodeOneCrl) counters.storeFailures(oneCrlSeed.decoded(staged, read, nowMillis))
        return !a.decodeCrlite
    }

    /**
     * The loader's start task (spec §5.1 "one loader task": the seed, then the first sync): the seed load when
     * [loadSeed], then, when a fetching source is configured ([polls]), the first sync, as [sync] runs it, then
     * `pending` cleared for every configured dataset (§8): a dataset the task left without a generation is published
     * with `pending = false` and `generationEpoch++`, so `NO_DATA` can fire. In the sole-seed configuration a store step
     * that leaves no generation is logged at `ERROR` ([reportNoData]), since `start()` has already returned. Returns
     * when the loader syncs next (a wall-clock time on [nowMillis]'s clock, for [delayMillis]), or null when nothing
     * polls. Never throws: a throwable
     * from any step is logged and the task still clears `pending`, as §5.1 has every loader task catch `Throwable`; a
     * fatal error is rethrown after that.
     */
    public fun startTask(
        loadSeed: Boolean,
        nowMillis: () -> Long,
    ): Long? {
        val end = startTaskWithSync(loadSeed, nowMillis = nowMillis)
        end.fatal?.let { throw it }
        return end.nextAtMillis
    }

    /**
     * [startTask], returning instead of throwing: when the loader syncs next, the first sync's [SyncResult] for the
     * `sync()` calls that joined it (spec §4 `sync`), and a fatal error for the binding to rethrow once it has
     * rescheduled and delivered the result ([StartTaskEnd]). [afterStoreStep] runs once the store step has installed or
     * served what it could, before the first sync: the binding publishes `RevoktState` there, so `ready` does not wait
     * for the network; a throw from it is logged. The first sync is gated (spec §5.1 "The due-time gate"): when
     * [skipUntilMillis] would skip it, [skipFirst] decides, the binding answering false when an explicit `sync()` has
     * joined it, which lifts the gate; a skip runs no sync and the loader syncs next at `s + POLL_INTERVAL` plus the
     * jitter.
     */
    @Suppress("TooGenericExceptionCaught", "CyclomaticComplexMethod") // §5.1: every loader task catches Throwable.
    public fun startTaskWithSync(
        loadSeed: Boolean,
        afterStoreStep: () -> Unit = {},
        skipFirst: () -> Boolean = { true },
        nowMillis: () -> Long,
    ): StartTaskEnd {
        // One read of the seed for every part this start task loads (onecrl.md §2): start()'s, else a fresh one.
        val a = attempt
        // The body is read only for a part still to load: not for a seed start() already left live (a retry of fixture
        // (h)) whose archive carries no OneCRL part, or whose part start() loaded (#580 review): no part reads it then.
        val needed = !seededSynchronously || (a.format == 2 && !oneCrlSeed.loadedSynchronously)
        val read = a.read ?: loader?.takeIf { loadSeed }?.let { if (needed) it.read(a.header) else NOTHING_LEFT }
        attempt = a.consumed()
        // Write everything, then publish once (onecrl.md §2): the ONECRL part writes between CRLite's seed prepare and
        // its publish, which carries both datasets. close()'s cancellation wins only before the first write of that unit.
        val boundary = CommitBoundary { syncsCancelled() || read.fatalSeen() != null }
        val staged = oneCrlSeed.staging(nowMillis, read, snapshot, boundary)
        // From here on, no throw leaves the task before its end, and the first fatal error is the one it ends with.
        var fatal =
            logger.guarded("the start task's store step threw") {
                try {
                    if (!seededSynchronously) {
                        settle(recover(nowMillis, withSeed = loadSeed, read = read, cancelled = boundary::stopped))
                    }
                } finally {
                    staged?.release()
                }
            }
        // The start attempt's latch: a fatal error a load of the shared read met, wherever it was caught (an install's
        // staging hook included), ends the task with that error, before any other part, retry or sync (#589 review).
        fatal = read.fatalSeen() ?: fatal
        // The source's other datasets, each from its own pointer (§6.5 crash recovery), whatever CRLite's step did; one
        // that does not run here stays unresolved, so its first sync re-reads it first (fail closed).
        fatal =
            fatal ?: logger.guarded(OTHERS_THREW) {
                counters.storeFailures(oneCrlSeed.others(nowMillis, read, staged))
            }
        // The CRLSet's own pointer (crlset.md); one that does not run here stays unresolved for its first sync.
        fatal = fatal ?: logger.guarded(CRLSET_THREW) { counters.storeFailures(crlSetSync?.recover() ?: 0) }
        // The source's health as the last process left it (spec §4 `signedSourceFailing`), before the publish below.
        fatal = fatal ?: logger.guarded(RECORDS_THREW) { updaterRecord = updater?.storedRecord() }
        val reportFatal = logger.guarded("the start task's NO_DATA report threw", ::reportNoData)
        fatal = fatal ?: reportFatal
        // The install's publish (spec §4 `state`), before the first sync's fetches.
        val publishFatal = logger.guarded("the start task's publish threw", afterStoreStep)
        fatal = fatal ?: publishFatal
        var next: Long? = null
        var first: SyncResult? = null
        var skipped = false
        // Why no first sync ran although a fetching source is configured: the store step's fatal error or the clock's.
        var notRun: Throwable? = fatal
        // None starts once close() signalled: it would re-read, and write, what the store step left at the signal.
        if (polls && fatal == null && !cancelledByClose) {
            var clockRead = false
            try {
                val now = nowMillis()
                clockRead = true
                val skipUntil = skipUntilMillis(now, skipFirst)
                if (skipUntil != null) {
                    skipped = true
                    next = skipUntil
                } else if (!cancelledByClose) {
                    val step = syncStep(now)
                    first = step.result
                    next = step.nextAtMillis
                    fatal = step.fatal
                }
            } catch (t: Throwable) {
                restoreInterrupt(t)
                // syncStep logs its own throwable and returns a fatal one; the clock's is logged here.
                fatal =
                    firstFatal(t) {
                        if (!clockRead) logger.safeLog(LogLevel.ERROR, "the clock threw before the first sync", t)
                    }
                // What a caller that joined the first sync gets: the fatal error, whichever of the two it was.
                notRun = fatal ?: forCallers(t)
            }
        }
        val pendingFatal = logger.guarded("the start task could not clear pending", ::clearPending)
        fatal = fatal ?: pendingFatal
        return StartTaskEnd(next, first, notRun.takeIf { first == null && polls && !skipped }, fatal, skipped)
    }

    /**
     * How the start task ended ([startTaskWithSync]): when the loader syncs next ([nextAtMillis], null when nothing
     * polls), the first sync's result ([firstSync]; null when nothing polls or it did not run, and then [notRun] says
     * why, or [skipped] that the due-time gate skipped it), and a fatal error the task caught ([fatal]), rethrown by
     * the binding after the next sync is scheduled.
     */
    @RevoktInternalApi
    public class StartTaskEnd internal constructor(
        public val nextAtMillis: Long?,
        public val firstSync: SyncResult?,
        public val notRun: Throwable?,
        public val fatal: Throwable?,
        public val skipped: Boolean = false,
    )

    /**
     * The due-time gate (spec §5.1) for an automatic sync trigger at [nowMillis], the sync's own clock read: null when
     * the trigger is due, else when the schedule syncs next ([SyncGate.skipUntilMillis]). Due while the start task's
     * store read of CRLite is unresolved and CRLite takes part in a sync step; when the gate would skip, [holds] decides (the binding answers false when an explicit
     * `sync()` has joined the trigger, which lifts the gate). A fatal error propagates.
     */
    public fun skipUntilMillis(
        nowMillis: Long,
        holds: () -> Boolean = { true },
    ): Long? = if (storeReadUnresolved && crliteSyncs) null else gate.skipUntilMillis(nowMillis, holds)

    /**
     * One sync of the fetching source at [nowMillis], the loader's one clock read for it (spec §5.1, §7.1, #147), and
     * the time of the next one ([PollSchedule]): 6 h plus a jitter in `[0, 36 min)` after a poll that did not fail,
     * the source's backoff after one that did, and 15 min after a sync that wrote nothing. As [syncStep], but a fatal
     * error is rethrown for the loader to reschedule first (§6.5: "nothing escapes the loader thread"; the loader's task
     * swallows what it rethrows, so the log line is its only trace). Throws [IllegalStateException] when nothing polls.
     */
    public fun sync(nowMillis: Long): Long {
        check(polls) { "no fetching source" }
        val step = syncStep(nowMillis)
        step.fatal?.let { throw it }
        return checkNotNull(step.nextAtMillis)
    }

    /**
     * One sync at [nowMillis] (spec §4 `sync`, §5.1), scheduled or explicit, with its [SyncResult] and the time of the
     * next one ([SyncStep]). Never throws a throwable the sync caught: a fatal one is returned on [SyncStep.fatal].
     * 1. With no fetching source, nothing is fetched and no next sync is due (nothing polls): the seed re-check
     *    ([seedSync]) when a seed is configured, else `UNCHANGED` with nothing written.
     * 2. While [storeReadUnresolved], the start task's recovery chain runs again first, to re-read the store; the sync
     *    runs only once it resolves, and otherwise fetches nothing, writes nothing, ends `FAILED` with `STORE_FAILED`
     *    and is retried after the failure backoff of its consecutive re-reads ([PollSchedule.unresolvedRetryAtMillis]:
     *    15 min, doubled up to 6 h).
     * 3. [RemoteSettingsSync.syncOnce]; its result is logged: `INSTALLED` at `INFO`, each warning at `WARN`; `FAILED` is logged
     *    by the sync.
     * 4. The seed's `STALE` gate (§8): once `updater.json` records an attempt since the seed's install, the seed
     *    generation is published again with the gate open and `generationEpoch++`.
     *
     * A throwable is logged, and the next sync is at [retryAtMillis]; the result is the sync's own when it ended
     * before the throw, else `FAILED` with `INTERNAL_ERROR` and the throwable as its cause. The result, and the
     * `updater.json` the sync wrote, are kept for [state].
     */
    public fun syncStep(nowMillis: Long): SyncStep =
        // The Remote Settings step or the seed re-check, then the CRLSet source's, merged in that order (B168).
        withCrlSet(crlSetSync, updater != null || loader != null, ::syncsCancelled, { runSyncStep(nowMillis) }) {
            crlSetStep(it, nowMillis, random, logger, counters)
        }.also { lastSync = it.result }

    /** [syncStep]'s body without the CRLSet source; [syncStep] keeps its result for `RevoktState.lastSync`. */
    @Suppress("TooGenericExceptionCaught") // §6.5: every loader task catches Throwable.
    private fun runSyncStep(nowMillis: Long): SyncStep {
        val sync =
            updater ?: return loader?.let { seedSync(it, nowMillis) }
                ?: SyncStep(stepResult(SyncOutcome.UNCHANGED, null, nowMillis, null, sourceId), null, null)
        var result: SyncResult? = null
        // One seed read for every re-read this sync runs, CRLite's and each other dataset's (B172), read only if one runs.
        val read = lazy { loader?.takeIf { !attempt.headerFailed }?.read() }
        return try {
            if (storeReadUnresolved) {
                reRead(nowMillis, read.value)?.let {
                    val held = stepResult(SyncOutcome.FAILED, SyncFailure.STORE_FAILED, nowMillis, null, sourceId)
                    return SyncStep(held, it, null)
                }
            }
            val run = sync.syncOnce(nowMillis) { read.value }
            result = run.result
            run.updater?.let { updaterRecord = it }
            gate.noteSuccess(nowMillis, run.updater)
            report(run, logger, counters)
            snapshot.openSeedGate(run.updater)
            SyncStep(run.result, PollSchedule.nextAtMillis(run, checkNotNull(sourceId), nowMillis, random), null)
        } catch (t: Throwable) {
            restoreInterrupt(t)
            // A fatal error that already failed the sync came before a fatal one of reporting it.
            val earlier = result?.cause?.takeIf { isFatal(it) && isFatal(t) }
            SyncStep(
                result ?: stepResult(SyncOutcome.FAILED, SyncFailure.INTERNAL_ERROR, nowMillis, t, sourceId),
                PollSchedule.retryAtMillis(nowMillis),
                logger.syncThrew(t, earlier),
            )
        }
    }

    /**
     * `sync()` with no fetching source (spec §4 `sync`): the seed source re-opened and loaded as at `start()`, through
     * the seed loader's verify-then-install path and the seed-load rule, as a completed attempt ([SeedLoader.load]'s
     * `sync`). While [storeReadUnresolved], the start task's chain runs again first, and nothing else runs until it
     * resolves (`FAILED` with `STORE_FAILED`), as for a fetching sync.
     * - A seed newer than the live generation installs (`INSTALLED`, the watermark raised, never lowered beside a loaded
     *   generation) and the store is pruned as after a sync install (§6.5 "Prune").
     * - Beside a pointer that cannot be trusted, a stored generation newer than the seed that rule (b) adopts is served,
     *   then pointed to: `INSTALLED` with its id, never pruned to. A served generation not older than the seed is
     *   re-pointed to instead, with no `prepare`: `UNCHANGED`.
     * - A seed not newer is skipped: `UNCHANGED`, with only the attempt written to `updater.json`.
     * - A seed that opens no archive or does not load is `FAILED` with `SEED_UNREADABLE`: nothing written, the live
     *   generation kept. A store failure is `FAILED` with the load's failure.
     * Nothing polls, so no next sync is due. A throwable is logged and is `FAILED` with `INTERNAL_ERROR`, a fatal one
     * returned on [SyncStep.fatal].
     */
    @Suppress("TooGenericExceptionCaught") // §6.5: every loader task catches Throwable.
    private fun seedSync(
        loader: SeedLoader,
        nowMillis: Long,
    ): SyncStep =
        try {
            // One read for both parts; each part's store is re-read, and its seed re-checked, on its own.
            val read = loader.read().also(oneCrlSeed::noteRead)
            val crlite =
                if (storeReadUnresolved && reRead(nowMillis, read) != null) {
                    SeedLoad.Failed(SyncFailure.STORE_FAILED, "the store read is unresolved", null, false, 0)
                } else {
                    loader.load(nowMillis, sync = true, read = read).also { gate.noteSuccess(nowMillis, it.written) }
                }
            // Fatal first: once the read has seen a fatal error, the other part's store step does not run.
            val oneCrl =
                if (read.fatalSeen() == null) oneCrlSeed.recheck(nowMillis, read, counters::storeFailures) else null
            val loads = listOfNotNull(Dataset.CRLITE to crlite, oneCrl)
            SyncStep(SeedRecheck(counters, logger, read.fatalSeen()).result(loads, nowMillis), null, null)
        } catch (t: Throwable) {
            restoreInterrupt(t)
            val result = stepResult(SyncOutcome.FAILED, SyncFailure.INTERNAL_ERROR, nowMillis, t, sourceId)
            SyncStep(result, null, logger.syncThrew(t))
        }

    /**
     * One sync's end ([syncStep]): its [result], when the loader syncs next ([nextAtMillis], null when nothing polls),
     * and a fatal error the sync caught ([fatal]), which the binding rethrows once it has rescheduled and delivered
     * [result].
     */
    @RevoktInternalApi
    public class SyncStep internal constructor(
        public val result: SyncResult,
        public val nextAtMillis: Long?,
        public val fatal: Throwable?,
    )

    /**
     * The start task's store step again (#147), for [sync] while [storeReadUnresolved]: no sync while it does not
     * resolve, rather than one that ignores the watermark beside a generation the store may hold (fail closed). Returns
     * null once it resolves, else when to try again: each re-read decodes again what failed, so the next waits the
     * failure backoff of the consecutive re-reads (spec §5.1 "The sync schedule"). A fatal error that ended it, a seed
     * install's included, is thrown, for the sync to fail with.
     */
    private fun reRead(
        nowMillis: Long,
        read: SeedRead? = null,
    ): Long? {
        recover({ nowMillis }, loader != null && !attempt.headerFailed, read = read).also(::settle).throwFatal()
        if (!storeReadUnresolved) return null
        if (unresolvedReReads < Int.MAX_VALUE) unresolvedReReads++
        logger.safeLog(LogLevel.WARN, "the store read is still unresolved: no sync until it resolves (spec §7.1)")
        return PollSchedule.unresolvedRetryAtMillis(nowMillis, unresolvedReReads)
    }

    /** What the start task's store step left ([recover]), for the syncs and the due-time gate that follow it. */
    private fun settle(recovery: Recovery) {
        storeReadUnresolved = recovery.unresolved
        // With no CRLite sync participant (no Remote Settings source and no seed) there is no CRLite step to keep the gate
        // open for, whatever store a channel opens (a CRLSet-only configuration).
        gate.servedNoLive = crliteSyncs && !recovery.servedLive
        if (!recovery.unresolved) unresolvedReReads = 0
    }

    /**
     * `resetState()`'s data side (spec §4), on the loader after any in-flight install; the binding schedules the first
     * sync after it. In order:
     * 1. Every key the store lists but `store.version` deleted ([deleteForReset]), `updater.json` included, so the
     *    rollback watermark restarts from the seed's `<ts>`, or from nothing without a seed (§10). A delete that throws
     *    stops the reset there: nothing is re-run and the published generation stays served, while the
     *    due-time gate finds the first sync due, as after a store step that served no `live`.
     * 2. The start task's store step re-run ([recover]) as a fresh loader runs it, against a private generation
     *    reference that shows nothing served: the seed-load rule sees no generation loaded, so the seed installs with the
     *    watermark at its `<ts>` and no `previous`, and the generation served now, whose files are gone, is
     *    neither kept nor counted. Meanwhile the published snapshot stays as it is, so a handshake is never `NO_DATA`
     *    while it holds a generation. Every store write comes first (onecrl.md §2): the `ONECRL` store's read is
     *    probed; `CRLITE`'s re-run writes its blobs (staged by the shared read's commit gate) and generation file and
     *    prepares; the `ONECRL` part re-runs between that `prepare` and its publish (else after the re-run, when it
     *    did not install). `close()`'s cancellation is checked before the `ONECRL` part writes and again before the
     *    publish.
     * 3. The commit: `CRLITE`'s publish into the private reference is swapped into the published one at once
     *    ([swapIn], `generationEpoch++`, every dataset as the re-run left it), before `CRLITE`'s pointer flip, and the
     *    reset completes whatever follows. With no such publish, what a re-run that resolved left is swapped in after
     *    it: when it holds no generation (no seed, or one that does not open or load), the empty snapshot,
     *    `generationEpoch++`. A re-run of any dataset that did not resolve (a store fault, `close()`'s cancellation, a
     *    fatal error) before the commit swaps nothing: the published generation is kept and the call fails
     *    ([keptLive]). A swap that throws fails the call too: before handshakes can read the new snapshot the old one
     *    is kept; after it, the new one is served ([ResetRef]).
     *
     * Anchor snapshots are the binding's and are untouched. A fatal error fails the call and is returned on
     * [ResetEnd.fatal], for the binding to rethrow after it completes the call.
     */
    public fun reset(nowMillis: () -> Long): ResetEnd {
        deleteForReset(active, counters, logger)?.let { return keptLive(it) }
        // The deleted updater.json's copy: no source is failing, and none has verified, until a sync writes one.
        updaterRecord = null
        // The re-run is the start task's own, never start()'s synchronous seed.
        seededSynchronously = false
        oneCrlSeed.loadedSynchronously = false
        updater?.resolved()
        crlSetSync?.resolved()
        // Every dataset the store holds is as the re-run leaves it; an empty swap keeps the bundled files start() loaded:
        // the instance's for its life, never stored (onecrl.md §3).
        val owned = setOf(Dataset.CRLITE) + others + listOfNotNull(Dataset.ONECRL.takeIf { oneCrlSeed.owns })
        val reloaded =
            ResetRef(emptySnapshot(crlite, false, snapshot.snapshot.generationEpoch, others), snapshot) {
                snapshot.swapIn(it, owned) { denylist.clear(distrust) }
            }
        var recovery: Recovery? = null
        var oneCrlUnresolved = true
        // One read of the seed for both parts' re-runs (onecrl.md §2).
        val read = loader?.takeIf { !attempt.headerFailed }?.let { it.read().also(oneCrlSeed::noteRead) }
        // Only a fatal error escapes recover(). Write everything, then publish once: the ONECRL store must read first;
        // CRLite's re-run writes its blobs and generation file, OneCRL's part writes between CRLite's prepare and its
        // publish (an unresolved one stops it), and that publish's swap is the commit; close() wins before the OneCRL
        // part's first write and once one of its writes failed, else the unit finishes, as at start() (B179).
        // Fatal first: once the read has seen a fatal error, or a swap threw, nothing more is written or published,
        // exactly as once close() cancelled.
        val boundary = CommitBoundary { syncsCancelled() || read.fatalSeen() != null || reloaded.swapFailure != null }
        val clocks = PartClocks(nowMillis)
        val fatal =
            logger.guarded("resetState()'s store step threw") {
                // The read's own fatal error: not even the probe of the store runs.
                read.fatalSeen()?.let { throw it }
                val part =
                    oneCrlSeed.reseeding(clocks.of(Dataset.ONECRL), reloaded, read, counters::storeFailures, boundary)
                        ?: return@guarded
                val clock = clocks.of(Dataset.CRLITE)
                recovery =
                    recover(clock, !attempt.headerFailed, reloaded, seedLoader(reloaded), read, boundary::stopped)
                oneCrlUnresolved = part.finish()
            }
        // Once the swap committed, the reset is complete whatever followed. Before that, any dataset's unresolved read,
        // close()'s cancellation, a fatal error or a swap that threw swaps nothing: the old generation stays. A fatal
        // error met anywhere (the store step, a load's installer, store or coverage getter, the recovery) fails the
        // call once the state is consistent, and so does any swap that threw: never a success (#563 review).
        val seen = reloaded.firstMet(read.fatalSeen(), fatal, recovery?.cause)
        val settled = reloaded.settled(recovery, oneCrlUnresolved || seen != null, boundary.stopped())
        if (settled != null) reloaded.swapRest()
        if (settled == null || reloaded.committed == null) return keptLive(reloaded.end(logger, recovery?.cause, seen))
        val first =
            firstFatal(seen ?: reloaded.swapFailure) {
                settle(settled)
                clocks.note(seedAges, snapshot)
                reportNoData()
            }
        return reloaded.end(logger, recovery?.cause, first)
    }

    /**
     * A reset that swapped nothing ([reset]: a delete threw, or the re-run yielded nothing and did not resolve) ends as
     * [end]: the published generation stays served. That generation is loaded, so a sync applies the
     * floor beside it: the store read is not left unresolved (a re-read would keep it under rule (b), its files gone),
     * and the first sync is due, to heal the store.
     */
    private fun keptLive(end: ResetEnd): ResetEnd =
        end.also {
            settle(Recovery(false, 0, servedLive = false))
            crlSetSync?.holdDue()
        }

    /** [reportNoData] for the sole-seed datasets whose part the start task loaded (spec §4 S bullet). */
    private fun reportNoData() =
        reportNoData(
            listOfNotNull(
                Dataset.CRLITE.takeIf { attempt.soleCrlite && !seededSynchronously },
                Dataset.ONECRL.takeIf {
                    attempt.let { it.soleOneCrl && it.format == 2 } &&
                        !oneCrlSeed.loadedSynchronously
                },
            ),
            snapshot,
            logger,
            sticky,
        )

    /**
     * The delay from [nowMillis] until [atMillis], a time [startTask] or [sync] returned, clamped to 60 s to 24 h
     * ([PollSchedule.delayMillis]): the loader waits it on its monotonic timer.
     */
    public fun delayMillis(
        atMillis: Long,
        nowMillis: Long,
    ): Long = PollSchedule.delayMillis(atMillis, nowMillis)

    /** When the loader syncs after a sync step that threw a fatal error: 15 min after [nowMillis]. */
    public fun retryAtMillis(nowMillis: Long): Long = PollSchedule.retryAtMillis(nowMillis)

    /**
     * The start task's store step (spec §5.1 "one loader task", §6.5 crash recovery): `live` → `previous` → seed →
     * nothing, each failure logged and counted once. The seed load decides first, on Load's step 1 alone (each stored
     * candidate's `<ts>` against the seed's): it skips the seed beside a trustworthy `live` that is not older, adopts a
     * newer stored generation under rule (b), serving it before it writes anything (#574), or installs the seed. A
     * skipped seed's winner is then loaded in full ([serveStored]); one that fails falls down the chain, and the seed load
     * runs again with it [SeedLoader.load]'s `unloadable`, so rule (b) applies to it. A stored generation older than the
     * seed is not decoded here (B4).
     * Without a seed ([withSeed] false, or none configured), the chain is the pointer's `live`, then its `previous`.
     *
     * Returns whether the store read stays unresolved (a store read that threw, or a seed install that failed before
     * the publish), whether the step ended serving the pointer's `live` through the chain (for the due-time gate; a
     * seed install, `previous` or nothing is not), and the start's store failures: the chain's, and each pass's new
     * ones through one fault set ([SeedLoader.load]'s `faults`), so each fault is counted once across passes. A fatal error propagates, for the
     * start task to rethrow after `pending` is cleared. [ref] is the generation reference the step reads and publishes
     * through, and [seedLoader] the seed loader over it: the published one, or `resetState()`'s private one ([reset]).
     */
    @Suppress("TooGenericExceptionCaught", "ReturnCount", "CyclomaticComplexMethod") // One arm per way a step ends.
    private fun recover(
        clock: () -> Long,
        withSeed: Boolean,
        ref: SnapshotRef = snapshot,
        seedLoader: SeedLoader? = loader,
        read: SeedRead? = null,
        cancelled: () -> Boolean = { false },
    ): Recovery {
        val store = store ?: return Recovery(unresolved = false, storeFailures = 0, servedLive = false)
        val failed = LinkedHashSet<String>()
        val faults = HashSet<String>()
        var counted = 0
        var reported = false
        // The seed read whose latch the step's passes stop on: [read], else the step's own.
        var seen = read
        // Read once, and only when a step needs it: an empty store with no seed reads no clock here.
        val nowMillis by lazy(clock)

        fun chain(notBefore: Long? = null): StartChain {
            val before = failed.toSet()
            return serveChain(store, { nowMillis }, failed, engine, ref, fetchingSource, logger, notBefore).also {
                // A failed generation whose file reads is that one fault: the seed's rewrite of its blobs is not another
                // (as the sync's heal-install does not count them, #336 review).
                for (name in failed - before) {
                    (store.stored(name) as? StoreRead.Found)?.value?.let { faults += it.blobNames }
                }
            }
        }

        fun count() {
            if (reported) return
            reported = true
            // A generation the chain failed is a fault of its own unless a seed pass counted it first.
            counted += failed.count { faults.add(it) }
            // Noted for [startStoreFailures], counted for status(), and logged.
            startStoreFailures = counted
            counters.storeFailures(counted)
            if (counted > 0) logger.safeLog(LogLevel.WARN, "the start task counted $counted store failures")
        }

        fun done(
            unresolved: Boolean,
            live: Boolean = false,
            cause: Throwable? = null,
        ): Recovery {
            count()
            // Once, from the generation the step leaves served: a later pass may replace one it served first.
            // reset() notes its own, once its swap committed.
            if (ref === snapshot) seedAges.noteServed(store.dataset, ref) { nowMillis }
            return Recovery(unresolved, counted, live, cause)
        }
        return try {
            val seeds =
                seedLoader.takeIf { withSeed }
                    ?: return chain().let { done(unresolved = false, live = it == StartChain.LIVE) }
            // One read of the seed for every pass, and for the other parts of this logical load (onecrl.md §2); the
            // passes track the adoptees the engine refused and stop on the read's latched fatal error (#589 review).
            val passes = StartPasses(seeds, read ?: seeds.read().also { seen = it }, failed)
            // The generation the chain fell back to, served: no seed pass adopts it again (#336), so it decodes once.
            var served: String? = null
            // At start nothing is served yet, so each pass that does not end fails a generation: this bound suffices.
            repeat(store.generationNames().size + 2) {
                val load = passes.load(nowMillis, served, faults, cancelled)
                counted += load.storeFailures
                when (load) {
                    is SeedLoad.Installed, is SeedLoad.Failed -> {
                        return done(loaded(load), cause = (load as? SeedLoad.Failed)?.cause)
                    }

                    is SeedLoad.Absent, is SeedLoad.NoPart, is SeedLoad.Unreadable, is SeedLoad.ChannelMismatch -> {
                        loaded(load)
                        val live = served == null && chain() == StartChain.LIVE
                        return done(unresolved = false, live = live)
                    }

                    is SeedLoad.Skipped -> {
                        // Kept beside the previous the chain fell back to, when nothing newer is adoptable.
                        if (served != null) return done(unresolved = false)
                        when (chain(notBefore = load.seedTimestampMillis)) {
                            StartChain.LIVE -> return done(unresolved = false, live = true)

                            // Rule (b) still runs for the live that did not load: a newer stored generation wins.
                            StartChain.PREVIOUS -> served = ref.servedFile(store.dataset)

                            StartChain.NONE -> Unit
                        }
                    }

                    is SeedLoad.Adopted -> {
                        // Served before the pointer named it (#574): the pointer's live, and served.
                        return done(unresolved = false, live = true)
                    }
                }
            }
            // Fail closed: a chain that does not settle leaves the read unresolved, retried at the next sync.
            logger.safeLog(LogLevel.WARN, "${store.root}: the recovery chain did not settle; the read stays unresolved")
            done(unresolved = true)
        } catch (t: Throwable) {
            restoreInterrupt(t)
            if (isFatal(t)) {
                val first = keepFirst(seen.fatalSeen() ?: t, t)
                afterThrow(first, ::count)
                throw first
            }
            logger.safeLog(LogLevel.WARN, "${store.root}: a store read of the recovery chain threw", t)
            done(unresolved = true, cause = t)
        }
    }

    /**
     * What the loader does with a seed load's end: the warning for a load that did not install. Returns whether the
     * store read stays unresolved: after an install that failed before the publish. The live seed's `<ts>` is
     * [SeedAges.noteServed]'s, from the generation [recover] leaves served. `Skipped` is [recover]'s, which then loads the
     * stored generation; `Adopted` served its generation already.
     */
    private fun loaded(load: SeedLoad): Boolean {
        noteSeed(load)
        return load is SeedLoad.Failed && !load.served
    }

    /**
     * Keeps a seed load's warnings for `RevoktState.warnings` (spec §4: `SEED_UNREADABLE` is session-sticky), and logs
     * a seed that opened no archive, which carries none of its own; the loader logs the others.
     */
    private fun noteSeed(load: SeedLoad) {
        sticky.add(load)
        if (load is SeedLoad.Absent) {
            logAbsent()
            sticky.add(WarningCode.SEED_UNREADABLE, Dataset.CRLITE, ABSENT)
        }
    }

    /**
     * Every configured dataset out of `pending`; a dataset with no generation advances the epoch (spec §8). The start
     * task's last step, and `close()`'s once the loader has stopped, so a start task that never ran leaves nothing
     * pending (spec §5.1 `close()`). Nothing pending publishes nothing.
     */
    public fun clearPending() {
        val current = snapshot.snapshot
        val waiting = current.datasets.filterValues { it.pending }
        if (waiting.isEmpty()) return
        val cleared = waiting.mapValues { (_, g) -> g.copy(pending = false) }
        snapshot.publish(
            GenerationSnapshot(current.generationEpoch + 1, current.datasets + cleared),
        )
    }

    /**
     * The S diagnostics of spec §4 on `RevoktState.diagnostics`, in §4's order, each under the published policy, so a
     * policy setter call changes them at the next publish: `SEED_PAST_REJECT_THRESHOLD` per dataset, from its served seed
     * generation's age at the step that took it ([seedAges]), then `UNVERIFIED_REJECTS_WITH_CLASSICAL_GAP` and
     * `RULE_FLIPPED_THIS_MINOR`. Reads no clock.
     */
    public fun diagnostics(): List<PolicyDiagnostic> = diagnostics(policy.form)

    /** [diagnostics] under [form], the policy of the caller's one read of the pair. */
    private fun diagnostics(form: PolicyForm): List<PolicyDiagnostic> =
        seedAges.diagnostics(form) + startDiagnostics(form, probe, seedTimestamps = emptyMap(), nowMillis = 0)

    /**
     * The `RevoktState` to publish (spec §4 `revokt.state`), from what this runtime holds and the binding's [lifecycle],
     * [enforcement], [configuration] (the `validate()` `WARNING`s `start()` copied in) and [nextSyncAtMillis], at
     * [nowMillis], the binding's last clock reading (null before one: no age, and no time-based condition, is then
     * computed). [policy] is the binding's one read of the published pair, so the state agrees with the enforcement and
     * configuration read beside it (by default one read of [policySource]). The warnings and
     * the diagnostics are those of a started session: empty in `CREATED` and `CLOSED` (spec §4: session-sticky codes
     * stay until `close()`). Reads the published snapshot and never the store.
     */
    public fun state(
        lifecycle: RevoktLifecycle,
        enforcement: Enforcement,
        configuration: List<PolicyDiagnostic>,
        nextSyncAtMillis: Long?,
        nowMillis: Long?,
        policy: RevoktPolicy = this.policy,
    ): RevoktState {
        val current = snapshot.snapshot
        val started = lifecycle == RevoktLifecycle.STARTED
        // One policy: readiness, the data states, the failing source and the S diagnostics agree.
        val form = policy.form
        val sync = lastSync
        val record = updaterRecord.takeIf { polls }
        val id = sourceId
        val failing =
            record != null &&
                id != null &&
                UpdaterTransitions.signedSourceFailing(
                    record,
                    id,
                    nowMillis ?: Long.MIN_VALUE,
                    policy.signedSourceFailingAfterMillis,
                )
        val since = record?.let { UpdaterTransitions.lastVerifiedAtMillis(it, id) }
        // The sticky codes, then the last sync's CAP_NEAR_LIMIT: true until a sync that does not raise it.
        val warnings = if (started) sticky.values + sync?.warnings.orEmpty() else emptyList()
        return RevoktState
            .Builder()
            .lifecycle(lifecycle)
            .storageFallback(storageFallback)
            .ready(started && form.requiredDatasets.all { current.datasets[it]?.generationId != null })
            .enforcement(enforcement)
            .dataStates(dataStates(current, form, nowMillis))
            .unsupportedOids(probe)
            .signedSourceFailing(failing, since)
            .lastSync(sync)
            .nextSyncAtMillis(nextSyncAtMillis.takeIf { started })
            .warnings(warnings)
            .diagnostics(if (started) configuration + diagnostics(form) else emptyList())
            .build()
    }

    /**
     * Whether the published generation snapshot leaves any dataset `pending` (spec §5.1 "Readiness", §8), whatever the
     * policy: while it does, the binding's internal readiness future stays incomplete.
     */
    public fun anyPending(): Boolean =
        snapshot.snapshot.datasets.values
            .any { it.pending }

    /** The published snapshot's `generationEpoch`, which every publish advances (spec §8 "Resumed sessions"). */
    public fun generationEpoch(): Long = snapshot.snapshot.generationEpoch

    /**
     * The [Evaluator] over this runtime's generation reference (spec §4 `revokt.evaluator`): [lifecycle] and [anchors]
     * are the binding's, read once per evaluation; [fallback] is decision step 6's PKIX builder, null under
     * `pkixFallback(false)`.
     */
    public fun evaluator(
        lifecycle: () -> RevoktLifecycle,
        anchors: () -> IndexedSnapshot?,
        fallback: PathBuilderFallback?,
        clock: () -> Long,
    ): Evaluator = evaluators(lifecycle, anchors, fallback, clock = clock).evaluator

    /**
     * [evaluator] and the trust managers' [Handshakes] (spec §5.1 flow steps 2 to 3b) over one engine, one set of walk
     * inputs and one cross-call memo, which `CROSS_CALL_MEMO_ENTRIES` sizes per `Revokt` (§5.1 limits). A handshake
     * reads the generation reference and the policy once each, as an evaluation does, and [shadow]'s pair beside them,
     * then counts on [counters] and emits to [listeners]; the evaluator does none of it (B32).
     */
    public fun evaluators(
        lifecycle: () -> RevoktLifecycle,
        anchors: () -> IndexedSnapshot?,
        fallback: PathBuilderFallback?,
        shadow: () -> RevoktPolicy? = { null },
        clock: () -> Long,
    ): Evaluators =
        Evaluators(
            RevoktEvaluator(
                lifecycle = lifecycle,
                anchors = anchors,
                generation = { snapshot.snapshot },
                policy = { policy.form },
                engine = engine,
                walk = DecideInputs(verifier, probe, lruMap(RevoktLimits.CROSS_CALL_MEMO_ENTRIES), fallback),
                clock = clock,
                logger = logger,
            ),
            counters,
            listeners,
            clock,
            shadow,
            { policyPair },
            { snapshot.snapshot },
        )

    /**
     * Clears the generation reference (spec §5.1 `close()`): after the loader stopped, the one write left. Every
     * configured dataset is published with no generation and not pending.
     */
    public fun clear() {
        snapshot.publish(emptySnapshot(crlite, false, snapshot.snapshot.generationEpoch + 1, others))
    }

    /**
     * `engine.close()` (spec §5.1 `close()`: always, last; `Revokt` owns the engine). A throw propagates: `close()`
     * rethrows it once every other step has run, so an engine that did not close is never hidden (a `try`-with-resources
     * or `use {}` attaches it as suppressed when its body threw).
     */
    public fun closeEngine() {
        engine.close()
    }

    /** Logs [message] at [level], swallowing a throwing logger (spec §3). */
    public fun log(
        level: LogLevel,
        message: String,
        cause: Throwable? = null,
    ) {
        logger.safeLog(level, message, cause)
    }

    private fun logAbsent() {
        logger.safeLog(LogLevel.WARN, "${WarningCode.SEED_UNREADABLE}: $ABSENT")
    }

    @RevoktInternalApi
    public companion object {
        /**
         * The runtime of a `Revokt` whose store is [storage]: the seed pins and collection from [remoteSettings], else
         * `MozillaRemoteSettings.DEFAULT`'s. When [remoteSettings] serves CRLite and a channel is set, its client fetches
         * through [http] on [ioDispatcher] under the caps (spec §4 `limits { }`), each sync also syncs its `onecrl`
         * collection (onecrl.md §2) and its `intermediates` collection when it has one (spec §7.4), and the schedule
         * draws its jitter from [random] (#147). A [crlSet] source syncs after it, or alone, under
         * [FetchCaps.maxCrxBytes] (crlset.md).
         */
        @Suppress("LongParameterList") // One per configuration value the data side reads.
        public fun of(
            seed: SeedSource?,
            channel: CrliteChannel?,
            remoteSettings: MozillaRemoteSettings?,
            engine: RevocationEngine,
            verifier: SignatureVerifier,
            policy: RevoktPolicy,
            storage: RevoktStorage,
            logger: RevoktLogger,
            http: HttpFetcher,
            ioDispatcher: CoroutineDispatcher,
            caps: FetchCaps,
            random: Random,
            crlSet: ChromeCrlSet? = null,
            canonicaliser: (ByteArray) -> String? = ::canonicalSubject,
        ): CrliteRuntime {
            val source = remoteSettings ?: MozillaRemoteSettings.DEFAULT
            val fetching = remoteSettings?.collection(Dataset.CRLITE) != null
            val client =
                remoteSettings?.takeIf { fetching && channel != null }?.let {
                    crliteClient(
                        it,
                        http,
                        ioDispatcher,
                        caps,
                    )
                }
            return CrliteRuntime(
                seed = seed,
                channel = channel,
                crlite = seed != null || fetching,
                fetchingSource = fetching,
                engine = engine,
                verifier = verifier,
                policy = policy,
                pinnedRootSpkis = source.pinnedRootSpkis,
                storage = storage.backend,
                logger = logger,
                client = client,
                random = random,
                datasets = { c, backend, ref ->
                    listOfNotNull(
                        OneCrlDatasetSync.of(c, backend, ref, logger),
                        IntermediatesDatasetSync.of(c, backend, ref, logger, canonicaliser),
                    )
                },
                crlSet = crlSet?.let { crlSetSyncOf(it, http, ioDispatcher, caps, verifier, logger) },
            )
        }
    }

    /**
     * The caps a fetching source fetches under (spec §4 `limits { }`), each at least its `RevoktLimits` constant;
     * [maxCrxBytes] is the CRLSet source's (crlset.md).
     */
    @RevoktInternalApi
    public class FetchCaps(
        public val maxFilterBytes: Long,
        public val maxJsonBytes: Long,
        public val maxX5uBytes: Long,
        public val maxChangesetRecords: Int,
        public val maxPreloadRecords: Int = RevoktLimits.MAX_PRELOAD_RECORDS,
        public val maxCrxBytes: Long = RevoktLimits.MAX_CRX_BYTES,
    )
}

/**
 * Logs [run]'s result, which `state()` also carries as `lastSync`, to [logger], counting its store failures on
 * [counters]: `FAILED` is the sync's own log line.
 */
private fun report(
    run: SyncRun,
    logger: RevoktLogger,
    counters: StatusCounters,
) {
    val result = run.result
    if (result.outcome == SyncOutcome.INSTALLED) {
        logger.safeLog(LogLevel.INFO, "${result.sourceId}: installed ${result.installed.values.joinToString()}")
    }
    for (w in result.warnings) logger.safeLog(LogLevel.WARN, "${w.code}: ${w.message}")
    counters.storeFailures(run.storeFailures)
    if (run.storeFailures > 0) logger.safeLog(LogLevel.WARN, "the sync counted ${run.storeFailures} store failures")
}

/**
 * Whether the sole-seed decode's `CRLITE` [load] (spec §4 S bullet) left the seed live: true when it installed, adopted
 * a stored generation (served before it was pointed to, #574), or failed once handshakes could read the seed or the
 * adopted generation (§6.5); false when `close()` cancelled it before the publish, nothing live. Any other end throws
 * `IllegalStateException` (`SEED_UNREADABLE`, or `SEED_CHANNEL_MISMATCH`).
 */
private fun soleSeedLive(
    load: SeedLoad,
    read: SeedRead,
): Boolean {
    // The start attempt's latch: a fatal error the decode met (the ONECRL part's in CRLite's staging hook included)
    // leaves start() as itself, never as SEED_UNREADABLE (#589 review).
    read.fatalSeen()?.let { throw it }
    return when (load) {
        is SeedLoad.Installed, is SeedLoad.Adopted -> {
            true
        }

        is SeedLoad.Failed -> {
            // Cancelled before the publish: nothing is live, and the instance is closing.
            val cancelled = !load.served && load.cause is InstallCancelled
            check(cancelled || load.served) { unreadable(load) }
            !cancelled
        }

        else -> {
            error(if (load is SeedLoad.ChannelMismatch) CHANNEL_MISMATCH else unreadable(load))
        }
    }
}

/** The start task's read when `start()` left no part to load: no part reads the archive again (#580 review). */
private val NOTHING_LEFT = SeedRead.Ended(SeedRead.Kind.ABSENT, "start() left no part of the seed to load")

private const val ABSENT = "the configured seed source opened no archive"

private val CHANNEL_MISMATCH =
    "${WarningCode.SEED_CHANNEL_MISMATCH}: the seed is for another channel than the configured " +
        "one; ship the seed of the configured channel (spec §4, §6.5)"

private fun unreadable(load: SeedLoad): String =
    "${WarningCode.SEED_UNREADABLE}: the seed is the only local data source and " +
        (if (load is SeedLoad.Absent) "opened no archive" else "did not load") +
        ", and under ENFORCE with NO_DATA rejecting every handshake would be rejected: fix the seed artifact, " +
        "or allow NO_DATA (spec §4; the cause is logged)"

/** The Remote Settings client of [remoteSettings]' CRLite collection, fetching through [http] under [caps] (spec §4). */
private fun crliteClient(
    remoteSettings: MozillaRemoteSettings,
    http: HttpFetcher,
    ioDispatcher: CoroutineDispatcher,
    caps: CrliteRuntime.FetchCaps,
): RemoteSettingsClient =
    RemoteSettingsClient(
        remoteSettings,
        Dataset.CRLITE,
        http,
        ioDispatcher,
        FetchLimits(
            caps.maxJsonBytes,
            caps.maxX5uBytes,
            caps.maxFilterBytes,
            caps.maxChangesetRecords,
            maxPreloadRecords = caps.maxPreloadRecords,
        ),
    )

/** The log line of a throw from the start task's step for the source's other datasets. */
private const val OTHERS_THREW = "the start task's other datasets threw"

/** The log line of a throw from the start task's step for the CRLSet source. */
private const val CRLSET_THREW = "the start task's CRLSet step threw"

/** What a throw while reading the source's stored records is logged as. */
private const val RECORDS_THREW = "reading the source's stored records threw"

/**
 * The storage a runtime's layout runs on (spec §3): [target], the configured one until `openStore()` replaces it with
 * the in-memory fallback. Only `openStore()` locks the configured one; this one has no lock and no identity of its own.
 */
private class ActiveStorage(
    @Volatile var target: StorageBackend,
) : StorageBackend {
    override fun read(
        name: String,
        maxBytes: Long,
    ): ByteArray? = target.read(name, maxBytes)

    override fun write(
        name: String,
        bytes: ByteArray,
    ) = target.write(name, bytes)

    override fun delete(name: String) = target.delete(name)

    override fun names(): Set<String> = target.names()

    override fun isEmpty(): Boolean = target.isEmpty()

    override fun lock(): AutoCloseable = error("the runtime's store is locked by openStore() only")
}

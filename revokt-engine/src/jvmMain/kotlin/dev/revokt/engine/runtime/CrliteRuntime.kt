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
import dev.revokt.engine.crlset.CrlSetSync
import dev.revokt.engine.evaluate.dataStates
import dev.revokt.engine.fetch.FetchLimits
import dev.revokt.engine.fetch.RemoteSettingsClient
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.policy.PolicyForm
import dev.revokt.engine.policy.seedPastRejectThreshold
import dev.revokt.engine.policy.startDiagnostics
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
import dev.revokt.engine.walker.absorb
import dev.revokt.engine.walker.isFatal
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

    /** The due-time gate over the store's `updater.json` and the schedule's jitter source (spec §5.1). */
    private val gate = SyncGate(store.takeIf { crliteSyncs }, random, logger, updater?.otherSyncs.orEmpty(), crlSetSync)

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
     * seed's install failed before `activate`. No generation is live then, although the store may hold one, so a sync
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

    /** Whether `start()` ran in the sole-seed `ENFORCE` configuration for `CRLITE` (spec §4 S bullet). */
    @Volatile
    private var soleSeed = false

    /** Whether `start()` ran in the sole-seed `ENFORCE` configuration for `ONECRL` (spec §4 S bullet, onecrl.md §2). */
    @Volatile
    private var soleOneCrl = false

    /**
     * The `seedFormat` `start()`'s header read found: null before that read, and when the seed is absent or its header
     * does not read (spec §4 V: only a `seedFormat` 2 seed is a local source of `ONECRL`).
     */
    @Volatile
    private var headerFormat: Int? = null

    /** Whether `start()` has read the seed's header (or found no seed to read). */
    @Volatile
    private var headerRead = false

    /** Whether [startSeedHeader] left `CRLITE`'s seed to [decodeSeed]. */
    @Volatile
    private var decodeCrlite = false

    /** Whether [startSeedHeader] left the `ONECRL` part to [decodeSeed]. */
    @Volatile
    private var decodeOneCrl = false

    /** `start()`'s sole-seed read of the seed, which the start task's other parts share; consumed by the start task. */
    @Volatile
    private var startRead: SeedRead? = null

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

    /** Whether `start()` found the seed's header absent or unreadable: the chain's re-runs then skip the seed. */
    @Volatile
    private var seedHeaderFailed = false

    private val sticky = StickyWarnings()

    /** The seed's `ONECRL` part (onecrl.md §2), loaded by its own loader on its own store; its warnings kept (§4). */
    private val oneCrlSeed =
        OneCrlSeedStep(seed, store, updater, active, engine, verifier, seedPolicy, snapshot, logger, sticky)

    /** The bundled denylist's step and the generation it loaded (onecrl.md §3); [reset]'s empty swap keeps it. */
    internal val denylist =
        DenylistStep(snapshot, logger, { emptySnapshot(crlite, pending = false, epoch = it, others = others) }) {
            sticky.add(WarningCode.SEED_UNREADABLE, Dataset.DENYLIST, it)
        }

    /**
     * Per dataset, the served seed generation's signed `<ts>` and the clock reading of the step that took it, for
     * `SEED_PAST_REJECT_THRESHOLD` (spec §4, B24): taken by `start()`'s sole-seed install or the start task's store
     * step, `CRLITE`'s and the `ONECRL` part's each on its own. Session-sticky: it stays after a sync replaces the seed,
     * and no later clock reading changes it; the code is computed from it under the policy each [diagnostics] call
     * reads, so it follows a policy setter call. No entry for a dataset with no seed generation served.
     */
    @Volatile
    private var seedAges: Map<Dataset, LongArray> = emptyMap()

    /** How the last sync ended ([syncStep]), for `RevoktState.lastSync`; null before the first. */
    @Volatile
    private var lastSync: SyncResult? = null

    /** The last `updater.json` a sync wrote, for `RevoktState.signedSourceFailing` (§7.1); null before one. */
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
    ): IndexedSnapshot? =
        try {
            AnchorSnapshots.build(platformTrust, delegate, nowMillis)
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
     * read, is none (fail closed); the read is the instance's answer for its life.
     */
    public fun seedCarriesOneCrl(): Boolean? = if (headerRead) headerFormat == 2 else null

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
        this.soleSeed = soleSeed
        this.soleOneCrl = soleOneCrl
        decodeCrlite = false
        decodeOneCrl = false
        headerFormat = null
        val loader = loader ?: return SeedStep.NONE.also { headerRead = true }
        var format: Int? = null
        val header = loader.checkHeader { format = it }
        headerFormat = format
        headerRead = true
        check(header !is SeedLoad.ChannelMismatch) { CHANNEL_MISMATCH }
        if (header != null) {
            seedHeaderFailed = true
            oneCrlSeed.disable()
            check(!soleSeed && !soleOneCrl) { unreadable(header) }
            noteSeed(header)
            return SeedStep.NONE
        }
        decodeCrlite = soleSeed && !storedLive(store)
        decodeOneCrl = soleOneCrl && format == 2 && !oneCrlSeed.hasStoredLive()
        return if (decodeCrlite || decodeOneCrl) SeedStep.DECODE else SeedStep.LOADER
    }

    /**
     * The sole-seed decode (spec §4 S bullet, §5.1), on `start()`'s thread with the binding's factory lock released,
     * after [startSeedHeader] returned [SeedStep.DECODE], over one read of the seed that the start task's parts then
     * share (onecrl.md §2). For `CRLITE`, the seed's whole load, which must leave the seed live: a seed that is absent,
     * unreadable, or whose install failed before `activate` throws `IllegalStateException` (`SEED_UNREADABLE`), since
     * every handshake would otherwise be rejected without a word (spec §2 goal 3). For `ONECRL`, the part's store step
     * (the seed-load rule on its own store), written between `CRLITE`'s `prepare` and `activate` when `CRLITE` decodes
     * too, so one publish carries both, else published alone: one that leaves no `ONECRL` generation throws
     * `IllegalStateException` (`SEED_UNREADABLE`). [cancelled] is read between `prepare` and `activate` (a `close()`
     * during the decode, outcome (i)): true closes the prepared generation, activates nothing and returns normally, the
     * seed not live; the binding then throws. Returns whether the start task still loads `CRLITE`'s seed: true when only
     * the `ONECRL` part decoded here.
     */
    public fun decodeSeed(
        nowMillis: Long,
        cancelled: () -> Boolean = { false },
    ): Boolean {
        val loader = checkNotNull(loader) { "no seed to decode" }
        // The start task loads the other part from this same read: one archive per logical seed load (onecrl.md §2).
        val read = loader.read().also { startRead = it }
        // The ONECRL part writes between CRLite's prepare and activate when CRLite decodes too (write everything, then
        // activate once), else here alone.
        val staged = if (decodeOneCrl) oneCrlSeed.staging({ nowMillis }, read, snapshot) else null
        try {
            if (decodeCrlite && !decodeCrliteSeed(loader, read, nowMillis, cancelled)) return false
        } finally {
            staged?.release()
        }
        if (staged != null) {
            counters.storeFailures(oneCrlSeed.loadedNow(staged, read))
            noteServedSeed(Dataset.ONECRL, snapshot) { nowMillis }
            check(snapshot.snapshot.datasets[Dataset.ONECRL]?.generationId != null) {
                "${WarningCode.SEED_UNREADABLE}: the seed's ONECRL part did not load, and the seed is ONECRL's only " +
                    "local data source under ENFORCE with NO_DATA rejecting (spec §4 S bullet, onecrl.md §2)"
            }
        }
        return !decodeCrlite
    }

    /**
     * [decodeSeed]'s `CRLITE` part over [read]: false when [cancelled] stopped it before `activate`, nothing live.
     */
    private fun decodeCrliteSeed(
        loader: SeedLoader,
        read: SeedRead,
        nowMillis: Long,
        cancelled: () -> Boolean,
    ): Boolean {
        val load = loader.load(nowMillis, cancelled = cancelled, read = read)
        counters.storeFailures(load.storeFailures)
        when (load) {
            is SeedLoad.Installed -> {
                noteSeedAge(Dataset.CRLITE, load.timestampMillis, nowMillis)
            }

            is SeedLoad.Failed -> {
                // Cancelled before activate: nothing is live, and the instance is closing.
                if (!load.activated && load.cause is InstallCancelled) return false
                // The engine holds the seed; the snapshot was published unless a fatal error interrupted it (§6.5).
                check(load.activated) { unreadable(load) }
            }

            else -> {
                error(if (load is SeedLoad.ChannelMismatch) CHANNEL_MISMATCH else unreadable(load))
            }
        }
        seededSynchronously = true
        // The sole-seed install read the store and left the seed live: the read is resolved, as the chain's would be.
        storeReadUnresolved = false
        return true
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
        var fatal: Throwable? = null
        // One read of the seed for every part this start task loads (onecrl.md §2): start()'s, else a fresh one.
        val read = startRead.also { startRead = null } ?: loader?.takeIf { loadSeed }?.let { it.read() }
        // Write everything, then activate once (onecrl.md §2): the ONECRL part writes between CRLite's seed prepare and
        // activate, and CRLite's publish carries both datasets.
        val staged = oneCrlSeed.staging(nowMillis, read, snapshot)
        try {
            if (!seededSynchronously) settle(recover(nowMillis, withSeed = loadSeed, read = read))
        } catch (t: Throwable) {
            restoreInterrupt(t)
            if (isFatal(t)) fatal = t
            logger.safeLog(LogLevel.ERROR, "the start task's store step threw", t)
        } finally {
            staged?.release()
        }
        // The source's other datasets, each from its own pointer (§6.5 crash recovery), whatever CRLite's step did; one
        // that does not run here stays unresolved, so its first sync re-reads it first (fail closed).
        fatal = fatal ?: guarded(OTHERS_THREW) { counters.storeFailures(oneCrlSeed.others(nowMillis, read, staged)) }
        // The ONECRL part's seed age, from what its step left served, unless start() loaded the part and noted it.
        if (!oneCrlSeed.loadedSynchronously) {
            fatal = fatal ?: guarded(OTHERS_THREW) { noteServedSeed(Dataset.ONECRL, snapshot, nowMillis) }
        }
        // The CRLSet's own pointer (crlset.md); one that does not run here stays unresolved for its first sync.
        fatal = fatal ?: guarded(CRLSET_THREW) { counters.storeFailures(crlSetSync?.recover() ?: 0) }
        reportNoData()
        // The install's publish (spec §4 `state`), before the first sync's fetches.
        val publishFatal = guarded("the start task's publish threw", afterStoreStep)
        fatal = fatal ?: publishFatal
        var next: Long? = null
        var first: SyncResult? = null
        var skipped = false
        // Why no first sync ran although a fetching source is configured: the store step's fatal error or the clock's.
        var notRun: Throwable? = fatal
        if (polls && fatal == null) {
            var clockRead = false
            try {
                val now = nowMillis()
                clockRead = true
                val skipUntil = skipUntilMillis(now, skipFirst)
                if (skipUntil != null) {
                    skipped = true
                    next = skipUntil
                } else {
                    val step = syncStep(now)
                    first = step.result
                    next = step.nextAtMillis
                    fatal = step.fatal
                }
            } catch (t: Throwable) {
                restoreInterrupt(t)
                if (isFatal(t)) fatal = t
                notRun = t
                // syncStep logs its own throwable and returns a fatal one; the clock's is logged here.
                if (!clockRead) logger.safeLog(LogLevel.ERROR, "the clock threw before the first sync", t)
            }
        }
        try {
            clearPending()
        } catch (t: Throwable) {
            restoreInterrupt(t)
            if (isFatal(t) && fatal == null) fatal = t
            logger.safeLog(LogLevel.ERROR, "the start task could not clear pending", t)
        }
        return StartTaskEnd(next, first, notRun.takeIf { first == null && polls && !skipped }, fatal, skipped)
    }

    /** Runs [block], logging a throw as [what]; returns a fatal one, for the start task to rethrow at its end. */
    @Suppress("TooGenericExceptionCaught") // §5.1: every loader task catches Throwable.
    private fun guarded(
        what: String,
        block: () -> Unit,
    ): Throwable? =
        try {
            block()
            null
        } catch (t: Throwable) {
            restoreInterrupt(t)
            logger.safeLog(LogLevel.ERROR, what, t)
            t.takeIf { isFatal(it) }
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
                ?: SyncStep(ended(SyncOutcome.UNCHANGED, null, nowMillis, null), null, null)
        var result: SyncResult? = null
        // One seed read for every re-read this sync runs, CRLite's and each other dataset's (B172), read only if one runs.
        val read = lazy { loader?.takeIf { !seedHeaderFailed }?.read() }
        return try {
            if (storeReadUnresolved) {
                reRead(nowMillis, read.value)?.let {
                    return SyncStep(ended(SyncOutcome.FAILED, SyncFailure.STORE_FAILED, nowMillis, null), it, null)
                }
            }
            val run = sync.syncOnce(nowMillis) { read.value }
            result = run.result
            run.updater?.let { updaterRecord = it }
            gate.noteSuccess(nowMillis, run.updater)
            report(run, logger, counters)
            openGate(run.updater)
            SyncStep(run.result, PollSchedule.nextAtMillis(run, checkNotNull(sourceId), nowMillis, random), null)
        } catch (t: Throwable) {
            restoreInterrupt(t)
            val fatal = isFatal(t)
            logger.safeLog(LogLevel.ERROR, if (fatal) "the sync threw a fatal error, rethrown" else "the sync threw", t)
            SyncStep(
                result ?: ended(SyncOutcome.FAILED, SyncFailure.INTERNAL_ERROR, nowMillis, t),
                PollSchedule.retryAtMillis(nowMillis),
                t.takeIf { fatal },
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
            val read = loader.read()
            val crlite =
                if (storeReadUnresolved && reRead(nowMillis, read) != null) {
                    SeedLoad.Failed(SyncFailure.STORE_FAILED, "the store read is unresolved", null, false, 0)
                } else {
                    loader.load(nowMillis, sync = true, read = read).also { gate.noteSuccess(nowMillis, it.written) }
                }
            val loads =
                listOfNotNull(Dataset.CRLITE to crlite, oneCrlSeed.recheck(nowMillis, read, counters::storeFailures))
            SyncStep(SeedRecheck(counters, logger).result(loads, nowMillis), null, null)
        } catch (t: Throwable) {
            restoreInterrupt(t)
            val fatal = isFatal(t)
            logger.safeLog(LogLevel.ERROR, if (fatal) "the sync threw a fatal error, rethrown" else "the sync threw", t)
            SyncStep(ended(SyncOutcome.FAILED, SyncFailure.INTERNAL_ERROR, nowMillis, t), null, t.takeIf { fatal })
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

    /** A result for a sync that ended before [RemoteSettingsSync.syncOnce] ran, or after it threw ([syncStep]). */
    private fun ended(
        outcome: SyncOutcome,
        failure: SyncFailure?,
        nowMillis: Long,
        cause: Throwable?,
    ): SyncResult = stepResult(outcome, failure, nowMillis, cause, sourceId)

    /**
     * The start task's store step again (#147), for [sync] while [storeReadUnresolved]: no sync while it does not
     * resolve, rather than one that ignores the watermark beside a generation the store may hold (fail closed). Returns
     * null once it resolves, else when to try again: each re-read decodes again what failed, so the next waits the
     * failure backoff of the consecutive re-reads (spec §5.1 "The sync schedule").
     */
    private fun reRead(
        nowMillis: Long,
        read: SeedRead? = null,
    ): Long? {
        settle(recover({ nowMillis }, withSeed = loader != null && !seedHeaderFailed, read = read))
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
     *    stops the reset there: nothing is re-run and the published and the engine's generations stay live, while the
     *    due-time gate finds the first sync due, as after a store step that served no `live`.
     * 2. The start task's store step re-run ([recover]) as a fresh loader runs it, against a private generation
     *    reference that shows nothing served: the seed-load rule sees no generation loaded, so the seed installs with the
     *    watermark at its `<ts>` and no `previous`, and the generation the engine serves now, whose files are gone, is
     *    neither kept nor counted. Meanwhile the published snapshot and the engine's generation stay live, so a handshake
     *    is never `NO_DATA` while they exist. Every store write comes first (onecrl.md §2): the `ONECRL` store's read is
     *    probed; `CRLITE`'s re-run writes its blobs (staged by the shared read's commit gate) and generation file and
     *    prepares; the `ONECRL` part re-runs between that `prepare` and `activate` (else after the re-run, when it did
     *    not install), and `activate` is the commit. `close()`'s cancellation is checked before the `ONECRL` part
     *    writes and again before `activate`.
     * 3. The commit: `CRLITE`'s publish right after its `activate` is swapped into the published reference at once
     *    ([swapIn], `generationEpoch++`, every dataset as the re-run left it), with no `ONECRL` I/O between them, and the
     *    reset completes whatever follows. With no activation, what a re-run that resolved left is swapped in after it:
     *    when it holds no generation (no seed, or one that does not open or load), the empty snapshot,
     *    `generationEpoch++`, and only then the engine cleared, as it is after a swap with no `CRLITE` generation. A
     *    re-run of any dataset that did not resolve (a store fault, `close()`'s cancellation, a fatal error) before an
     *    activation swaps nothing: the published and the engine's generations are kept and the call fails ([keptLive]).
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
        // Every dataset the store holds is as the re-run leaves it; an empty swap keeps the denylist start() loaded: the
        // instance's for its life, never stored (onecrl.md §3).
        val owned = setOf(Dataset.CRLITE) + others + listOfNotNull(Dataset.ONECRL.takeIf { oneCrlSeed.owns })
        val reloaded =
            ResetRef(emptySnapshot(crlite, false, snapshot.snapshot.generationEpoch, others)) {
                snapshot.swapIn(it, engine, owned, denylist::clear)
            }
        var recovery: Recovery? = null
        var oneCrlUnresolved = true
        // One read of the seed for both parts' re-runs (onecrl.md §2).
        val read = loader?.takeIf { !seedHeaderFailed }?.let { it.read() }
        // Only a fatal error escapes recover(). Write everything, then activate once: the ONECRL store must read first;
        // CRLite's re-run writes its blobs and generation file, OneCRL's part writes between CRLite's prepare and its
        // activate (an unresolved one stops it), and CRLite's activation is the commit; close() is checked up to it.
        // Fatal first: once the read has seen a fatal error, nothing more is written or activated (only the
        // post-activation swap below), exactly as once close() cancelled.
        val stop = { syncsCancelled() || read.fatalSeen() != null }
        val fatal =
            guarded("resetState()'s store step threw") {
                val part =
                    oneCrlSeed.reseeding(nowMillis, reloaded, read, counters::storeFailures, stop) ?: return@guarded
                recovery = recover(nowMillis, !seedHeaderFailed, reloaded, seedLoader(reloaded), read, stop)
                oneCrlUnresolved = part.finish()
            }
        // Once CRLite activated, the reset is complete whatever followed (an engine with no published CRLite generation
        // is cleared after the swap). Before that, any dataset's unresolved read, close()'s cancellation or a fatal error
        // swaps nothing: the old generations stay. A fatal error met anywhere (the store step, a load's installer, store
        // or coverage getter, the recovery) fails the call once the state is consistent: never a success (#563 review).
        val activated = (read as? SeedRead.Read)?.crliteActivated == true
        val seen = listOfNotNull(fatal, read.fatalSeen(), recovery?.cause?.takeIf(::isFatal)).firstOrNull()
        val settled = reloaded.settled(recovery, oneCrlUnresolved || seen != null, syncsCancelled(), activated)
        if (settled == null) return keptLive(reloadFailed(logger, recovery?.cause, seen))
        settle(settled)
        val swapFatal = guarded(SWAP_THREW, reloaded::swapRest)
        noteServedSeed(Dataset.ONECRL, snapshot, nowMillis)
        reportNoData()
        return ResetEnd(seen, seen ?: swapFatal)
    }

    /**
     * A reset that swapped nothing ([reset]: a delete threw, or the re-run yielded nothing and did not resolve) ends as
     * [end]: the published and the engine's generations stay live. That generation is loaded, so a sync applies the
     * floor beside it: the store read is not left unresolved (a re-read would keep it under rule (b), its files gone),
     * and the first sync is due, to heal the store.
     */
    private fun keptLive(end: ResetEnd): ResetEnd =
        end.also {
            settle(Recovery(false, 0, servedLive = false))
            crlSetSync?.holdDue()
        }

    /**
     * In the sole-seed configuration, after the start task's store step (not run for a dataset whose part `start()`
     * loaded): a step that left no generation of a sole-seed dataset (spec §4 S bullet: a stored `live` that passes Load's
     * steps 1 and 2 but not 3 or 4 beside a seed that does not install, or a store read that threw and stays unresolved)
     * is logged at `ERROR`, naming `SEED_UNREADABLE` and `NO_DATA`, since `start()` has returned, and `SEED_UNREADABLE`
     * is kept for `RevoktState.warnings` with that dataset, beside its `generationId == null` and `pending == false` (the
     * triple `NO_DATA_AT_FLIP` reads). `CRLITE` under [soleSeed]; `ONECRL` under [soleOneCrl] when the header named
     * `seedFormat` 2. Not while the loader thread is interrupted: `close()` is stopping it, and the reference is about to
     * be cleared.
     */
    private fun reportNoData() {
        if (Thread.currentThread().isInterrupted) return
        val sole =
            listOfNotNull(
                Dataset.CRLITE.takeIf { soleSeed && !seededSynchronously },
                Dataset.ONECRL.takeIf { soleOneCrl && headerFormat == 2 && !oneCrlSeed.loadedSynchronously },
            )
        for (dataset in sole) {
            if (snapshot.snapshot.datasets[dataset]?.generationId != null) continue
            val message =
                "the start task left no $dataset generation (the stored one does not load or its read failed, and " +
                    "the seed does not install), so NO_DATA rejects every handshake until one installs (spec §4)"
            logger.safeLog(LogLevel.ERROR, "${WarningCode.SEED_UNREADABLE}: $message")
            sticky.add(WarningCode.SEED_UNREADABLE, dataset, message)
        }
    }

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
     * newer stored generation under rule (b), or installs the seed. Only the generation that wins is then loaded in full
     * ([serveStored]); one that fails falls down the chain, and the seed load runs again with it [SeedLoader.load]'s
     * `unloadable`, so rule (b) applies to it. A stored generation older than the seed is not decoded here (B4).
     * Without a seed ([withSeed] false, or none configured), the chain is the pointer's `live`, then its `previous`.
     *
     * Returns whether the store read stays unresolved (a store read that threw, or a seed install that failed before
     * `activate`), whether the step ended serving the pointer's `live` through the chain (for the due-time gate; a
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

        fun done(
            unresolved: Boolean,
            live: Boolean = false,
            cause: Throwable? = null,
        ): Recovery {
            // A generation the chain failed is a fault of its own unless a seed pass counted it first.
            counted += failed.count { faults.add(it) }
            // Noted for [startStoreFailures], counted for status(), and logged.
            startStoreFailures = counted
            counters.storeFailures(counted)
            if (counted > 0) logger.safeLog(LogLevel.WARN, "the start task counted $counted store failures")
            // Once, from the generation the step leaves served: a later pass may replace one it served first.
            noteServedSeed(store.dataset, ref) { nowMillis }
            return Recovery(unresolved, counted, live, cause)
        }
        return try {
            val seeds =
                seedLoader.takeIf { withSeed }
                    ?: return chain().let { done(unresolved = false, live = it == StartChain.LIVE) }
            // One read of the seed for every pass, and for the other parts of this logical load (onecrl.md §2).
            val shared = read ?: seeds.read()
            // The generation the chain fell back to, served: no seed pass adopts it again (#336), so it decodes once.
            var served: String? = null
            // At start nothing is served yet, so each pass that does not end fails a generation: this bound suffices.
            repeat(store.generationNames().size + 2) {
                val load = seeds.load(nowMillis, failed, setOfNotNull(served), faults, cancelled, read = shared)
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
                        // The pointer now names the adopted generation: served as its live, it is the live one.
                        val chained = chain()
                        if (chained != StartChain.NONE) return done(unresolved = false, chained == StartChain.LIVE)
                    }
                }
            }
            // Fail closed: a chain that does not settle leaves the read unresolved, retried at the next sync.
            logger.safeLog(LogLevel.WARN, "${store.root}: the recovery chain did not settle; the read stays unresolved")
            done(unresolved = true)
        } catch (t: Throwable) {
            restoreInterrupt(t)
            if (isFatal(t)) throw t
            logger.safeLog(LogLevel.WARN, "${store.root}: a store read of the recovery chain threw", t)
            done(unresolved = true, cause = t)
        }
    }

    /**
     * Opens the live seed generation's `STALE` gate (spec §8: "until a sync attempt has completed since the seed was
     * installed", `datasetLastAttemptAtMillis ≥ seedInstalledAtMillis`, both in [record], which the sync wrote; null when
     * it wrote none, which is no attempt): published again with the gate open and `generationEpoch++`.
     */
    private fun openGate(record: UpdaterRecord?) = snapshot.openSeedGate(record)

    /**
     * What the loader does with a seed load's end: the warning for a load that did not install. Returns whether the
     * store read stays unresolved: after an install that failed before `activate`. The live seed's `<ts>` is
     * [noteServedSeed]'s, from the generation [recover] leaves served. `Skipped` and `Adopted` are [recover]'s, which
     * then loads the stored generation.
     */
    private fun loaded(load: SeedLoad): Boolean {
        noteSeed(load)
        return load is SeedLoad.Failed && !load.activated
    }

    /**
     * Keeps a seed load's warnings for `RevoktState.warnings` (spec §4: `SEED_UNREADABLE` is session-sticky), and logs
     * a seed that opened no archive, which carries none of its own; the loader logs the others.
     */
    private fun noteSeed(load: SeedLoad) {
        for (w in load.warnings) sticky.add(w)
        if (load is SeedLoad.Absent) {
            logAbsent()
            sticky.add(WarningCode.SEED_UNREADABLE, Dataset.CRLITE, ABSENT)
        }
    }

    /**
     * `SEED_PAST_REJECT_THRESHOLD` from the generation of [dataset] that [recover] leaves served (spec §4, B24): a seed
     * generation's signed `<ts>`, whether this start installed it or an earlier process stored it ([noteSeedAge]); none
     * for a synced generation, even after a pass served a seed generation first. Nothing served decides nothing.
     */
    private fun noteServedSeed(
        dataset: Dataset,
        ref: SnapshotRef,
        nowMillis: () -> Long,
    ) {
        val served = ref.snapshot.datasets[dataset]
        if (served?.generationId == null) return
        val at = served.sourceTimestampMillis?.takeIf { served.fromSeed } ?: return
        noteSeedAge(dataset, at, nowMillis())
    }

    /**
     * Decides `SEED_PAST_REJECT_THRESHOLD` for [dataset]'s served seed generation signed at [at], at [nowMillis]: kept
     * and logged.
     */
    private fun noteSeedAge(
        dataset: Dataset,
        at: Long,
        nowMillis: Long,
    ) {
        seedAges = seedAges + (dataset to longArrayOf(at, nowMillis))
        val past = seedPastRejectThreshold(policy.form, dataset, at, nowMillis)
        past.forEach { logger.safeLog(LogLevel.WARN, "${it.code}: ${it.message}") }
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
            GenerationSnapshot(current.generationEpoch + 1, current.datasets + cleared, current.coverageEndMillis),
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
    private fun diagnostics(form: PolicyForm): List<PolicyDiagnostic> {
        val ages = seedAges
        val past =
            Dataset.entries.flatMap { dataset ->
                ages[dataset]?.let { seedPastRejectThreshold(form, dataset, it[0], it[1]) }.orEmpty()
            }
        return past + startDiagnostics(form, probe, seedTimestamps = emptyMap(), nowMillis = 0)
    }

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
        val since = record?.let { it.sources[id]?.lastVerifiedAtMillis ?: it.seedInstalledAtMillis }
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
                        IntermediatesDatasetSync.of(c, backend, ref, logger),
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

/** The log line of a throw from `resetState()`'s swap. */
private const val SWAP_THREW = "resetState()'s swap threw"

/** The log line of a throw from the start task's step for the CRLSet source. */
private const val CRLSET_THREW = "the start task's CRLSet step threw"

/**
 * The storage a runtime's layout runs on (spec §3): [target], the configured one until `openStore()` replaces it with
 * the in-memory fallback. Only `openStore()` locks the configured one; this one has no lock and no identity of its own.
 */
private class ActiveStorage(
    @Volatile var target: StorageBackend,
) : StorageBackend {
    override fun read(name: String): ByteArray? = target.read(name)

    override fun write(
        name: String,
        bytes: ByteArray,
    ) = target.write(name, bytes)

    override fun delete(name: String) = target.delete(name)

    override fun names(): Set<String> = target.names()

    override fun isEmpty(): Boolean = target.isEmpty()

    override fun lock(): AutoCloseable = error("the runtime's store is locked by openStore() only")
}

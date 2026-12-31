// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.runtime

import dev.revokt.CrliteChannel
import dev.revokt.Dataset
import dev.revokt.RevocationEngine
import dev.revokt.RevoktLogger
import dev.revokt.SeedSource
import dev.revokt.SignatureVerifier
import dev.revokt.SyncStopReason
import dev.revokt.WarningCode
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.seed.SeedLoad
import dev.revokt.engine.seed.SeedLoader
import dev.revokt.engine.seed.SeedPolicy
import dev.revokt.engine.seed.SeedRead
import dev.revokt.engine.seed.fatalSeen
import dev.revokt.engine.store.StorageBackend
import dev.revokt.engine.store.StoreLayout
import dev.revokt.engine.store.over
import dev.revokt.engine.update.AdmittedStorage
import dev.revokt.engine.update.DatasetChain
import dev.revokt.engine.update.OneCrlDatasetSync
import dev.revokt.engine.update.RemoteSettingsSync
import dev.revokt.engine.update.SnapshotRef
import dev.revokt.engine.walker.isFatal
import dev.revokt.engine.walker.restoreInterrupt

/**
 * The seed's `ONECRL` part in a [CrliteRuntime] (onecrl.md §2 "The seed"): its own [SeedLoader], under the seed-load rule
 * on `onecrl/all/`, set on the dataset's [chain], so the start task's store step and every re-read of it run the seed
 * too. [chain] is the syncing source's `ONECRL` chain ([sourceChain]) when one syncs it, else one of this step's own
 * ([seedOnly]), with no fetching source. The loader's warnings are kept as `CRLITE`'s are ([keep], spec §4).
 *
 * [seed] is the configured seed source, [crlite] the `CRLITE` store (its channel is `seed.json`'s to match, its caps
 * the OneCRL layout's); with either null there is no part to load and every step does nothing. [source] is the fetching
 * source's updater, whose `ONECRL` dataset, when it has one, holds the chain.
 */
@Suppress("LongParameterList") // The seed, the stores, and the engine side a seed loader is built over.
internal class OneCrlSeedStep(
    private val seed: SeedSource?,
    private val crlite: StoreLayout?,
    private val source: RemoteSettingsSync?,
    storage: StorageBackend,
    private val engine: RevocationEngine,
    private val verifier: SignatureVerifier,
    private val policy: SeedPolicy,
    private val snapshot: SnapshotRef,
    private val logger: RevoktLogger,
    sticky: StickyWarnings,
    /** Where the part's served seed generation notes its age (spec §4 `SEED_PAST_REJECT_THRESHOLD`). */
    private val ages: SeedAges,
) {
    /** Keeps a seed load's warnings for `RevoktState.warnings`, as `CRLITE`'s are kept (spec §4). */
    private val keep: (SeedLoad) -> Unit = sticky::add

    /** The syncing source's `ONECRL` chain, or null. */
    private val sourceChain: DatasetChain? = source?.otherSyncs?.firstOrNull { it.dataset == Dataset.ONECRL }?.chain

    /** The `ONECRL` dataset when only the seed supplies it: a chain of its own, with no source that syncs it. */
    val seedOnly: DatasetChain? =
        if (seed == null || crlite == null || sourceChain != null) {
            null
        } else {
            val layout = OneCrlDatasetSync.layout(storage, crlite.maxJsonBytes, crlite.maxChangesetRecords)
            OneCrlDatasetSync.seedOnlyChain(layout, snapshot, logger)
        }

    /** The `ONECRL` chain the part loads into: the source's, else [seedOnly]; null when there is neither. */
    private val chain: DatasetChain? = sourceChain ?: seedOnly

    init {
        chain?.let { c ->
            c.seed = loader(c, snapshot)
            c.onSeedLoad = keep
        }
    }

    /** Whether the `ONECRL` dataset is this step's own (only the seed supplies it), not a fetching source's. */
    val owns: Boolean get() = seedOnly != null

    /** The chain `sync()`'s seed re-check loads the part into ([recheck]): none beside a fetching source's updater. */
    private val rechecked: DatasetChain? = seedOnly.takeIf { source == null }

    /**
     * Whether the last read of the seed that opened carried the part: from the header at each `start()` attempt
     * ([beginAttempt]), then from each re-check's or reset's read ([noteRead]). A read that opens no archive changes
     * nothing.
     */
    @Volatile
    private var carried = false

    /**
     * The part as a dataset the seed re-check syncs, for the due-time gate (spec §5.1): null while the seed carries
     * none, since a re-check then has nothing to load for it and writes no success.
     */
    val gated: DatasetChain? get() = rechecked?.takeIf { carried }

    /**
     * Whether the part, while the seed carries it, leaves every trigger due whatever its stored success (spec §5.1):
     * its store read is unresolved, or its store step served no `live`.
     */
    val held: Boolean get() = gated?.let { it.unresolved || it.servedNoLive } == true

    /**
     * Notes whether [read], a re-check's or a reset's one read of the seed, carries the part ([carried]): called as soon
     * as it was read, since a fault of either store can end the step before the part's own.
     */
    fun noteRead(read: SeedRead) {
        if (read is SeedRead.Read) carried = read.oneCrl != null
    }

    /**
     * Whether `start()` ran the part's store step itself, in the sole-seed configuration for `ONECRL`, and it left an
     * `ONECRL` generation published ([decoded]): the start task then runs it no more. Set only once that check passes, so
     * a decode that threw leaves it clear; each `start()` attempt ([beginAttempt]) clears it unless an `ONECRL` generation is still
     * published, so a retry after a failed decode decodes the part again (fail closed). `resetStoredData()`'s re-run clears it,
     * being the start task's own.
     */
    @Volatile
    var loadedSynchronously: Boolean = false

    /**
     * A `start()` attempt begins (spec §4 S bullet): a retry after a decode that published nothing loads the part again,
     * and one beside a published part keeps it ([loadedSynchronously]); [enabled] is whether its header passed, so that
     * the store step's re-runs read the seed ([DatasetChain.seedEnabled]) only then, as `CRLITE`'s do. [carries] is
     * whether that header names a `seedFormat` with the part.
     */
    fun beginAttempt(
        enabled: Boolean,
        carries: Boolean,
    ) {
        carried = carries
        if (snapshot.snapshot.datasets[Dataset.ONECRL]?.generationId == null) loadedSynchronously = false
        chain?.seedEnabled = enabled
    }

    /**
     * Whether the `ONECRL` store's pointer reads and its `live` passes Load's steps 1 and 2 ([storedLive], spec §4 S
     * bullet), on the calling thread; false with no `ONECRL` chain.
     */
    fun hasStoredLive(): Boolean = storedLive(chain?.store)

    /** The loader of the part over [chain]'s store, publishing through [ref]; null with no seed or no `CRLITE` store. */
    private fun loader(
        chain: DatasetChain,
        ref: SnapshotRef,
        boundary: CommitBoundary? = null,
    ): SeedLoader? {
        val seed = seed ?: return null
        val channel: CrliteChannel = crlite?.crliteChannel ?: return null
        val store =
            boundary?.let { b -> chain.store.over { AdmittedStorage(it, b::failed, b::admit) } } ?: chain.store
        return SeedLoader(
            seed,
            store,
            engine,
            ref,
            verifier,
            policy,
            logger,
            channel = channel,
            serve = { stored, updater -> chain.serve(stored, updater, true) },
            crliteStore = crlite,
            cancelled = { boundary?.stopped() == true },
        )
    }

    /**
     * The start task's step for the source's datasets other than `CRLITE`, each from its own pointer, at [nowMillis] over
     * [read], with the part [staged] ([staging]), which runs here unless `CRLITE`'s install ran it: their store failures.
     */
    fun others(
        nowMillis: () -> Long,
        read: SeedRead?,
        staged: Staged?,
    ): Int {
        val skip = Dataset.ONECRL.takeIf { staged != null || loadedSynchronously }
        val failures = (source?.recover(nowMillis, read, skip) ?: 0) + (staged?.finish() ?: 0)
        // The part's seed age, from what its step left served, unless start() loaded it and noted it ([decoded]).
        if (!loadedSynchronously) ages.noteServed(Dataset.ONECRL, snapshot, nowMillis)
        return failures
    }

    /**
     * The start task's store step for the part (write everything, then publish once; onecrl.md §2), at [nowMillis],
     * over [read], the seed read the start task's parts share, publishing on [public] ([Staged]). Null with no part to
     * load (no seed, or no `CRLITE` store): a source's chain then runs in its source's step; null too once `start()`
     * loaded the part ([loadedSynchronously]). The part runs nothing once [boundary] stopped, and each of its writes is
     * admitted by it, so its durable commit and `CRLITE`'s publish are one unit ([CommitBoundary]).
     */
    fun staging(
        nowMillis: () -> Long,
        read: SeedRead?,
        public: SnapshotRef,
        boundary: CommitBoundary,
    ): Staged? {
        if (loadedSynchronously) return null
        val chain = chain?.takeIf { seed != null && crlite != null } ?: return null
        val staged =
            Staged(public) { staging ->
                if (boundary.stopped()) {
                    0
                } else {
                    chain.recover(nowMillis(), read, staging, loader(chain, staging, boundary))
                }
            }
        (read as? SeedRead.Read)?.stageOthers = { staged.run().let { true } }
        return staged
    }

    /**
     * `start()`'s own run of the part (spec §4 S bullet, the sole-seed configuration for `ONECRL`): [staged] finished
     * ([Staged.finish]: run unless `CRLITE`'s decode ran it, and published alone unless that decode's publish carried
     * it), and [read]'s staging hook cleared so the start task's `CRLITE` install does not run it again. Its store
     * failures.
     */
    private fun loadedNow(
        staged: Staged,
        read: SeedRead,
    ): Int {
        val failures = staged.finish()
        (read as? SeedRead.Read)?.stageOthers = { true }
        return failures
    }

    /**
     * `start()`'s decode of the part, whenever the attempt's header left it there: [staged], when there is one, ended
     * ([loadedNow]) at [nowMillis], and its seed age noted. Its store failures, or `IllegalStateException`
     * (`SEED_UNREADABLE`) when no `ONECRL` generation is published, since the seed is `ONECRL`'s only local data source
     * under `ENFORCE` with `NO_DATA` rejecting (spec §4 S bullet); only once that check passes is the part
     * [loadedSynchronously].
     */
    fun decoded(
        staged: Staged?,
        read: SeedRead,
        nowMillis: Long,
    ): Int {
        val failures = staged?.let { loadedNow(it, read) } ?: 0
        // The attempt's latch: a fatal error leaves start() as itself, never as SEED_UNREADABLE.
        read.fatalSeen()?.let { throw it }
        ages.noteServed(Dataset.ONECRL, snapshot) { nowMillis }
        check(snapshot.snapshot.datasets[Dataset.ONECRL]?.generationId != null) {
            "${WarningCode.SEED_UNREADABLE}: the seed's ONECRL part did not load, and the seed is ONECRL's only " +
                "local data source under ENFORCE with NO_DATA rejecting (spec §4 S bullet, onecrl.md §2)"
        }
        loadedSynchronously = true
        return failures
    }

    /**
     * The `ONECRL` part of a start task, published on [public] with `CRLITE`'s step: [run] runs its chain ([recover])
     * once, publishing into a private reference, between `CRLITE`'s seed `prepare` and its publish (the read's
     * [SeedRead.Read.stageOthers]), and sets [public]'s [SnapshotRef.carry] so `CRLITE`'s publish carries it: both
     * datasets in one publish. [release] ends the carry after `CRLITE`'s step; [finish] runs the
     * part when it did not run, and publishes it alone when no publish carried it.
     */
    class Staged(
        private val public: SnapshotRef,
        private val recover: (SnapshotRef) -> Int,
    ) {
        private var failures: Int? = null
        private var generation: DatasetGeneration? = null

        /**
         * Whether [run] ended: it ran the chain, or met a fatal error (the start attempt's, which the read latched and the
         * start task delivers, #589 review). Either is terminal; a non-fatal throw before the chain started (the clock's)
         * is not, so [finish] runs the part again.
         */
        private var ran = false

        private fun with(next: GenerationSnapshot): GenerationSnapshot {
            val g = generation ?: return next
            return GenerationSnapshot(
                next.generationEpoch,
                next.datasets + (Dataset.ONECRL to g),
            )
        }

        /**
         * Runs the part's chain, once it ends ([ran]): what it publishes rides on [public]'s next publishes until
         * [release].
         */
        @Suppress("TooGenericExceptionCaught") // A fatal error ends the part; every throwable is rethrown.
        fun run() {
            if (ran) return
            val initial = public.snapshot
            val staging = SnapshotRef(initial)
            failures =
                try {
                    recover(staging)
                } catch (t: Throwable) {
                    if (isFatal(t)) ran = true
                    throw t
                }
            ran = true
            generation =
                staging.snapshot
                    .takeIf { it !== initial }
                    ?.datasets
                    ?.get(Dataset.ONECRL)
            public.carry = ::with
        }

        /** Ends the carry: `CRLITE`'s step is over. */
        fun release() {
            public.carry = null
        }

        /** [run] when it did not, then publishes the part alone unless a publish carried it; its store failures. */
        fun finish(): Int {
            run()
            release()
            val current = public.snapshot
            // Read off the published snapshot, by identity: a publish that carried the part may have failed before
            // handshakes could read it, and then the part still goes out here.
            if (generation != null && current.datasets[Dataset.ONECRL] !== generation) {
                public.publish(
                    with(GenerationSnapshot(current.generationEpoch + 1, current.datasets)),
                )
            }
            return failures ?: 0
        }
    }

    /**
     * The seed re-check of the part with no fetching source (spec §4 `sync`), when only the seed supplies it, over [read],
     * the read both parts' re-checks share, whatever the `CRLITE` part's store did: while its store read is unresolved
     * the chain runs again first (its failures counted through [count]), and a read that stays unresolved ends the part
     * `FAILED` with `STORE_FAILED`, loading nothing; otherwise the loader's re-check ([SeedLoader.load]'s `sync`), whose
     * written success lets the due-time gate skip again. Null when there is no such part.
     */
    fun recheck(
        nowMillis: Long,
        read: SeedRead,
        count: (Int) -> Unit,
    ): Pair<Dataset, SeedLoad>? {
        val chain = seedOnly ?: return null
        val loader = chain.seed ?: return null
        if (chain.unresolved) {
            count(chain.recover(nowMillis, read))
            if (chain.unresolved) {
                val failed =
                    SeedLoad.Failed(
                        SyncStopReason.STORE_FAILED,
                        "the store read is unresolved",
                        null,
                        false,
                        0,
                    )
                return Dataset.ONECRL to failed
            }
        }
        val load = loader.load(nowMillis, sync = true, read = read)
        // Every record a re-check writes holds its success.
        if (load.written != null) chain.noteSuccess()
        return Dataset.ONECRL to load
    }

    /**
     * Whether the `ONECRL` store reads (its pointer and `updater.json`) at [nowMillis]: `resetStoredData()` checks it before
     * `CRLITE`'s re-run can publish anything, so a read that would stay unresolved ends the reset first. True with no
     * `ONECRL` chain. A fatal error propagates.
     */
    @Suppress("TooGenericExceptionCaught") // Any throw of a store read is the read's: it would stay unresolved.
    fun readable(nowMillis: () -> Long): Boolean {
        val store = chain?.store ?: return true
        return try {
            store.pointer()
            store.updater(nowMillis())
            true
        } catch (t: Throwable) {
            restoreInterrupt(t)
            if (isFatal(t)) throw t
            false
        }
    }

    /**
     * `resetStoredData()`'s re-run of the part against [ref], the private reference the re-run publishes to, as a fresh
     * loader's start step runs it, over [read]: the dataset's own chain (so a read that stays unresolved leaves it
     * unresolved, for the next sync to re-read) with a seed loader over [ref], run between `CRLITE`'s `prepare` and
     * its publish ([SeedRead.Read.stageOthers]), else after `CRLITE`'s re-run ([Reseed.finish]), and never once
     * [boundary] stopped; its writes and the reset's swap are one unit of it, as at `start()`. Its store failures go to
     * [count]. Null when the `ONECRL` store does not read ([readable]): the reset ends first.
     */
    fun reseeding(
        nowMillis: () -> Long,
        ref: SnapshotRef,
        read: SeedRead?,
        count: (Int) -> Unit,
        boundary: CommitBoundary,
    ): Reseed? {
        if (!readable(nowMillis)) return null
        val chain = chain
        val reseed =
            Reseed(boundary::stopped) {
                if (chain == null) return@Reseed false
                // A fatal error the part's install caught (its pointer write's, after its private publish) is the
                // reset's: it stops the publish and fails the call (#563 review).
                var fatal: Throwable? = null
                val keep = chain.onSeedLoad
                chain.onSeedLoad = { load ->
                    keep(load)
                    val cause = (load as? SeedLoad.Failed)?.cause ?: (load as? SeedLoad.Unreadable)?.cause
                    cause?.takeIf(::isFatal)?.let { fatal = it }
                }
                try {
                    count(chain.recover(nowMillis(), read, ref, loader(chain, ref, boundary)))
                } finally {
                    chain.onSeedLoad = keep
                }
                fatal?.let { throw it }
                chain.unresolved
            }
        (read as? SeedRead.Read)?.stageOthers = reseed::stage
        return reseed
    }

    /**
     * A reset's re-run of the part ([reseeding]): [recover] runs it, once, and says whether its read stays unresolved;
     * a fatal error it throws is kept and thrown again by [finish].
     */
    class Reseed(
        private val cancelled: () -> Boolean,
        private val recover: () -> Boolean,
    ) {
        private var unresolved: Boolean? = null
        private var fatal: Throwable? = null

        /** `CRLITE`'s staging hook: true (publish) only when not [cancelled] and the part ran, its read resolved. */
        fun stage(): Boolean = !cancelled() && !run() && !cancelled()

        /**
         * After `CRLITE`'s re-run: whether the part's read stays unresolved, running it now unless it ran or the reset
         * is [cancelled] (unresolved then: nothing written); the fatal error of its run thrown again.
         */
        fun finish(): Boolean = if (unresolved == null && fatal == null && cancelled()) true else run()

        @Suppress("TooGenericExceptionCaught") // A fatal error is kept to throw again, every throwable rethrown.
        private fun run(): Boolean {
            fatal?.let { throw it }
            unresolved?.let { return it }
            return try {
                recover().also { unresolved = it }
            } catch (t: Throwable) {
                if (isFatal(t)) fatal = t
                throw t
            }
        }
    }
}

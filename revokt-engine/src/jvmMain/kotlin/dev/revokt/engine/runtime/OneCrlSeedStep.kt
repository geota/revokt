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
import dev.revokt.SyncFailure
import dev.revokt.WarningCode
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.seed.SeedLoad
import dev.revokt.engine.seed.SeedLoader
import dev.revokt.engine.seed.SeedPolicy
import dev.revokt.engine.seed.SeedRead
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

    /**
     * Whether `start()` ran the part's store step itself, in the sole-seed configuration for `ONECRL`, and it left an
     * `ONECRL` generation published ([decoded]): the start task then runs it no more. Set only once that check passes, so
     * a decode that threw leaves it clear; each `start()`'s [header] clears it unless an `ONECRL` generation is still
     * published, so a retry after a failed decode decodes the part again (fail closed). `resetState()`'s re-run clears it,
     * being the start task's own.
     */
    @Volatile
    var loadedSynchronously: Boolean = false

    /** Whether `start()` ran in the sole-seed configuration for `ONECRL` (spec §4 S bullet), as [header] last set it. */
    @Volatile
    private var sole = false

    /**
     * The `seedFormat` `start()`'s header read found, or null: before that read, and when the seed is absent or its header
     * does not read ([carriesOneCrl]).
     */
    @Volatile
    private var headerFormat: Int? = null

    /** Whether `start()` has read the seed's header, or found no seed to read. */
    @Volatile
    private var headerRead = false

    /** Whether [header] left the part to `start()`'s own decode ([decodeStaging], [decoded]). */
    @Volatile
    var decode: Boolean = false
        private set

    /**
     * `start()`'s header step for the part (spec §4 S bullet): [sole] is the sole-seed configuration for `ONECRL`, and
     * [format] the header's `seedFormat`, null before the read and when it did not pass. In that configuration a
     * `seedFormat` 2 seed beside an `ONECRL` store whose pointer and `live` do not pass Load's steps 1 and 2
     * ([storedLive], on the calling thread) leaves the part to `start()` ([decode]).
     */
    fun header(
        sole: Boolean,
        format: Int?,
    ) {
        // A retry after a decode that published nothing loads the part again; one beside a published part keeps it.
        if (snapshot.snapshot.datasets[Dataset.ONECRL]?.generationId == null) loadedSynchronously = false
        this.sole = sole
        headerFormat = format
        headerRead = true
        decode = sole && format == 2 && !storedLive(chain?.store)
    }

    /**
     * Whether the seed is a local data source of `ONECRL` (spec §4 V, onecrl.md §2): null before `start()` has read the
     * header, then whether it named `seedFormat` 2.
     */
    fun carriesOneCrl(): Boolean? = if (headerRead) headerFormat == 2 else null

    /**
     * Whether the start task reports a missing `ONECRL` generation as `NO_DATA` (spec §4 S bullet): in the sole-seed
     * configuration for `ONECRL`, with a `seedFormat` 2 header, unless `start()` loaded the part itself.
     */
    val noData: Dataset? get() = Dataset.ONECRL.takeIf { sole && headerFormat == 2 && !loadedSynchronously }

    /** [staging] for `start()`'s own decode of the part, when [header] left it there; else null. */
    fun decodeStaging(
        nowMillis: () -> Long,
        read: SeedRead?,
        public: SnapshotRef,
        stop: () -> Boolean,
    ): Staged? = if (decode) staging(nowMillis, read, public, stop) else null

    /**
     * Forgets the header read of a `start()` that threw (#567): until the retry reads it again the seed counts as a
     * local `ONECRL` source ([carriesOneCrl] null), and its part is no longer disabled ([disable]).
     */
    fun forgetHeader() {
        sole = false
        headerRead = false
        headerFormat = null
        decode = false
        chain?.seedEnabled = true
    }

    /** The loader of the part over [chain]'s store, publishing through [ref]; null with no seed or no `CRLITE` store. */
    private fun loader(
        chain: DatasetChain,
        ref: SnapshotRef,
        cancelled: () -> Boolean = { false },
        admitting: Boolean = false,
    ): SeedLoader? {
        val seed = seed ?: return null
        val channel: CrliteChannel = crlite?.crliteChannel ?: return null
        val store = if (admitting) chain.store.over { AdmittedStorage(it) { !cancelled() } } else chain.store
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
            cancelled = cancelled,
        )
    }

    /**
     * `start()` found the seed's header absent or unreadable: no re-run of the store step reads the seed again, as for
     * `CRLITE`; `sync()`'s re-check still re-opens the source ([recheck]), as `CRLITE`'s does.
     */
    fun disable() {
        chain?.seedEnabled = false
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
     * The start task's store step for the part (write everything, then activate once; onecrl.md §2), at [nowMillis],
     * over [read], the seed read the start task's parts share, publishing on [public] ([Staged]). Null with no part to
     * load (no seed, or no `CRLITE` store): a source's chain then runs in its source's step; null too once `start()`
     * loaded the part ([loadedSynchronously]).
     */
    fun staging(
        nowMillis: () -> Long,
        read: SeedRead?,
        public: SnapshotRef,
        stop: (() -> Boolean)? = null,
    ): Staged? {
        if (loadedSynchronously) return null
        val chain = chain?.takeIf { seed != null && crlite != null } ?: return null
        val staged =
            Staged(public) { staging ->
                when {
                    stop == null -> chain.recover(nowMillis(), read, staging, loader(chain, staging))

                    // start()'s decode: nothing once stopped, and every write admitted only while not stopped.
                    stop() -> 0

                    else -> chain.recover(nowMillis(), read, staging, loader(chain, staging, stop, admitting = true))
                }
            }
        (read as? SeedRead.Read)?.beforeActivate = { staged.run().let { true } }
        return staged
    }

    /**
     * `start()`'s own run of the part (spec §4 S bullet, the sole-seed configuration for `ONECRL`): [staged] finished
     * ([Staged.finish]: run unless `CRLITE`'s decode ran it, and published alone unless that decode's publish carried
     * it), and [read]'s activation hook cleared so the start task's `CRLITE` install does not run it again. Its store
     * failures.
     */
    private fun loadedNow(
        staged: Staged,
        read: SeedRead,
    ): Int {
        val failures = staged.finish()
        (read as? SeedRead.Read)?.beforeActivate = { true }
        return failures
    }

    /**
     * `start()`'s decode of the part, whenever [header] left it there ([decode]): [staged], when there is one, ended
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
     * once, publishing into a private reference, between `CRLITE`'s seed `prepare` and `activate` (the read's
     * [SeedRead.Read.beforeActivate]), and sets [public]'s [SnapshotRef.carry] so `CRLITE`'s publish carries it: an
     * activation and both datasets in one publish. [release] ends the carry after `CRLITE`'s step; [finish] runs the
     * part when it did not run, and publishes it alone when no publish carried it.
     */
    class Staged(
        private val public: SnapshotRef,
        private val recover: (SnapshotRef) -> Int,
    ) {
        private var failures: Int? = null
        private var generation: DatasetGeneration? = null
        private var carried = false

        private fun with(next: GenerationSnapshot): GenerationSnapshot {
            val g = generation ?: return next
            carried = true
            return GenerationSnapshot(
                next.generationEpoch,
                next.datasets + (Dataset.ONECRL to g),
                next.coverageEndMillis,
            )
        }

        /** Runs the part's chain, once: what it publishes rides on [public]'s next publishes until [release]. */
        fun run() {
            if (failures != null) return
            val initial = public.snapshot
            val staging = SnapshotRef(initial)
            failures = recover(staging)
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
            if (!carried && generation != null) {
                val current = public.snapshot
                public.publish(
                    with(GenerationSnapshot(current.generationEpoch + 1, current.datasets, current.coverageEndMillis)),
                )
            }
            return failures ?: 0
        }
    }

    /**
     * The seed re-check of the part with no fetching source (spec §4 `sync`), when only the seed supplies it, over [read],
     * the read both parts' re-checks share, whatever the `CRLITE` part's store did: while its store read is unresolved
     * the chain runs again first (its failures counted through [count]), and a read that stays unresolved ends the part
     * `FAILED` with `STORE_FAILED`, loading nothing; otherwise the loader's re-check ([SeedLoader.load]'s `sync`). Null
     * when there is no such part.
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
                val failed = SeedLoad.Failed(SyncFailure.STORE_FAILED, "the store read is unresolved", null, false, 0)
                return Dataset.ONECRL to failed
            }
        }
        return Dataset.ONECRL to loader.load(nowMillis, sync = true, read = read)
    }

    /**
     * Whether the `ONECRL` store reads (its pointer and `updater.json`) at [nowMillis]: `resetState()` checks it before
     * `CRLITE`'s re-run can activate anything, so a read that would stay unresolved ends the reset first. True with no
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
     * `resetState()`'s re-run of the part against [ref], the private reference the re-run publishes to, as a fresh
     * loader's start step runs it, over [read]: the dataset's own chain (so a read that stays unresolved leaves it
     * unresolved, for the next sync to re-read) with a seed loader over [ref], run between `CRLITE`'s `prepare` and
     * `activate` ([SeedRead.Read.beforeActivate]), else after `CRLITE`'s re-run ([Reseed.finish]), and never once
     * [cancelled] (`close()`) is visible. Its store failures go to [count]. Null when the `ONECRL` store does not read
     * ([readable]): the reset ends first.
     */
    fun reseeding(
        nowMillis: () -> Long,
        ref: SnapshotRef,
        read: SeedRead?,
        count: (Int) -> Unit,
        cancelled: () -> Boolean,
    ): Reseed? {
        if (!readable(nowMillis)) return null
        val chain = chain
        val reseed =
            Reseed(cancelled) {
                if (chain == null) return@Reseed false
                // A fatal error the part's install caught (its pointer write's, after its private publish) is the
                // reset's: it stops the activation and fails the call (#563 review).
                var fatal: Throwable? = null
                val keep = chain.onSeedLoad
                chain.onSeedLoad = { load ->
                    keep(load)
                    val cause = (load as? SeedLoad.Failed)?.cause ?: (load as? SeedLoad.Unreadable)?.cause
                    cause?.takeIf(::isFatal)?.let { fatal = it }
                }
                try {
                    count(chain.recover(nowMillis(), read, ref, loader(chain, ref, cancelled, admitting = true)))
                } finally {
                    chain.onSeedLoad = keep
                }
                fatal?.let { throw it }
                chain.unresolved
            }
        (read as? SeedRead.Read)?.beforeActivate = reseed::beforeActivate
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

        /** `CRLITE`'s activation hook: true (activate) only when not [cancelled] and the part ran with its read resolved. */
        fun beforeActivate(): Boolean = !cancelled() && !run() && !cancelled()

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

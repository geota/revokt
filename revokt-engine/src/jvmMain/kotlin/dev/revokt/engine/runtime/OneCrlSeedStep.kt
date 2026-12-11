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
import dev.revokt.engine.seed.SeedLoad
import dev.revokt.engine.seed.SeedLoader
import dev.revokt.engine.seed.SeedPolicy
import dev.revokt.engine.seed.SeedRead
import dev.revokt.engine.store.StorageBackend
import dev.revokt.engine.store.StoreLayout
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
    source: RemoteSettingsSync?,
    storage: StorageBackend,
    private val engine: RevocationEngine,
    private val verifier: SignatureVerifier,
    private val policy: SeedPolicy,
    snapshot: SnapshotRef,
    private val logger: RevoktLogger,
    sticky: StickyWarnings,
) {
    /** Keeps a seed load's warnings for `RevoktState.warnings`, as `CRLITE`'s are kept (spec §4). */
    private val keep: (SeedLoad) -> Unit = { load -> load.warnings.forEach(sticky::add) }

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

    /** The loader of the part over [chain]'s store, publishing through [ref]; null with no seed or no `CRLITE` store. */
    private fun loader(
        chain: DatasetChain,
        ref: SnapshotRef,
    ): SeedLoader? {
        val seed = seed ?: return null
        val channel: CrliteChannel = crlite?.crliteChannel ?: return null
        return SeedLoader(
            seed,
            chain.store,
            engine,
            ref,
            verifier,
            policy,
            logger,
            channel = channel,
            serve = { stored, updater -> chain.serve(stored, updater, true) },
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
     * The start task's store step for [seedOnly] (a source's chain runs in the source's step), at [nowMillis], over
     * [read], the seed read the start task's parts share: its store failures.
     */
    fun start(
        nowMillis: () -> Long,
        read: SeedRead?,
    ): Int = seedOnly?.recover(nowMillis(), read) ?: 0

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
     * unresolved, for the next sync to re-read) with a seed loader over [ref]. Its store failures go to [count]; returns
     * whether the read stays unresolved ([CrliteRuntime.reset]).
     */
    fun reseed(
        nowMillis: () -> Long,
        ref: SnapshotRef,
        read: SeedRead?,
        count: (Int) -> Unit,
    ): Boolean {
        val chain = chain ?: return false
        count(chain.recover(nowMillis(), read, ref, loader(chain, ref)))
        return chain.unresolved
    }
}

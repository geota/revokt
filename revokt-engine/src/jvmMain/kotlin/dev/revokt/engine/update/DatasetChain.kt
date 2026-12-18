// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.update

import dev.revokt.Dataset
import dev.revokt.LogLevel
import dev.revokt.RevoktLogger
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.seed.SeedLoad
import dev.revokt.engine.seed.SeedLoader
import dev.revokt.engine.seed.SeedRead
import dev.revokt.engine.seed.fatalSeen
import dev.revokt.engine.store.GenerationFile
import dev.revokt.engine.store.StoreLayout
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.store.UpdaterRecord
import dev.revokt.engine.walker.isFatal
import dev.revokt.engine.walker.restoreInterrupt
import dev.revokt.safeLog

/**
 * The start task's store step for one dataset other than `CRLITE`, whose chain is the runtime's (spec §5.1 "one loader
 * task", §6.5 crash recovery), and the state it leaves: [unresolved] and [servedNoLive]. A [DatasetSync] holds one; a
 * dataset that only a seed supplies (`ONECRL` with no fetching source, onecrl.md §2) is one alone. [serve] is the
 * dataset's Load steps 3 and 4 and what the snapshot publishes ([DatasetSync.serve]); the chain publishes on [snapshot].
 * With a [seed] loader for the dataset's part of the seed, the step is `live` → `previous` → seed → nothing under the
 * seed-load rule, as `CRLITE`'s is (store.md "Seed-load rule", applied per dataset).
 */
internal class DatasetChain(
    val store: StoreLayout,
    private val snapshot: SnapshotRef,
    private val logger: RevoktLogger,
    val serve: (StoredGeneration, UpdaterRecord?, Boolean) -> DatasetGeneration?,
) {
    private val dataset: Dataset get() = store.dataset

    /** The loader of this dataset's part of the seed, or null when no seed is configured. */
    var seed: SeedLoader? = null

    /** Called with each seed load [recover] runs, before it acts on it: the runtime keeps its warnings (spec §4). */
    var onSeedLoad: (SeedLoad) -> Unit = {}

    /**
     * Whether this dataset's start-time store read threw and has not resolved since: no sync of it runs until a re-read
     * resolves (spec §7.1: "no sync runs after a stored-generation read that threw until that read resolves"), and the
     * source loop re-reads first ([recover]). Only the loader reads and writes it.
     */
    var unresolved: Boolean = dataset != Dataset.CRLITE
        private set

    /**
     * Whether the start task's store step (or a re-read) served no `live` generation of this dataset: it fell to
     * `previous`, served the seed, or served nothing. The due-time gate keeps every trigger due while it is set (spec
     * §5.1), and the first sync that writes this dataset's `datasetLastSuccessAtMillis` clears it ([noteSuccess]). Never
     * set for `CRLITE`, whose gate is the runtime's.
     */
    var servedNoLive: Boolean = dataset != Dataset.CRLITE
        private set

    /** The candidates whose failure a run of [recover] counted since the dataset last resolved: each counted once. */
    private val countedFailures = HashSet<String>()

    /**
     * Whether [recover] runs the seed part ([seed]): false once `start()` found the seed's header absent or unreadable,
     * after which no re-run of the store step reads the seed again, as `CRLITE`'s does not; `sync()`'s re-check still
     * does.
     */
    var seedEnabled: Boolean = true

    /**
     * The start task's store step: with no [seed] (or not [seedEnabled]), the pointer's `live`, then its `previous`, each
     * through Load's steps 1 and 2 ([StoreLayout.stored], the dataset's own checks being [StoreLayout.places]) and its
     * steps 3 and 4 ([serve]); the first that loads is published on [into]. With one, under the seed-load rule
     * ([Run.seeded]) over [read], the one read of the seed this logical load shares (a fresh one when null). A malformed
     * pointer and each candidate that does not load (a callback that throws included, as store.md's "any failure is a
     * failed load") count a store failure once until the dataset resolves, returned with the seed loads' own. A store
     * read that throws, here or through [DatasetSync.storeRead] in a callback, leaves the dataset [unresolved] and serves
     * nothing new. A fatal error propagates. [loader] is the seed loader to run, publishing through [into]:
     * `resetState()` passes its private reference and a loader over it.
     */
    @Suppress("TooGenericExceptionCaught") // A store read that throws is no empty store (§7.1): it stays unresolved.
    fun recover(
        nowMillis: Long,
        read: SeedRead? = null,
        into: SnapshotRef = snapshot,
        loader: SeedLoader? = seed,
    ): Int {
        require(dataset != Dataset.CRLITE) { "CRLite's start chain is the runtime's" }
        var failures = 0

        fun failed(name: String) {
            if (countedFailures.add(name)) failures++
        }
        // Unresolved until the chain settles: a throw, a fatal one included, leaves it so for the next sync to re-read.
        unresolved = true
        try {
            servedNoLive = true
            val run = Run(nowMillis, into, ::failed)
            val seed = loader?.takeIf { seedEnabled }
            // A seed that carries no part for this dataset (seedFormat 1), or does not read at all (the CRLITE loader
            // reports that), runs the plain chain: the part's load would end the same, with no generation list read.
            val part = seed?.let { read ?: it.read() }?.takeIf { (it as? SeedRead.Read)?.oneCrl != null }
            val ended =
                if (seed == null || part == null) {
                    Ended(run.chain(emptySet(), null, ::failed) != Served.LIVE, false)
                } else {
                    run.seeded(seed, part) { failures += it }
                }
            servedNoLive = ended.noLive
            if (!ended.unresolved) {
                countedFailures.clear()
                unresolved = false
            }
        } catch (t: Throwable) {
            restoreInterrupt(t)
            val cause = (t as? StoreReadThrew)?.cause ?: t
            if (isFatal(cause)) throw cause
            unresolved = true
            logger.safeLog(LogLevel.WARN, "${store.root}: a store read of the recovery chain threw", cause)
        }
        return failures
    }

    /** How [recover]'s step ended: whether it served no `live`, and whether the read stays unresolved. */
    private class Ended(
        val noLive: Boolean,
        val unresolved: Boolean,
    )

    /** Which pointed generation [Run.chain] served. */
    private enum class Served { LIVE, PREVIOUS, NONE }

    /** One run of [recover] at [nowMillis], publishing on [into], [failed] counting each candidate once. */
    private inner class Run(
        private val nowMillis: Long,
        private val into: SnapshotRef,
        private val failed: (String) -> Unit,
    ) {
        /**
         * The step with the seed part [seed] read as [read] (store.md "Seed-load rule", crash recovery `live` →
         * `previous` → seed → nothing), as the runtime's `CRLITE` step runs it: the seed load decides first, on Load's
         * step 1 alone, then only the generation that wins is loaded ([chain]), unless the load adopted it, serving it
         * itself; one that fails falls down the chain, and the seed load runs again with it as `unloadable`, so rule (b)
         * applies to it. [count] adds each load's store failures; a chain candidate that does not load is counted unless
         * a seed pass counted it first. A seed install that failed before it published leaves the read unresolved, as
         * `CRLITE`'s does.
         */
        fun seeded(
            seed: SeedLoader,
            read: SeedRead,
            count: (Int) -> Unit,
        ): Ended {
            val unloadable = LinkedHashSet<String>()
            val faults = HashSet<String>()
            val chainFailed: (String) -> Unit = { unloadable += it }

            fun done(
                noLive: Boolean,
                unresolved: Boolean = false,
            ): Ended {
                unloadable.filter { faults.add(it) }.forEach(failed)
                return Ended(noLive, unresolved)
            }
            // At start nothing is served yet, so each pass that does not end fails a generation: this bound suffices.
            val passes by lazy { store.generationNames().size + 2 }
            // The generation the chain fell back to, served: no seed pass adopts it again (#336).
            var served: String? = null
            // The adoptees the handler refused this run (#574 review).
            val refused = HashSet<String>()
            var pass = 0
            while (pass++ < passes) {
                // An adoptee the handler refuses is no previous of this run, and joins [unloadable]: no chain fallback.
                val load =
                    seed.load(
                        nowMillis,
                        unloadable,
                        setOfNotNull(served),
                        faults,
                        read = read,
                        refused = refused,
                    )
                unloadable += refused
                // The start attempt's latch: a fatal error a load of this read met leaves before any fallback (#589).
                read.fatalSeen()?.let { throw it }
                count(load.storeFailures)
                onSeedLoad(load)
                when (load) {
                    is SeedLoad.Installed -> {
                        return done(noLive = true)
                    }

                    is SeedLoad.Failed -> {
                        return done(noLive = true, unresolved = !load.activated)
                    }

                    is SeedLoad.Absent, is SeedLoad.NoPart, is SeedLoad.Unreadable, is SeedLoad.ChannelMismatch -> {
                        val live = served == null && chain(unloadable, null, chainFailed) == Served.LIVE
                        return done(noLive = !live)
                    }

                    is SeedLoad.Skipped -> {
                        if (served != null) return done(noLive = true)
                        when (chain(unloadable, load.seedTimestampMillis, chainFailed)) {
                            Served.LIVE -> return done(noLive = false)
                            Served.PREVIOUS -> served = into.servedFile(dataset)
                            Served.NONE -> Unit
                        }
                    }

                    is SeedLoad.Adopted -> {
                        // Served before the pointer named it (#574): the pointer's live, and live in the engine.
                        return done(noLive = false)
                    }
                }
            }
            logger.safeLog(LogLevel.WARN, "${store.root}: the recovery chain did not settle; the read stays unresolved")
            return done(noLive = true, unresolved = true)
        }

        /**
         * Serves the first of the pointer's `live` and `previous` that loads, publishing it on [into], passing over any
         * in [skip] and, with [notBefore] (the seed's `<ts>`), any whose Load step 1 `<ts>` is older, which is left to the
         * seed; [failed] for each that does not load. A malformed pointer counts once ([POINTER]).
         */
        fun chain(
            skip: Set<String>,
            notBefore: Long?,
            failed: (String) -> Unit,
        ): Served {
            val pointer =
                when (val read = store.pointer()) {
                    is StoreRead.Found -> read.value
                    StoreRead.Absent -> return Served.NONE
                    StoreRead.Malformed -> return Served.NONE.also { failed(POINTER) }
                }
            val updater = (store.updater(nowMillis) as? StoreRead.Found)?.value?.record
            for ((i, name) in listOfNotNull(pointer.live, pointer.previous).withIndex()) {
                val generation = candidate(name, i == 0, updater, skip, notBefore, failed) ?: continue
                val current = into.snapshot
                into.publish(
                    GenerationSnapshot(
                        current.generationEpoch + 1,
                        current.datasets + (dataset to generation),
                        current.coverageEndMillis,
                    ),
                )
                logger.safeLog(LogLevel.INFO, "${store.root}: loaded the stored generation ${generation.generationId}")
                return if (i == 0) Served.LIVE else Served.PREVIOUS
            }
            return Served.NONE
        }
    }

    /**
     * The pointed generation [name] ([live] when it is the pointer's `live`) as [chain] would publish it, or null: passed
     * over when in [skip] or, with [notBefore], when its Load step 1 `<ts>` is older; [failed] when it does not load.
     */
    @Suppress("LongParameterList") // chain()'s candidate and what it passes over.
    private fun candidate(
        name: String,
        live: Boolean,
        updater: UpdaterRecord?,
        skip: Set<String>,
        notBefore: Long?,
        failed: (String) -> Unit,
    ): DatasetGeneration? {
        if (name in skip) return null
        val file = (store.readGeneration(name) as? StoreRead.Found)?.value
        if (notBefore != null && file != null && file.lastModified < notBefore) return null
        val generation = file?.let { loaded(name, it, updater, live) }
        if (generation == null) {
            failed(name)
            logger.safeLog(LogLevel.WARN, "${store.root}: the stored generation $name does not load")
        }
        return generation
    }

    /**
     * Load's steps 2 to 4 for the generation file [file] read as [name] ([StoreLayout.place], then [serve]); null when it
     * does not load, a callback's non-fatal throw included. A store read a callback made through
     * [DatasetSync.storeRead] that threw propagates, to leave the dataset unresolved.
     */
    @Suppress("TooGenericExceptionCaught") // store.md: any failure of a load is a failed load, counted once.
    private fun loaded(
        name: String,
        file: GenerationFile,
        updater: UpdaterRecord?,
        live: Boolean,
    ): DatasetGeneration? =
        try {
            store.place(name, file)?.let { serve(it, updater, live) }
        } catch (t: StoreReadThrew) {
            throw t
        } catch (t: Throwable) {
            restoreInterrupt(t)
            if (isFatal(t)) throw t
            logger.safeLog(LogLevel.WARN, "${store.root}: loading the stored generation $name threw", t)
            null
        }

    /** Forgets a start-time read that threw: `resetState()` deleted the store, so there is nothing left to re-read. */
    fun resolved() {
        unresolved = false
        countedFailures.clear()
    }

    /** A sync wrote this dataset's `datasetLastSuccessAtMillis` at [nowMillis] in [written]: the gate may skip again. */
    fun noteSuccess(
        nowMillis: Long,
        written: UpdaterRecord,
    ) {
        if (written.datasetLastSuccessAtMillis == nowMillis) servedNoLive = false
    }

    private companion object {
        /** The failure key of a malformed pointer, beside the generation names [recover] counts. */
        const val POINTER = "current"
    }
}

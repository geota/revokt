// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.runtime

import dev.revokt.Dataset
import dev.revokt.LogLevel
import dev.revokt.RevocationEngine
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLogger
import dev.revokt.SyncStopReason
import dev.revokt.WarningCode
import dev.revokt.engine.denylist.BundledLoad
import dev.revokt.engine.denylist.BundledLoader
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.seed.SeedLoad
import dev.revokt.engine.seed.SeedLoader
import dev.revokt.engine.seed.SeedRead
import dev.revokt.engine.seed.fatalSeen
import dev.revokt.engine.store.StoreLayout
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.update.SnapshotRef
import dev.revokt.engine.update.StoredServe
import dev.revokt.engine.update.serveStored
import dev.revokt.engine.update.stored
import dev.revokt.engine.walker.absorb
import dev.revokt.safeLog

/** Which pointed generation [serveChain] served. */
internal enum class StartChain { LIVE, PREVIOUS, NONE }

/**
 * Whether the store's pointer reads and its `live` passes Load's steps 1 and 2 (§4 S bullet, B5), on the calling
 * thread: the pointer and the `live` generation file (up to its cap) are read, its records schema-checked and placed;
 * no blob is read and nothing is decoded. A read that throws is no stored generation here; the seed load then reads the
 * store itself and fails as §6.5 says.
 */
@Suppress("TooGenericExceptionCaught") // The seed load that follows reports the store's failure.
internal fun storedLive(store: StoreLayout?): Boolean =
    try {
        val s = store
        val live = s?.let { (it.pointer() as? StoreRead.Found)?.value?.live }
        s != null && live != null && s.stored(live) is StoreRead.Found
    } catch (t: Throwable) {
        absorb(t)
        false
    }

/**
 * Serves the pointer's `live`, else its `previous`, skipping any in [failed] and adding each that fails to it, logged
 * once ([serveStored]); which one it served. A fatal error of the engine propagates, nothing tried after it. A pointer
 * that does not read serves nothing. With [notBefore], the seed's `<ts>`, a generation whose Load step 1 `<ts>` is
 * older is not decoded (spec §6.5 crash recovery): it is left to the seed, whose next pass installs over it.
 */
@Suppress("LongParameterList") // The chain's store, clock and failures, and the runtime's engine side.
internal fun serveChain(
    store: StoreLayout,
    nowMillis: () -> Long,
    failed: MutableSet<String>,
    engine: RevocationEngine,
    snapshot: SnapshotRef,
    fetchingSource: Boolean,
    logger: RevoktLogger,
    notBefore: Long? = null,
): StartChain {
    val pointer = (store.pointer() as? StoreRead.Found)?.value ?: return StartChain.NONE

    fun older(name: String): Boolean {
        val ts = notBefore?.let { (store.readGeneration(name) as? StoreRead.Found)?.value?.lastModified }
        return ts != null && ts < checkNotNull(notBefore)
    }
    for ((i, name) in listOfNotNull(pointer.live, pointer.previous).withIndex()) {
        // Each step-1 read only when that candidate is next: a live that serves never reads its previous (B16).
        if (name in failed || older(name)) continue
        when (val served = serveStored(name, engine, store, snapshot, fetchingSource, nowMillis(), logger)) {
            is StoredServe.Served -> {
                logger.safeLog(LogLevel.INFO, "${store.root}: loaded the stored generation ${served.generationId}")
                return if (i == 0) StartChain.LIVE else StartChain.PREVIOUS
            }

            is StoredServe.Failed -> {
                failed += name
                // A fatal error of the engine ([serveStored] logged it) ends the step: no fallback after it.
                served.throwFatal()
                logger.safeLog(LogLevel.WARN, "${store.root}: the stored generation $name does not load: $served")
            }
        }
    }
    return StartChain.NONE
}

/**
 * The seed passes of one start attempt's recovery over [read] ([SeedLoader.load]): an adoptee the engine refused joins
 * [failed], so no pass makes it a `previous` and the chain never falls back to it; once the read has latched a fatal
 * error (the start attempt's latch), a pass ends as [SeedLoad.Failed] with that error, so the step stops before any
 * fallback or retry and the start task delivers it (#589 review).
 */
internal class StartPasses(
    private val loader: SeedLoader,
    private val read: SeedRead,
    private val failed: MutableSet<String>,
) {
    /** The adoptees the engine refused during this attempt. */
    private val refused = HashSet<String>()

    /** One pass at [nowMillis], the generation the chain fell back to [served] passed over. */
    fun load(
        nowMillis: Long,
        served: String?,
        faults: MutableSet<String>,
        cancelled: () -> Boolean,
    ): SeedLoad {
        val load =
            loader.load(
                nowMillis,
                failed,
                setOfNotNull(served),
                faults,
                cancelled,
                read = read,
                refused = refused,
            )
        failed += refused
        val fatal = read.fatalSeen() ?: return load
        val serves =
            load is SeedLoad.Installed || load is SeedLoad.Adopted || (load as? SeedLoad.Failed)?.served == true
        return SeedLoad.Failed(
            SyncStopReason.INTERNAL_ERROR,
            "stopped by a fatal error",
            fatal,
            serves,
            load.storeFailures,
        )
    }
}

/**
 * One bundled file of one instance (onecrl.md §3 "Loading"), [loader]'s, published on [snapshot] as its dataset's
 * generation: [start] reads the class path once a read completes, so a `start()` retried after a later throw does not
 * read it again; [generation] is kept for the instance's life. [empty] is the instance's empty snapshot at an epoch.
 */
internal class BundledStep<T>(
    private val loader: BundledLoader<T>,
    private val snapshot: SnapshotRef,
    private val logger: RevoktLogger,
    private val empty: (Long) -> GenerationSnapshot,
    private val unreadable: (String) -> Unit,
) {
    /** The generation [start] published; null before, or when no file loaded. */
    @Volatile
    var generation: DatasetGeneration? = null
        private set

    @Volatile
    private var sourcePresent: Boolean? = null

    /** The completed read's presence, or a lookup on the calling thread before the read has completed. */
    fun hasSource(): Boolean = sourcePresent ?: loader.hasSource()

    /** [publish] over [load]'s outcome, once a call has completed. A fatal error during load propagates. */
    fun start(load: () -> BundledLoad<T> = { loader.load() }) {
        if (sourcePresent != null) return
        val result = load()
        generation = publish(result)
        sourcePresent = result != BundledLoad.Absent
        report(result)
    }

    /**
     * Publishes [load]'s file as its dataset's generation, or nothing when no file loaded. This step calls no external
     * code: the caller retains the completed outcome before reporting it.
     */
    private fun publish(load: BundledLoad<T>): DatasetGeneration? {
        if (load !is BundledLoad.Loaded) return null
        val loaded = loader.generation(load.file)
        val current = snapshot.snapshot
        snapshot.publish(
            GenerationSnapshot(current.generationEpoch + 1, current.datasets + (loader.dataset to loaded)),
        )
        return loaded
    }

    /** Reports the committed [load] outcome. The sticky warning is recorded before calling the consumer's logger. */
    private fun report(load: BundledLoad<T>) {
        when (load) {
            BundledLoad.Absent -> {
                return
            }

            is BundledLoad.Unreadable -> {
                val message = "the bundled file /${loader.resource} is ignored: ${load.reason}"
                unreadable(message)
                // The exception may contain file contents in its message or cause chain (onecrl.md §3).
                logger.safeLog(LogLevel.WARN, "${WarningCode.SEED_UNREADABLE}: $message")
            }

            is BundledLoad.Loaded -> {
                logger.safeLog(LogLevel.INFO, "loaded the bundled ${loader.describe(load.file)}")
            }
        }
    }

    /**
     * `resetStoredData()`'s empty snapshot (spec §4), `generationEpoch++`, with this file's generation and those of [beside]
     * where one loaded: a bundled file is never stored, so the reset deletes nothing of it (onecrl.md §3).
     */
    fun clear(vararg beside: BundledStep<*>) {
        val next = empty(snapshot.snapshot.generationEpoch + 1)
        val kept = (listOf(this) + beside).mapNotNull { step -> step.generation?.let { step.loader.dataset to it } }
        snapshot.publish(GenerationSnapshot(next.generationEpoch, next.datasets + kept))
    }
}

/** The step of [loader]'s file: a bad one is [sticky]'s `SEED_UNREADABLE` for its dataset, [empty] a reset's snapshot. */
internal fun <T> bundledStep(
    loader: BundledLoader<T>,
    snapshot: SnapshotRef,
    logger: RevoktLogger,
    sticky: StickyWarnings,
    empty: (Long) -> GenerationSnapshot,
): BundledStep<T> =
    BundledStep(loader, snapshot, logger, empty) { sticky.add(WarningCode.SEED_UNREADABLE, loader.dataset, it) }

/**
 * The bundled files' step (onecrl.md §3 "Loading"), on the `start()` caller before the lifecycle flip: the denylist's,
 * then the distrust dates'. Each keeps its own completed outcome for this instance, and a nonfatal read failure raises
 * the sticky `SEED_UNREADABLE` for its dataset alone.
 */
@RevoktInternalApi
public fun CrliteRuntime.startBundledFiles() {
    denylist.start()
    distrust.start()
}

/** Whether [dataset] has a bundled file, for configuration validation, distinct from whether that file loaded. */
@RevoktInternalApi
public fun CrliteRuntime.hasBundledFile(dataset: Dataset): Boolean =
    when (dataset) {
        Dataset.DENYLIST -> denylist.hasSource()
        Dataset.DISTRUST_AFTER -> distrust.hasSource()
        else -> false
    }

/**
 * Whether a seed load of this session ended on a fault of the whole archive, which is reported once, as `CRLITE`'s
 * `SEED_UNREADABLE` (onecrl.md §2): V `NO_DATA_AT_FLIP` reads that warning as `ONECRL`'s too only then (#567, B174).
 */
@RevoktInternalApi
public fun CrliteRuntime.seedArchiveUnreadable(): Boolean = sticky.seedArchiveFault

/**
 * Whether the published generation snapshot leaves a dataset other than `CT_LOGS` `pending` (spec §5.1 "Readiness", §8),
 * whatever the policy: while it does, the binding's internal readiness future stays incomplete. No handshake waits for
 * the CT log list (ct-logs.md "Readiness").
 */
@RevoktInternalApi
public fun CrliteRuntime.awaitsData(): Boolean =
    snapshot.snapshot.datasets
        .any { (dataset, generation) -> dataset != Dataset.CT_LOGS && generation.pending }

/** Every dataset out of `pending`, the epoch advanced ([CrliteRuntime.clearPending]); nothing pending publishes nothing. */
internal fun SnapshotRef.clearPending() {
    val current = snapshot
    val waiting = current.datasets.filterValues { it.pending }
    if (waiting.isEmpty()) return
    val cleared = waiting.mapValues { (_, g) -> g.copy(pending = false) }
    publish(GenerationSnapshot(current.generationEpoch + 1, current.datasets + cleared))
}

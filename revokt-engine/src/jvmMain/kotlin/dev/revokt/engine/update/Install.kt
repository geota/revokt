// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.update

import dev.revokt.Dataset
import dev.revokt.FilterFormat
import dev.revokt.Freshness
import dev.revokt.LogLevel
import dev.revokt.PreparedGeneration
import dev.revokt.RevocationEngine
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLogger
import dev.revokt.SyncStopReason
import dev.revokt.engine.c2sp.C2spIndex
import dev.revokt.engine.generation.CrliteHandle
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.generation.PATH_LAYER_RULES
import dev.revokt.engine.store.GenerationFile
import dev.revokt.engine.store.GenerationFileJson
import dev.revokt.engine.store.Pointer
import dev.revokt.engine.store.StorageBackend
import dev.revokt.engine.store.StoreLayout
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.store.UpdaterRecord
import dev.revokt.engine.walker.absorb
import dev.revokt.engine.walker.firstFatal
import dev.revokt.engine.walker.isFatal
import dev.revokt.engine.walker.restoreInterrupt
import dev.revokt.safeLog

/**
 * A generation ready to install (spec §6.5): its generation [file], its filters as placed ([placed], in `index.bin`
 * order), the `index.bin` built from them ([index], by [buildIndex]) and the full filter's [format]. Its bodies are
 * already stored, one at a time before the install, each as the blob of its signed SHA-256, so no body is held until the
 * install.
 */
@OptIn(RevoktInternalApi::class)
internal class PendingGeneration(
    val file: GenerationFile,
    val placed: List<PlacedFilter>,
    index: ByteArray,
    val format: FilterFormat,
) {
    val index: ByteArray = index.copyOf()

    /** `"<ts>/<last placed record id>"`, as a load derives it (spec §4 `DataState.generationId`). */
    val generationId: String = "${file.lastModified}/${placed.last().record.id}"

    override fun toString(): String = "PendingGeneration($generationId)"
}

/**
 * What an install publishes beside the generation's own fields (spec §4 `DataState`, §5.1): whether it is the seed and
 * the seed's `seedFormat`, the seed `STALE` gate ([DatasetGeneration.staleGateOpen]), and the clock reading
 * `updater.json` is written at. [pointerCounted] when the caller has already counted a malformed pointer and each
 * pointed generation that fails Load's steps 1 and 2 (the seed load, which reads them first, #138), so the install's
 * own read of them does not count them again: each store fault is counted once. [counted] names the generation files
 * whose failure the caller has counted at any step (the sync's served file, the seed load's rejected candidates, the
 * start task's chain, which loads in full), so neither the install's read of the pointer's generations nor a
 * `previous` candidate counts them again. [excluded] names the generation files a rule (b) adoption of this start
 * failed to serve: never a `previous`, whatever Load's steps 1 to 3 say (#574 review); their files are kept.
 */
internal class Publication(
    val fromSeed: Boolean,
    val seedFormat: Int?,
    val staleGateOpen: Boolean,
    val nowMillis: Long,
    val pointerCounted: Boolean = false,
    val counted: Set<String> = emptySet(),
    val excluded: Set<String> = emptySet(),
) {
    init {
        require(fromSeed == (seedFormat != null)) { "seedFormat is set exactly for a seed" }
    }
}

/**
 * How an install ended: typed, so the sync (#137) ends with its [SyncStopReason] and the seed loader (#138) maps it to
 * `SEED_UNREADABLE`. [storeFailures] is what the install adds to `storeFailures` (spec §6.5).
 */
internal sealed interface InstallResult {
    val storeFailures: Int

    /**
     * [generationId] is served, published at [generationEpoch], and named by the pointer as `live`, the
     * generation file [name]. [healed] when the pointer was malformed before this install, so the flip healed it.
     * [prunable] when the pointer read `Found` before the install with every generation it named passing Load's steps 1
     * and 2, which a heal never does: only then may a sync prune after it (spec §6.5 "Prune", #256).
     */
    class Installed(
        val name: String,
        val generationId: String,
        val generationEpoch: Long,
        override val storeFailures: Int,
        val healed: Boolean,
        val prunable: Boolean,
    ) : InstallResult {
        override fun toString(): String = "Installed($generationId in $name at epoch $generationEpoch)"
    }

    /**
     * The install failed with [stopReason]. [served] is true when the generation is published all the same: a store
     * failure at the pointer flip or `updater.json` (`STORE_FAILED`), or a throw of the publish itself after handshakes
     * could read it (`INTERNAL_ERROR`). Otherwise the snapshot and the pointer are untouched. A failed install
     * deletes nothing either way, and the next attempt reuses its blobs and generation file. No pointer names what it
     * wrote new, unless only the `updater.json` write failed, after the flip; a blob the live generation also names stays
     * named by that one.
     * [prepared] is true when the engine had returned a prepared generation, so the failure came after `prepare`.
     */
    class Failed(
        val stopReason: SyncStopReason,
        val cause: Throwable?,
        val served: Boolean,
        override val storeFailures: Int,
        val prepared: Boolean = false,
    ) : InstallResult {
        override fun toString(): String = "Failed($stopReason, served=$served, cause=$cause)"
    }
}

/**
 * Installs [generation] in spec §6.5's order, its bodies already stored: the `index.bin` cap → the format check (a
 * format [engine] does not list is never offered to `prepare`) → the generation file's cap, then its write (not again
 * when stored and re-hashing) → the load-back (the file re-read, re-hashed and placed, every blob re-hashed, with the
 * index just built) → `engine.prepare`, the install's only decode of the filters → the generation's coverage end →
 * publish the generation snapshot that holds it (`generationEpoch++`) → flip the pointer → write [updater] when given.
 *
 * The publish is the only commit: nothing is served before every check passes, and nothing is ever deleted. A failure
 * before handshakes can read the new snapshot leaves [snapshot] and the pointer untouched and closes the prepared
 * generation; one after it, a throw on the publish's own way out included, leaves the generation served and never
 * closes it ([SnapshotRef.exposes]). A `prepare` failure, and every store failure, counts a store failure. A store
 * write failure is `STORE_FAILED`, a `prepare` throw `ENGINE_FAILED`. Every throwable is caught, an `OutOfMemoryError`
 * included, which is `ENGINE_FAILED` in `prepare` and `INTERNAL_ERROR` elsewhere, so nothing escapes the loader thread.
 *
 * The loader runs this on its dispatcher, or the `start()` caller in the sole-seed path, never two at once.
 * [stageOthers] runs between the coverage read and the publish (a seed's other parts' writes, onecrl.md §2): false
 * stops the install as a cancel does. [cancelled] is read before the generation file is written and again after
 * [stageOthers]: true fails the install with [InstallCancelled], with nothing written in the first case and the
 * prepared generation closed in the second, and no store failure counted (a `close()` during `start()`'s sole-seed
 * decode, spec §5.1).
 */
@OptIn(RevoktInternalApi::class)
@Suppress("LongParameterList") // The install's inputs, and the cancel only the sole-seed decode passes.
internal fun install(
    generation: PendingGeneration,
    engine: RevocationEngine,
    store: StoreLayout,
    snapshot: SnapshotRef,
    publication: Publication,
    updater: UpdaterRecord?,
    logger: RevoktLogger,
    cancelled: () -> Boolean = { false },
    stageOthers: () -> Boolean = { true },
): InstallResult =
    Install(generation, engine, store, snapshot, publication, updater, logger, cancelled, stageOthers).run()

/**
 * A [StorageBackend] whose every write and delete [admit]s first, immediately before the call: once [admit] is false it
 * throws [InstallCancelled] and writes nothing (`resetStoredData()`'s OneCRL part under `close()`; CRLSet's `admit`, #557).
 * [failed] is told of an admitted write that throws, before the throw goes on.
 */
internal class AdmittedStorage(
    private val inner: StorageBackend,
    private val failed: () -> Unit = {},
    private val admit: () -> Boolean,
) : StorageBackend by inner {
    override fun write(
        name: String,
        bytes: ByteArray,
    ) {
        if (!admit()) throw InstallCancelled()
        var landed = false
        try {
            inner.write(name, bytes)
            landed = true
        } finally {
            if (!landed) failed()
        }
    }

    override fun delete(name: String) {
        if (!admit()) throw InstallCancelled()
        inner.delete(name)
    }
}

/** Why an install that [install]'s `cancelled` stopped before its publish failed (spec §5.1 outcome (i)). */
internal class InstallCancelled : RuntimeException("cancelled before the publish by close()")

/**
 * Installs [file], a generation of a dataset that places no record (onecrl.md §2, store.md: the generation file, no
 * `index.bin`, and for `INTERMEDIATES` the blobs its records name, stored before this is called), in spec §6.5's order
 * with no engine step: check that [file] belongs to [store]'s dataset and has no channel → check the generation file's
 * cap, then write it (not again when stored and re-hashing) → the load-back (the file re-read, re-hashed and through
 * the dataset's Load step 2) → [serve], the handler's Load steps 3 and 4 over it, which builds what the snapshot
 * publishes (an L1/L2 dataset's `PathEvidence`, an `INTERMEDIATES` preload set) → check the served generation's id and
 * file name → publish (`generationEpoch++`) → flip the pointer → write [updater]. [before] is the pointer as read
 * before the caller's first write ([readPointer]); null reads it here.
 *
 * Nothing is live before every check passes, and nothing is deleted: a failure before the publish leaves [snapshot] and
 * the pointer untouched. Every failure counts a store failure. A non-fatal store failure (including a store read
 * in [serve], with its own cause), a file for another dataset or with a channel, a failed load-back, or a [serve]
 * that refuses the file or returns a different id or file name is `STORE_FAILED`. Fatal errors and other throwables
 * from [serve] are `INTERNAL_ERROR`. After the publish [InstallResult.Failed.served] is true, and the next sync
 * re-flips. Only the loader runs it, on its dispatcher.
 */
@Suppress("LongParameterList") // The install's inputs, and the handler's Load steps 3 and 4.
internal fun installRecords(
    file: GenerationFile,
    store: StoreLayout,
    snapshot: SnapshotRef,
    publication: Publication,
    updater: UpdaterRecord,
    logger: RevoktLogger,
    before: PointerRead? = null,
    serve: (StoredGeneration) -> DatasetGeneration?,
): InstallResult = RecordsInstall(file, store, snapshot, publication, updater, logger, before, serve).run()

/**
 * The pointer and each generation it names through Load's steps 1 and 2, as read before an install's first write: a
 * dataset that stores bodies before [installRecords] reads it first ([readPointer]) and passes it in, so the reads
 * that decide prune and the `previous` candidates precede every store mutation (spec §6.5 "Order of an install").
 */
internal class PointerRead(
    val pointer: StoreRead<Pointer>,
    val pointed: Map<String, StoreRead<StoredGeneration>>,
)

/** Reads [PointerRead] now; a store read that throws propagates. */
internal fun StoreLayout.readPointer(): PointerRead {
    val pointer = pointer()
    val pointed = LinkedHashMap<String, StoreRead<StoredGeneration>>()
    if (pointer is StoreRead.Found) {
        for (n in listOfNotNull(pointer.value.live, pointer.value.previous)) pointed[n] = stored(n)
    }
    return PointerRead(pointer, pointed)
}

/** The name of the generation file served for [dataset], as the snapshot published it, or null. */
internal fun SnapshotRef.servedFile(dataset: Dataset = Dataset.CRLITE): String? =
    snapshot.datasets[dataset]?.takeIf { it.generationId != null }?.generationFile

/**
 * The re-flip of spec §6.5: the sync's verified `<ts>` is the served generation's (`UNCHANGED`) while `current` does not
 * name it as `live`, and its file and blobs pass Load's steps 1 to 3 ([served]). `current` is flipped to `{live:
 * served, previous: per the candidate rule}` and [updater] written, with no fetch, no `prepare` and no publish: the
 * snapshot already serves it. It is a heal flip, never pruned after ([InstallResult.Installed.prunable] is false). A
 * store failure is `STORE_FAILED`, counted; so is a target that no longer reads through Load's steps 1 and 2 when the
 * flip reads it, before either write. [servedBefore] is the first `previous` candidate: by default the generation the
 * snapshot serves now; the seed re-check's adoption, which serves [served] first, passes the one served before it.
 */
@OptIn(RevoktInternalApi::class)
@Suppress("LongParameterList") // The flip's inputs, and the adoption's served-before generation.
internal fun reflip(
    served: StoredGeneration,
    store: StoreLayout,
    snapshot: SnapshotRef,
    publication: Publication,
    updater: UpdaterRecord?,
    servedBefore: String? = snapshot.servedFile(store.dataset),
): InstallResult = Reflip(served, store, snapshot, publication, updater, servedBefore).run()

/**
 * What an install and a re-flip share: the pointer as it read before anything was written, the generations it named
 * through Load's steps 1 and 2, and the `previous` candidate rule over them (spec §6.5), each fault counted once.
 */
private open class PointerFlip(
    protected val store: StoreLayout,
    protected val snapshot: SnapshotRef,
    protected val publication: Publication,
    /** The generation file served when this flip began, before any publish. */
    protected val servedBefore: String? = snapshot.servedFile(store.dataset),
) {
    protected var storeFailures = 0

    /** The pointer as it read when this flip began. */
    protected var pointerBefore: StoreRead<Pointer> = StoreRead.Absent

    /** Each generation the pointer named when this flip began, through Load's steps 1 and 2. */
    protected val pointedBefore = LinkedHashMap<String, StoreRead<StoredGeneration>>()

    /**
     * Reads the pointer and, when it reads, each generation it names through Load's steps 1 and 2, once, before anything
     * is written: whether a sync may prune after this install (spec §6.5 "Prune") and the `previous` candidates. A
     * malformed pointer and each named generation that does not read count a store failure, unless the caller counted
     * them ([Publication.pointerCounted], [Publication.counted]).
     */
    protected fun readBefore(before: PointerRead? = null) {
        val read = before ?: store.readPointer()
        pointerBefore = read.pointer
        if (read.pointer is StoreRead.Malformed && !publication.pointerCounted) storeFailures++
        for ((n, stored) in read.pointed) {
            pointedBefore[n] = stored
            if (stored !is StoreRead.Found && !publication.pointerCounted && n !in publication.counted) storeFailures++
        }
    }

    /**
     * The pointer's new `previous`: the first of the generation served before this install, then the old
     * `live` and `previous`, that is another generation passing Load's steps 1 to 3 ([qualifies], spec §6.5), else none.
     * The served one comes first so that a flip that failed after the publish, which left the snapshot serving a
     * generation `current` does not name, never loses it to the next prune (#249: never delete what is served); so a
     * running loader keeps its fallback beside an absent or malformed pointer too (#236), while a fresh one has none.
     * Every candidate is read once, so each that does not qualify counts its store failure, even when an earlier one
     * qualifies; a pointed one already counted by [readBefore] is not counted again.
     */
    protected fun previous(name: String): String? {
        val pointed = pointedBefore.keys.toList()
        val candidates =
            (listOfNotNull(servedBefore) + pointed).distinct().filter { it != name && it !in publication.excluded }
        return candidates.filter(::qualifies).firstOrNull()
    }

    /**
     * Whether [candidate] passes Load's steps 1 to 3, as a `previous` must, so the fallback always loads (#246, the #247
     * review): its file reads, re-hashes and places, and every blob it names re-hashes. Step 4 rebuilds the index from
     * those same bytes, which an earlier install already decoded. One that does not counts a store failure.
     */
    private fun qualifies(candidate: String): Boolean {
        val read = pointedBefore[candidate]
        val stored = (read ?: store.stored(candidate)) as? StoreRead.Found
        if (stored == null) {
            // A pointed one that does not read was counted by readBefore (or by the caller).
            if (read == null && candidate !in publication.counted) storeFailures++
            return false
        }
        if (!store.blobsMatch(stored.value)) {
            if (candidate !in publication.counted) storeFailures++
            return false
        }
        return true
    }
}

/** One re-flip ([reflip]). */
@OptIn(RevoktInternalApi::class)
private class Reflip(
    private val served: StoredGeneration,
    store: StoreLayout,
    snapshot: SnapshotRef,
    publication: Publication,
    private val updater: UpdaterRecord?,
    servedBefore: String?,
) : PointerFlip(store, snapshot, publication, servedBefore) {
    @Suppress("TooGenericExceptionCaught") // §6.5: every loader task catches Throwable, an OutOfMemoryError included.
    fun run(): InstallResult =
        try {
            readBefore()
            // The target must read as itself before either write, whatever was read of it earlier (#589 review): a file
            // gone or malformed now is never pointed to, though it is served (nothing written).
            val pointed = pointedBefore[served.name]
            val target = pointed ?: store.stored(served.name)
            if (target !is StoreRead.Found) {
                // One store failure: readBefore's, when it read the pointer naming it, or the caller's, else this one.
                val counted = (pointed != null && !publication.pointerCounted) || served.name in publication.counted
                if (!counted) storeFailures++
                val refused = IllegalStateException("${served.name} does not read before its flip ($target)")
                return InstallResult.Failed(SyncStopReason.STORE_FAILED, refused, served = true, storeFailures)
            }
            store.point(Pointer(served.name, previous(served.name)))
            updater?.let { store.writeUpdater(it, publication.nowMillis) }
            InstallResult.Installed(
                served.name,
                served.generationId,
                snapshot.snapshot.generationEpoch,
                storeFailures,
                healed = pointerBefore is StoreRead.Malformed,
                prunable = false,
            )
        } catch (t: Throwable) {
            restoreInterrupt(t)
            storeFailures++
            val stopReason = if (isFatal(t)) SyncStopReason.INTERNAL_ERROR else SyncStopReason.STORE_FAILED
            InstallResult.Failed(stopReason, t, served = true, storeFailures = storeFailures)
        }
}

/** One records-only install ([installRecords]). */
@Suppress("LongParameterList") // installRecords' inputs.
private class RecordsInstall(
    private val file: GenerationFile,
    store: StoreLayout,
    snapshot: SnapshotRef,
    publication: Publication,
    private val updater: UpdaterRecord,
    private val logger: RevoktLogger,
    private val before: PointerRead?,
    private val serve: (StoredGeneration) -> DatasetGeneration?,
) : PointerFlip(store, snapshot, publication) {
    private var published = false
    private var step = SyncStopReason.STORE_FAILED

    /**
     * A throw ends the install: a store read the handler's [serve] made that threw ([StoreReadThrew]) is a store failure
     * with its own cause, `STORE_FAILED` unless that cause is fatal; any other throw fails as the current step does.
     */
    @Suppress("TooGenericExceptionCaught") // §6.5: every loader task catches Throwable, an OutOfMemoryError included.
    fun run(): InstallResult =
        try {
            steps()
        } catch (t: InstallCancelled) {
            // A write the store refused once cancelled (an admitting store, resetStoredData()): no store failure.
            fail(SyncStopReason.INTERNAL_ERROR, t, counted = false)
        } catch (t: StoreReadThrew) {
            val cause = checkNotNull(t.cause)
            restoreInterrupt(cause)
            fail(if (isFatal(cause)) SyncStopReason.INTERNAL_ERROR else SyncStopReason.STORE_FAILED, cause)
        } catch (t: Throwable) {
            restoreInterrupt(t)
            fail(if (isFatal(t)) SyncStopReason.INTERNAL_ERROR else step, t)
        }

    private fun steps(): InstallResult {
        require(file.dataset == store.dataset && file.channel == null) { "a records-only generation of ${store.root}" }
        readBefore(before)
        val bytes = GenerationFileJson.write(file, store.generationCap)
        if (bytes == null) {
            // §6.5: never write a file this install's own load-back, or a later load, would refuse.
            val detail = "the generation file is over maxJsonBytes (${store.maxJsonBytes}) + 64 KiB"
            logger.safeLog(LogLevel.WARN, "${store.root}: $detail; raise maxJsonBytes to install it")
            return fail(SyncStopReason.STORE_FAILED, IllegalStateException(detail))
        }
        val name = store.putGeneration(bytes)
        val stored =
            (store.stored(name) as? StoreRead.Found)?.value
                ?: return fail(SyncStopReason.STORE_FAILED, IllegalStateException("$name does not load back"))
        step = SyncStopReason.INTERNAL_ERROR
        val generation =
            serve(stored)?.takeIf { it.generationId == stored.generationId && it.generationFile == name }
                ?: return fail(SyncStopReason.STORE_FAILED, IllegalStateException("$name does not serve"))
        val current = snapshot.snapshot
        val epoch = current.generationEpoch + 1
        snapshot.publish(
            GenerationSnapshot(epoch, current.datasets + (file.dataset to generation)),
        )
        published = true
        step = SyncStopReason.STORE_FAILED
        store.point(Pointer(name, previous(name)))
        store.writeUpdater(updater, publication.nowMillis)
        val healed = pointerBefore is StoreRead.Malformed
        val prunable = pointerBefore is StoreRead.Found && pointedBefore.values.all { it is StoreRead.Found }
        return InstallResult.Installed(name, stored.generationId, epoch, storeFailures, healed, prunable)
    }

    /** Ends the install as [stopReason], counting its store failure when [counted]; nothing is deleted. */
    private fun fail(
        stopReason: SyncStopReason,
        cause: Throwable?,
        counted: Boolean = true,
    ): InstallResult {
        if (counted) storeFailures++
        return InstallResult.Failed(stopReason, cause, served = published, storeFailures = storeFailures)
    }
}

/** One install's steps. */
@OptIn(RevoktInternalApi::class)
private class Install(
    private val generation: PendingGeneration,
    private val engine: RevocationEngine,
    store: StoreLayout,
    snapshot: SnapshotRef,
    publication: Publication,
    private val updater: UpdaterRecord?,
    private val logger: RevoktLogger,
    private val cancelled: () -> Boolean,
    private val stageOthers: () -> Boolean,
) : PointerFlip(store, snapshot, publication) {
    private val file = generation.file

    /**
     * What a throw here fails the install with: `STORE_FAILED` (a non-fatal one), `ENGINE_FAILED` or `INTERNAL_ERROR`.
     */
    private var step = SyncStopReason.INTERNAL_ERROR
    private var prepared: PreparedGeneration? = null

    @Suppress("TooGenericExceptionCaught") // §6.5: every loader task catches Throwable, an OutOfMemoryError included.
    fun run(): InstallResult =
        try {
            steps()
        } catch (t: Throwable) {
            // An injected engine's prepare may have cleared the interrupt flag; a fatal error is FAILED
            // here, never rethrown, since nothing escapes the loader (§6.5).
            restoreInterrupt(t)
            fail(if (step == SyncStopReason.STORE_FAILED && isFatal(t)) SyncStopReason.INTERNAL_ERROR else step, t)
        }

    private fun steps(): InstallResult {
        // An L1/L2 generation is published with the PathEvidence its own handler builds (onecrl.md §4); this install
        // has none to attach, so it refuses one before anything is written or offered to the engine.
        if (file.dataset in PATH_LAYER_RULES) {
            val detail = "${file.dataset} is an L1/L2 dataset: the generic install has no path evidence for it"
            return fail(SyncStopReason.INTERNAL_ERROR, IllegalStateException(detail), counted = false)
        }
        step = SyncStopReason.STORE_FAILED
        readBefore()
        step = SyncStopReason.INTERNAL_ERROR
        if (generation.index.size > C2spIndex.MAX_BYTES) {
            // §3.2: a built index over the cap fails before the generation file is written.
            return fail(SyncStopReason.INDEX_INCONSISTENT, null, counted = false)
        }
        if (generation.format !in engine.formats) return fail(SyncStopReason.FORMAT_UNSUPPORTED, null, counted = false)
        val bytes = GenerationFileJson.write(file, store.generationCap)
        if (bytes == null) {
            // §6.5: never write a file this install's own load-back, or a later load, would refuse.
            val detail = "the generation file is over maxJsonBytes (${store.maxJsonBytes}) + 64 KiB"
            logger.safeLog(LogLevel.WARN, "${store.root}: $detail; raise maxJsonBytes to install it")
            return fail(SyncStopReason.STORE_FAILED, IllegalStateException(detail))
        }
        // A close() during start()'s sole-seed decode (spec §5.1 outcome (i)), seen before anything is written.
        if (cancelled()) return fail(SyncStopReason.INTERNAL_ERROR, InstallCancelled(), counted = false)
        step = SyncStopReason.STORE_FAILED
        val name = store.putGeneration(bytes)
        val files =
            loadBack(name)
                ?: return fail(SyncStopReason.STORE_FAILED, IllegalStateException("$name does not load back"))
        step = SyncStopReason.ENGINE_FAILED
        val p = engine.prepare(files.files).also { prepared = it }
        check(p.generationId == generation.generationId) { "the engine prepared ${p.generationId}, not $generation" }
        // Before any other part writes: a fatal error of the getter fails the install with nothing staged.
        step = SyncStopReason.INTERNAL_ERROR
        val handle = CrliteHandle.of(p)
        // A seed's other parts write here, before the one publish (onecrl.md §2); false stops it, as a cancel does. A
        // close() during start()'s sole-seed decode (spec §5.1 outcome (i)): the prepared generation is closed, and
        // nothing is published or flipped.
        if (!stageOthers() || cancelled()) {
            return fail(SyncStopReason.INTERNAL_ERROR, InstallCancelled(), counted = false)
        }
        val epoch = publish(name, handle)
        step = SyncStopReason.STORE_FAILED
        store.point(Pointer(name, previous(name)))
        updater?.let { store.writeUpdater(it, publication.nowMillis) }
        val healed = pointerBefore is StoreRead.Malformed
        val prunable = pointerBefore is StoreRead.Found && pointedBefore.values.all { it is StoreRead.Found }
        return InstallResult.Installed(name, generation.generationId, epoch, storeFailures, healed, prunable)
    }

    /**
     * The generation file [name] loaded back as `start()` would load it, but with the index this install built in step 2
     * from the same records and bytes (spec §6.5): re-read, re-hashed against its name, its records placed, every blob
     * re-hashed. Null when it does not read back as this generation.
     */
    private fun loadBack(name: String): LoadedGeneration? {
        val stored = (store.stored(name) as? StoreRead.Found)?.value ?: return null
        if (stored.generationId != generation.generationId) return null
        return store.loadFiles(stored, generation.index, generation.format)
    }

    /**
     * Publishes the snapshot with this generation for its dataset, as [handle], under its file [name], and the next
     * epoch, which it returns.
     */
    private fun publish(
        name: String,
        handle: CrliteHandle,
    ): Long {
        val current = snapshot.snapshot
        // A LAST_VERIFIED_POLL generation ages from this install's verified poll and keeps its signed <ts> (§7.2).
        val polled = file.freshness == Freshness.LAST_VERIFIED_POLL
        val installed =
            DatasetGeneration(
                generationId = generation.generationId,
                freshness = file.freshness,
                fromSeed = publication.fromSeed,
                sourceTimestampMillis = if (polled) publication.nowMillis else file.lastModified,
                seedFormat = publication.seedFormat,
                pending = false,
                staleGateOpen = publication.staleGateOpen,
                generationFile = name,
                signedTimestampMillis = file.lastModified.takeIf { polled },
                crlite = handle,
            )
        val epoch = current.generationEpoch + 1
        snapshot.publish(GenerationSnapshot(epoch, current.datasets + (file.dataset to installed)))
        return epoch
    }

    /**
     * Ends the install as [stopReason], closing the prepared generation unless handshakes can read it
     * ([SnapshotRef.exposes]). Nothing is deleted. [counted] adds the store failure the step's failure counts. A fatal
     * error of that close is the install's failure, `INTERNAL_ERROR`, unless [cause] is an earlier one ([firstFatal]).
     */
    @Suppress("TooGenericExceptionCaught") // §6.5: the failure path catches every throwable too.
    private fun fail(
        stopReason: SyncStopReason,
        cause: Throwable?,
        counted: Boolean = true,
    ): InstallResult {
        if (counted) storeFailures++
        val candidate = prepared
        val served = candidate != null && snapshot.exposes(candidate)
        val fatal =
            firstFatal(cause) {
                try {
                    if (!served) candidate?.close()
                } catch (t: Throwable) {
                    absorb(t)
                    logger.safeLog(LogLevel.WARN, "closing an unpublished generation failed", t)
                }
            }
        if (fatal != null && fatal !== cause) {
            return InstallResult.Failed(SyncStopReason.INTERNAL_ERROR, fatal, served, storeFailures, prepared = true)
        }
        return InstallResult.Failed(stopReason, cause, served, storeFailures, prepared = candidate != null)
    }
}

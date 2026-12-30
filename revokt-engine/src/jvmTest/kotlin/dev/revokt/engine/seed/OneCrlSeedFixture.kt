// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.seed

import dev.revokt.CrliteChannel
import dev.revokt.Dataset
import dev.revokt.Enforcement
import dev.revokt.Freshness
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktLimits
import dev.revokt.RevoktPolicy
import dev.revokt.SeedSource
import dev.revokt.SyncOutcome
import dev.revokt.SyncStopReason
import dev.revokt.WarningCode
import dev.revokt.engine.evaluate.dataStates
import dev.revokt.engine.fetch.client
import dev.revokt.engine.fetch.json
import dev.revokt.engine.fetch.ok
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.policy.PolicyForm
import dev.revokt.engine.policy.Preset
import dev.revokt.engine.runtime.CrliteRuntime
import dev.revokt.engine.seed.parse.SeedArchive
import dev.revokt.engine.seed.parse.TestZip
import dev.revokt.engine.store.GenerationFile
import dev.revokt.engine.store.StorageBackend
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.store.UpdaterRecord
import dev.revokt.engine.update.DatasetChain
import dev.revokt.engine.update.OneCrlDatasetSync
import dev.revokt.engine.update.UpdateFixtures.TestEngine
import java.io.ByteArrayInputStream
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The helpers of [OneCrlSeedTest] and [OneCrlSeedRuntimeTest]: a seed's `ONECRL` part, its store, loaders and runtimes. */
internal open class OneCrlSeedFixture : SeedFixture() {
    protected val oneCrlStore =
        OneCrlDatasetSync.layout(storage, RevoktLimits.MAX_JSON_BYTES, RevoktLimits.MAX_CHANGESET_RECORDS)

    /** The storage of the next [runtime]: [storage] unless a test sets another. */
    protected var backend: StorageBackend = storage

    /** The OneCRL part's signed `<ts>`, an hour before the CRLite part's. */
    protected val oneTs = ts - hour

    protected val now = ts + hour

    /** The seed-only `ONECRL` chain over the test store, whose serve refuses the generation files in [refused]. */
    protected fun chain(refused: Set<String> = emptySet()): DatasetChain {
        val inner = OneCrlDatasetSync.seedOnlyChain(oneCrlStore, snapshot, logger)
        return DatasetChain(oneCrlStore, snapshot, logger) { stored, updater, live ->
            if (stored.name in refused) null else inner.serve(stored, updater, live)
        }
    }

    /** [chain] with the OneCRL part of [seed] as its seed. */
    protected fun seeded(
        seed: Seed,
        chain: DatasetChain = chain(),
    ): DatasetChain {
        val bytes = seed.bytes()
        chain.seed = oneCrlLoader(SeedSource.of { ByteArrayInputStream(bytes) }, chain = chain)
        return chain
    }

    protected fun oneCrlLoader(
        source: SeedSource,
        fetchingSource: Boolean = true,
        chain: DatasetChain = OneCrlDatasetSync.seedOnlyChain(oneCrlStore, snapshot, logger),
    ): SeedLoader =
        SeedLoader(
            source,
            oneCrlStore,
            TestEngine(),
            snapshot,
            verifier,
            SeedPolicy(pinned, fetchingSource),
            logger,
            channel = CrliteChannel.COMPAT,
            serve = { stored, updater -> chain.serve(stored, updater, true) },
        )

    /** Both parts of [seed] loaded at [at], CRLite first, from one read of one archive (onecrl.md §2). */
    protected fun loadBoth(
        seed: Seed,
        at: Long = now,
    ): Pair<SeedLoad, SeedLoad> {
        val bytes = seed.bytes()
        return loadBoth(SeedSource.of { ByteArrayInputStream(bytes) }, at)
    }

    protected fun loadBoth(
        source: SeedSource,
        at: Long = now,
    ): Pair<SeedLoad, SeedLoad> {
        val read = loader(source).read()
        return loader(source).load(at, read = read) to oneCrlLoader(source).load(at, read = read)
    }

    /** A source over [first]'s bytes for its first [opens] opens, then over [then]'s: a seed replaced mid-load. */
    protected fun switching(
        first: ByteArray,
        opens: Int,
        then: ByteArray,
    ): SeedSource {
        var count = 0
        return SeedSource.of { ByteArrayInputStream(if (count++ < opens) first else then) }
    }

    /** Both parts ended as one whole-seed fault: CRLite reports [detail]; the OneCRL part is unreadable, silently. */
    protected fun assertWholeFault(
        loads: Pair<SeedLoad, SeedLoad>,
        detail: String,
    ) {
        val crlite = assertIs<SeedLoad.Unreadable>(loads.first, "${loads.first}")
        assertTrue(detail in crlite.detail, crlite.detail)
        assertEquals(Dataset.CRLITE, crlite.warnings.single().dataset)
        val one = assertIs<SeedLoad.Unreadable>(loads.second, "${loads.second}")
        assertEquals(emptyList(), one.warnings)
        assertNull(oneCrl())
        assertEquals(emptySet(), oneCrlStore.generationNames())
    }

    protected fun oneCrl(): DatasetGeneration? = snapshot.snapshot.datasets[Dataset.ONECRL]

    protected fun oneCrlUpdater(at: Long = now): UpdaterRecord =
        assertNotNull((oneCrlStore.updater(at) as? StoreRead.Found)?.value?.record, "onecrl/all/updater.json reads")

    protected fun seed2(part: OneCrlPart = OneCrlPart()): Seed = Seed(oneCrl = part)

    /** A OneCRL part signed at [at], with one record modified then. */
    protected fun partAt(at: Long): OneCrlPart = OneCrlPart(ts = at, records = listOf(oneCrlRecord("o1", at = at)))

    protected fun runtime(
        seed: Seed,
        fetchingSource: Server? = null,
    ): CrliteRuntime {
        val bytes = seed.bytes()
        return runtime(SeedSource.of { ByteArrayInputStream(bytes) }, fetchingSource)
    }

    protected fun runtime(
        seed: SeedSource,
        fetchingSource: Server? = null,
        intermediates: Boolean = false,
        verifier: dev.revokt.SignatureVerifier = this.verifier,
        built: MutableList<dev.revokt.engine.update.DatasetSync>? = null,
        policy: RevoktPolicy = RevoktPolicy.DEFAULT,
        logger: dev.revokt.RevoktLogger = this.logger,
    ): CrliteRuntime {
        val withPreload = sources.newBuilder().collection(Dataset.INTERMEDIATES, "intermediates").build()
        val client = fetchingSource?.let { client(it.fetcher, if (intermediates) withPreload else sources) }
        return CrliteRuntime(
            seed = seed,
            channel = CrliteChannel.COMPAT,
            crlite = true,
            fetchingSource = fetchingSource != null,
            engine = TestEngine(),
            verifier = verifier,
            policy = policy,
            pinnedRootSpkis = pinned,
            storage = backend,
            logger = logger,
            client = client,
            random = Random(1),
            datasets = { c, backend, ref ->
                listOfNotNull(
                    OneCrlDatasetSync.of(c, backend, ref, logger),
                    dev.revokt.engine.update.IntermediatesDatasetSync
                        .of(c, backend, ref, logger)
                        .takeIf { intermediates },
                ).also { built?.addAll(it) }
            },
        )
    }

    protected val sources = source.newBuilder().collection(Dataset.ONECRL, "onecrl").build()

    protected fun CrliteRuntime.dataset(dataset: Dataset): DatasetGeneration? = snapshot.snapshot.datasets[dataset]

    /**
     * A source over [bytes] that counts its opens ([opens]) and, while [fault] is set, gives at the open it names a
     * stream that [fault] makes (a source failing mid-load).
     */
    protected inner class Scripted(
        var bytes: ByteArray,
    ) {
        var opens = 0
        var fault: Pair<Int, (ByteArray) -> java.io.InputStream>? = null
        val source: SeedSource =
            SeedSource.of {
                val n = opens++
                fault?.takeIf { it.first == n }?.second?.invoke(bytes) ?: ByteArrayInputStream(bytes)
            }
    }

    /** A stream that throws at its first read: the disk went away. */
    protected fun broken(): java.io.InputStream =
        object : java.io.InputStream() {
            override fun read(): Int = throw java.io.IOException("the disk went away")
        }

    protected fun start(runtime: CrliteRuntime) {
        runtime.startTask(runtime.startSeed(false, now)) { now }
    }
}

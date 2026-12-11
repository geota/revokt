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
import dev.revokt.SyncFailure
import dev.revokt.SyncOutcome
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

/**
 * onecrl.md §2 "The seed" in the runtime beyond fixture (oc5): the `ONECRL` part's seed `STALE` gate (§8), `resetState()`,
 * `sync()`'s re-check of each part on its own, and the seed-load rule's guards on the `ONECRL` store.
 */
internal class OneCrlSeedRuntimeTest : OneCrlSeedFixture() {
    // The OneCRL part's STALE gate (§8): open at once with no fetching source, else once a sync attempt completed.

    /** A policy whose `ONECRL` entry rejects past an hour, so the part's seed (two hours old at [now]) is stale. */
    private val oneCrlStale =
        RevoktPolicy.DEFAULT
            .newBuilder()
            .staleness(Dataset.ONECRL, dev.revokt.Staleness.ofMillis(hour, hour))
            .build()
            .form

    private fun CrliteRuntime.oneCrlRules(at: Long = now): Set<dev.revokt.Rule> =
        dataStates(snapshot.snapshot, oneCrlStale, at).getValue(Dataset.ONECRL).rules

    @Test
    fun `with no fetching source the OneCRL seed's STALE gate is open at once, and STALE fires`() {
        val runtime = runtime(seed2())
        start(runtime)
        assertTrue(assertNotNull(runtime.dataset(Dataset.ONECRL)).staleGateOpen)
        assertEquals(setOf(dev.revokt.Rule.STALE), runtime.oneCrlRules())
    }

    @Test
    fun `a sync under a persisted backoff is a completed attempt - the OneCRL seed's gate opens, and STALE fires`() {
        // B10: SKIPPED with BACKOFF is an attempt, for every dataset the sync writes.
        store.writeUpdater(
            UpdaterRecord(
                sources =
                    mapOf(
                        source.sourceId to
                            dev.revokt.engine.store
                                .SourceRecord(backoffUntilMillis = ts + day),
                    ),
            ),
            ts,
        )
        val server = Server()
        serveOneCrl(server, OneCrlPart())
        val runtime = runtime(seed2(), server)
        var atStoreStep: DatasetGeneration? = null
        val end =
            runtime.startTaskWithSync(
                runtime.startSeed(false, now),
                { atStoreStep = runtime.dataset(Dataset.ONECRL) },
            ) {
                now
            }
        assertFalse(assertNotNull(atStoreStep).staleGateOpen, "shut until a sync attempt completes")
        assertEquals(SyncFailure.BACKOFF, end.firstSync?.failure, "${end.firstSync}")
        assertTrue(server.fetcher.requests.isEmpty(), "under the backoff nothing is fetched")
        assertEquals(now, oneCrlUpdater().datasetLastAttemptAtMillis)
        assertTrue(assertNotNull(runtime.dataset(Dataset.ONECRL)).staleGateOpen)
        assertEquals(setOf(dev.revokt.Rule.STALE), runtime.oneCrlRules())
    }

    @Test
    fun `beside a fetching source the OneCRL seed's gate opens once a sync attempt completes, a failed one too`() {
        val server = Server()
        serveOneCrl(server, OneCrlPart())
        // The onecrl changeset fails: the OneCRL part of the sync is FAILED, and its updater.json records the attempt.
        server.prefixed["$base/buckets/security-state/collections/onecrl/changeset?_expected=$oneTs"] = {
            dev.revokt.engine.fetch
                .response(500)
        }
        val runtime = runtime(seed2(), server)
        var atStoreStep: DatasetGeneration? = null
        val end =
            runtime.startTaskWithSync(
                runtime.startSeed(false, now),
                { atStoreStep = runtime.dataset(Dataset.ONECRL) },
            ) {
                now
            }
        assertFalse(assertNotNull(atStoreStep).staleGateOpen, "shut until a sync attempt completes")
        assertEquals(Dataset.ONECRL, end.firstSync?.dataset, "${end.firstSync}")
        assertEquals(SyncOutcome.FAILED, end.firstSync?.outcome)
        assertTrue(assertNotNull(runtime.dataset(Dataset.ONECRL)).staleGateOpen)
        assertEquals(setOf(dev.revokt.Rule.STALE), runtime.oneCrlRules())
    }

    // resetState() and the OneCRL part.

    @Test
    fun `resetState() is all or nothing - an unresolved read of either dataset keeps both old generations`() {
        for (failing in listOf("onecrl/all/current", pointerKey)) {
            storage.failRead = { null }
            storage.inner.names().forEach(storage.inner::delete)
            reset()
            var current = seed2().bytes()
            val runtime = runtime(SeedSource.of { ByteArrayInputStream(current) })
            start(runtime)
            val engine = runtime.engine as TestEngine
            val oldCrlite = assertNotNull(runtime.dataset(Dataset.CRLITE)?.generationId)
            val oldOneCrl = assertNotNull(runtime.dataset(Dataset.ONECRL)?.generationId)
            assertEquals(oldCrlite, engine.live)
            // A newer seed, both parts distinguishable from the served ones.
            current = Seed(ts = ts + hour, oneCrl = partAt(oneTs + hour)).bytes()
            storage.failRead = { if (it == failing) java.io.IOException("disk") else null }
            val end = runtime.reset { now + hour }
            assertNotNull(end.failure, "$failing: an unresolved reset does not succeed")
            assertEquals(oldCrlite, runtime.dataset(Dataset.CRLITE)?.generationId, failing)
            assertEquals(oldOneCrl, runtime.dataset(Dataset.ONECRL)?.generationId, failing)
            assertEquals(oldCrlite, engine.live, "$failing: the engine keeps its generation")
        }
    }

    @Test
    fun `resetState() over a seed that no longer carries OneCRL drops the seed-only ONECRL dataset`() {
        val formatTwo = seed2().bytes()
        val formatOne = Seed().bytes()
        var current = formatTwo
        val runtime = runtime(SeedSource.of { ByteArrayInputStream(current) })
        start(runtime)
        assertNotNull(runtime.dataset(Dataset.ONECRL)?.generationId)
        current = formatOne
        assertNull(runtime.reset { now + hour }.failure)
        assertNotNull(runtime.dataset(Dataset.CRLITE)?.generationId)
        assertNull(runtime.dataset(Dataset.ONECRL), "its files are gone: no stale OneCRL generation is kept")
    }

    // sync()'s seed re-check, each part on its own.

    @Test
    fun `a seed absent at start that later carries OneCRL installs both parts at sync()`() {
        var current: ByteArray? = null
        val runtime = runtime(SeedSource.of { current?.let(::ByteArrayInputStream) })
        start(runtime)
        assertNull(runtime.dataset(Dataset.ONECRL))
        current = seed2().bytes()
        val recheck = runtime.syncStep(now + hour).result
        assertEquals(SyncOutcome.INSTALLED, recheck.outcome, "$recheck")
        assertEquals(setOf(Dataset.CRLITE, Dataset.ONECRL), recheck.installed.keys)
        assertEquals("$oneTs", runtime.dataset(Dataset.ONECRL)?.generationId)
    }

    @Test
    fun `an unresolved CRLite store read does not stop the OneCRL part's re-check`() {
        var current = seed2().bytes()
        val runtime = runtime(SeedSource.of { ByteArrayInputStream(current) })
        // CRLite's store read throws from the start: its read stays unresolved, and sync() re-reads it first.
        storage.failRead = { if (it == pointerKey) java.io.IOException("disk") else null }
        start(runtime)
        assertTrue(runtime.storeReadUnresolved)
        assertEquals("$oneTs", runtime.dataset(Dataset.ONECRL)?.generationId)
        current = seed2(partAt(oneTs + hour)).bytes()
        val recheck = runtime.syncStep(now + hour).result
        assertTrue(runtime.storeReadUnresolved, "the re-read stays unresolved")
        assertEquals(SyncOutcome.FAILED, recheck.outcome, "$recheck")
        assertEquals(Dataset.CRLITE, recheck.dataset)
        assertEquals(SyncFailure.STORE_FAILED, recheck.failure)
        assertEquals(mapOf(Dataset.ONECRL to "${oneTs + hour}"), recheck.installed)
    }

    // Should-fix coverage of the seed-load rule's guards on the OneCRL part.

    @Test
    fun `beside a loaded OneCRL generation the part's install keeps a higher stored watermark`() {
        installed(loadBoth(seed2(partAt(oneTs - day))).second)
        val record = oneCrlUpdater()
        oneCrlStore.writeUpdater(record.copy(watermarkMillis = oneTs + 2 * day), now)
        val (_, one) = loadBoth(seed2())
        assertEquals("$oneTs", installed(one).generationId)
        assertEquals(oneTs + 2 * day, oneCrlUpdater().watermarkMillis, "a loaded generation keeps the higher floor")
    }

    @Test
    fun `a newer stored OneCRL generation whose signature fails under the seed's leaf is not adopted`() {
        val records = listOf(json(oneCrlRecord("o9", at = oneTs + day)))
        val forged =
            GenerationFile(
                Dataset.ONECRL,
                null,
                Freshness.LAST_VERIFIED_POLL,
                null,
                okio.ByteString.of(*ByteArray(96) { 1 }),
                okio.ByteString.of(*served[0]).sha256(),
                records,
                oneTs + day,
            )
        val name =
            oneCrlStore.putGeneration(
                dev.revokt.engine.store.GenerationFileJson
                    .write(forged),
            )
        storage.inner.write("onecrl/all/current", "garbage".encodeToByteArray())
        val (_, one) = loadBoth(seed2())
        assertEquals("$oneTs", installed(one).generationId, "the forged candidate is passed over")
        assertEquals(2, one.storeFailures, "the malformed pointer and the candidate that does not re-verify")
        assertTrue(name in oneCrlStore.generationNames(), "nothing is deleted")
    }

    @Test
    fun `a OneCRL store read that throws fails the part as STORE_FAILED with nothing written`() {
        val pointed = installed(loadBoth(seed2(partAt(oneTs - day))).second).name
        reset(keepStore = true)
        for (key in listOf("onecrl/all/updater.json", "onecrl/all/current", oneCrlStore.generationKey(pointed))) {
            val before = contents()
            storage.failRead = { if (it == key) java.io.IOException("disk") else null }
            val (_, one) = loadBoth(seed2())
            val failed = assertIs<SeedLoad.Failed>(one, "$key: $one")
            assertEquals(SyncFailure.STORE_FAILED, failed.failure)
            assertEquals(before, contents(), "$key: nothing written or deleted")
            storage.failRead = { null }
        }
    }

    @Test
    fun `at the re-check an older OneCRL part beside a newer served generation is skipped, the attempt recorded`() {
        val newer = installed(loadBoth(seed2(partAt(oneTs + day))).second).name
        val bytes = seed2().bytes()
        val load = oneCrlLoader(SeedSource.of { ByteArrayInputStream(bytes) }).load(now + hour, sync = true)
        val skipped = assertIs<SeedLoad.Skipped>(load, "$load")
        assertEquals(oneTs + day, skipped.storedTimestampMillis)
        assertEquals(newer, (oneCrlStore.pointer() as? StoreRead.Found)?.value?.live)
        assertEquals(now + hour, oneCrlUpdater(now + hour).datasetLastAttemptAtMillis)
    }

    @Test
    fun `the re-check's OneCRL install prunes after a pointer that read, never after one it healed`() {
        val oldest = installed(loadBoth(seed2(partAt(oneTs - 2 * day))).second).name
        installed(loadBoth(seed2(partAt(oneTs - day))).second)

        fun recheck(at: Long): SeedLoad {
            val bytes = seed2(partAt(at)).bytes()
            return oneCrlLoader(SeedSource.of { ByteArrayInputStream(bytes) }).load(now + hour, sync = true)
        }
        installed(recheck(oneTs))
        assertFalse(oldest in oneCrlStore.generationNames(), "pruned beside a pointer that read")
        val kept = oneCrlStore.generationNames()
        storage.inner.write("onecrl/all/current", "garbage".encodeToByteArray())
        installed(recheck(oneTs + day))
        assertTrue(oneCrlStore.generationNames().containsAll(kept), "a heal flip prunes nothing")
    }

    @Test
    fun `a seedFormat 1 seed leaves the OneCRL chain the plain one, which no generation-list fault unresolves`() {
        val runtime = runtime(seed2())
        start(runtime)
        val name = assertNotNull(runtime.dataset(Dataset.ONECRL)?.generationFile)
        val chain = OneCrlDatasetSync.seedOnlyChain(oneCrlStore, snapshot, logger)
        val bytes = Seed().bytes()
        chain.seed = oneCrlLoader(SeedSource.of { ByteArrayInputStream(bytes) }, chain = chain)
        storage.failNames = java.io.IOException("listing")
        assertEquals(0, chain.recover(now))
        assertFalse(chain.unresolved)
        assertEquals(name, oneCrl()?.generationFile)
    }

    // Verify all, then commit (round 3): the archive passes whole before either part writes.

    /** A runtime over [scripted] started at [now], with its opens reset to 0. */
    private fun started(scripted: Scripted): CrliteRuntime {
        val runtime = runtime(scripted.source)
        start(runtime)
        scripted.opens = 0
        return runtime
    }

    @Test
    fun `resetState() over a seed whose attachments fail after the read's checks writes neither part`() {
        // The reset's read takes 3 opens, the commit gate the 4th, CRLite's install the 5th: fail the gate, then the
        // install's re-read after the gate passed.
        for (failAt in listOf(3, 4)) {
            storage.inner.names().forEach(storage.inner::delete)
            reset()
            val scripted = Scripted(seed2().bytes())
            val runtime = started(scripted)
            scripted.bytes = Seed(ts = ts + hour, oneCrl = partAt(oneTs + hour)).bytes()
            scripted.fault = failAt to { _ -> broken() }
            runtime.reset { now + hour }
            assertNull(runtime.dataset(Dataset.ONECRL)?.generationId, "open $failAt: no OneCRL from a faulted archive")
            assertEquals(emptySet(), oneCrlStore.generationNames(), "open $failAt: nothing written for OneCRL")
            assertNull(runtime.dataset(Dataset.CRLITE)?.generationId, "open $failAt")
        }
    }

    @Test
    fun `a store write that fails in CRLite's install is the store's - the archive passed whole, so OneCRL installs`() {
        // The gate's pass (the 4th open) read the archive whole; the install's re-read (the 5th) then fails on a blob.
        val scripted = Scripted(seed2().bytes())
        storage.failWrite = { if (it.startsWith("crlite/compat/blobs/")) java.io.IOException("full") else null }
        val runtime = runtime(scripted.source)
        start(runtime)
        assertNull(runtime.dataset(Dataset.CRLITE)?.generationId)
        assertEquals("$oneTs", runtime.dataset(Dataset.ONECRL)?.generationId)
    }

    @Test
    fun `an archive that changes after the commit gate fails CRLite's install, and OneCRL then writes nothing`() {
        val scripted = Scripted(seed2().bytes())
        val replaced = seed2(partAt(oneTs + day)).bytes()
        // The 5th open, CRLite's install re-read, finds another archive.
        scripted.fault = 4 to { _ -> ByteArrayInputStream(replaced) }
        val runtime = runtime(scripted.source)
        start(runtime)
        assertNull(runtime.dataset(Dataset.CRLITE)?.generationId)
        assertNull(runtime.dataset(Dataset.ONECRL)?.generationId)
        assertEquals(emptySet(), oneCrlStore.generationNames())
        val state = runtime.state(RevoktLifecycle.STARTED, Enforcement.ENFORCE, emptyList(), null, now)
        assertEquals(
            listOf(Dataset.CRLITE),
            state.warnings
                .filter {
                    it.code == WarningCode.SEED_UNREADABLE
                }.map { it.dataset },
        )
    }

    @Test
    fun `a start beside current stored generations skips the seed and never inflates an attachment`() {
        // A start opens the seed twice for start()'s header check and three times for the read (the central directory,
        // seed.json, the fixed entries' pass). Installing into an empty store adds the commit gate's pass and CRLite's
        // attachment read; beside the seed's own stored generations the seed is skipped and nothing is written, so neither
        // runs and no attachment is inflated.
        val scripted = Scripted(seed2().bytes())
        start(runtime(scripted.source))
        assertEquals(7, scripted.opens, "an install: the header, the read, the commit gate and the attachments")
        val before = contents()
        reset(keepStore = true)
        scripted.opens = 0
        val again = runtime(scripted.source)
        start(again)
        assertEquals(5, scripted.opens, "skipped: the header and the read alone, no commit gate, no attachment read")
        assertNotNull(again.dataset(Dataset.CRLITE)?.generationId)
        assertNotNull(again.dataset(Dataset.ONECRL)?.generationId)
        assertEquals(before, contents(), "nothing written")
    }

    @Test
    fun `an interrupt after CRLite's reset install activated completes the swap, never splits it`() {
        val scripted = Scripted(seed2().bytes())
        val runtime = started(scripted)
        val engine = runtime.engine as TestEngine
        scripted.bytes = Seed(ts = ts + hour, oneCrl = partAt(oneTs + hour)).bytes()
        // The pointer write after activate is interrupted.
        storage.failWrite = { if (it == pointerKey) InterruptedException("interrupted") else null }
        try {
            runtime.reset { now + hour }
            assertTrue(Thread.currentThread().isInterrupted, "the interrupt is kept")
            val published = runtime.dataset(Dataset.CRLITE)?.generationId
            assertEquals("${ts + hour}/${delta.id}", engine.live, "the engine holds the new generation")
            assertEquals(engine.live, published, "the snapshot publishes the generation the engine holds")
        } finally {
            Thread.interrupted()
            storage.failWrite = { null }
        }
    }

    @Test
    fun `a sync's re-reads share one seed read, and an intermediates-only retry reads no seed`() {
        // CRLite and OneCRL both unresolved at start: the sync re-reads both from one read (3 opens), one commit gate
        // (1) and CRLite's install (1).
        val server = Server()
        serveOneCrl(server, OneCrlPart())
        val scripted = Scripted(seed2().bytes())
        storage.failRead = { if (it == pointerKey || it == "onecrl/all/current") java.io.IOException("disk") else null }
        val both = runtime(scripted.source, server)
        start(both)
        storage.failRead = { null }
        scripted.opens = 0
        both.syncStep(now + hour)
        assertEquals(5, scripted.opens, "one shared read")
        // Only intermediates unresolved: the retry opens no archive.
        storage.inner.names().forEach(storage.inner::delete)
        val preloadOnly = Scripted(seed2().bytes())
        storage.failRead = { if (it == "intermediates/all/current") java.io.IOException("disk") else null }
        val runtime = runtime(preloadOnly.source, server, intermediates = true)
        start(runtime)
        storage.failRead = { null }
        preloadOnly.opens = 0
        runtime.syncStep(now + hour)
        assertEquals(0, preloadOnly.opens, "an intermediates retry reads no seed")
    }
}

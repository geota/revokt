// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.seed

import dev.revokt.CrliteChannel
import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.RevoktLimits
import dev.revokt.RevoktPolicy
import dev.revokt.SeedSource
import dev.revokt.SyncFailure
import dev.revokt.SyncOutcome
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
import kotlin.test.assertSame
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

    @Test
    fun `a OneCRL adoptee whose handler throws a fatal error once ends the start task with it, and nothing retries`() {
        // #574, #589 reviews: the adoption serves inside the seed load. A one-shot fatal error of its handler is the start
        // attempt's latch: whether CRLite skips its seed or installs it (the part then runs in CRLite's activation hook,
        // whose install catches it), the handler runs once, nothing falls back or retries, OneCRL stays unresolved, and
        // the start task ends with that same error and no first sync.
        val part =
            OneCrlPart(
                ts = oneTs + day,
                records = listOf(oneCrlRecord("o1", at = oneTs + day), oneCrlRecord("o2", "not base64!", oneTs + day)),
            )
        for (crliteInstalls in listOf(false, true)) {
            storage.inner.names().forEach(storage.inner::delete)
            reset()
            installed(loadBoth(seed2(part)).second)
            storage.inner.write("onecrl/all/current", "garbage".encodeToByteArray())
            // With no CRLite store CRLite installs its seed, so the OneCRL part runs inside that install's hook.
            if (crliteInstalls) {
                storage.inner
                    .names()
                    .filter { it.startsWith("crlite/") }
                    .forEach(storage.inner::delete)
            }
            reset(keepStore = true)
            val before = contents().filterKeys { it.startsWith("onecrl/") }
            val server = Server()
            serveOneCrl(server, OneCrlPart())
            val oom = OutOfMemoryError("injected: the OneCRL handler")
            // The handler logs the record that gives no entry; the logger's fatal error is the handler's (§5.5).
            var calls = 0
            throwOn = { if ("give no entry" in it && calls++ == 0) oom else null }
            try {
                val built = ArrayList<dev.revokt.engine.update.DatasetSync>()
                val bytes = seed2().bytes()
                val runtime = runtime(SeedSource.of { ByteArrayInputStream(bytes) }, server, built = built)
                val end = runtime.startTaskWithSync(runtime.startSeed(false, now)) { now }
                val what = "crliteInstalls=$crliteInstalls"
                assertEquals(1, calls, "$what: the handler ran once")
                assertSame(oom, end.fatal, what)
                assertNull(end.firstSync, "$what: no first sync")
                assertTrue(server.fetcher.requests.isEmpty(), "$what: nothing fetched")
                assertTrue(built.single { it.dataset == Dataset.ONECRL }.unresolved, "$what: OneCRL unresolved")
                assertNull(runtime.dataset(Dataset.ONECRL)?.generationId, "$what: no fallback served")
                assertEquals(before, contents().filterKeys { it.startsWith("onecrl/") }, "$what: no OneCRL write")
            } finally {
                throwOn = { null }
            }
        }
    }

    @Test
    fun `a clock that throws once as CRLite's activation hook starts the OneCRL part leaves the part to finish()`() {
        // #589 review: the hook's clock read throws before the OneCRL chain starts. CRLite's install catches it; the part
        // never ran, so finish() runs it once and publishes it.
        val part = OneCrlPart(records = listOf(oneCrlRecord("o1"), oneCrlRecord("o2", serial = "not base64!")))
        var handlerCalls = 0
        throwOn = {
            if ("give no entry" in it) handlerCalls++
            null
        }
        try {
            val bytes = seed2(part).bytes()
            val runtime = runtime(SeedSource.of { ByteArrayInputStream(bytes) })
            val engine = runtime.engine as TestEngine
            var armed = false
            var thrown = false
            engine.onPrepare = { armed = true }
            val clock = {
                if (armed && !thrown) {
                    thrown = true
                    error("the clock, once")
                }
                now
            }
            runtime.startTaskWithSync(runtime.startSeed(false, now), nowMillis = clock)
            assertTrue(thrown, "the hook read the clock")
            assertEquals(1, handlerCalls, "the OneCRL handler ran once")
            assertEquals("${part.ts}", runtime.dataset(Dataset.ONECRL)?.generationId, "OneCRL published")
        } finally {
            throwOn = { null }
        }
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
}

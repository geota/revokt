// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.seed

import dev.revokt.CrliteChannel
import dev.revokt.Enforcement
import dev.revokt.RevoktLifecycle
import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.FetchResponse
import dev.revokt.RevoktLimits
import dev.revokt.RevoktPolicy
import dev.revokt.SeedSource
import dev.revokt.SyncFailure
import dev.revokt.SyncOutcome
import dev.revokt.WarningCode
import dev.revokt.engine.evaluate.dataStates
import dev.revokt.engine.fetch.client
import dev.revokt.engine.fetch.json
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.policy.PolicyForm
import dev.revokt.engine.policy.Preset
import dev.revokt.engine.runtime.CrliteRuntime
import dev.revokt.engine.seed.parse.SeedArchive
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.store.UpdaterRecord
import dev.revokt.engine.update.OneCrlDatasetSync
import dev.revokt.engine.update.UpdateFixtures.TestEngine
import java.io.ByteArrayInputStream
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * onecrl.md §2 "The seed", fixture (oc5): a `seedFormat` 2 seed carries the `onecrl` collection in three more fixed
 * entries, loaded by its own [SeedLoader] under the seed-load rule on `onecrl/all/`, a failure of either part leaving the
 * other; the `ONECRL` generation it installs is `LAST_VERIFIED_POLL`, `fromSeed`, `seedFormat` 2, aged from its signed
 * `<ts>` until a sync verifies the `onecrl` changeset.
 */
internal class OneCrlSeedTest : SeedFixture() {
    private val oneCrlStore =
        OneCrlDatasetSync.layout(storage, RevoktLimits.MAX_JSON_BYTES, RevoktLimits.MAX_CHANGESET_RECORDS)

    /** The OneCRL part's signed `<ts>`, an hour before the CRLite part's. */
    private val oneTs = ts - hour

    private val now = ts + hour

    private fun oneCrlLoader(
        source: SeedSource,
        fetchingSource: Boolean = true,
    ): SeedLoader {
        val chain = OneCrlDatasetSync.seedOnlyChain(oneCrlStore, snapshot, logger)
        return SeedLoader(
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
    }

    /** Both parts of [seed] loaded at [at], CRLite first, from one archive. */
    private fun loadBoth(
        seed: Seed,
        at: Long = now,
    ): Pair<SeedLoad, SeedLoad> {
        val bytes = seed.bytes()
        val source = SeedSource.of { ByteArrayInputStream(bytes) }
        return loader(source).load(at) to oneCrlLoader(source).load(at)
    }

    private fun oneCrl(): DatasetGeneration? = snapshot.snapshot.datasets[Dataset.ONECRL]

    private fun oneCrlUpdater(at: Long = now): UpdaterRecord =
        assertNotNull((oneCrlStore.updater(at) as? StoreRead.Found)?.value?.record, "onecrl/all/updater.json reads")

    private fun seed2(part: OneCrlPart = OneCrlPart()): Seed = Seed(oneCrl = part)

    @Test
    fun `(oc5) a seedFormat 2 archive seeds both datasets, the OneCRL part as LAST_VERIFIED_POLL from its signed ts`() {
        val (crlite, one) = loadBoth(seed2())
        installed(crlite)
        val installed = installed(one)
        assertEquals("$oneTs", installed.generationId)
        assertEquals(oneTs, installed.timestampMillis)
        assertEquals(emptyList(), installed.warnings)
        assertEquals(2, live().seedFormat, "the CRLite part keeps the archive's seedFormat")
        val generation = assertNotNull(oneCrl())
        assertEquals("$oneTs", generation.generationId)
        assertTrue(generation.fromSeed)
        assertEquals(2, generation.seedFormat)
        assertEquals(Freshness.LAST_VERIFIED_POLL, generation.freshness)
        assertEquals(oneTs, generation.sourceTimestampMillis, "aged from the part's signed <ts> until a sync verifies")
        assertEquals(oneTs, generation.signedTimestampMillis)
        assertNotNull(generation.pathEvidence, "published with its OneCRL set")
        val stored = assertNotNull((oneCrlStore.readGeneration(installed.name) as? StoreRead.Found)?.value)
        assertEquals(Freshness.LAST_VERIFIED_POLL, stored.freshness)
        assertEquals(2, stored.seedFormat)
        assertNull(stored.channel)
        val record = oneCrlUpdater()
        assertEquals(oneTs, record.datasetVerifiedPollAtMillis, "a seed load is no poll: its <ts> stands in (B151)")
        assertEquals(now, record.seedInstalledAtMillis)
        assertEquals(oneTs, record.watermarkMillis)
        val state = dataStates(snapshot.snapshot, PolicyForm.of(Preset.DEFAULT), now).getValue(Dataset.ONECRL)
        assertTrue(state.fromSeed)
        assertEquals(2, state.seedFormat)
        assertEquals(Freshness.LAST_VERIFIED_POLL, state.freshness)
        assertEquals("$oneTs", state.generationId)
        assertEquals(oneTs, state.sourceTimestampMillis)
        assertEquals(now - oneTs, state.ageMillis)
    }

    @Test
    fun `(oc5) a seedFormat 1 archive seeds CRLite and no ONECRL generation`() {
        val (crlite, one) = loadBoth(Seed())
        installed(crlite)
        assertIs<SeedLoad.NoPart>(one)
        assertNull(oneCrl())
        assertEquals(emptySet(), oneCrlStore.generationNames())
    }

    @Test
    fun `(oc5) one format's header over the other's entries, or a missing OneCRL entry, fails the whole archive`() {
        val cases =
            listOf(
                seed2().apply { header = header + ("seedFormat" to 1) } to "extra entry \"onecrl/records.json\"",
                Seed().apply { header = header + ("seedFormat" to 2) } to "no onecrl/records.json entry",
                seed2().apply { configure = { entries.removeIf { it.name == SeedArchive.ONECRL_X5U } } } to
                    "no onecrl/x5u.pem entry",
            )
        for ((seed, detail) in cases) {
            val (crlite, one) = loadBoth(seed)
            assertUnreadable(crlite, detail)
            // The whole archive's fault: the CRLite loader reports it, once; the OneCRL loader loads nothing either.
            val oneCrl = assertIs<SeedLoad.Unreadable>(one, "$one")
            assertTrue(detail in oneCrl.detail, oneCrl.detail)
            assertEquals(emptyList(), oneCrl.warnings)
            assertEquals(emptySet(), oneCrlStore.generationNames())
        }
    }

    @Test
    fun `(oc5) a OneCRL part whose signature fails is SEED_UNREADABLE for ONECRL alone, the CRLite part loaded`() {
        val bad = OneCrlPart().apply { signature = sign(payload() + byteArrayOf(0x20), leafKey.private) }
        val (crlite, one) = loadBoth(seed2(bad))
        installed(crlite)
        val unreadable = assertIs<SeedLoad.Unreadable>(one, "$one")
        assertTrue("the OneCRL part: the signature over records.json does not verify" in unreadable.detail)
        val warning = unreadable.warnings.single()
        assertEquals(WarningCode.SEED_UNREADABLE, warning.code)
        assertEquals(Dataset.ONECRL, warning.dataset)
        assertNull(oneCrl())
        assertIs<StoreRead.Absent>(oneCrlStore.pointer())
        assertIs<StoreRead.Absent>(oneCrlStore.updater(now))
    }

    @Test
    fun `a OneCRL part's own faults leave the CRLite part loading - the x5u at its own ts, its schema and its caps`() {
        // A leaf valid in November 2026 only: the CRLite part's <ts> is in it, the OneCRL part's own is not.
        val notYet = leaf(validity = window("20261101000000Z", "20261201000000Z"))
        val tooLate = OneCrlPart(chain = chain(leaf = notYet))
        // A record whose id is no string: no canonical payload holds it, so the part fails before its schema.
        val tombstone =
            OneCrlPart().apply {
                payload = """{"data":[{"id":7,"last_modified":1}],"last_modified":"$oneTs"}""".encodeToByteArray()
            }
        val bigSignature = OneCrlPart().apply { signature = "A".repeat((64 shl 10) + 2) }
        val notCanonical = OneCrlPart().apply { payload = payload() + byteArrayOf(0x20) }
        val cases =
            listOf(
                tooLate to "outside its validity at $oneTs",
                notCanonical to "the OneCRL part: records.json is not the canonical payload",
                bigSignature to "over",
                tombstone to "the OneCRL part: records.json is not the canonical payload",
            )
        for ((part, detail) in cases) {
            reset()
            storage.inner.names().forEach(storage.inner::delete)
            val (crlite, one) = loadBoth(seed2(part))
            installed(crlite)
            val unreadable = assertIs<SeedLoad.Unreadable>(one, "$one")
            assertTrue(detail in unreadable.detail, unreadable.detail)
            assertEquals(Dataset.ONECRL, unreadable.warnings.single().dataset)
            assertEquals(emptySet(), oneCrlStore.generationNames())
        }
    }

    @Test
    fun `a OneCRL record that gives no entry is skipped, and the part installs`() {
        val part = OneCrlPart(records = listOf(oneCrlRecord("o1"), oneCrlRecord("o2", serial = "not base64!")))
        val (_, one) = loadBoth(seed2(part))
        installed(one)
        assertTrue(recording.messages.any { "1 of 2 records" in it.second })
    }

    @Test
    fun `the seed-load rule applies to the ONECRL part on its own store - a stored newer generation skips it`() {
        installed(loadBoth(seed2(OneCrlPart(ts = oneTs + day, records = listOf(oneCrlRecord("o1", at = oneTs + day)))))
            .second)
        val pointer = oneCrlStore.pointer()
        reset(keepStore = true)
        val (_, one) = loadBoth(seed2())
        val skipped = assertIs<SeedLoad.Skipped>(one, "$one")
        assertEquals(oneTs, skipped.seedTimestampMillis)
        assertEquals(oneTs + day, skipped.storedTimestampMillis)
        assertEquals(pointer, oneCrlStore.pointer())
    }

    @Test
    fun `an older stored OneCRL generation is replaced by the seed part, the watermark kept at the higher ts`() {
        val older = OneCrlPart(ts = oneTs - day, records = listOf(oneCrlRecord("o1", at = oneTs - day)))
        installed(loadBoth(seed2(older)).second)
        val (_, one) = loadBoth(seed2())
        assertEquals("$oneTs", installed(one).generationId)
        assertEquals(oneTs, oneCrlUpdater().watermarkMillis)
        assertEquals("$oneTs", oneCrl()?.generationId)
    }

    @Test
    fun `the adopt scan applies to the ONECRL part - with no trustworthy pointer a newer stored generation is adopted`() {
        val newer = OneCrlPart(ts = oneTs + day, records = listOf(oneCrlRecord("o1", at = oneTs + day)))
        val name = installed(loadBoth(seed2(newer)).second).name
        storage.inner.write("onecrl/all/current", "garbage".encodeToByteArray())
        reset(keepStore = true)
        val (_, one) = loadBoth(seed2())
        val adopted = assertIs<SeedLoad.Adopted>(one, "$one")
        assertEquals(name, adopted.name)
        assertEquals(oneTs + day, adopted.timestampMillis)
        assertEquals(name, (oneCrlStore.pointer() as? StoreRead.Found)?.value?.live)
        assertEquals(oneTs + day, oneCrlUpdater().watermarkMillis)
        assertEquals(1, one.storeFailures, "the malformed pointer")
    }

    // The runtime: the ONECRL part at start, at sync()'s re-check, and beside a fetching source.

    @Test
    fun `at start a stored ONECRL generation newer than the seed's part is served, and the part is skipped`() {
        val newer = OneCrlPart(ts = oneTs + day, records = listOf(oneCrlRecord("o1", at = oneTs + day)))
        installed(loadBoth(seed2(newer)).second)
        reset(keepStore = true)
        val runtime = runtime(seed2())
        start(runtime)
        assertEquals("${oneTs + day}", runtime.dataset(Dataset.ONECRL)?.generationId)
    }

    @Test
    fun `resetState() seeds the ONECRL part again into the fresh store`() {
        val runtime = runtime(seed2())
        start(runtime)
        val before = runtime.snapshot.snapshot.generationEpoch
        runtime.reset { now + hour }
        assertEquals("$oneTs", runtime.dataset(Dataset.ONECRL)?.generationId)
        assertTrue(runtime.snapshot.snapshot.generationEpoch > before)
        assertEquals(now + hour, oneCrlUpdater(now + hour).seedInstalledAtMillis)
    }

    private fun runtime(
        seed: Seed,
        fetchingSource: Server? = null,
    ): CrliteRuntime {
        val bytes = seed.bytes()
        val client = fetchingSource?.let { client(it.fetcher, sources) }
        return CrliteRuntime(
            seed = SeedSource.of { ByteArrayInputStream(bytes) },
            channel = CrliteChannel.COMPAT,
            crlite = true,
            fetchingSource = fetchingSource != null,
            engine = TestEngine(),
            verifier = verifier,
            policy = RevoktPolicy.DEFAULT,
            pinnedRootSpkis = pinned,
            storage = storage,
            logger = logger,
            client = client,
            random = Random(1),
            datasets = { c, backend, ref -> listOf(OneCrlDatasetSync.of(c, backend, ref, logger)) },
        )
    }

    private val sources = source.newBuilder().collection(Dataset.ONECRL, "onecrl").build()

    private fun CrliteRuntime.dataset(dataset: Dataset): DatasetGeneration? = snapshot.snapshot.datasets[dataset]

    private fun start(runtime: CrliteRuntime) {
        runtime.startTask(runtime.startSeed(false, now)) { now }
    }

    @Test
    fun `(oc5) with no fetching source both datasets seed at start, and sync() re-checks each part`() {
        val runtime = runtime(seed2())
        start(runtime)
        assertTrue(assertNotNull(runtime.dataset(Dataset.CRLITE)).fromSeed)
        val generation = assertNotNull(runtime.dataset(Dataset.ONECRL))
        assertEquals("$oneTs", generation.generationId)
        assertTrue(generation.fromSeed)
        assertEquals(2, generation.seedFormat)
        val recheck = runtime.syncStep(now + hour).result
        assertEquals(SyncOutcome.UNCHANGED, recheck.outcome, "$recheck")
        assertEquals(now + hour, oneCrlUpdater(now + hour).datasetLastAttemptAtMillis)
    }

    @Test
    fun `(oc5) a seed-only runtime with a seedFormat 1 seed has no ONECRL generation`() {
        val runtime = runtime(Seed())
        start(runtime)
        assertTrue(assertNotNull(runtime.dataset(Dataset.CRLITE)).fromSeed)
        assertNull(runtime.dataset(Dataset.ONECRL)?.generationId)
        assertEquals(SyncOutcome.UNCHANGED, runtime.syncStep(now + hour).result.outcome)
    }

    @Test
    fun `the re-check of a OneCRL part that fails is FAILED for ONECRL, the CRLite part unchanged`() {
        val bad = OneCrlPart().apply { signature = sign(payload() + byteArrayOf(0x20), leafKey.private) }
        val runtime = runtime(seed2(bad))
        start(runtime)
        assertNull(runtime.dataset(Dataset.ONECRL)?.generationId)
        val state = runtime.state(RevoktLifecycle.STARTED, Enforcement.ENFORCE, emptyList(), null, now)
        assertTrue(state.warnings.any { it.code == WarningCode.SEED_UNREADABLE && it.dataset == Dataset.ONECRL })
        assertFalse(state.warnings.any { it.dataset == Dataset.CRLITE }, "${state.warnings}")
        val recheck = runtime.syncStep(now + hour).result
        assertEquals(SyncOutcome.FAILED, recheck.outcome)
        assertEquals(SyncFailure.SEED_UNREADABLE, recheck.failure)
        assertEquals(Dataset.ONECRL, recheck.dataset)
    }

    @Test
    fun `(oc5) beside a fetching source the first sync that verifies the onecrl changeset, UNCHANGED, restarts the age`() {
        val part = OneCrlPart()
        val server = Server()
        server.overrides[monitor] = {
            ok(
                """{"changes":[{"id":"a","bucket":"security-state","collection":"cert-revocations",""" +
                    """"last_modified":$ts},{"id":"b","bucket":"security-state","collection":"onecrl",""" +
                    """"last_modified":$oneTs}],"timestamp":$ts}""",
            )
        }
        val oneCrlUrl = "$base/buckets/security-state/collections/onecrl/changeset?_expected=$oneTs"
        server.prefixed[oneCrlUrl] = { request ->
            val since = request.url.substringAfter("&_since=", "").toLongOrNull()
            val changes = if (since == null) part.records else part.records.filter { lastModifiedOf(it) > since }
            ok(
                """{"changes":[${changes.joinToString(",")}],"timestamp":$oneTs,"metadata":{"signatures":""" +
                    """[{"x5u":"$x5u","signature":"${part.signature()}","mode":"p384ecdsa"}]}}""",
            )
        }
        val runtime = runtime(seed2(part), server)
        // The start task seeds both datasets, then runs the first sync (a seed install served no stored live, so the
        // due-time gate keeps it due), which verifies the onecrl changeset at the seed part's own <ts>.
        val end = runtime.startTaskWithSync(runtime.startSeed(false, now)) { now }
        assertEquals(SyncOutcome.UNCHANGED, end.firstSync?.outcome, "${end.firstSync}")
        val generation = assertNotNull(runtime.dataset(Dataset.ONECRL))
        assertEquals("$oneTs", generation.generationId, "the seed's generation stays: the changeset is its own <ts>")
        assertTrue(generation.fromSeed)
        assertEquals(now, generation.sourceTimestampMillis, "the verified poll restarts the age")
        assertEquals(now, oneCrlUpdater().datasetVerifiedPollAtMillis)
        val at = now + 2 * hour
        assertEquals(SyncOutcome.UNCHANGED, runtime.syncStep(at).result.outcome)
        assertEquals(at, assertNotNull(runtime.dataset(Dataset.ONECRL)).sourceTimestampMillis)
    }

    private fun lastModifiedOf(record: String): Long =
        checkNotNull((json(record)["last_modified"] as dev.revokt.engine.json.JsonInteger).toLongOrNull())

    private fun ok(body: String): FetchResponse = dev.revokt.engine.fetch.ok(body)
}

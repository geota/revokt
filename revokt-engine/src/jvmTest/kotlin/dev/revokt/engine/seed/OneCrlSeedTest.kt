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
import dev.revokt.engine.store.Pointer
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.store.UpdaterRecord
import dev.revokt.engine.update.DatasetChain
import dev.revokt.engine.update.OneCrlDatasetSync
import dev.revokt.engine.update.StoreReadThrew
import dev.revokt.engine.update.UpdateFixtures.TestEngine
import java.io.ByteArrayInputStream
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * onecrl.md §2 "The seed", fixture (oc5): a `seedFormat` 2 seed carries the `onecrl` collection in three more fixed
 * entries, loaded by its own [SeedLoader] under the seed-load rule on `onecrl/all/`, a failure of either part leaving the
 * other; the `ONECRL` generation it installs is `LAST_VERIFIED_POLL`, `fromSeed`, `seedFormat` 2, aged from its signed
 * `<ts>` until a sync verifies the `onecrl` changeset.
 */
internal class OneCrlSeedTest : OneCrlSeedFixture() {
    @Test
    fun `data-path (oc5) a seedFormat 2 archive seeds both datasets, OneCRL LAST_VERIFIED_POLL from its signed ts`() {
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
    fun `with no ONECRL generation loaded the part's install sets the watermark to its ts, lowering a higher one`() {
        // §7.1, as a sync's install: with nothing loaded the floor is the installed <ts>, as Firefox's after a dump import.
        oneCrlStore.writeUpdater(UpdaterRecord(watermarkMillis = oneTs + day), now)
        installed(loadBoth(seed2()).second)
        assertEquals(oneTs, oneCrlUpdater().watermarkMillis)
    }

    @Test
    fun `only a seed's generation carries a seedFormat - SEED_SIGNED_TIME, or ONECRL's LAST_VERIFIED_POLL`() {
        fun file(
            dataset: Dataset,
            freshness: Freshness,
            seedFormat: Int?,
        ) = GenerationFile(
            dataset,
            CrliteChannel.COMPAT.takeIf { dataset == Dataset.CRLITE },
            freshness,
            seedFormat,
            okio.ByteString.of(1, 2),
            okio.ByteString.of(*ByteArray(32)),
            emptyList(),
            oneTs,
        )
        file(Dataset.ONECRL, Freshness.LAST_VERIFIED_POLL, 2)
        file(Dataset.CRLITE, Freshness.SEED_SIGNED_TIME, 1)
        file(Dataset.ONECRL, Freshness.LAST_VERIFIED_POLL, null)
        assertFailsWith<IllegalArgumentException> { file(Dataset.INTERMEDIATES, Freshness.LAST_VERIFIED_POLL, 2) }
        assertFailsWith<IllegalArgumentException> { file(Dataset.CRLITE, Freshness.RECORD_LAST_MODIFIED, 1) }
        assertFailsWith<IllegalArgumentException> { file(Dataset.CRLITE, Freshness.SEED_SIGNED_TIME, null) }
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
    fun `every archive fault fails both parts - the attachment set, any local header, a OneCRL entry over its cap`() {
        val faults =
            listOf(
                seed2().apply {
                    configure = { entries.removeIf { it.name == SeedArchive.ATTACHMENTS + delta.filename } }
                }
                    to "no attachments/${delta.filename} entry",
                seed2().apply { configure = { add(SeedArchive.ATTACHMENTS + "extra.filter", byteArrayOf(1)) } } to
                    "an extra entry",
                seed2().apply { configure = { entry(SeedArchive.ONECRL_X5U).localMethod = TestZip.STORED } } to
                    "the local header of \"onecrl/x5u.pem\" differs",
                seed2().apply { configure = { entry(SeedArchive.ATTACHMENTS + full.filename).localFlags = 2 } } to
                    "the local header of \"attachments/${full.filename}\" differs",
                seed2(OneCrlPart().apply { signature = "A".repeat((64 shl 10) + 2) }) to "over its cap",
            )
        for ((seed, detail) in faults) {
            reset()
            assertWholeFault(loadBoth(seed), detail)
        }
    }

    @Test
    fun `beside a current CRLite generation a bad attachment body still stops the OneCRL part writing`() {
        // CRLite is skipped and writes nothing; the OneCRL part's write is the first, so its commit gate checks every
        // body against the CRLite part's signed records, finds the bad one, and reports the seed's fault once.
        installedAt(ts + hour)
        reset(keepStore = true)
        val bad =
            seed2().apply {
                bodies =
                    mapOf(delta.filename to delta.body.copyOf().also { it[0] = (it[0] + 1).toByte() })
            }
        bad.index = Seed().index()
        val (crlite, one) = loadBoth(bad)
        assertIs<SeedLoad.Skipped>(crlite, "$crlite")
        val unreadable = assertIs<SeedLoad.Unreadable>(one, "$one")
        assertTrue("does not match its signed size and hash" in unreadable.detail, unreadable.detail)
        assertEquals(Dataset.CRLITE, unreadable.warnings.single().dataset, "reported once, as the seed's")
        assertEquals(emptySet(), oneCrlStore.generationNames())
    }

    @Test
    fun `a bad local header in an attachment no part inflates still fails both parts`() {
        // A newer stored CRLite generation: the CRLite part is skipped and never reads its attachments, so only the
        // read's whole pass over every local header finds the fault.
        installedAt(ts + hour)
        reset(keepStore = true)
        val bad = seed2().apply { configure = { entry(SeedArchive.ATTACHMENTS + full.filename).localFlags = 2 } }
        val (crlite, one) = loadBoth(bad)
        val unreadable = assertIs<SeedLoad.Unreadable>(crlite, "$crlite")
        assertTrue("local header" in unreadable.detail, unreadable.detail)
        assertIs<SeedLoad.Unreadable>(one, "$one")
        assertNull(oneCrl())
        assertEquals(emptySet(), oneCrlStore.generationNames())
    }

    /** A source over [bytes] whose opens after the first [opens] give [later] (a fault of the source itself). */
    private fun failing(
        bytes: ByteArray,
        opens: Int,
        later: () -> java.io.InputStream,
    ): SeedSource {
        var count = 0
        return SeedSource.of { if (count++ < opens) ByteArrayInputStream(bytes) else later() }
    }

    @Test
    fun `a source fault in the CRLite part's attachment read ends both parts, ahead of the OneCRL part's own fault`() {
        // The read takes three opens (the central directory, seed.json, the whole pass); the fourth is the attachments.
        val bytes = seed2().bytes()
        val bad = OneCrlPart().apply { signature = sign(payload() + byteArrayOf(0x20), leafKey.private) }
        val badBytes = seed2(bad).bytes()
        val faults: List<Pair<String, (ByteArray) -> SeedSource>> =
            listOf(
                "an I/O error" to { b ->
                    failing(b, 3) {
                        object : java.io.InputStream() {
                            override fun read(): Int = throw java.io.IOException("the disk went away")
                        }
                    }
                },
                "a premature end" to { b -> failing(b, 3) { ByteArrayInputStream(b.copyOf(b.size / 2)) } },
            )
        for ((what, source) in faults) {
            for ((archive, oneCrlOwnFault) in listOf(bytes to false, badBytes to true)) {
                reset()
                storage.inner.names().forEach(storage.inner::delete)
                val (crlite, one) = loadBoth(source(archive))
                assertIs<SeedLoad.Unreadable>(crlite, "$what: $crlite")
                assertNull(live().generationId, what)
                val oneCrl = assertIs<SeedLoad.Unreadable>(one, "$what: $one")
                assertEquals(
                    emptyList(),
                    oneCrl.warnings,
                    "$what (own fault $oneCrlOwnFault): the archive's fault wins",
                )
                assertNull(oneCrl(), what)
            }
        }
    }

    @Test
    fun `a store write that fails in the CRLite part's attachment read is the store's, not the archive's`() {
        storage.failWrite = { if ("/blobs/" in it && it.startsWith("crlite/")) java.io.IOException("full") else null }
        val (crlite, one) = loadBoth(seed2())
        val failed = assertIs<SeedLoad.Failed>(crlite, "$crlite")
        assertEquals(SyncFailure.STORE_FAILED, failed.failure)
        assertEquals("$oneTs", installed(one).generationId, "the archive verified whole: the OneCRL part loads")
    }

    @Test
    fun `both parts read one archive - a seed replaced mid-load never loads a part from the replacement`() {
        val first = seed2().bytes()
        val replacement = seed2(partAt(oneTs + day)).bytes()
        // Replaced before the read's whole pass: that pass finds another archive (a local header, or the end differs),
        // and neither part loads.
        assertWholeFault(loadBoth(switching(first, 2, replacement)), "")
        // Replaced after the read (the open, seed.json, the whole pass): the CRLite part's attachment read finds the
        // change, an archive fault, so the OneCRL part, verified from the first archive, does not load either.
        reset()
        val (crlite, one) = loadBoth(switching(first, 3, replacement))
        assertIs<SeedLoad.Unreadable>(crlite, "$crlite")
        assertNull(live().generationId)
        val oneCrl = assertIs<SeedLoad.Unreadable>(one, "$one")
        assertEquals(emptyList(), oneCrl.warnings)
        assertNull(oneCrl())
        assertEquals(emptySet(), oneCrlStore.generationNames())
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
    fun `a OneCRL part's own faults leave the CRLite part loading - the x5u at its own ts, and its payload`() {
        // A leaf valid in November 2026 only: the CRLite part's <ts> is in it, the OneCRL part's own is not.
        val notYet = leaf(validity = window("20261101000000Z", "20261201000000Z"))
        val tooLate = OneCrlPart(chain = chain(leaf = notYet))
        // A record whose id is no string: no canonical payload holds it, so the part fails before its schema.
        val tombstone =
            OneCrlPart().apply {
                payload = """{"data":[{"id":7,"last_modified":1}],"last_modified":"$oneTs"}""".encodeToByteArray()
            }
        val notCanonical = OneCrlPart().apply { payload = payload() + byteArrayOf(0x20) }
        val cases =
            listOf(
                tooLate to "outside its validity at $oneTs",
                notCanonical to "the OneCRL part: records.json is not the canonical payload",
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
    fun `residual 18 - a sibling collection signed by the shared signer in the ONECRL slot installs with 0 entries`() {
        // The content signature binds no collection id and one signer name serves every security-state collection
        // (§7.1), so cert-revocations' signed records in onecrl/ verify as they do served on the onecrl URL, and give
        // no OneCRL entry (B126): the seed is exactly as strong as a live fetch, no weaker (§10 residual 18, B172).
        val sibling = OneCrlPart(records = listOf(full.json(), delta.json()))
        val (crlite, one) = loadBoth(seed2(sibling))
        installed(crlite)
        assertEquals("${sibling.ts}", installed(one).generationId)
        val evidence = assertIs<dev.revokt.engine.onecrl.OneCrlSet>(oneCrl()?.pathEvidence)
        assertEquals(0, evidence.size)
        assertTrue(recording.messages.any { "2 of 2 records" in it.second }, "the skipped records are logged")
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
        installed(
            loadBoth(seed2(OneCrlPart(ts = oneTs + day, records = listOf(oneCrlRecord("o1", at = oneTs + day)))))
                .second,
        )
        val pointer = oneCrlStore.pointer()
        reset(keepStore = true)
        val (_, one) = loadBoth(seed2())
        val skipped = assertIs<SeedLoad.Skipped>(one, "$one")
        assertEquals(oneTs, skipped.seedTimestampMillis)
        assertEquals(oneTs + day, skipped.storedTimestampMillis)
        assertEquals(pointer, oneCrlStore.pointer())
    }

    @Test
    fun `the seed-load rule reads a served OneCRL generation's signed ts, never its poll-time age`() {
        installed(loadBoth(seed2(partAt(oneTs - day))).second)
        // A verified poll restarted the served generation's age; its signed <ts> is still older than the seed's part.
        val served = assertNotNull(oneCrl())
        val current = snapshot.snapshot
        snapshot.publish(
            dev.revokt.engine.generation.GenerationSnapshot(
                current.generationEpoch + 1,
                current.datasets + (Dataset.ONECRL to served.copy(sourceTimestampMillis = now)),
                current.coverageEndMillis,
            ),
        )
        storage.inner.write("onecrl/all/current", "garbage".encodeToByteArray())
        val (_, one) = loadBoth(seed2())
        assertEquals("$oneTs", installed(one).generationId, "the served generation is older than the seed: rule (b)")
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
    fun `the adopt scan applies to the ONECRL part - with no trustworthy pointer a newer stored one is adopted`() {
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

    @Test
    fun `the chain's seed step - an adopted newer generation is served as its live`() {
        val name = installed(loadBoth(seed2(partAt(oneTs + day))).second).name
        storage.inner.write("onecrl/all/current", "garbage".encodeToByteArray())
        reset(keepStore = true)
        val chain = seeded(seed2())
        assertEquals(1, chain.recover(now), "the malformed pointer, once")
        assertFalse(chain.unresolved)
        assertFalse(chain.servedNoLive, "the adopted generation is the pointer's live")
        assertEquals(name, oneCrl()?.generationFile)
    }

    @Test
    fun `the chain's seed step - an adoptee that does not serve, or whose handler throws, is never pointed to`() {
        val name = installed(loadBoth(seed2(partAt(oneTs + day))).second).name
        val updaterBefore = oneCrlUpdater()
        val inner = chain()
        val throwing =
            DatasetChain(oneCrlStore, snapshot, logger) { stored, updater, live ->
                check(stored.name != name) { "the handler threw" }
                inner.serve(stored, updater, live)
            }
        for ((what, chain) in listOf("null" to chain(refused = setOf(name)), "a throw" to throwing)) {
            storage.inner.write("onecrl/all/current", "garbage".encodeToByteArray())
            oneCrlStore.writeUpdater(updaterBefore, now)
            reset(keepStore = true)
            // #574: nothing is written for the adoptee before it serves, so the seed installs over the malformed pointer.
            assertEquals(2, seeded(seed2(), chain).recover(now), "$what: the malformed pointer and the adoptee")
            assertEquals("$oneTs", oneCrl()?.generationId, what)
            val pointer = assertIs<StoreRead.Found<Pointer>>(oneCrlStore.pointer(), what).value
            assertNotEquals(name, pointer.live, what)
            assertNotEquals(name, pointer.previous, what)
            assertEquals(oneTs, oneCrlUpdater().watermarkMillis, "$what: the seed's, never the adoptee's")
        }
    }

    @Test
    fun `the chain's seed step - an adoptee whose handler throws a fatal error rethrows it, the read unresolved`() {
        // As when the chain served the adoptee itself: the original fatal error, directly or as a StoreReadThrew's
        // cause, leaves recover() before any fallback, and the read stays unresolved (#574 review).
        val name = installed(loadBoth(seed2(partAt(oneTs + day))).second).name
        val inner = chain()
        for (wrapped in listOf(false, true)) {
            storage.inner.write("onecrl/all/current", "garbage".encodeToByteArray())
            reset(keepStore = true)
            val before = contents()
            val oom = OutOfMemoryError("injected: the handler")
            val chain =
                DatasetChain(oneCrlStore, snapshot, logger) { stored, updater, live ->
                    if (stored.name == name) throw if (wrapped) StoreReadThrew(oom) else oom
                    inner.serve(stored, updater, live)
                }
            val thrown = assertFailsWith<OutOfMemoryError> { seeded(seed2(), chain).recover(now) }
            assertSame(oom, thrown, "wrapped=$wrapped")
            assertTrue(chain.unresolved, "wrapped=$wrapped")
            assertNull(oneCrl()?.generationId, "wrapped=$wrapped: nothing published, no fallback")
            assertEquals(before, contents(), "wrapped=$wrapped: nothing written")
        }
    }

    @Test
    fun `at the re-check a store read the adoptee's handler wraps reports its own cause, a fatal one as fatal`() {
        val name = installed(loadBoth(seed2(partAt(oneTs + day))).second).name
        val inner = chain()
        for (cause in listOf<Throwable>(java.io.IOException("the disk went away"), OutOfMemoryError("injected"))) {
            storage.inner.write("onecrl/all/current", "garbage".encodeToByteArray())
            reset(keepStore = true)
            val chain =
                DatasetChain(oneCrlStore, snapshot, logger) { stored, updater, live ->
                    if (stored.name == name) throw StoreReadThrew(cause)
                    inner.serve(stored, updater, live)
                }
            val bytes = seed2().bytes()
            val source = SeedSource.of { ByteArrayInputStream(bytes) }
            val loader = oneCrlLoader(source, chain = chain)
            val read = loader.read()
            val load = loader.load(now, sync = true, read = read)
            if (cause is OutOfMemoryError) {
                assertSame(cause, assertIs<SeedLoad.Unreadable>(load, "$load").cause, "the fatal cause, unwrapped")
                assertSame(cause, (read as SeedRead.Read).fatal, "classified fatal: noted on the read")
            } else {
                val failed = assertIs<SeedLoad.Failed>(load, "$load")
                assertEquals(SyncFailure.STORE_FAILED, failed.failure)
                assertSame(cause, failed.cause, "the inner cause, not the wrapper")
            }
        }
    }

    @Test
    fun `the chain's seed step - a live that does not serve falls to a previous not older than the seed, kept`() {
        val previous = installed(loadBoth(seed2(partAt(oneTs + hour))).second).name
        val live = installed(loadBoth(seed2(partAt(oneTs + day))).second).name
        reset(keepStore = true)
        val chain = seeded(seed2(), chain(refused = setOf(live)))
        assertEquals(1, chain.recover(now), "the live that does not load")
        assertTrue(chain.servedNoLive)
        assertFalse(chain.unresolved)
        assertEquals(previous, oneCrl()?.generationFile, "kept, as rule (a) keeps it: the seed does not install")
    }

    @Test
    fun `the chain's seed step - a live that does not serve beside an older previous installs the seed`() {
        installed(loadBoth(seed2(partAt(oneTs - day))).second)
        val live = installed(loadBoth(seed2(partAt(oneTs + day))).second).name
        reset(keepStore = true)
        val chain = seeded(seed2(), chain(refused = setOf(live)))
        chain.recover(now)
        assertEquals("$oneTs", oneCrl()?.generationId, "the previous is older than the seed, which installs")
        assertTrue(chain.servedNoLive)
    }

    @Test
    fun `the chain's seed step - an install that fails before it publishes leaves the read unresolved`() {
        storage.failWrite = { if (it.startsWith("onecrl/all/generations/")) java.io.IOException("full") else null }
        val chain = seeded(seed2())
        assertEquals(1, chain.recover(now))
        assertTrue(chain.unresolved)
        assertNull(oneCrl())
        storage.failWrite = { null }
        chain.recover(now)
        assertFalse(chain.unresolved)
        assertEquals("$oneTs", oneCrl()?.generationId)
    }

    @Test
    fun `at the re-check an adopted generation that does not serve fails the part, the pointer untouched`() {
        val name = installed(loadBoth(seed2(partAt(oneTs + day))).second).name
        storage.inner.write("onecrl/all/current", "garbage".encodeToByteArray())
        reset(keepStore = true)
        val bytes = seed2().bytes()
        val chain = chain(refused = setOf(name))
        val load = oneCrlLoader(SeedSource.of { ByteArrayInputStream(bytes) }, chain = chain).load(now, sync = true)
        val failed = assertIs<SeedLoad.Failed>(load, "$load")
        assertEquals(SyncFailure.STORE_FAILED, failed.failure)
        assertTrue("does not serve" in failed.detail, failed.detail)
        assertEquals("garbage", storage.inner.read("onecrl/all/current")?.decodeToString())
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
    fun `(oc5) beside a fetching source the first sync verifying the onecrl changeset, UNCHANGED, restarts the age`() {
        val part = OneCrlPart()
        val server = Server()
        serveOneCrl(server, part)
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
        // A restart while that poll is recent serves the same seed generation, aged from the poll, and
        // SEED_PAST_REJECT_THRESHOLD still measures it from the part's signed <ts> (spec §4, B174; #580 review).
        reset(keepStore = true)
        val restart = runtime(seed2(part), server)
        val pastSigned =
            RevoktPolicy.STRICT
                .newBuilder()
                .staleness(Dataset.ONECRL, dev.revokt.Staleness.ofMillis(hour, 2 * hour))
                .build()
        restart.policySource = {
            dev.revokt.engine.runtime
                .PolicyPair(pastSigned, 1)
        }
        val later = at + hour
        restart.startTaskWithSync(restart.startSeed(false, later), skipFirst = { true }) { later }
        val served = assertNotNull(restart.dataset(Dataset.ONECRL))
        assertTrue(served.fromSeed)
        assertEquals(at, served.sourceTimestampMillis, "aged from the recent poll")
        assertEquals(
            listOf(Dataset.ONECRL),
            restart
                .diagnostics()
                .filter {
                    it.code == dev.revokt.DiagnosticCode.SEED_PAST_REJECT_THRESHOLD
                }.map { it.dataset },
            "the signed <ts> is past ONECRL's rejectStaleAfter; the poll time is not",
        )
    }
}

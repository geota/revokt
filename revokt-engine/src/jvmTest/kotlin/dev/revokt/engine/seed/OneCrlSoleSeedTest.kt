// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.seed

import dev.revokt.Dataset
import dev.revokt.DiagnosticCode
import dev.revokt.Enforcement
import dev.revokt.LogLevel
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktWarning
import dev.revokt.SeedSource
import dev.revokt.Staleness
import dev.revokt.WarningCode
import dev.revokt.engine.runtime.CrliteRuntime
import dev.revokt.engine.runtime.CrliteRuntime.SeedStep
import dev.revokt.engine.runtime.PolicyPair
import dev.revokt.engine.runtime.seedArchiveUnreadable
import java.io.ByteArrayInputStream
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
 * A `seedFormat` 2 seed as the local source of `ONECRL` (#567; spec §4 V and S bullets, onecrl.md §2): the header's
 * `seedFormat` read at `start()`, the sole-seed decode of the `ONECRL` part when `ONECRL` is required, the start task's
 * `NO_DATA` report for it, and `SEED_PAST_REJECT_THRESHOLD` per dataset.
 */
internal class OneCrlSoleSeedTest : OneCrlSeedFixture() {
    /** A OneCRL part whose signature does not verify: `SEED_UNREADABLE` for `ONECRL` alone. */
    private fun badPart(): OneCrlPart =
        OneCrlPart().apply {
            signature =
                sign(payload() + byteArrayOf(0x20), leafKey.private)
        }

    private fun CrliteRuntime.warnings(): List<RevoktWarning> =
        state(RevoktLifecycle.STARTED, Enforcement.ENFORCE, emptyList(), null, now).warnings

    private fun bytesOf(seed: Seed): SeedSource {
        val bytes = seed.bytes()
        return SeedSource.of { ByteArrayInputStream(bytes) }
    }

    @Test
    fun `the header read at start() says whether the seed is a local ONECRL source`() {
        val two = runtime(seed2())
        assertNull(two.seedCarriesOneCrl(), "unknown before start() reads the header")
        two.startSeedHeader(soleSeed = false)
        assertEquals(true, two.seedCarriesOneCrl())
        val cases =
            listOf(
                "seedFormat 1" to bytesOf(Seed()),
                "an unreadable header" to SeedSource.of { ByteArrayInputStream(ByteArray(3)) },
                "no archive" to SeedSource.none(),
            )
        for ((what, source) in cases) {
            val runtime = runtime(source)
            runtime.startSeedHeader(soleSeed = false)
            assertEquals(false, runtime.seedCarriesOneCrl(), what)
        }
    }

    @Test
    fun `under the ONECRL sole seed start() loads the part itself, and the start task leaves it as it is`() {
        val runtime = runtime(seed2())
        assertEquals(SeedStep.DECODE, runtime.startSeedHeader(soleSeed = false, soleOneCrl = true))
        assertTrue(runtime.decodeSeed(now), "CRLite's seed stays the start task's")
        val one = assertNotNull(runtime.dataset(Dataset.ONECRL))
        assertEquals("$oneTs", one.generationId)
        assertTrue(one.fromSeed)
        assertNull(runtime.dataset(Dataset.CRLITE)?.generationId, "CRLite loads on the loader")
        runtime.startTask(loadSeed = true) { now }
        assertTrue(assertNotNull(runtime.dataset(Dataset.CRLITE)).fromSeed, "the start task installs CRLite's part")
        assertSame(one, runtime.dataset(Dataset.ONECRL), "the start task does not run the ONECRL part again")
        assertEquals(1, oneCrlStore.generationNames().size)
        assertEquals(emptyList(), runtime.warnings())
    }

    @Test
    fun `beside a fetching source too, the start task's store step leaves the part start() loaded`() {
        val server = Server()
        serveOneCrl(server, OneCrlPart())
        val runtime = runtime(seed2(), server)
        assertEquals(SeedStep.DECODE, runtime.startSeedHeader(soleSeed = false, soleOneCrl = true))
        assertTrue(runtime.decodeSeed(now))
        val one = assertNotNull(runtime.dataset(Dataset.ONECRL))
        assertTrue(one.fromSeed)
        var atStoreStep: dev.revokt.engine.generation.DatasetGeneration? = null
        runtime.startTaskWithSync(loadSeed = true, { atStoreStep = runtime.dataset(Dataset.ONECRL) }) { now }
        assertSame(one, atStoreStep, "the source's ONECRL chain does not run the part again")
    }

    @Test
    fun `with CRLite's sole seed too, start() loads both parts and one publish carries them`() {
        val runtime = runtime(seed2())
        assertEquals(SeedStep.DECODE, runtime.startSeedHeader(soleSeed = true, soleOneCrl = true))
        val before = runtime.snapshot.snapshot.generationEpoch
        assertFalse(runtime.decodeSeed(now), "nothing is left to the start task")
        val after = runtime.snapshot.snapshot
        assertEquals(before + 1, after.generationEpoch, "one publish")
        assertTrue(assertNotNull(after.datasets[Dataset.CRLITE]).fromSeed)
        assertEquals("$oneTs", after.datasets[Dataset.ONECRL]?.generationId)
    }

    @Test
    fun `a start() that threw at the header forgets it, so the retry reads the seed again`() {
        val runtime = runtime(SeedSource.of { ByteArrayInputStream(ByteArray(3)) })
        assertFailsWith<IllegalStateException> { runtime.startSeedHeader(soleSeed = false, soleOneCrl = true) }
        assertEquals(false, runtime.seedCarriesOneCrl(), "within the attempt the header is known")
        runtime.forgetSeedHeader()
        assertNull(runtime.seedCarriesOneCrl(), "after it, unknown until the retry reads it")
    }

    @Test
    fun `a seed replaced between start()'s header and the load is the whole archive's fault`() {
        // The header reads a seedFormat 2 seed; a seedFormat 1 one replaces it before the start task loads.
        val scripted = Scripted(seed2().bytes())
        val runtime = runtime(scripted.source)
        assertEquals(SeedStep.LOADER, runtime.startSeedHeader(soleSeed = false))
        assertEquals(true, runtime.seedCarriesOneCrl())
        scripted.bytes = Seed().bytes()
        runtime.startTask(loadSeed = true) { now }
        assertNull(runtime.dataset(Dataset.CRLITE)?.generationId, "the load continues from the header's archive")
        assertNull(runtime.dataset(Dataset.ONECRL)?.generationId)
        assertEquals(
            listOf(Dataset.CRLITE),
            runtime
                .warnings()
                .filter {
                    it.code == WarningCode.SEED_UNREADABLE
                }.map { it.dataset },
        )
        assertTrue(runtime.seedArchiveUnreadable())
    }

    @Test
    fun `only a fault of the whole archive is scoped as one, never a part's own`() {
        fun archiveFault(source: SeedSource): Boolean =
            runtime(source).also { start(it) }.seedArchiveUnreadable().also { reset() }
        val badCrlite = seed2().apply { signature = sign(payload() + byteArrayOf(0x20), leafKey.private) }
        assertFalse(archiveFault(bytesOf(badCrlite)), "a CRLite part's own signature fault")
        assertFalse(archiveFault(bytesOf(seed2(badPart()))), "a OneCRL part's own fault")
        assertFalse(archiveFault(bytesOf(seed2())), "a seed that loads")
        assertTrue(archiveFault(SeedSource.of { ByteArrayInputStream(ByteArray(3)) }), "a header that does not read")
        assertTrue(archiveFault(SeedSource.none()), "no archive")
    }

    @Test
    fun `a OneCRL adoptee's fatal error in CRLite's activation hook leaves start()'s decode as itself, run once`() {
        // #589 review: with no CRLite store the sole-seed decode installs CRLite's seed, and the ONECRL part runs in its
        // activation hook, whose install catches the part's fatal error. The read latched it: the decode throws that same
        // error, never SEED_UNREADABLE, the handler runs once, and nothing of OneCRL is written.
        val part =
            OneCrlPart(
                ts = oneTs + day,
                records = listOf(oneCrlRecord("o1", at = oneTs + day), oneCrlRecord("o2", "not base64!", oneTs + day)),
            )
        installed(loadBoth(seed2(part)).second)
        storage.inner.write("onecrl/all/current", "garbage".encodeToByteArray())
        storage.inner
            .names()
            .filter { it.startsWith("crlite/") }
            .forEach(storage.inner::delete)
        reset(keepStore = true)
        val before = contents()
        val oom = OutOfMemoryError("injected: the OneCRL handler")
        var calls = 0
        throwOn = { if ("give no entry" in it && calls++ == 0) oom else null }
        try {
            val runtime = runtime(seed2())
            assertEquals(SeedStep.DECODE, runtime.startSeedHeader(soleSeed = true, soleOneCrl = true))
            assertSame(oom, assertFailsWith<OutOfMemoryError> { runtime.decodeSeed(now) })
            assertEquals(1, calls, "the handler ran once")
            assertNull(runtime.dataset(Dataset.ONECRL)?.generationId)
            assertNull(runtime.dataset(Dataset.CRLITE)?.generationId, "CRLite never activated")
            assertEquals(
                before.filterKeys { it.startsWith("onecrl/") },
                contents().filterKeys { it.startsWith("onecrl/") },
            )
        } finally {
            throwOn = { null }
        }
    }

    @Test
    fun `close() during CRLite's prepare stops the ONECRL part before any write`() {
        var cancelled = false
        val runtime = runtime(seed2())
        (runtime.engine as dev.revokt.engine.update.UpdateFixtures.TestEngine).onPrepare = { cancelled = true }
        assertEquals(SeedStep.DECODE, runtime.startSeedHeader(soleSeed = true, soleOneCrl = true))
        assertFalse(runtime.decodeSeed(now) { cancelled }, "cancelled before activate")
        assertEquals(dev.revokt.engine.store.StoreRead.Absent, oneCrlStore.pointer(), "no OneCRL pointer flip")
        assertEquals(dev.revokt.engine.store.StoreRead.Absent, oneCrlStore.updater(now), "no OneCRL updater.json")
        assertEquals(emptySet(), oneCrlStore.generationNames())
        assertNull(runtime.dataset(Dataset.ONECRL)?.generationId)
        // The ONECRL-only path: a close() already seen writes nothing of the part, and the decode throws.
        reset()
        val oneCrlOnly = runtime(seed2())
        assertEquals(SeedStep.DECODE, oneCrlOnly.startSeedHeader(soleSeed = false, soleOneCrl = true))
        assertFailsWith<IllegalStateException> { oneCrlOnly.decodeSeed(now) { true } }
        assertEquals(dev.revokt.engine.store.StoreRead.Absent, oneCrlStore.pointer())
        assertEquals(emptySet(), oneCrlStore.generationNames())
    }

    @Test
    fun `close() at the ONECRL pointer flip lets the admitted commit finish as a unit`() {
        // The review's interleaving: close() arrives as the part writes its pointer, before its updater.json. The first
        // write of the commit was admitted, so the rest is too, and CRLite activates: never a pointer beside an older or
        // absent updater.json (spec §5.1 outcome (ii); the binding then throws "closed" with the data committed).
        for (crliteToo in listOf(true, false)) {
            reset()
            var cancelled = false
            storage.failWrite = { name ->
                if (name == "onecrl/all/current") cancelled = true
                null
            }
            val runtime = runtime(seed2())
            assertEquals(SeedStep.DECODE, runtime.startSeedHeader(soleSeed = crliteToo, soleOneCrl = true))
            assertEquals(!crliteToo, runtime.decodeSeed(now) { cancelled }, "crliteToo $crliteToo")
            storage.failWrite = { null }
            assertTrue(cancelled)
            assertIs<dev.revokt.engine.store.StoreRead.Found<*>>(oneCrlStore.pointer(), "crliteToo $crliteToo")
            assertIs<dev.revokt.engine.store.StoreRead.Found<*>>(
                oneCrlStore.updater(now),
                "updater.json with the pointer",
            )
            assertEquals("$oneTs", runtime.dataset(Dataset.ONECRL)?.generationId)
            if (crliteToo) assertTrue(assertNotNull(runtime.dataset(Dataset.CRLITE)).fromSeed, "CRLite activated too")
        }
    }

    @Test
    fun `a seed replaced between the header and start()'s own decode is unreadable, nothing written`() {
        val scripted = Scripted(seed2().bytes())
        val runtime = runtime(scripted.source)
        assertEquals(SeedStep.DECODE, runtime.startSeedHeader(soleSeed = true, soleOneCrl = true))
        scripted.bytes = seed2(partAt(oneTs + day)).bytes()
        val e = assertFailsWith<IllegalStateException> { runtime.decodeSeed(now) }
        assertTrue("${WarningCode.SEED_UNREADABLE}" in e.message.orEmpty(), e.message)
        assertEquals(emptySet(), oneCrlStore.generationNames())
        assertEquals(emptySet(), store.generationNames())
    }

    @Test
    fun `a decode that failed then a retry through LOADER loads the repaired archive, not the old read`() {
        // The review's case: only ONECRL is the sole seed; a seedFormat 2 header passes, the body read fails (a decode
        // that throws); the seed is repaired and the retry, no longer the sole seed (OBSERVE), takes LOADER.
        val scripted = Scripted(seed2().bytes())
        scripted.fault = 2 to { broken() }
        val runtime = runtime(scripted.source)
        assertEquals(SeedStep.DECODE, runtime.startSeedHeader(soleSeed = false, soleOneCrl = true))
        assertFailsWith<IllegalStateException> { runtime.decodeSeed(now) }
        assertNull(runtime.dataset(Dataset.ONECRL)?.generationId)
        runtime.forgetSeedHeader()
        assertNull(runtime.seedCarriesOneCrl(), "the failed attempt is gone whole")
        scripted.fault = null
        assertEquals(SeedStep.LOADER, runtime.startSeedHeader(soleSeed = false, soleOneCrl = false))
        runtime.startTask(loadSeed = true) { now }
        assertTrue(assertNotNull(runtime.dataset(Dataset.CRLITE)).fromSeed, "the new archive's CRLite part")
        assertEquals("$oneTs", runtime.dataset(Dataset.ONECRL)?.generationId, "and its OneCRL part")
    }

    @Test
    fun `validation reads one attempt whole - never a passed header's flag beside a forgotten format`() {
        // A reader samples the published answer while attempts pass a seedFormat 2 header and are forgotten. Every sample
        // is recorded as text ("provisional" for null), a throw of the reader fails the test, and the run goes on until
        // both states were seen: a false would be one attempt's flag beside another's format.
        val runtime = runtime(seed2())
        val seen =
            java.util.concurrent.ConcurrentHashMap
                .newKeySet<String>()
        val failure =
            java.util.concurrent.atomic
                .AtomicReference<Throwable?>()
        val stop =
            java.util.concurrent.atomic
                .AtomicBoolean()
        val reader =
            Thread {
                try {
                    while (!stop.get()) seen += runtime.seedCarriesOneCrl()?.toString() ?: "provisional"
                } catch (t: Throwable) {
                    failure.set(t)
                }
            }
        reader.start()
        val deadline =
            System.nanoTime() +
                java.util.concurrent.TimeUnit.SECONDS
                    .toNanos(20)
        var attempts = 0
        while ((attempts < 2_000 || !seen.containsAll(listOf("provisional", "true"))) && System.nanoTime() < deadline) {
            runtime.startSeedHeader(soleSeed = false)
            runtime.forgetSeedHeader()
            attempts++
        }
        stop.set(true)
        reader.join()
        failure.get()?.let { throw it }
        assertEquals(setOf("provisional", "true"), seen.toSet(), "both states seen, and never false")
    }

    @Test
    fun `a decode that threw is retried by the next start(), and a repaired part then loads and is kept`() {
        // The same runtime across start() attempts, as Revokt retries it: a failed decode must not mark the part loaded.
        val scripted = Scripted(seed2(badPart()).bytes())
        val runtime = runtime(scripted.source)
        repeat(2) { attempt ->
            assertEquals(
                SeedStep.DECODE,
                runtime.startSeedHeader(soleSeed = false, soleOneCrl = true),
                "attempt $attempt",
            )
            val e = assertFailsWith<IllegalStateException>("attempt $attempt") { runtime.decodeSeed(now) }
            assertTrue("${WarningCode.SEED_UNREADABLE}" in e.message.orEmpty(), e.message)
            assertNull(runtime.dataset(Dataset.ONECRL)?.generationId)
        }
        scripted.bytes = seed2().bytes()
        assertEquals(SeedStep.DECODE, runtime.startSeedHeader(soleSeed = false, soleOneCrl = true))
        assertTrue(runtime.decodeSeed(now))
        val one = assertNotNull(runtime.dataset(Dataset.ONECRL))
        assertEquals("$oneTs", one.generationId)
        // A start() retried after that (a later step threw) keeps the published part: the store's live now passes, so
        // the part is the loader's, and the start task leaves the generation start() loaded.
        assertEquals(SeedStep.LOADER, runtime.startSeedHeader(soleSeed = false, soleOneCrl = true))
        runtime.startTask(loadSeed = true) { now }
        assertSame(one, runtime.dataset(Dataset.ONECRL))
    }

    @Test
    fun `a ONECRL part that leaves no generation throws SEED_UNREADABLE only under the ONECRL sole seed`() {
        val runtime = runtime(seed2(badPart()))
        assertEquals(SeedStep.DECODE, runtime.startSeedHeader(soleSeed = true, soleOneCrl = true))
        val e = assertFailsWith<IllegalStateException> { runtime.decodeSeed(now) }
        assertTrue("${WarningCode.SEED_UNREADABLE}" in e.message.orEmpty(), e.message)
        assertTrue("ONECRL" in e.message.orEmpty(), e.message)
        assertNull(runtime.dataset(Dataset.ONECRL)?.generationId)
        assertTrue(assertNotNull(runtime.dataset(Dataset.CRLITE)).fromSeed, "the CRLite part loads on its own")
        // Not required: the part's failure is a warning, and CRLite's sole seed decodes as before.
        reset()
        val crliteOnly = runtime(seed2(badPart()))
        assertEquals(SeedStep.DECODE, crliteOnly.startSeedHeader(soleSeed = true))
        assertFalse(crliteOnly.decodeSeed(now))
        crliteOnly.startTask(loadSeed = false) { now }
        assertNull(crliteOnly.dataset(Dataset.ONECRL)?.generationId)
        assertTrue(crliteOnly.warnings().any { it.code == WarningCode.SEED_UNREADABLE && it.dataset == Dataset.ONECRL })
    }

    @Test
    fun `an unreadable or absent seed throws SEED_UNREADABLE at the header under the ONECRL sole seed`() {
        for (source in listOf(SeedSource.of { ByteArrayInputStream(ByteArray(3)) }, SeedSource.none())) {
            val e = assertFailsWith<IllegalStateException> { runtime(source).startSeedHeader(false, soleOneCrl = true) }
            assertTrue("${WarningCode.SEED_UNREADABLE}" in e.message.orEmpty(), e.message)
            assertEquals(SeedStep.NONE, runtime(source).startSeedHeader(soleSeed = false, soleOneCrl = false))
        }
    }

    @Test
    fun `a seedFormat 1 seed under the ONECRL sole seed decodes nothing and reports no ONECRL data`() {
        // The binding refuses this configuration after the header (V NO_DATA_REJECTS_WITHOUT_LOCAL_DATA); the runtime
        // alone loads no ONECRL part, and its start task reports no missing ONECRL generation it never had a source for.
        val runtime = runtime(Seed())
        assertEquals(SeedStep.LOADER, runtime.startSeedHeader(soleSeed = false, soleOneCrl = true))
        runtime.startTask(loadSeed = true) { now }
        assertNull(runtime.dataset(Dataset.ONECRL)?.generationId)
        assertEquals(emptyList(), runtime.warnings())
    }

    @Test
    fun `a stored ONECRL live that passes Load's steps 1 and 2 leaves the part to the start task`() {
        start(runtime(seed2()))
        val stored = assertNotNull(oneCrlStore.generationNames().single())
        reset(keepStore = true)
        val runtime = runtime(seed2())
        assertEquals(SeedStep.LOADER, runtime.startSeedHeader(soleSeed = false, soleOneCrl = true))
        runtime.startTask(loadSeed = true) { now }
        assertEquals(stored, runtime.dataset(Dataset.ONECRL)?.generationFile)
    }

    @Test
    fun `a start task that leaves no ONECRL generation under the ONECRL sole seed logs NO_DATA at ERROR`() {
        // A stored live that passes Load's steps 1 and 2 at start(), so the part is the loader's, whose pointer read
        // then throws on the loader: the read stays unresolved, and the start task leaves no ONECRL generation.
        start(runtime(seed2()))
        reset(keepStore = true)

        fun startWith(soleOneCrl: Boolean): CrliteRuntime {
            recording.messages.clear()
            val runtime = runtime(seed2())
            assertEquals(SeedStep.LOADER, runtime.startSeedHeader(soleSeed = false, soleOneCrl = soleOneCrl))
            storage.failRead = { if (it == "onecrl/all/current") java.io.IOException("disk") else null }
            runtime.startTask(loadSeed = true) { now }
            storage.failRead = { null }
            assertNull(runtime.dataset(Dataset.ONECRL)?.generationId)
            return runtime
        }

        fun noData() =
            recording.messages.filter { (level, m) -> level == LogLevel.ERROR && "no ONECRL generation" in m }
        val sole = startWith(soleOneCrl = true)
        assertEquals(1, noData().size, "${recording.messages}")
        assertTrue(sole.warnings().any { it.code == WarningCode.SEED_UNREADABLE && it.dataset == Dataset.ONECRL })
        val notSole = startWith(soleOneCrl = false)
        assertEquals(emptyList(), noData(), "not required: no NO_DATA to report")
        assertFalse(notSole.warnings().any { it.dataset == Dataset.ONECRL }, "${notSole.warnings()}")
    }

    @Test
    fun `SEED_PAST_REJECT_THRESHOLD reports the ONECRL seed generation against ONECRL's rejectStaleAfter`() {
        // The OneCRL part is signed an hour before CRLite's, and now is an hour after CRLite's: two hours old.
        val policy =
            RevoktPolicy.STRICT
                .newBuilder()
                .staleness(Dataset.ONECRL, Staleness.ofMillis(hour, hour + hour / 2))
                .build()
        val code = DiagnosticCode.SEED_PAST_REJECT_THRESHOLD
        for (sole in listOf(false, true)) {
            reset()
            val runtime = runtime(seed2())
            runtime.policySource = { PolicyPair(policy, 1) }
            if (sole) {
                assertEquals(SeedStep.DECODE, runtime.startSeedHeader(soleSeed = false, soleOneCrl = true))
                runtime.decodeSeed(now)
            } else {
                assertEquals(SeedStep.LOADER, runtime.startSeedHeader(soleSeed = false))
            }
            runtime.startTask(loadSeed = true) { now }
            assertEquals(
                listOf(Dataset.ONECRL),
                runtime.diagnostics().filter { it.code == code }.map { it.dataset },
                "sole $sole",
            )
            // A looser ONECRL bound, published by a setter, clears it at the same measured age.
            val loose = policy.newBuilder().staleness(Dataset.ONECRL, Staleness.ofMillis(hour, 3 * hour)).build()
            runtime.policySource = { PolicyPair(loose, 2) }
            assertEquals(emptyList(), runtime.diagnostics().filter { it.code == code })
        }
    }
}

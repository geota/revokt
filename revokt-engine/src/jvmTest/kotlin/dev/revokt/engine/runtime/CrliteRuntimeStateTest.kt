// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.runtime

import dev.revokt.CrliteChannel
import dev.revokt.Dataset
import dev.revokt.DiagnosticCode
import dev.revokt.Enforcement
import dev.revokt.Finding
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktState
import dev.revokt.SeedSource
import dev.revokt.SyncOutcome
import dev.revokt.SyncStopReason
import dev.revokt.WarningCode
import dev.revokt.engine.fetch.client
import dev.revokt.engine.fetch.response
import dev.revokt.engine.seed.SeedFixture
import dev.revokt.engine.update.UpdateFixtures
import dev.revokt.engine.update.UpdateFixtures.TestEngine
import okio.ByteString.Companion.toByteString
import java.io.IOException
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * What the runtime gives `RevoktState` (spec §4 `revokt.state`, §7.1; test-plan.md "0.3 API rows", `RevoktStateTest`'s
 * data rows, over signed seeds and a signed feed): `ready` once the start task installs; `SEED_UNREADABLE` on
 * `warnings` beside `generationId == null` and `pending == false` (B26); `SEED_PAST_REJECT_THRESHOLD` on `diagnostics`
 * for a restart serving a stored seed generation (B24), kept once raised; `signedSourceFailing` after
 * `signedSourceFailingAfter` of `ROLLBACK_REFUSED` polls. The publishing itself, the lifecycle and the binding's rows
 * are `RevoktStateTest`'s (revokt-jsse).
 */
internal class CrliteRuntimeStateTest : SeedFixture() {
    private val now = ts + 2 * hour

    private fun source(seed: Seed): SeedSource {
        val bytes = seed.bytes()
        return Counted { bytes }.source
    }

    private fun runtime(
        seed: SeedSource?,
        policy: RevoktPolicy = RevoktPolicy.DEFAULT,
        server: Server? = null,
    ): CrliteRuntime =
        CrliteRuntime(
            seed = seed,
            channel = CrliteChannel.COMPAT,
            crlite = true,
            fetchingSource = server != null,
            engine = TestEngine(),
            verifier = verifier,
            policy = policy,
            pinnedRootSpkis = pinned,
            storage = storage,
            logger = logger,
            client = server?.let { client(it.fetcher, source) },
            random = Random(7),
        )

    private fun CrliteRuntime.at(
        nowMillis: Long? = now,
        lifecycle: RevoktLifecycle = RevoktLifecycle.STARTED,
    ): RevoktState = state(lifecycle, Enforcement.ENFORCE, emptyList(), null, nowMillis)

    private fun RevoktState.crlite(): Finding.DataState = assertNotNull(dataStates[Dataset.CRLITE])

    /** A delta no other generation names, so its blob rots alone ([rotExtra]). */
    private val extra =
        Rec(
            "d2",
            true,
            delta.effectiveTimestamp + 1,
            "d2.filter.delta",
            UpdateFixtures.v4(listOf(UpdateFixtures.log(2) to (1L to 2L))),
            parent = full.id,
        )

    /** A stored seed generation at [at] that names [extra]: Load's steps 1 and 2 pass, and step 3 fails once rotted. */
    private fun withExtra(at: Long): String = installed(load(Seed(records = listOf(full, delta, extra), ts = at))).name

    private fun rotExtra() = storage.inner.write(store.blobKey(extra.body.toByteString().sha256()), byteArrayOf(1))

    @Test
    fun `ready is true once the start task installs the seed, with the age frozen at the publish`() {
        val runtime = runtime(source(Seed()))
        assertFalse(runtime.at(lifecycle = RevoktLifecycle.CREATED).ready)
        assertTrue(runtime.startSeed(soleSeed = false, nowMillis = now))
        val before = runtime.at()
        assertFalse(before.ready, "no generation yet")
        assertTrue(before.crlite().pending)
        runtime.startTask(loadSeed = true) { now }
        val after = runtime.at()
        assertTrue(after.ready)
        assertEquals("$ts/${delta.id}", after.crlite().generationId)
        assertTrue(after.crlite().fromSeed)
        assertFalse(after.crlite().pending)
        assertEquals(now - ts, after.crlite().ageMillis)
        assertNull(runtime.at(nowMillis = null).crlite().ageMillis, "no clock reading, no age")
        assertFalse(runtime.at(lifecycle = RevoktLifecycle.CLOSED).ready, "ready only in STARTED")
        assertEquals(emptyList(), after.warnings)
        assertNull(after.lastSync)
        assertFalse(after.signedSourceFailing, "nothing polls")
    }

    @Test
    fun `a start task that leaves no generation beside an unreadable seed has SEED_UNREADABLE beside the triple`() {
        withExtra(ts + hour)
        rotExtra()
        for (sole in listOf(true, false)) {
            reset(keepStore = true)
            val runtime = runtime(source(Seed().apply { signature = "not base64url!" }))
            assertTrue(runtime.startSeed(soleSeed = sole, nowMillis = now))
            runtime.startTask(loadSeed = true) { now }
            val state = runtime.at()
            val warning = state.warnings.single()
            assertEquals(WarningCode.SEED_UNREADABLE, warning.code, "sole=$sole")
            assertEquals(Dataset.CRLITE, warning.dataset)
            // The first raised is kept: the seed load's own, ahead of the sole-seed no-data report's.
            assertTrue(warning.message.startsWith("seed: "), warning.message)
            // The triple NO_DATA_AT_FLIP reads (spec §4 V bullet).
            assertNull(state.crlite().generationId)
            assertFalse(state.crlite().pending)
            assertFalse(state.ready)
            // Session-sticky, so present at every publish of the session, and on none outside it.
            assertEquals(state.warnings, runtime.at(now + hour).warnings)
            assertEquals(emptyList(), runtime.at(lifecycle = RevoktLifecycle.CREATED).warnings)
            assertEquals(emptyList(), runtime.at(lifecycle = RevoktLifecycle.CLOSED).warnings)
        }
    }

    @Test
    fun `a restart serving a stored seed generation past fireStaleAfter has SEED_PAST_REJECT_THRESHOLD, kept`() {
        installedAt(ts)
        reset(keepStore = true)
        val past = ts + 31 * day
        val runtime = runtime(null, RevoktPolicy.STRICT)
        runtime.startTask(loadSeed = false) { past }
        assertTrue(runtime.at(past).crlite().fromSeed)
        val code = DiagnosticCode.SEED_PAST_REJECT_THRESHOLD
        val fired = runtime.at(past).diagnostics.single { it.code == code }
        assertEquals(Dataset.CRLITE, fired.dataset)
        // Session-sticky (spec §4): a later publish keeps it, even one whose clock reads earlier or not at all.
        assertEquals(1, runtime.at(ts + hour).diagnostics.count { it.code == code })
        assertEquals(1, runtime.at(nowMillis = null).diagnostics.count { it.code == code })
        assertEquals(emptyList(), runtime.at(lifecycle = RevoktLifecycle.CLOSED).diagnostics)
        // A restart at a time under fireStaleAfter raises nothing.
        reset(keepStore = true)
        val early = runtime(null, RevoktPolicy.STRICT)
        early.startTask(loadSeed = false) { ts + hour }
        assertEquals(0, early.at(ts + hour).diagnostics.count { it.code == code })
    }

    @Test
    fun `signedSourceFailing is set after signedSourceFailingAfter of ROLLBACK_REFUSED polls, since the install`() {
        // The feed's changeset is older than the seed: every poll is refused, and nothing verifies after the seed.
        val server = Server(ts = ts - hour)
        val runtime = runtime(source(Seed()), server = server)
        runtime.startSeed(soleSeed = false, nowMillis = now)
        runtime.startTask(loadSeed = true) { now }
        val first = assertNotNull(runtime.at().lastSync)
        assertEquals(SyncOutcome.SKIPPED, first.outcome)
        assertEquals(SyncStopReason.ROLLBACK_REFUSED, first.stopReason)
        val after = RevoktPolicy.DEFAULT.signedSourceFailingAfterMillis
        for (t in listOf(now + 6 * hour, now + 12 * hour, now + after)) {
            runtime.syncStep(t)
            val state = runtime.at(t)
            assertEquals(SyncStopReason.ROLLBACK_REFUSED, state.lastSync?.stopReason)
            assertFalse(state.signedSourceFailing, "at +${(t - now) / hour} h")
            assertNull(state.signedSourceFailingSinceMillis)
        }
        val late = now + after + 1
        runtime.syncStep(late)
        val failing = runtime.at(late)
        assertTrue(failing.signedSourceFailing)
        assertEquals(now, failing.signedSourceFailingSinceMillis, "the seed's install, the last verified data")
        assertEquals(late, failing.lastSync?.atMillis)
    }

    @Test
    fun `three failed polls set signedSourceFailing, and the last sync's result is the state's`() {
        val server = Server()
        server.overrides[monitor] = { _ -> response(503) }
        val runtime = runtime(source(Seed()), server = server)
        runtime.startSeed(soleSeed = false, nowMillis = now)
        runtime.startTask(loadSeed = true) { now }
        assertFalse(runtime.at().signedSourceFailing, "one failure")
        // Each poll past the previous one's failure backoff, so none is SKIPPED with BACKOFF.
        runtime.syncStep(now + hour)
        assertFalse(runtime.at(now + hour).signedSourceFailing, "two")
        val third = runtime.syncStep(now + 2 * hour).result
        val state = runtime.at(now + 2 * hour)
        assertTrue(state.signedSourceFailing, "three consecutive feed failures (§7.1)")
        assertEquals(now, state.signedSourceFailingSinceMillis)
        assertEquals(third, state.lastSync)
        assertEquals(SyncOutcome.FAILED, third.outcome)
    }

    @Test
    fun `a sole-seed start whose store read throws on the loader has SEED_UNREADABLE beside the triple`() {
        installedAt(ts)
        reset(keepStore = true)
        var reads = 0
        // The calling thread's check reads the pointer; the loader's reads throw, so nothing is served.
        storage.failRead = { name -> if (name != pointerKey || reads++ == 0) null else IOException("the pointer read") }
        val runtime = runtime(source(Seed(ts = ts - hour)))
        assertTrue(runtime.startSeed(soleSeed = true, nowMillis = now))
        runtime.startTask(loadSeed = true) { now }
        val state = runtime.at()
        assertEquals(listOf(WarningCode.SEED_UNREADABLE), state.warnings.map { it.code }, "the seed itself is readable")
        assertNull(state.crlite().generationId)
        assertFalse(state.crlite().pending)
    }

    @Test
    fun `the start task hands over after its store step, before the first sync fetches anything`() {
        val server = Server(ts = ts + hour)
        val runtime = runtime(source(Seed()), server = server)
        runtime.startSeed(soleSeed = false, nowMillis = now)
        var atStoreStep: RevoktState? = null
        var fetchedBefore = -1
        runtime.startTaskWithSync(loadSeed = true, afterStoreStep = {
            atStoreStep = runtime.at()
            fetchedBefore = server.fetcher.requests.size
        }) { now }
        val handed = assertNotNull(atStoreStep)
        assertEquals(0, fetchedBefore)
        assertTrue(handed.ready, "the seed is live before the first sync")
        assertNull(handed.lastSync)
        assertEquals(SyncOutcome.INSTALLED, runtime.at().lastSync?.outcome)
    }

    @Test
    fun `a start task whose hand-over throws logs it and still syncs, and a fatal one is rethrown at its end`() {
        val server = Server(ts = ts + hour)
        val runtime = runtime(source(Seed()), server = server)
        runtime.startSeed(soleSeed = false, nowMillis = now)
        val end = runtime.startTaskWithSync(loadSeed = true, afterStoreStep = { error("publish") }) { now }
        assertEquals(SyncOutcome.INSTALLED, end.firstSync?.outcome)
        assertNull(end.fatal)
        assertTrue(recording.messages.any { "the start task's publish threw" in it.second })
        reset()
        val other = runtime(source(Seed()), server = Server(ts = ts + hour))
        other.startSeed(soleSeed = false, nowMillis = now)
        val fatal =
            other.startTaskWithSync(
                loadSeed = true,
                afterStoreStep = { throw OutOfMemoryError("publish") },
            ) { now }
        assertTrue(fatal.fatal is OutOfMemoryError, "${fatal.fatal}")
        assertNull(fatal.firstSync, "no sync after a fatal error")
        assertFalse(other.at().crlite().pending, "pending still cleared")
    }

    @Test
    fun `a seed fresh at start never raises SEED_PAST_REJECT_THRESHOLD later, with or without a sync replacing it`() {
        val code = DiagnosticCode.SEED_PAST_REJECT_THRESHOLD
        val late = ts + 31 * day
        for (server in listOf(null, Server(ts = ts + hour))) {
            reset()
            val runtime = runtime(source(Seed()), RevoktPolicy.STRICT, server)
            runtime.startSeed(soleSeed = false, nowMillis = now)
            runtime.startTask(loadSeed = true) { now }
            assertEquals(server != null, runtime.at().lastSync?.outcome == SyncOutcome.INSTALLED, "server=$server")
            // §4: decided once, where the seed's <ts> is taken; a publish 31 days on raises nothing.
            assertEquals(0, runtime.at(late).diagnostics.count { it.code == code }, "server=$server")
        }
    }

    @Test
    fun `the sole-seed install on the calling thread decides SEED_PAST_REJECT_THRESHOLD at its clock`() {
        val code = DiagnosticCode.SEED_PAST_REJECT_THRESHOLD
        val past = ts + 31 * day
        val runtime = runtime(source(Seed()), RevoktPolicy.STRICT)
        assertFalse(runtime.startSeed(soleSeed = true, nowMillis = past), "installed on the calling thread")
        runtime.startTask(loadSeed = false) { past }
        assertEquals(1, runtime.at(past).diagnostics.count { it.code == code })
        reset()
        val fresh = runtime(source(Seed()), RevoktPolicy.STRICT)
        fresh.startSeed(soleSeed = true, nowMillis = now)
        fresh.startTask(loadSeed = false) { past }
        assertEquals(0, fresh.at(past).diagnostics.count { it.code == code }, "fresh when start() installed it")
    }

    /** A server's success at [now], then three failed polls, each past the previous one's backoff: the restart's time. */
    private fun failedThrice(server: Server): Long {
        val runtime = runtime(source(Seed()), server = server)
        runtime.startTask(runtime.startSeed(soleSeed = false, nowMillis = now)) { now }
        assertEquals(SyncOutcome.INSTALLED, runtime.at().lastSync?.outcome)
        server.overrides[monitor] = { _ -> response(503) }
        val minute = 60_000L
        for (t in listOf(5L, 25L, 60L)) {
            assertEquals(SyncOutcome.FAILED, runtime.syncStep(now + t * minute).result.outcome)
        }
        assertTrue(runtime.at(now + hour).signedSourceFailing)
        return now + 2 * hour
    }

    @Test
    fun `a restart whose first sync the gate skips still has signedSourceFailing, since the last verified data`() {
        val server = Server(ts = ts + hour)
        val restart = failedThrice(server)
        val fetched = server.fetcher.requests.size
        val runtime = runtime(source(Seed()), server = server)
        var atStoreStep: RevoktState? = null
        val load = runtime.startSeed(soleSeed = false, nowMillis = restart)
        val end = runtime.startTaskWithSync(load, { atStoreStep = runtime.at(restart) }) { restart }
        assertTrue(end.skipped)
        assertEquals(fetched, server.fetcher.requests.size)
        for (state in listOf(assertNotNull(atStoreStep), runtime.at(restart))) {
            assertTrue(state.signedSourceFailing)
            assertEquals(now, state.signedSourceFailingSinceMillis)
            assertNull(state.lastSync, "no sync ran")
        }
        // The next sync's own record replaces it.
        server.overrides.clear()
        assertNull(runtime.syncStep(restart + hour).result.stopReason)
        assertFalse(runtime.at(restart + hour).signedSourceFailing)
    }

    @Test
    fun `an updater json that does not read at start leaves the source not failing, and the start goes on`() {
        val server = Server(ts = ts + hour)
        val restart = failedThrice(server)
        server.overrides.clear()
        var throwing = false
        storage.failRead = { name -> if (throwing && name == updaterKey) IOException("unreadable") else null }
        val runtime = runtime(source(Seed()), server = server)
        val load = runtime.startSeed(soleSeed = false, nowMillis = restart)
        throwing = true
        val end = runtime.startTaskWithSync(load) { restart }
        assertNull(end.fatal)
        assertFalse(runtime.at(restart).signedSourceFailing)
        val read = recording.messages.count { "reading updater.json at start threw" in it.second }
        assertEquals(1, read, "the start read it: ${recording.messages}")
    }

    @Test
    fun `a reset forgets the failing source with its stored record`() {
        val server = Server(ts = ts + hour)
        val restart = failedThrice(server)
        val runtime = runtime(source(Seed()), server = server)
        runtime.startTask(runtime.startSeed(soleSeed = false, nowMillis = restart)) { restart }
        assertTrue(runtime.at(restart).signedSourceFailing)
        assertNull(runtime.reset { restart }.failure)
        assertFalse(runtime.at(restart).signedSourceFailing)
    }
}

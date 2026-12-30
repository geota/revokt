// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.seed

import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.DiagnosticCode
import dev.revokt.EvaluationRequest
import dev.revokt.Evaluator
import dev.revokt.EvaluatorRig
import dev.revokt.PathStatus
import dev.revokt.RevoktEvaluator
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktLogger
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.SeedSource
import dev.revokt.Verdict
import dev.revokt.engine.evaluate.EPOCH
import dev.revokt.engine.evaluate.StubEngine
import dev.revokt.engine.evaluate.decision
import dev.revokt.engine.evaluate.generation
import dev.revokt.engine.evaluate.key
import dev.revokt.engine.evaluate.served
import dev.revokt.engine.generation.CrliteHandle
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.runtime.CrliteRuntime
import dev.revokt.engine.store.StoreRead
import dev.revokt.engine.update.UpdateFixtures.TestEngine
import dev.revokt.engine.walker.ByteChain
import dev.revokt.engine.walker.ExpectedWalk
import dev.revokt.engine.walker.WalkerHarness
import dev.revokt.engine.walker.decide
import dev.revokt.engine.walker.fixture
import dev.revokt.testing.FixtureCert
import dev.revokt.testing.Honest
import java.io.ByteArrayInputStream
import java.time.Duration
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * One evaluation, one CRLite generation (#576; spec §3.2 "Ownership", §5.1 flow step 2): the snapshot an evaluation
 * read decides every CRLite answer, coverage end and data state of it, whatever is installed or reset meanwhile, and a
 * publish that throws ends no generation a reader can hold. The other dataset's part and `resetStoredData()` are here too,
 * since their publishes carry it. Each interleaving is forced from a hook the evaluation or the loader itself runs.
 */
internal class OneGenerationTest : OneCrlSeedFixture() {
    private val h = Honest()

    // Evaluations across a publish.

    /** A snapshot at [epoch] whose `CRLITE` generation is [engine]'s, [age] ms old, beside [oneCrl]. */
    private fun holding(
        engine: StubEngine,
        epoch: Long,
        age: Long,
        oneCrl: DatasetGeneration? = null,
    ) = GenerationSnapshot(
        epoch,
        listOfNotNull(
            Dataset.CRLITE to generation(ageMillis = age).served(engine),
            oneCrl?.let { Dataset.ONECRL to it },
        ).toMap(),
    )

    /** A `ONECRL` generation [id] that revokes every certificate it is asked about, or none. */
    private fun oneCrl(
        id: String,
        revokes: Boolean,
    ) = generation().copy(generationId = id, pathEvidence = { _, _ -> if (revokes) listOf(id) else emptyList() })

    @Test
    fun `an install between an evaluation's snapshot read and its first query changes nothing of its verdict`() {
        val old = StubEngine.always(CrliteQueryResult.REVOKED, coverageEnd = 1)
        val new = StubEngine.always(CrliteQueryResult.NOT_REVOKED, coverageEnd = 2)
        val honest = h.fixture("honest", presented = listOf(h.leaf, h.intermediate), walk = ExpectedWalk.found(h.path))
        lateinit var rig: EvaluatorRig
        // The rig's own engine is no stub, so it leaves the handles these snapshots hold.
        rig =
            EvaluatorRig(
                honest,
                RevoktPolicy.DEFAULT,
                holding(old, EPOCH, 1_000, oneCrl("old", revokes = true)),
                TestEngine(),
                decidePresented = { chain, index, snapshot, context ->
                    rig.generation = holding(new, EPOCH + 1, 2_000, oneCrl("new", revokes = false))
                    decide(chain, index, snapshot, context)
                },
            )

        /** Every part of [verdict] that comes from the snapshot. */
        fun tuple(verdict: Verdict) =
            listOf(
                verdict.firedRules,
                when (verdict) {
                    is Verdict.Accepted -> verdict.generationEpoch
                    is Verdict.Rejected -> verdict.generationEpoch
                },
                verdict.crlite?.result,
                verdict.crlite?.coverageEndMillis,
                verdict.dataStates.getValue(Dataset.CRLITE).ageMillis,
                verdict.dataStates.getValue(Dataset.ONECRL).generationId,
            )
        val revoked = setOf(Rule.ONECRL, Rule.REVOKED)
        assertEquals(
            listOf(revoked, EPOCH, CrliteQueryResult.REVOKED, 1L, 1_000L, "old"),
            tuple(rig.presented(honest.presented)),
        )
        assertEquals(1 to 0, old.queries.size to new.queries.size)
        assertEquals(
            listOf(emptySet<Rule>(), EPOCH + 1, CrliteQueryResult.NOT_REVOKED, 2L, 2_000L, "new"),
            tuple(rig.presented(honest.presented)),
        )
        assertEquals(1 to 1, old.queries.size to new.queries.size)
    }

    @Test
    fun `an install between two issuer keys of one evaluation - both answers and the shadow keep the first`() {
        val honest = h.fixture("honest", presented = listOf(h.leaf, h.intermediate), walk = ExpectedWalk.found(h.path))
        val new = StubEngine.always(CrliteQueryResult.REVOKED)
        lateinit var rig: EvaluatorRig
        val old =
            StubEngine {
                rig.generation = holding(new, EPOCH + 1, 0)
                CrliteQueryResult.NO_SCTS
            }
        rig =
            EvaluatorRig(
                honest,
                RevoktPolicy.DEFAULT,
                holding(old, EPOCH, 0),
                TestEngine(),
                decidePresented = { _, _, _, _ -> decision(PathStatus.FOUND, key(1), key(2)) },
            )
        val chain = ByteChain(honest.presented)
        val evaluated = (rig.evaluator as RevoktEvaluator).handshake(chain, null, rig.indexed!!, shadow = true)
        assertEquals(CrliteQueryResult.NO_SCTS, assertIs<Verdict.Accepted>(evaluated.verdict).crlite?.result)
        // The shadow runs after the publish, over the answers already given.
        val shadow = assertIs<Verdict.Rejected>(evaluated.shadow(RevoktPolicy.STRICT.form))
        assertEquals(Rule.NO_SCTS, shadow.rejectingRule)
        assertEquals(EPOCH, shadow.generationEpoch)
        assertEquals(evaluated.verdict.crlite, shadow.crlite)
        assertEquals(2 to 0, old.queries.size to new.queries.size)
        assertEquals(setOf(Rule.REVOKED), rig.presented(honest.presented).firedRules)
    }

    // resetStoredData().

    private fun CrliteRuntime.handle(): CrliteHandle? = snapshot.snapshot.crlite

    private fun CrliteRuntime.evaluator(): Evaluator {
        val indexed = EvaluatorRig.indexed(listOf(h.root.der), WalkerHarness.SNAPSHOT_ID)
        return evaluator({ RevoktLifecycle.STARTED }, { indexed }, null) { now }
    }

    private fun request() = EvaluationRequest.Builder().verifiedPath(h.path.map(FixtureCert::der)).build()

    @Test
    fun `a reset to no CRLite during an evaluation - it finishes on its generation, the next one has NO_DATA`() {
        // No local source at all, and a seed whose CRLite part does not load beside a OneCRL part that does.
        for (keepsOneCrl in listOf(false, true)) {
            storage.inner.names().forEach(storage.inner::delete)
            reset()
            var bytes: ByteArray? = seed2().bytes()
            val runtime = runtime(SeedSource.of { bytes?.let(::ByteArrayInputStream) })
            val engine = runtime.engine as TestEngine
            var resets = 0
            engine.preparedAnswer = {
                if (resets++ == 0) {
                    if (!keepsOneCrl) bytes = null
                    engine.onPrepare = { error("refused") }
                    runtime.reset { now + hour }
                }
                null
            }
            start(runtime)
            val read = assertNotNull(runtime.handle())
            val evaluator = runtime.evaluator()
            val during = evaluator.evaluate(request())
            assertEquals(read.coverageEndMillis, during.crlite?.coverageEndMillis)
            assertTrue(Rule.ENGINE_ERROR !in during.firedRules, "${during.firedRules}")
            assertTrue(Rule.NO_DATA !in during.firedRules, "${during.firedRules}")
            assertNull(runtime.handle())
            assertEquals(keepsOneCrl, runtime.dataset(Dataset.ONECRL)?.generationId != null)
            val after = evaluator.evaluate(request())
            assertTrue(
                Rule.NO_DATA in after.firedRules && Rule.ENGINE_ERROR !in after.firedRules,
                "${after.firedRules}",
            )
            assertEquals(1, resets, "the later evaluation queried nothing")
        }
    }

    /** What a [CrliteRuntime]'s publishes do from now on: throw [thrown] before or, with [exposed], after the write. */
    private fun CrliteRuntime.failPublish(
        thrown: Throwable,
        exposed: Boolean,
        times: Int = 1,
    ) {
        var left = times
        snapshot.beforePublish = { _, expose ->
            if (exposed || left <= 0) expose()
            if (left-- > 0) throw thrown
        }
    }

    @Test
    fun `a reset whose swap throws before it is readable keeps both old generations and fails the call`() {
        for (thrown in listOf(IllegalStateException("hook"), OutOfMemoryError("hook"))) {
            for (seeded in listOf(true, false)) {
                storage.inner.names().forEach(storage.inner::delete)
                reset()
                var bytes: ByteArray? = seed2().bytes()
                val runtime = runtime(SeedSource.of { bytes?.let(::ByteArrayInputStream) })
                start(runtime)
                val engine = runtime.engine as TestEngine
                val before = runtime.snapshot.snapshot
                bytes = if (seeded) Seed(ts = ts + hour, oneCrl = partAt(oneTs + hour)).bytes() else null
                runtime.failPublish(thrown, exposed = false)
                val end = runtime.reset { now + hour }
                val what = "$thrown, seeded=$seeded"
                assertSame(before, runtime.snapshot.snapshot, what)
                assertEquals(engine.prepared.drop(1), engine.closed, "$what: the candidate alone is discarded")
                assertIs<StoreRead.Absent>(store.pointer(), "$what: no flip")
                assertFailure(end.failure, end.fatal, thrown, what)
            }
        }
    }

    @Test
    fun `a reset whose swap throws once readable keeps the new generations and still fails the call`() {
        for (thrown in listOf(IllegalStateException("hook"), OutOfMemoryError("hook"))) {
            for (seeded in listOf(true, false)) {
                storage.inner.names().forEach(storage.inner::delete)
                reset()
                var bytes: ByteArray? = seed2().bytes()
                val runtime = runtime(SeedSource.of { bytes?.let(::ByteArrayInputStream) })
                start(runtime)
                val engine = runtime.engine as TestEngine
                bytes = if (seeded) Seed(ts = ts + hour, oneCrl = partAt(oneTs + hour)).bytes() else null
                runtime.failPublish(thrown, exposed = true)
                val end = runtime.reset { now + hour }
                val what = "$thrown, seeded=$seeded"
                val ids = listOf("${ts + hour}/${delta.id}", "${oneTs + hour}").map { it.takeIf { seeded } }
                val served = listOf(Dataset.CRLITE, Dataset.ONECRL).map { runtime.dataset(it)?.generationId }
                assertEquals(ids, served, what)
                assertEquals(emptyList(), engine.closed, "$what: nothing a reader may hold is discarded")
                assertFailure(end.failure, end.fatal, thrown, what)
            }
        }
    }

    @Test
    fun `a failed reset delivers its first fatal error, whatever the logger throws while it is reported`() {
        val reported = OutOfMemoryError("logger")
        val failing = RevoktLogger { _, message, _ -> if (message.startsWith("resetStoredData()")) throw reported }
        val first = OutOfMemoryError("first")
        val arms =
            listOf<Pair<String, (CrliteRuntime) -> Unit>>(
                "a swap that throws unread" to { it.failPublish(first, exposed = false) },
                "a swap that throws once readable" to { it.failPublish(first, exposed = true) },
                "a coverage read" to { (it.engine as TestEngine).coverageEnd = { throw first } },
            )
        for ((what, arm) in arms) {
            storage.inner.names().forEach(storage.inner::delete)
            reset()
            val runtime = runtime(SeedSource.of { ByteArrayInputStream(seed2Bytes) }, logger = failing)
            start(runtime)
            arm(runtime)
            val end = runtime.reset { now + hour }
            assertSame(first, end.fatal, what)
            assertSame(first, end.failure, what)
        }
        // With no fatal error before it, the logger's is the first.
        val runtime = runtime(SeedSource.of { ByteArrayInputStream(seed2Bytes) }, logger = failing)
        start(runtime)
        runtime.failPublish(IllegalStateException("hook"), exposed = false)
        assertSame(reported, runtime.reset { now + hour }.fatal)
    }

    @Test
    fun `a reset notes a seed's age only once its generation is published`() {
        val runtime = runtime(SeedSource.of { ByteArrayInputStream(seed2Bytes) }, policy = RevoktPolicy.STRICT)
        val past = now + 400L * 24 * hour

        fun reported() =
            runtime
                .diagnostics()
                .filter { it.code == DiagnosticCode.SEED_PAST_REJECT_THRESHOLD }
                .map { it.dataset }
        start(runtime)
        assertEquals(emptyList(), reported(), "fresh at start()")
        runtime.failPublish(IllegalStateException("hook"), exposed = false)
        assertNotNull(runtime.reset { past }.failure)
        assertEquals(emptyList(), reported(), "nobody was served the reset's candidate")
        assertNull(runtime.reset { past }.failure)
        assertTrue(Dataset.CRLITE in reported(), "${reported()}")
    }

    @Test
    fun `a reset notes both seeds' ages before a fatal logger can end it`() {
        val strict = RevoktPolicy.STRICT.newBuilder()
        for (d in listOf(Dataset.CRLITE, Dataset.ONECRL)) strict.fireStaleAfter(d, Duration.ofDays(30))
        val reported = OutOfMemoryError("logger")
        val failing =
            RevoktLogger { _, message, _ -> if ("SEED_PAST_REJECT_THRESHOLD" in message) throw reported }
        val seed = SeedSource.of { ByteArrayInputStream(seed2Bytes) }
        val runtime = runtime(seed, policy = strict.build(), logger = failing)
        start(runtime)
        assertSame(reported, runtime.reset { now + 400L * 24 * hour }.fatal)
        assertEquals(
            setOf<Dataset?>(Dataset.CRLITE, Dataset.ONECRL),
            runtime
                .diagnostics()
                .filter { it.code == DiagnosticCode.SEED_PAST_REJECT_THRESHOLD }
                .map { it.dataset }
                .toSet(),
        )
    }

    /** The reset failed with [thrown]: itself when fatal, else as the cause. */
    private fun assertFailure(
        failure: Throwable?,
        fatal: Throwable?,
        thrown: Throwable,
        what: String,
    ) {
        if (thrown is OutOfMemoryError) {
            assertSame(thrown, failure, what)
            assertSame(thrown, fatal, what)
        } else {
            assertSame(thrown, assertIs<IllegalStateException>(failure, what).cause, what)
            assertNull(fatal, what)
        }
    }

    // The carried ONECRL part.

    @Test
    fun `a start whose CRLite publish throws before it is readable still publishes the staged OneCRL part`() {
        val runtime = runtime(SeedSource.of { ByteArrayInputStream(seed2Bytes) })
        runtime.failPublish(IllegalStateException("hook"), exposed = false)
        start(runtime)
        val engine = runtime.engine as TestEngine
        assertEquals("$oneTs", runtime.dataset(Dataset.ONECRL)?.generationId, "the carry was not acknowledged")
        val served = listOfNotNull(runtime.handle()?.generationId)
        assertEquals(engine.prepared.size - served.size, engine.closed.size, "each unpublished candidate, once")
    }

    @Test
    fun `a start whose CRLite publish throws a fatal error publishes nothing after it`() {
        val runtime = runtime(SeedSource.of { ByteArrayInputStream(seed2Bytes) })
        val hook = OutOfMemoryError("hook")
        runtime.failPublish(hook, exposed = false)
        assertSame(hook, runtime.startTaskWithSync(runtime.startSeed(false, now)) { now }.fatal)
        assertNull(runtime.handle())
        assertNull(runtime.dataset(Dataset.ONECRL)?.generationId)
        val engine = runtime.engine as TestEngine
        assertEquals(engine.prepared, engine.closed)
    }

    private val seed2Bytes: ByteArray by lazy { seed2().bytes() }
}

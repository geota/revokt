// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt

import dev.revokt.clubcard.RevoktInternalApi
import dev.revokt.clubcard.api.ClubcardFilters
import dev.revokt.clubcard.port.CrliteClubcard
import dev.revokt.clubcard.port.CrliteKey
import dev.revokt.clubcard.port.CrliteStatus
import dev.revokt.clubcard.port.IssuerSpkiHash
import dev.revokt.clubcard.port.LogId
import dev.revokt.clubcard.port.LogTimestamp
import dev.revokt.clubcard.port.Timestamp
import okio.ByteString.Companion.decodeHex
import org.junit.jupiter.api.DynamicTest
import org.junit.jupiter.api.TestFactory
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** `KotlinRevocationEngine` (spec §3.2, §6, #90) over the committed `corpus/clubcard` generations. */
@OptIn(RevoktTestingApi::class, RevoktInternalApi::class)
class KotlinRevocationEngineTest {
    private class Golden(
        val line: String,
        val query: CrliteQuery,
        val oracle: String,
    )

    /** `issuer \t serial \t log:ts[,…] \t Good|Revoked|NotCovered|NotEnrolled`, recorded by `clubcard-crlite 0.6.2`. */
    private fun goldens(entry: String): List<Golden> =
        ClubcardCorpus.file("$entry/goldens.tsv").readLines().filter { it.isNotEmpty() && !it.startsWith("#") }.map {
            val fields = it.split('\t')
            Golden(it, query(fields[0], fields[1], fields[2]), fields[3])
        }

    private fun query(
        issuer: String,
        serial: String,
        scts: String,
    ): CrliteQuery =
        CrliteQuery
            .Builder()
            .issuerSpkiHash(issuer.decodeHex().toByteArray())
            .serial(serial.decodeHex().toByteArray())
            .scts(
                scts.split(',').filter { it.isNotEmpty() }.map { sct ->
                    val (log, ts) = sct.split(':')
                    CrliteSct
                        .Builder()
                        .logId(log.decodeHex().toByteArray())
                        .timestampMillis(ts.toULong().toLong())
                        .build()
                },
            ).build()

    private val oracleResult =
        mapOf(
            "Good" to CrliteQueryResult.NOT_REVOKED,
            "Revoked" to CrliteQueryResult.REVOKED,
            "NotCovered" to CrliteQueryResult.NOT_COVERED,
            "NotEnrolled" to CrliteQueryResult.NOT_ENROLLED,
        )

    /** A single-filter generation answers as `clubcard-crlite` does, except that no SCTs is `NO_SCTS` (§3.2's class). */
    private fun expected(golden: Golden): CrliteQueryResult =
        if (golden.query.scts.isEmpty()) {
            assertEquals("NotCovered", golden.oracle, "an SCT-less query reaches no filter: ${golden.line}")
            CrliteQueryResult.NO_SCTS
        } else {
            oracleResult.getValue(golden.oracle)
        }

    private fun prepared(generation: GenerationFiles): PreparedGeneration = KotlinRevocationEngine().prepare(generation)

    private val v3Full = "compat-full/20261017-1-compat.filter"
    private val v3Delta = "compat-delta/20261021-1-compat.filter.delta"
    private val v4Delta = "compat-delta/20261021-1-compat.filter.delta.v4"
    private val v3Synthetic = "synthetic/synthetic.v3.filter"
    private val v4Synthetic = "synthetic/synthetic.v4.filter"

    @TestFactory
    fun `a single-filter generation answers every recorded golden`(): List<DynamicTest> =
        listOf(
            Triple("compat-full", FilterFormat.V3, v3Full),
            Triple("compat-delta", FilterFormat.V3, v3Delta),
            Triple("compat-delta", FilterFormat.V4, v4Delta),
            Triple("synthetic", FilterFormat.V3, v3Synthetic),
            Triple("synthetic", FilterFormat.V4, v4Synthetic),
        ).map { (entry, format, path) ->
            DynamicTest.dynamicTest("$path as $format") {
                val generation = prepared(ClubcardCorpus.generation("g", format, path))
                val goldens = goldens(entry)
                val mismatches =
                    goldens.mapNotNull { g ->
                        generation.query(g.query).takeIf { it != expected(g) }?.let { "${g.line} -> $it" }
                    }
                assertTrue(
                    mismatches.isEmpty(),
                    "${mismatches.size} of ${goldens.size}; first: ${mismatches.firstOrNull()}",
                )
            }
        }

    private val decoded = HashMap<String, CrliteClubcard>()

    /** Each filter's own answer, from the port that the goldens test above checks against the oracle. */
    private fun perFilter(
        path: String,
        q: CrliteQuery,
    ): CrliteStatus =
        decoded.getOrPut(path) { ClubcardFilters.decode(ClubcardCorpus.file(path).readBytes()) }.contains(
            CrliteKey(IssuerSpkiHash(q.issuerSpkiHash.decodeToKey()), q.serial.decodeToKey()),
            q.scts.map { LogTimestamp(LogId(it.logId.decodeToKey()), Timestamp(it.timestampMillis)) },
        )

    private fun ByteArray.decodeToKey() = okio.ByteString.of(*this)

    /** Spec §6.2's aggregate over per-filter answers, written out independently of the engine. */
    private fun aggregate(statuses: List<CrliteStatus>): CrliteQueryResult {
        val covering = statuses.filter { it != CrliteStatus.NOT_COVERED }
        return when {
            covering.isEmpty() -> CrliteQueryResult.NOT_COVERED
            CrliteStatus.REVOKED in covering -> CrliteQueryResult.REVOKED
            CrliteStatus.GOOD in covering -> CrliteQueryResult.NOT_REVOKED
            else -> CrliteQueryResult.NOT_ENROLLED
        }
    }

    /**
     * Both name orders of each pair (the engine consults filters in name order), so a later filter's `REVOKED` overrides
     * an earlier `GOOD`: the delta-revokes-what-the-full-calls-good case.
     */
    @TestFactory
    fun `a full and a delta aggregate as spec 6_2 says, in either order`(): List<DynamicTest> =
        listOf(
            Triple(FilterFormat.V3, listOf(v3Full, v3Delta), listOf("compat-full", "compat-delta")),
            Triple(FilterFormat.V3, listOf(v3Delta, v3Full), listOf("compat-full", "compat-delta")),
            Triple(FilterFormat.V4, listOf(v4Synthetic, v4Delta), listOf("synthetic", "compat-delta")),
            Triple(FilterFormat.V4, listOf(v4Delta, v4Synthetic), listOf("synthetic", "compat-delta")),
        ).map { (format, paths, entries) ->
            DynamicTest.dynamicTest("$paths") {
                val generation = prepared(ClubcardCorpus.generation("g", format, *paths.toTypedArray()))
                val queries = entries.flatMap { goldens(it) }.map { it.query }.filter { it.scts.isNotEmpty() }
                val statuses = queries.map { q -> paths.map { perFilter(it, q) } }
                if (paths == listOf(v3Delta, v3Full)) {
                    assertTrue(
                        listOf(CrliteStatus.GOOD, CrliteStatus.REVOKED) in statuses,
                        "a later filter revokes what an earlier one calls good",
                    )
                }
                val answers = queries.zip(statuses).map { (q, st) -> generation.query(q) to aggregate(st) }
                val mismatches = queries.zip(answers).filter { (_, a) -> a.first != a.second }
                assertTrue(
                    mismatches.isEmpty(),
                    "${mismatches.size} of ${queries.size}; first: ${mismatches.firstOrNull()}",
                )
                val seen = answers.map { it.first }.toSet()
                assertTrue(
                    seen.containsAll(
                        listOf(CrliteQueryResult.REVOKED, CrliteQueryResult.NOT_REVOKED, CrliteQueryResult.NOT_COVERED),
                    ),
                    "the queries exercise the aggregate: $seen",
                )
            }
        }

    private val anyQuery: CrliteQuery by lazy { goldens("compat-full").first { it.oracle == "Revoked" }.query }

    @Test
    fun `precedence is closed or discarded, then no SCTs, then the aggregate`() {
        val noScts = anyQuery.newBuilder().scts(emptyList()).build()
        val engine = KotlinRevocationEngine()
        val files = ClubcardCorpus.generation("g", FilterFormat.V3, v3Full)
        val generation = engine.prepare(files)
        assertEquals(CrliteQueryResult.REVOKED, generation.query(anyQuery))
        assertEquals(CrliteQueryResult.NO_SCTS, generation.query(noScts))
        val discarded = engine.prepare(files).also { it.close() }
        assertEquals(CrliteQueryResult.ENGINE_ERROR, discarded.query(anyQuery))
        assertEquals(CrliteQueryResult.ENGINE_ERROR, discarded.query(noScts), "discarded before no SCTs")
        engine.close()
        assertEquals(CrliteQueryResult.ENGINE_ERROR, generation.query(anyQuery))
        assertEquals(CrliteQueryResult.ENGINE_ERROR, generation.query(noScts), "closed before no SCTs")
        engine.close()
    }

    @Test
    fun `coverage end is the latest high of any filter, clamped for an open-ended window`() {
        fun highs(vararg paths: String) =
            paths.flatMap { p -> ClubcardCorpus.coverage(ClubcardCorpus.file(p).readBytes()).values.map { it.high } }
        val real = highs(v3Full, v3Delta).max()
        assertTrue(real < Long.MAX_VALUE.toULong())
        assertEquals(
            real.toLong(),
            prepared(ClubcardCorpus.generation("g", FilterFormat.V3, v3Full, v3Delta)).coverageEndMillis,
        )
        // The synthetic filter has a window up to u64::MAX: unsigned it is the latest, and it reads as Long.MAX_VALUE.
        assertEquals(ULong.MAX_VALUE, highs(v4Synthetic, v4Delta).max())
        val open = prepared(ClubcardCorpus.generation("g", FilterFormat.V4, v4Delta, v4Synthetic))
        assertEquals(Long.MAX_VALUE, open.coverageEndMillis)
    }

    @Test
    fun `a generation with no filters covers nothing`() {
        val generation = prepared(ClubcardCorpus.generation("empty", FilterFormat.V3, emptyMap()))
        assertNull(generation.coverageEndMillis)
        assertEquals(CrliteQueryResult.NOT_COVERED, generation.query(anyQuery))
    }

    @Test
    fun `generations of one engine are independent - answers, coverage end and discard, even with one id`() {
        val engine = KotlinRevocationEngine()
        val first = engine.prepare(ClubcardCorpus.generation("g", FilterFormat.V3, v3Full))
        val shortEnd = assertNotNull(first.coverageEndMillis)
        val second = engine.prepare(ClubcardCorpus.generation("g", FilterFormat.V4, v4Synthetic))
        assertEquals("g" to "g", first.generationId to second.generationId)
        assertEquals(CrliteQueryResult.REVOKED, first.query(anyQuery))
        assertEquals(CrliteQueryResult.NOT_COVERED, second.query(anyQuery))
        assertEquals(shortEnd to Long.MAX_VALUE, first.coverageEndMillis to second.coverageEndMillis)
        second.close()
        second.close()
        assertEquals(CrliteQueryResult.ENGINE_ERROR, second.query(anyQuery))
        assertEquals(CrliteQueryResult.REVOKED, first.query(anyQuery), "discarding one leaves the other")
    }

    @Test
    fun `after the engine's close every generation it prepared answers ENGINE_ERROR`() {
        val noScts = anyQuery.newBuilder().scts(emptyList()).build()
        val engine = KotlinRevocationEngine()
        val generation = ClubcardCorpus.generation("g", FilterFormat.V3, v3Full)
        val first = engine.prepare(generation)
        val second = engine.prepare(generation)
        assertEquals(CrliteQueryResult.REVOKED, first.query(anyQuery))
        assertEquals(CrliteQueryResult.REVOKED, second.query(anyQuery))
        engine.close()
        for (prepared in listOf(first, second)) {
            assertEquals(CrliteQueryResult.ENGINE_ERROR, prepared.query(anyQuery))
            assertEquals(CrliteQueryResult.ENGINE_ERROR, prepared.query(noScts), "closed before no SCTs")
        }
    }

    @Test
    fun `a corrupt generation throws from prepare and an earlier one still answers`() {
        val engine = KotlinRevocationEngine()
        val earlier = engine.prepare(ClubcardCorpus.generation("earlier", FilterFormat.V3, v3Full))
        val bytes = ClubcardCorpus.file(v3Full).readBytes()
        val corrupt =
            ClubcardCorpus
                .generation("corrupt", FilterFormat.V3, mapOf("f" to bytes))
                .newBuilder()
                .file("f", bytes.copyOf(bytes.size / 2))
                .build()
        assertTrue("malformed" in assertFailsWith<IllegalArgumentException> { engine.prepare(corrupt) }.message!!)
        val unknownPrefix =
            ClubcardCorpus
                .generation("bad-prefix", FilterFormat.V3, mapOf("f" to bytes))
                .newBuilder()
                .file("f", byteArrayOf(9, 0) + bytes.copyOfRange(2, bytes.size))
                .build()
        assertFailsWith<IllegalArgumentException> { engine.prepare(unknownPrefix) }
        assertEquals(CrliteQueryResult.REVOKED, earlier.query(anyQuery))
    }

    @Test
    fun `each filter decodes by its own prefix, whatever the declared format`() {
        val queries = goldens("synthetic").map { it.query }
        val asV4 = prepared(ClubcardCorpus.generation("v4", FilterFormat.V4, v4Synthetic))
        val asV3 = prepared(ClubcardCorpus.generation("v4-declared-v3", FilterFormat.V3, v4Synthetic))
        assertEquals(queries.map { asV4.query(it) }, queries.map { asV3.query(it) })
    }

    @Test
    fun `a throwing hook in the test seam is an engine error, not a throw`() {
        val engine = KotlinRevocationEngine(0) { error("hook") }
        val generation = engine.prepare(ClubcardCorpus.generation("g", FilterFormat.V3, v3Full))
        assertEquals(CrliteQueryResult.ENGINE_ERROR, generation.query(anyQuery))
    }

    @Test
    fun `formats is read-only and names v3 and v4 only`() {
        val formats = KotlinRevocationEngine().formats
        assertEquals(setOf(FilterFormat.V3, FilterFormat.V4), formats)
        assertFailsWith<UnsupportedOperationException> { (formats as MutableSet<FilterFormat>).clear() }
    }

    @Test
    fun `an interrupt ends the drain wait and stays set`() {
        Thread.currentThread().interrupt()
        val started = System.nanoTime()
        dev.revokt.engine.crlite
            .awaitDrain(kotlinx.coroutines.CompletableDeferred(), 5_000)
        assertTrue(Thread.interrupted(), "the interrupt is restored")
        assertTrue(System.nanoTime() - started < 2_000_000_000, "the wait ended early")
        val done = kotlinx.coroutines.CompletableDeferred<Unit>().also { it.complete(Unit) }
        dev.revokt.engine.crlite
            .awaitDrain(done, 5_000)
        assertTrue(!Thread.interrupted())
    }

    @Test
    fun `prepare throws after close, and close is idempotent`() {
        val engine = KotlinRevocationEngine()
        engine.close()
        engine.close()
        assertFailsWith<IllegalStateException> {
            engine.prepare(ClubcardCorpus.generation("g", FilterFormat.V3, v3Full))
        }
    }

    @Test
    fun `concurrent queries on two generations of one engine never mix, and close refuses later ones`() {
        val engine = KotlinRevocationEngine()
        val old = engine.prepare(ClubcardCorpus.generation("old", FilterFormat.V3, v3Full, v3Delta))
        val new = engine.prepare(ClubcardCorpus.generation("new", FilterFormat.V4, v4Synthetic, v4Delta))
        val queries = (goldens("compat-full") + goldens("synthetic")).map { it.query }.filter { it.scts.isNotEmpty() }
        val expected = mapOf(old to queries.map(old::query), new to queries.map(new::query))
        val differing = expected.getValue(old).zip(expected.getValue(new)).count { (a, b) -> a != b }
        assertTrue(differing > 100, "the generations disagree often enough to tell")

        val threads = 8
        val pool = Executors.newFixedThreadPool(threads)
        val start = CountDownLatch(1)
        val rounds = CountDownLatch(threads)
        val stop = AtomicBoolean(false)
        val closeStarted = AtomicBoolean(false)
        val bad = ConcurrentLinkedQueue<String>()
        try {
            repeat(threads) { t ->
                pool.execute {
                    val generation = if (t % 2 == 0) old else new
                    val answers = expected.getValue(generation)
                    start.await()
                    var i = t
                    while (!stop.get()) {
                        val k = i++ % queries.size
                        val r = generation.query(queries[k])
                        val refused = r == CrliteQueryResult.ENGINE_ERROR && closeStarted.get()
                        if (r != answers[k] && !refused) bad += "$generation, $k: $r"
                        if (i == t + queries.size) rounds.countDown()
                    }
                }
            }
            start.countDown()
            assertTrue(rounds.await(30, TimeUnit.SECONDS), "every thread asked every query")
            closeStarted.set(true)
            engine.close()
            for (g in listOf(old, new)) assertEquals(CrliteQueryResult.ENGINE_ERROR, g.query(queries[0]))
        } finally {
            stop.set(true)
            pool.shutdown()
            assertTrue(pool.awaitTermination(10, TimeUnit.SECONDS))
        }
        assertTrue(bad.isEmpty(), "${bad.size} answers were not the queried generation's; first: ${bad.firstOrNull()}")
    }

    /** Closes [engine] on a thread of its own, so that a close() that never returns fails the test, not hangs it. */
    private fun closeInTime(engine: KotlinRevocationEngine) {
        val closing = FutureTask<Unit> { engine.close() }
        Thread(closing).apply { isDaemon = true }.start()
        closing.get(10, TimeUnit.SECONDS)
    }

    /** Spins until [condition] holds, failing after 5 s instead of hanging on an engine that never gets there. */
    private fun spinUntil(
        what: String,
        condition: () -> Boolean,
    ) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (!condition()) {
            assertTrue(System.nanoTime() < deadline, "not reached in time: $what")
            Thread.onSpinWait()
        }
    }

    /** An engine whose queries block in [hook] once [armed] is set, with a [drainMillis] drain limit. */
    private class Blocking(
        drainMillis: Long,
    ) {
        val armed = AtomicBoolean(false)
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val engine =
            KotlinRevocationEngine(drainMillis) {
                if (armed.compareAndSet(true, false)) {
                    entered.countDown()
                    release.await()
                }
            }
    }

    @Test
    fun `any throw of an evaluation answers ENGINE_ERROR, and only a fatal error leaves the query`() {
        lateinit var thrown: Throwable
        val engine = KotlinRevocationEngine(1_000) { throw thrown }
        val prepared = engine.prepare(ClubcardCorpus.generation("g", FilterFormat.V3, v3Full))
        for (t in listOf(IllegalStateException("hook"), StackOverflowError("hook"), InterruptedException("hook"))) {
            thrown = t
            assertEquals(CrliteQueryResult.ENGINE_ERROR, prepared.query(anyQuery), "$t")
            assertEquals(t is InterruptedException, Thread.interrupted(), "the interrupt is kept: $t")
        }
        val oom = OutOfMemoryError("hook")
        thrown = oom
        assertSame(oom, assertFailsWith<OutOfMemoryError> { prepared.query(anyQuery) })
        engine.close()
    }

    @Test
    fun `close stops waiting at the drain limit, and the late query answers ENGINE_ERROR`() {
        val b = Blocking(drainMillis = 200)
        val prepared = b.engine.prepare(ClubcardCorpus.generation("g", FilterFormat.V3, v3Full))
        val pool = Executors.newSingleThreadExecutor()
        try {
            b.armed.set(true)
            val inFlight = pool.submit<CrliteQueryResult> { prepared.query(anyQuery) }
            assertTrue(b.entered.await(5, TimeUnit.SECONDS))
            val started = System.nanoTime()
            closeInTime(b.engine)
            val waitedMillis = (System.nanoTime() - started) / 1_000_000
            assertTrue(waitedMillis in 150..4_000, "close() waited about the drain limit: $waitedMillis ms")
            b.release.countDown()
            assertEquals(CrliteQueryResult.ENGINE_ERROR, inFlight.get(5, TimeUnit.SECONDS))
        } finally {
            b.release.countDown()
            pool.shutdownNow()
        }
    }

    @Test
    fun `close waits for an in-flight query, which keeps its real answer`() {
        val b = Blocking(drainMillis = 10_000)
        val prepared = b.engine.prepare(ClubcardCorpus.generation("g", FilterFormat.V3, v3Full))
        val pool = Executors.newSingleThreadExecutor()
        val closer = Thread { b.engine.close() }
        try {
            b.armed.set(true)
            val inFlight = pool.submit<CrliteQueryResult> { prepared.query(anyQuery) }
            assertTrue(b.entered.await(5, TimeUnit.SECONDS))
            closer.start()
            // Refused from the moment close() starts; the wait for the parked query is what keeps the closer alive.
            spinUntil("queries are refused") { prepared.query(anyQuery) == CrliteQueryResult.ENGINE_ERROR }
            spinUntil("a timed wait") { closer.state == Thread.State.TIMED_WAITING || !closer.isAlive }
            assertTrue(closer.isAlive, "close() waits while a query is in flight")
            b.release.countDown()
            assertEquals(CrliteQueryResult.REVOKED, inFlight.get(5, TimeUnit.SECONDS))
            closer.join(5_000)
            assertTrue(!closer.isAlive)
        } finally {
            b.release.countDown()
            pool.shutdownNow()
        }
    }

    @Test
    fun `close on an interrupted thread closes the engine without throwing and keeps the interrupt`() {
        val b = Blocking(drainMillis = 10_000)
        val prepared = b.engine.prepare(ClubcardCorpus.generation("g", FilterFormat.V3, v3Full))
        val pool = Executors.newSingleThreadExecutor()
        try {
            b.armed.set(true)
            val inFlight = pool.submit<CrliteQueryResult> { prepared.query(anyQuery) }
            assertTrue(b.entered.await(5, TimeUnit.SECONDS))
            Thread.currentThread().interrupt()
            b.engine.close()
            assertTrue(Thread.interrupted(), "the interrupt is kept")
            assertEquals(CrliteQueryResult.ENGINE_ERROR, prepared.query(anyQuery))
            b.release.countDown()
            assertEquals(CrliteQueryResult.ENGINE_ERROR, inFlight.get(5, TimeUnit.SECONDS))
        } finally {
            Thread.interrupted()
            b.release.countDown()
            pool.shutdownNow()
        }
    }

    @Test
    fun `the seam's value types compare by content`() {
        val sct = anyQuery.scts.first()
        assertEquals(sct, sct.newBuilder().build())
        assertNotEquals(sct, sct.newBuilder().timestampMillis(sct.timestampMillis + 1).build())
        assertEquals(anyQuery, anyQuery.newBuilder().build())
        assertEquals(anyQuery.hashCode(), anyQuery.newBuilder().build().hashCode())
        assertNotEquals(anyQuery, anyQuery.newBuilder().serial(byteArrayOf(1)).build())
    }
}

// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.upki

import dev.revokt.ClubcardCorpus
import dev.revokt.CrliteQuery
import dev.revokt.CrliteQueryResult
import dev.revokt.FilterFormat
import dev.revokt.GenerationFiles
import dev.revokt.KotlinRevocationEngine
import dev.revokt.PreparedGeneration
import dev.revokt.RevocationEngine
import dev.revokt.RevoktInternalApi
import dev.revokt.upki.UpkiFixtures.query
import dev.revokt.upki.UpkiFixtures.sct
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The cross-engine comparison ([CrossEngine], #142) against stub engines: a seeded disagreement fails it, named. */
class CrossEngineTest {
    /** An engine that answers as [inner] but [answer] for [target]; or one whose `prepare` throws, when [refuse]. */
    private class Stub(
        private val inner: RevocationEngine,
        private val target: CrliteQuery? = null,
        private val answer: (CrliteQueryResult) -> CrliteQueryResult = { it },
        private val refuse: Boolean = false,
    ) : RevocationEngine by inner {
        override val name: String get() = "stub"

        override fun prepare(generation: GenerationFiles): PreparedGeneration {
            require(!refuse) { "refused" }
            val prepared = inner.prepare(generation)
            return object : PreparedGeneration by prepared {
                override fun query(q: CrliteQuery): CrliteQueryResult =
                    prepared.query(q).let { if (q == target) answer(it) else it }
            }
        }
    }

    private val generation = ClubcardCorpus.generation("full", FilterFormat.V3, FULL)

    /** The compat-full goldens' queries: real issuers and serials, `REVOKED` and `NOT_REVOKED` among the answers. */
    private val queries: List<CrliteQuery> =
        ClubcardCorpus.file("compat-full/goldens.tsv").readLines().filter { it.isNotBlank() }.map { row ->
            val f = row.split('\t')
            CrliteQuery
                .Builder()
                .issuerSpkiHash(f[0].hexToByteArray())
                .serial(f[1].hexToByteArray())
                .scts(
                    f[2].split(',').filter { it.isNotEmpty() }.map {
                        val (log, ts) = it.split(':')
                        dev.revokt.CrliteSct
                            .Builder()
                            .logId(log.hexToByteArray())
                            .timestampMillis(ts.toULong().toLong())
                            .build()
                    },
                ).build()
        }

    private fun compare(stub: (KotlinRevocationEngine) -> RevocationEngine): CrossEngine.Outcome =
        KotlinRevocationEngine().use { a ->
            KotlinRevocationEngine().use { b -> CrossEngine.compare("full", generation, a, stub(b), queries) }
        }

    @Test
    fun `the Kotlin engine agrees with itself on every class`() {
        val outcome = assertIs<CrossEngine.Compared>(compare { it })
        assertEquals(emptyList(), CrossEngine.failures(listOf(outcome)))
        assertEquals(queries.size, outcome.agreed.values.sum())
        assertEquals(
            setOf(CrossEngine.Answer.REVOKED, CrossEngine.Answer.NOT_REVOKED, CrossEngine.Answer.NON_ANSWER),
            outcome.agreed.keys,
        )
    }

    @Test
    fun `a stub engine that flips one answer fails the suite with the query named`() {
        val revoked =
            KotlinRevocationEngine().use { e ->
                e.prepare(generation).use { p -> queries.first { p.query(it) == CrliteQueryResult.REVOKED } }
            }
        val outcome = compare { Stub(it, revoked, { CrliteQueryResult.NOT_REVOKED }) }
        val failures = CrossEngine.failures(listOf(outcome))
        assertEquals(1, failures.size, "$failures")
        assertEquals("full: $revoked: kotlin REVOKED, stub NOT_REVOKED", failures.single())
    }

    @Test
    fun `NOT_COVERED, NOT_ENROLLED and NO_SCTS are one class, and NO_DATA and ENGINE_ERROR are not in it`() {
        val nonAnswer =
            KotlinRevocationEngine().use { e ->
                e.prepare(generation).use { p -> queries.first { p.query(it) == CrliteQueryResult.NOT_ENROLLED } }
            }
        for (other in listOf(CrliteQueryResult.NOT_COVERED, CrliteQueryResult.NO_SCTS)) {
            assertEquals(emptyList(), CrossEngine.failures(listOf(compare { Stub(it, nonAnswer, { other }) })))
        }
        for (other in listOf(
            CrliteQueryResult.NO_DATA,
            CrliteQueryResult.ENGINE_ERROR,
            CrliteQueryResult.NOT_REVOKED,
        )) {
            val failures = CrossEngine.failures(listOf(compare { Stub(it, nonAnswer, { other }) }))
            assertEquals(listOf("full: $nonAnswer: kotlin NOT_ENROLLED, stub $other"), failures)
        }
    }

    @Test
    fun `ENGINE_ERROR on both engines is still a failure`() {
        val q = queries.first()
        val outcome =
            KotlinRevocationEngine().use { a ->
                KotlinRevocationEngine().use { b ->
                    val error = { _: CrliteQueryResult -> CrliteQueryResult.ENGINE_ERROR }
                    CrossEngine.compare("full", generation, Stub(a, q, error), Stub(b, q, error), queries)
                }
            }
        assertEquals(1, CrossEngine.failures(listOf(outcome)).size)
    }

    @Test
    fun `a generation one engine refuses is recorded as FAILED-vs-loaded, never compared or failed`() {
        val outcome = assertIs<CrossEngine.Refused>(compare { Stub(it, refuse = true) })
        assertEquals("kotlin", outcome.loaded)
        assertEquals(setOf("stub"), outcome.failed.keys)
        assertEquals(emptyList(), CrossEngine.failures(listOf(outcome)))
        assertTrue(outcome.toString().startsWith("full: FAILED-vs-loaded: stub FAILED ("), outcome.toString())
    }

    @Test
    fun `a generation every engine refuses fails the suite`() {
        val outcome =
            KotlinRevocationEngine().use { a ->
                KotlinRevocationEngine().use { b ->
                    CrossEngine.compare("full", generation, Stub(a, refuse = true), Stub(b, refuse = true), queries)
                }
            }
        val refused = assertIs<CrossEngine.Refused>(outcome)
        assertNull(refused.loaded)
        assertEquals(listOf(refused.toString()), CrossEngine.failures(listOf(outcome)))
    }

    @Test
    fun `the classes are spec 3_2's`() {
        assertEquals(CrossEngine.Answer.NON_ANSWER, CrossEngine.classOf(CrliteQueryResult.NO_SCTS))
        assertNull(CrossEngine.classOf(CrliteQueryResult.ENGINE_ERROR))
        // The upki fixtures' query reaches no filter of the full filter: the non-answer class on both engines.
        val outcome =
            KotlinRevocationEngine().use { a ->
                KotlinRevocationEngine().use { b ->
                    CrossEngine.compare("full", generation, a, b, listOf(query(), query(sct(1, 1))))
                }
            }
        assertEquals(
            listOf(CrliteQueryResult.NO_SCTS, CrliteQueryResult.NOT_COVERED),
            assertIs<CrossEngine.Compared>(outcome).first.second,
        )
    }

    private companion object {
        const val FULL = "compat-full/20261017-1-compat.filter"
    }
}

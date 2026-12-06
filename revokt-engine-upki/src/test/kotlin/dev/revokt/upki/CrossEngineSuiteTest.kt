// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.upki

import dev.revokt.ClubcardCorpus
import dev.revokt.CrliteQuery
import dev.revokt.CrliteQueryResult
import dev.revokt.CrliteSct
import dev.revokt.EngineProbes
import dev.revokt.FilterFormat
import dev.revokt.GenerationFiles
import dev.revokt.KotlinRevocationEngine
import dev.revokt.ProbeResult
import dev.revokt.RevocationEngine
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLogger
import dev.revokt.clubcard.api.ClubcardFilters
import okio.ByteString
import okio.ByteString.Companion.toByteString
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.nio.file.Path
import java.nio.file.Paths
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * The cross-engine suite (test-plan.md §9 and §9.3, #142): the chain corpus × the generations, against the Kotlin engine
 * and the upki engine, under spec §3.2's equivalence classes. Nightly only (`-Prevokt.native`, the `native` job).
 *
 * - **Generations**: Mozilla's `compat` full filter of 2026-10-17 alone and with its delta of 2026-10-21
 *   (`corpus/clubcard`), each on two legs: (i) the v3 filters as served, both engines reading them directly; (iii) the
 *   same re-encoded as v4 by `revokt-oracle transcode`. The `index.bin` of each is written by revokt's own writer, so
 *   none needs the §3.2 selection-equivalence check, which is for the generations whose index revokt did not write
 *   (leg (ii), #148).
 * - **Queries**: every row of the committed `compat-full` and `compat-delta` goldens (real issuers and serials, the
 *   full filter's 24 exception serials among them) and, with the large corpus (`-Prevokt.corpus`), every CT seed leaf
 *   of an index issuer ([CtSeedQueries]), each extracted once by revokt's parser and handed to both engines.
 * - **Checks**: the engine probes on every generation against each engine; any class disagreement or `ENGINE_ERROR`
 *   fails ([CrossEngine]); a generation one engine refuses is recorded as `FAILED`-vs-loaded (spec §6.3); and the
 *   Kotlin engine's finer split of the non-answer class (`NOT_COVERED`, `NOT_ENROLLED`, `NO_SCTS`) is compared against
 *   `clubcard-crlite`'s own statuses through `revokt-oracle`, aggregated over the generation's filters by spec §6.2.
 */
class CrossEngineSuiteTest {
    @TempDir lateinit var work: Path

    private val library: Path = Paths.get(property("revokt.upkiShim"))
    private val oracle by lazy { RevoktOracle(Paths.get(property("revokt.oracle")), work) }
    private val corpus: File? = System.getProperty("revokt.corpus")?.takeIf { it.isNotEmpty() }?.let(::File)

    private fun property(name: String): String = checkNotNull(System.getProperty(name)) { "$name not set" }

    /** One suite generation: its name, format and filters (name to bytes) in `index.bin` order. */
    private class Generation(
        val name: String,
        val format: FilterFormat,
        val filters: List<Pair<String, ByteArray>>,
    ) {
        val files: GenerationFiles = ClubcardCorpus.generation(name, format, filters.toMap())
    }

    private fun generations(): List<Generation> {
        val full = ClubcardCorpus.file(FULL).readBytes()
        val delta = ClubcardCorpus.file(DELTA).readBytes()
        val fullV4 = oracle.transcode(full)
        val deltaV4 = oracle.transcode(delta)
        return listOf(
            Generation("(i) v3 full", FilterFormat.V3, listOf("full" to full)),
            Generation("(i) v3 full+delta", FilterFormat.V3, listOf("full" to full, "delta" to delta)),
            Generation("(iii) v4 full", FilterFormat.V4, listOf("full" to fullV4)),
            Generation("(iii) v4 full+delta", FilterFormat.V4, listOf("full" to fullV4, "delta" to deltaV4)),
        )
    }

    /** The committed goldens' queries, then the CT seed's, distinct, in that order. */
    private fun queries(): List<CrliteQuery> {
        val committed = listOf("compat-full", "compat-delta").flatMap { goldens(it) }
        val dir = corpus
        if (dir == null) {
            println("cross-engine suite: no large corpus on this run (-Prevokt.corpus), committed queries only")
            return committed.distinct()
        }
        val seed = CtSeedQueries.extract(dir, indexKeys())
        println("cross-engine suite: $seed")
        return (committed + seed.queries.map { it.query }).distinct()
    }

    @Test
    fun `both engines agree on every query of legs (i) and (iii), and the non-answer split matches clubcard-crlite`() {
        val generations = generations()
        val queries = queries()
        val messages = mutableListOf<String>()
        val logger = RevoktLogger { _, message, _ -> messages += message }
        // clubcard-crlite's status for each query against each distinct filter, by filter content.
        val statuses = HashMap<ByteString, List<String>>()
        val results =
            KotlinRevocationEngine().use { kotlin ->
                UpkiRevocationEngine(library, work).use { upki ->
                    generations.map { g -> run(g, kotlin, upki, queries, logger, statuses) }
                }
            }
        val outcomes = results.map { it.first }
        val split = results.flatMap { it.second }
        messages.forEach(::println)
        println("cross-engine suite: ${queries.size} distinct queries\n" + CrossEngine.report(outcomes))
        val failures = CrossEngine.failures(outcomes)
        if (failures.isNotEmpty()) fail(described("cross-engine disagreements", failures))
        if (split.isNotEmpty()) fail(described("non-answer split differs from clubcard-crlite", split))
        // Every leg compared: a decode-only asymmetry on Mozilla's own filters would be news, recorded above.
        assertEquals(generations.size, outcomes.size)
        assertTrue(outcomes.any { it is CrossEngine.Compared }, "no generation compared")
    }

    /**
     * One generation: the engine probes on each engine, the comparison, and, where both engines loaded it, the split
     * mismatches against `clubcard-crlite` ([statuses] caches its answers per filter).
     */
    @Suppress("LongParameterList") // The suite's state, threaded through one generation.
    private fun run(
        g: Generation,
        kotlin: RevocationEngine,
        upki: RevocationEngine,
        queries: List<CrliteQuery>,
        logger: RevoktLogger,
        statuses: MutableMap<ByteString, List<String>>,
    ): Pair<CrossEngine.Outcome, List<String>> {
        listOf(kotlin, upki).forEach { probe(it, g, logger) }
        val outcome = CrossEngine.compare(g.name, g.files, kotlin, upki, queries)
        if (outcome !is CrossEngine.Compared) return outcome to emptyList()
        val perFilter =
            g.filters.map { (_, bytes) -> statuses.getOrPut(bytes.toByteString()) { oracle.statuses(bytes, queries) } }
        return outcome to splitMismatches(g.name, queries, outcome.first.second, perFilter)
    }

    /** The engine probes (test-plan.md §9.3) on [generation] against [engine], before any `activate`. */
    private fun probe(
        engine: RevocationEngine,
        generation: Generation,
        logger: RevoktLogger,
    ) {
        assertIs<ProbeResult.Passed>(
            EngineProbes.check(engine, generation.files, logger),
            "${generation.name} ${engine.name}",
        )
    }

    /**
     * The Kotlin engine's exact answer where both engines answered the non-answer class, against `clubcard-crlite`'s
     * statuses on each filter of the generation ([perFilter], in query order) aggregated as spec §6.2 does: `NO_SCTS`
     * with no SCT (revokt's own answer, which reaches no filter, while every filter answers `NotCovered`); else
     * `NOT_ENROLLED` when a filter covers an SCT, `NOT_COVERED` when none does. A `Good` or `Revoked` from a filter there
     * is a mismatch too.
     */
    private fun splitMismatches(
        generation: String,
        queries: List<CrliteQuery>,
        kotlin: List<CrliteQueryResult>,
        perFilter: List<List<String>>,
    ): List<String> =
        queries.indices.mapNotNull { i ->
            if (CrossEngine.classOf(kotlin[i]) != CrossEngine.Answer.NON_ANSWER) return@mapNotNull null
            val oracle = perFilter.map { it[i] }
            val expected =
                when {
                    "Revoked" in oracle || "Good" in oracle -> null
                    queries[i].scts.isEmpty() -> CrliteQueryResult.NO_SCTS.takeIf { oracle.all { it == "NotCovered" } }
                    "NotEnrolled" in oracle -> CrliteQueryResult.NOT_ENROLLED
                    else -> CrliteQueryResult.NOT_COVERED
                }
            if (expected ==
                kotlin[i]
            ) {
                null
            } else {
                "$generation: ${queries[i]}: kotlin ${kotlin[i]}, clubcard-crlite $oracle"
            }
        }

    private fun described(
        what: String,
        lines: List<String>,
    ): String =
        "${lines.size} $what:\n" + lines.take(SHOWN).joinToString("\n") +
            if (lines.size > SHOWN) "\n… and ${lines.size - SHOWN} more" else ""

    /** One committed goldens file's queries (issuer hash, serial, SCTs; the recorded status is not read). */
    private fun goldens(entry: String): List<CrliteQuery> =
        ClubcardCorpus.file("$entry/goldens.tsv").readLines().filter { it.isNotBlank() }.map { row ->
            val fields = row.split('\t')
            val scts =
                fields[2].split(',').filter { it.isNotEmpty() }.map {
                    val (log, ts) = it.split(':')
                    CrliteSct
                        .Builder()
                        .logId(log.hexToByteArray())
                        .timestampMillis(ts.toULong().toLong())
                        .build()
                }
            CrliteQuery
                .Builder()
                .issuerSpkiHash(fields[0].hexToByteArray())
                .serial(fields[1].hexToByteArray())
                .scts(scts)
                .build()
        }

    /** Every key of the full filter's and the delta's index, as hex: the index issuers. */
    @OptIn(dev.revokt.clubcard.RevoktInternalApi::class)
    private fun indexKeys(): Set<String> =
        listOf(FULL, DELTA)
            .flatMap { ClubcardFilters.decode(ClubcardCorpus.file(it).readBytes()).index.keys }
            .map { it.hex() }
            .toSet()

    private companion object {
        const val FULL = "compat-full/20261017-1-compat.filter"
        const val DELTA = "compat-delta/20261021-1-compat.filter.delta"

        /** The failures a message shows; the rest are counted. */
        const val SHOWN = 50
    }
}

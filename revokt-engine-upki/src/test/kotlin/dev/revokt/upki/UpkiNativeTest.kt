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
import dev.revokt.ProbeKind
import dev.revokt.ProbeResult
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLogger
import dev.revokt.upki.UpkiFixtures.generation
import dev.revokt.upki.UpkiFixtures.query
import dev.revokt.upki.UpkiFixtures.sct
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import kotlin.io.path.listDirectoryEntries
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * The engine over the real shim (`-Drevokt.upkiShim`, built by `buildUpkiShim`): #130's engine probes on every
 * `corpus/clubcard` generation exercise the native path (test-plan.md §9.3), with upki's own answers.
 */
class UpkiNativeTest {
    @TempDir lateinit var work: Path

    private val library: Path =
        Paths.get(checkNotNull(System.getProperty("revokt.upkiShim")) { "revokt.upkiShim not set" })

    private fun engine() = UpkiRevocationEngine(library, work)

    private val messages = mutableListOf<String>()
    private val logger = RevoktLogger { _, message, _ -> messages += message }

    @Test
    fun `the upki engine passes the engine probes on every corpus clubcard generation`() {
        // The generations EngineProbesTest runs the Kotlin engine on, with the REVOKED branch each yields.
        val corpus =
            listOf(
                listOf("compat-full/20261017-1-compat.filter") to ProbeKind.REVOKED_CANDIDATE_INVERTED,
                listOf("compat-full/20261017-1-compat.filter", "compat-delta/20261021-1-compat.filter.delta") to
                    ProbeKind.REVOKED_CANDIDATE_INVERTED,
                listOf("compat-delta/20261021-1-compat.filter.delta") to ProbeKind.REVOKED_CANDIDATE_MEMBER,
                listOf("compat-delta/20261021-1-compat.filter.delta.v4") to ProbeKind.REVOKED_CANDIDATE_MEMBER,
                listOf(UpkiFixtures.SYNTHETIC_V3) to ProbeKind.REVOKED_CANDIDATE_INVERTED,
                listOf(UpkiFixtures.SYNTHETIC_V4) to ProbeKind.REVOKED_CANDIDATE_INVERTED,
            )
        engine().use { engine ->
            for ((paths, revoked) in corpus) {
                val files = ClubcardCorpus.generation("g", FilterFormat.V3, *paths.toTypedArray())
                val passed = assertIs<ProbeResult.Passed>(EngineProbes.check(engine, files, logger), "$paths")
                assertEquals(
                    List(paths.size) { listOf(ProbeKind.ABSENT_INSIDE, ProbeKind.ABSENT_OUTSIDE) }.flatten() + revoked,
                    passed.probes.map { it.kind },
                    "$paths",
                )
                // check() closes the prepared generation: its handle is freed and its directory deleted.
                assertEquals(emptyList(), work.listDirectoryEntries(), "$paths")
            }
        }
        assertEquals(emptyList(), messages)
    }

    /** Asserts upki's answer to each golden row on a generation of the filter at [path]; the answers seen. */
    private fun replay(
        engine: UpkiRevocationEngine,
        path: String,
        rows: List<String>,
        expected: Map<String, CrliteQueryResult>,
    ): Set<CrliteQueryResult> =
        engine.prepare(ClubcardCorpus.generation("g", FilterFormat.V3, path)).use { prepared ->
            rows
                .map { row ->
                    val (q, status) = golden(row)
                    prepared.query(q).also { assertEquals(expected.getValue(status), it, "$path: $row") }
                }.toSet()
        }

    /** One goldens.tsv row: the query and clubcard-crlite's status. */
    private fun golden(row: String): Pair<CrliteQuery, String> {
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
        val q =
            CrliteQuery
                .Builder()
                .issuerSpkiHash(fields[0].hexToByteArray())
                .serial(fields[1].hexToByteArray())
                .scts(scts)
                .build()
        return q to fields[3]
    }

    @Test
    fun `upki answers every clubcard golden as the table maps clubcard-crlite's status`() {
        // Each corpus/clubcard entry's goldens.tsv: issuer hash, serial, SCTs (log:timestamp, comma-separated) and
        // clubcard-crlite 0.6.2's status for that one filter. upki's Index::check maps Revoked to REVOKED, Good to
        // NOT_REVOKED and NotEnrolled or NotCovered to NOT_COVERED, and the shim's table carries those across. The full
        // filter is decoded on every check, so its rows are sampled (every Revoked row, and one row in eight).
        val entries =
            listOf(
                Triple("synthetic", listOf(UpkiFixtures.SYNTHETIC_V3, UpkiFixtures.SYNTHETIC_V4), 1),
                Triple(
                    "compat-delta",
                    listOf(
                        "compat-delta/20261021-1-compat.filter.delta",
                        "compat-delta/20261021-1-compat.filter.delta.v4",
                    ),
                    1,
                ),
                Triple("compat-full", listOf("compat-full/20261017-1-compat.filter"), 8),
            )
        val expected =
            mapOf(
                "Revoked" to CrliteQueryResult.REVOKED,
                "Good" to CrliteQueryResult.NOT_REVOKED,
                "NotEnrolled" to CrliteQueryResult.NOT_COVERED,
                "NotCovered" to CrliteQueryResult.NOT_COVERED,
            )
        val seen = mutableSetOf<CrliteQueryResult>()
        engine().use { engine ->
            for ((entry, paths, stride) in entries) {
                val rows =
                    ClubcardCorpus
                        .file("$entry/goldens.tsv")
                        .readLines()
                        .filter { it.isNotBlank() }
                        .filterIndexed { i, row -> i % stride == 0 || row.endsWith("\tRevoked") }
                for (path in paths) seen += replay(engine, path, rows, expected)
            }
        }
        assertEquals(
            setOf(CrliteQueryResult.REVOKED, CrliteQueryResult.NOT_REVOKED, CrliteQueryResult.NOT_COVERED),
            seen,
        )
    }

    @Test
    fun `upki's own answers - NOT_COVERED with no SCTs or none in coverage, NO_DATA with no generation`() {
        engine().use { engine ->
            assertEquals(CrliteQueryResult.NO_DATA, engine.query(query(sct(1, 1))))
            engine.activate(engine.prepare(generation()))
            assertEquals(CrliteQueryResult.NOT_COVERED, engine.query(query()))
            assertEquals(CrliteQueryResult.NOT_COVERED, engine.query(query(sct(0x7f, 1))))
        }
    }

    @Test
    fun `a generation whose index the shim cannot read answers ENGINE_ERROR`() {
        engine().use { engine ->
            val prepared = engine.prepare(generation())
            val index = work.listDirectoryEntries().single().resolve("revocation/index.bin")
            Files.write(index, "notanindex".toByteArray())
            // UPKI_ERR_REVOCATION_INDEX_DECODE (75): not in the table, so ENGINE_ERROR.
            assertEquals(CrliteQueryResult.ENGINE_ERROR, prepared.query(query(sct(1, 1))))
            Files.delete(index)
            // UPKI_ERR_REVOCATION_NO_DATA (76): index.bin gone.
            assertEquals(CrliteQueryResult.NO_DATA, prepared.query(query(sct(1, 1))))
            prepared.close()
        }
    }

    @Test
    fun `the shim refuses a config it cannot read, and a library without the shim's functions is refused`() {
        val shim = PanamaUpkiShim.load(library)
        assertEquals(33, shim.configNew(work.resolve("absent.toml")).code)
        val bad = Files.writeString(work.resolve("config.toml"), "cache-dir = 1\n")
        val opened = shim.configNew(bad)
        assertEquals(32, opened.code)
        assertEquals(0L, opened.handle)
        assertTrue(library.toFile().isFile)
        assertFailsWith<IllegalArgumentException> {
            PanamaUpkiShim.load(Paths.get(System.getProperty("java.home"), "lib", System.mapLibraryName("jli")))
        }
    }

    @Test
    fun `close() frees the handles and deletes every directory`() {
        val engine = engine()
        engine.activate(engine.prepare(generation("a")))
        engine.prepare(generation("b"))
        assertEquals(2, work.listDirectoryEntries().size)
        engine.close()
        assertEquals(emptyList(), work.listDirectoryEntries())
        assertEquals(CrliteQueryResult.ENGINE_ERROR, engine.query(query(sct(1, 1))))
    }
}

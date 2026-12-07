// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.engine.walker

import dev.revokt.DerClause
import dev.revokt.FallbackReason
import dev.revokt.NoIssuerReason
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLimits
import dev.revokt.TerminalKind
import dev.revokt.VerifyResult
import dev.revokt.engine.parse.producer.ExternalCorpus
import dev.revokt.testing.RecordedFixtures
import dev.revokt.verify.JcaSignatureVerifier
import okio.ByteString
import org.junit.jupiter.api.Timeout
import java.io.File
import java.util.zip.ZipInputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Walker fixtures (at) to (aw), M2's preload (spec §7.4 "The walk", §5.1 decision steps 5 and 6, B123): the Walk column
 * in the walker-only harness, the decision columns on the JVM walker and with the fallback disabled, the step-6 cases
 * a `PRELOAD`-only walk meets, and (aw)'s replay of rows (a) to (as) with the corpus preload set loaded. The preload set
 * is injected into the candidate index; nothing here syncs it.
 */
@Timeout(120)
class WalkerPreloadTest {
    private fun walks(rows: List<WalkerFixture>): List<Walk> {
        assertTrue(rows.isNotEmpty())
        return rows.map { WalkerHarness.check(it) }
    }

    private fun preloadOnly(
        vararg path: String,
        notUsed: FallbackReason = FallbackReason.FAILED,
    ): Want =
        Want(
            PathStatus.FOUND,
            Verdicts.HONEST,
            path = path.toList(),
            notUsed = notUsed,
            terminal = TerminalKind.PRELOAD,
        )

    @Test
    fun `walker (at) a preload issuer completes the path to a snapshot root, a duplicate explored once`() {
        val rows = WalkerFixturesAtToAw.at()
        val walks = walks(rows)
        assertEquals(5, walks.size)
        // The preload's copy of a presented issuer, and of the root, is never a second candidate.
        assertEquals(listOf(2, 0, 2, 2, 2), walks.map { it.stats.candidatesExplored })
        val found = Want.found("L", "I", "R")
        WalkerDecisionRunner.check(
            listOf(
                DecisionRow(rows[0], found),
                DecisionRow(rows[1], Want.noIssuer(NoIssuerReason.NO_CANDIDATE)),
                DecisionRow(rows[2], found),
                DecisionRow(rows[3], found),
                DecisionRow(rows[4], preloadOnly("L", "I")),
            ),
        )
    }

    @Test
    fun `walker (au) a preload issuer under an unknown root is a PRELOAD path, after the fallback`() {
        val rows = WalkerFixturesAtToAw.au()
        walks(rows)
        // The harness fallback finds no path (no root of these issuers is in either set), so a PRELOAD path is reported
        // beside FAILED. The nested case reports the path to I2, I's preloaded issuer, recorded first (B143); the key is
        // I's either way. A preload issuer the issuer rules or nameConstraints refuse is no path; a presented issuer that
        // is not strict DER, whose only path is PRELOAD, is NOT_DER (B144).
        val refused = Want.noIssuer(NoIssuerReason.ALL_CANDIDATES_INVALID)
        val notDer =
            Want(
                PathStatus.NOT_DER,
                Verdicts.NOT_DER,
                walkerReason = NoIssuerReason.NO_CANDIDATE,
                notUsed = FallbackReason.FAILED,
                derClause = DerClause.BOOLEAN,
            )
        WalkerDecisionRunner.check(
            rows.map {
                when {
                    it.variant.startsWith("nested") -> DecisionRow(it, preloadOnly("L", "I", "I2"))

                    it.variant.contains("pathLenConstraint") -> DecisionRow(it, preloadOnly("LP", "I1"), honest = "I1")

                    it.variant.contains(
                        "not a CA",
                    ) || it.variant.contains("nameConstraints") -> DecisionRow(it, refused)

                    it.variant.contains("not strict DER") -> DecisionRow(it, notDer, honest = "Ins")

                    else -> DecisionRow(it, preloadOnly("L", "I"))
                }
            },
        )
        val row = rows[0]
        // A fallback that finds leaf → I → R2 for snapshot root R2 wins.
        val decision = DecisionRow(row, preloadOnly("L", "I"))
        WalkerDecisionRunner.check(
            DecisionRow(
                row,
                Want(PathStatus.FOUND, Verdicts.HONEST, usedFallback = true, path = listOf("L", "I", "R2")),
                disabled = preloadOnly("L", "I", notUsed = FallbackReason.DISABLED),
                fallback = { FakeFallback { listOf(it[0], decision.der("I"), decision.der("R2")) } },
            ),
        )
    }

    @Test
    fun `walker (au) on a trust-manager binding the PRELOAD path is Found, never NO_ISSUER`() {
        val row = WalkerFixturesAtToAw.au()[0]
        for (fallback in listOf(FakeFallback.fails(), null)) {
            val d = WalkerHarness.decide(row, fallback, platformOnly = true, harness = false)
            assertEquals(PathStatus.FOUND, d.path.status)
            assertNull(d.path.reason)
            assertNull(d.path.anchorSha256, "a PRELOAD path has no anchor")
            assertEquals(TerminalKind.PRELOAD, d.detail.terminalKind)
            assertEquals(1, d.detail.pathsFound)
            assertNull(d.detail.walkerReason, "the walk was Found")
            val reason = if (fallback == null) FallbackReason.DISABLED else FallbackReason.FAILED
            assertEquals(listOf(notUsed(reason)), d.findings)
        }
    }

    @Test
    fun `walker (au) a PRELOAD-only walk over FALLBACK_MAX_PRESENTED skips the fallback, and a throwing one fails`() {
        val row = WalkerFixturesAtToAw.au()[0]
        // Eight presented certificates unrelated to the leaf take the chain past FALLBACK_MAX_PRESENTED.
        val unrelated = WalkerFixturesAtToAw.at()[0].snapshot
        val long =
            WalkerFixture(
                row.id,
                "over FALLBACK_MAX_PRESENTED",
                row.presented + List(RevoktLimits.FALLBACK_MAX_PRESENTED) { unrelated[0] },
                row.snapshot,
                row.ok,
                row.walk,
                preload = row.preload,
            )
        val skipped = FakeFallback { error("never called") }
        val d = WalkerHarness.decide(long, skipped)
        assertEquals(PathStatus.FOUND, d.path.status)
        assertEquals(TerminalKind.PRELOAD, d.detail.terminalKind)
        assertEquals(listOf(notUsed(FallbackReason.SKIPPED)), d.findings)
        assertEquals(0, skipped.calls)

        val throws = FakeFallback.throws(IllegalStateException("builder"))
        val t = WalkerHarness.decide(row, throws)
        assertEquals(PathStatus.FOUND, t.path.status)
        assertEquals(TerminalKind.PRELOAD, t.detail.terminalKind)
        assertEquals(listOf(notUsed(FallbackReason.FAILED)), t.findings)
        assertTrue(t.buildThrew, "a thrown build is cached nowhere")
        // A fallback path that ends at no anchor is unusable: the PRELOAD path stands.
        val unanchored = FakeFallback { listOf(it[0], DecisionRow(row, preloadOnly("L", "I")).der("I")) }
        val u = WalkerHarness.decide(row, unanchored)
        assertEquals(TerminalKind.PRELOAD, u.detail.terminalKind)
        assertEquals(listOf(notUsed(FallbackReason.FAILED)), u.findings)
    }

    @Test
    fun `walker (av) a recorded PRELOAD path is dropped for the ANCHOR path, which is reported alone`() {
        val rows = WalkerFixturesAtToAw.av()
        walks(rows)
        WalkerDecisionRunner.check(rows.map { DecisionRow(it, Want.found("L", "Ib", "R"), honest = "Ib") })
    }

    @Test
    fun `walker (aw) preload candidates come last and are charged, and a spent budget drops a recorded path`() {
        val rows = WalkerFixturesAtToAw.aw()
        val walks = walks(rows)
        assertEquals(RevoktLimits.MAX_EXPLORED, walks[0].stats.candidatesExplored)
        val budget = Want.budget(FallbackReason.FAILED)
        WalkerDecisionRunner.check(
            listOf(
                DecisionRow(rows[0], budget),
                DecisionRow(rows[1], budget, honest = "P1"),
                DecisionRow(rows[2], preloadOnly("L", "P1"), honest = "P1"),
            ),
        )
    }

    @Test
    fun `walker (aw) every row (a) to (as) walks as recorded with the corpus preload set loaded`() {
        val corpus =
            ExternalCorpus.dir ?: return println("(aw) corpus replay: no large corpus on this run (-Prevokt.corpus)")
        val preload = corpusPreload(corpus)
        assertEquals(CORPUS_RECORDS, preload.size, "every record of the 2026-10-23 recording")
        assertEquals(CORPUS_RECORDS, CandidateIndex(emptyList(), preload = preload).preload.size, "every one parses")
        val rows = RecordedFixtures.all().filter { it.id !in M2_ROWS }
        assertTrue(rows.size > 100, "${rows.size} recorded cases")
        for (r in rows) {
            val f = fromRecorded(r)
            val loaded =
                WalkerFixture(
                    f.id,
                    f.variant,
                    f.presented,
                    f.snapshot,
                    f.ok,
                    f.walk,
                    f.unsupported,
                    f.label,
                    r,
                    preload,
                )
            // The Walk column alone, as (aw) states it: the decision builds a second index (1,903 parses) per case.
            WalkerHarness.check(loaded)
        }
    }

    @Test
    fun `walker (aw) the corpus preload set completes real leaves presented alone to their roots`() {
        val corpus =
            ExternalCorpus.dir ?: return println("(aw) corpus chains: no large corpus on this run (-Prevokt.corpus)")
        val preload = corpusPreload(corpus)
        val verifier = JcaSignatureVerifier()
        // The rows above never meet a preload candidate (their names are generated), so this is the clause's real
        // exercise: each committed TLS chain's leaf alone under its own root, the intermediates only in the preload.
        val found =
            TLS_CHAINS.filter { (host, size) ->
                val ders = (1..size).map { n -> resource("$host-$n") }
                val index = CandidateIndex(listOf(ders.last()), preload = preload)
                val memo = lruMap<Pair<ByteString, ByteString>, VerifyResult>(RevoktLimits.CROSS_CALL_MEMO_ENTRIES)
                val walk =
                    reconstruct(
                        listOf(index.cert(WalkerCerts.parse(ders[0]))),
                        index,
                        verifier,
                        verifier.unsupportedOids(),
                        memo,
                    )
                walk is Walk.Found && walk.path.terminal == TerminalKind.ANCHOR &&
                    walk.path.certs
                        .drop(1)
                        .dropLast(1)
                        .all { index.isPreloadBytes(it) }
            }
        println("(aw) corpus chains completed through the preload: ${found.keys}")
        assertEquals(TLS_CHAINS.keys, found.keys, "every committed chain completes through the corpus preload set")
    }

    private companion object {
        val M2_ROWS = setOf("at", "au", "av", "aw")

        /** The committed TLS chains (`HonestCorpusWalkTest`) and their sizes, leaf first, root last. */
        val TLS_CHAINS = mapOf("github.com" to 3, "letsencrypt.org" to 4, "www.google.com" to 3, "www.mozilla.org" to 3)

        fun resource(name: String): ByteArray {
            val path = "/dev/revokt/engine/parse/certs/$name.der"
            return checkNotNull(
                WalkerPreloadTest::class.java.getResourceAsStream(path),
            ) { "missing $path" }.use { it.readBytes() }
        }

        /** The intermediates collection's records in the corpus recording (references.md, "M2: intermediate preloading"). */
        const val CORPUS_RECORDS = 1_903

        /**
         * The corpus recording's preload set: each record's attachment in Mozilla's bundle, the entry named by its id,
         * one `CERTIFICATE` block each; the `<id>.meta.json` entries are not read (spec §7.4 "The bundle").
         */
        fun corpusPreload(corpus: File): List<ByteArray> {
            val zip = File(corpus, "issuer/mozilla-intermediates/security-state--intermediates.zip")
            val out = ArrayList<ByteArray>()
            ZipInputStream(zip.inputStream()).use { z ->
                generateSequence { z.nextEntry }.filterNot { it.name.endsWith(".meta.json") }.forEach { _ ->
                    out += ExternalCorpus.pemBlocks(String(z.readBytes(), Charsets.ISO_8859_1)).single()
                }
            }
            return out
        }
    }
}

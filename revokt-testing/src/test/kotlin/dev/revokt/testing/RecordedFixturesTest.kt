// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.testing

import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktTestingApi
import org.junit.jupiter.api.Timeout
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * The recorded walker fixtures and their Walk column grammar (spec §3, spec §9 "Walker fixtures"). revokt-engine's
 * `RecordedFixtureTest` runs every row against the real walker; this checks the records themselves.
 */
@OptIn(RevoktTestingApi::class)
@Timeout(60)
class RecordedFixturesTest {
    @Test
    fun `every row's Walk column parses and renders back to the same string`() {
        val rows = RecordedFixtures.all()
        assertTrue(rows.isNotEmpty())
        for (r in rows) assertEquals(r.walk, WalkColumn.parse(r.walk).render(), "$r")
    }

    @Test
    fun `the grammar renders every field in its fixed order`() {
        val column =
            WalkColumn(
                WalkColumn.Kind.FOUND,
                path = listOf("L", "I", "R"),
                leafKey = "ab".repeat(32),
                unsupportedOids = setOf("1.3.6.1.4.1.99999.91.12", "1.3.6.1.4.1.99999.91.11"),
                verifications = 3,
                maxVerifications = 4,
                candidatesExplored = 5,
            )
        val text =
            "Found(L→I→R) leafKey=${"ab".repeat(32)} " +
                "unsupportedOids=[1.3.6.1.4.1.99999.91.11,1.3.6.1.4.1.99999.91.12] " +
                "verifications=3 maxVerifications=4 candidatesExplored=5"
        assertEquals(text, column.render())
        assertEquals(column, WalkColumn.parse(text))
        assertEquals("NotFound(UNANCHORED)", WalkColumn.notFound(PathReason.UNANCHORED).render())
        assertEquals("Budget candidatesExplored=256", WalkColumn.budget().copy(candidatesExplored = 256).render())
        assertEquals("Found", WalkColumn(WalkColumn.Kind.FOUND).render())
    }

    @Test
    fun `the parser rejects every string that is not exactly what render writes`() {
        val malformed =
            listOf(
                "",
                "found(L→I)",
                "Found()",
                "Found(L→→I)",
                "Found(L I)",
                "Found(L→I",
                "NotFound",
                "NotFound()",
                "NotFound(NO_SUCH_REASON)",
                "NotFound(EXPLORATION_BUDGET)",
                "Budget(L)",
                "Budget verifications=1 verifications=1",
                "Budget candidatesExplored=1 verifications=1",
                "Budget verification=1",
                "Budget verifications=-1",
                "Budget verifications=01",
                "Budget verifications=x",
                "Budget verifications",
                "Budget  verifications=1",
                "Budget verifications=1 ",
                "Budget unsupportedOids=[]",
                "Budget unsupportedOids=[1.2.3,1.2.2]",
                "Budget unsupportedOids=1.2.3",
                "Budget unsupportedOids=[not.an.oid]",
                "Budget leafKey=AB",
                "Found(L) leafKey=${"AB".repeat(32)}",
                "Found(L→I) candidatesExplored=2 extra=1",
            )
        for (text in malformed) {
            assertFailsWith<IllegalArgumentException>("'$text' must not parse") { WalkColumn.parse(text) }
        }
    }

    @Test
    fun `the rows are built afresh and alike on every call, and every id has a case`() {
        assertEquals(RecordedFixtures.all(), RecordedFixtures.all())
        assertEquals(RecordedFixtures.ids.flatMap { RecordedFixtures.row(it) }, RecordedFixtures.all())
        for (id in RecordedFixtures.ids) assertTrue(RecordedFixtures.row(id).isNotEmpty(), "row ($id)")
        assertFailsWith<IllegalArgumentException> { RecordedFixtures.row("j") }
    }

    @Test
    fun `a record names its certificates, copies its bytes and states a reason that explains its status`() {
        val r = RecordedFixtures.row("a").single()
        assertEquals(listOf("L", "F", "I"), r.presented.map(r::label))
        assertEquals(listOf("R"), r.snapshot.map(r::label))
        assertEquals("Found(L→I→R) verifications=3 candidatesExplored=3", r.walk)
        assertEquals(PathStatus.FOUND, r.pathStatus)
        assertEquals(null, r.pathReason)
        assertEquals(emptyList(), r.preload)
        r.presented[0][0] = 0
        assertContentEquals(RecordedFixtures.row("a").single().presented[0], r.presented[0])
        assertEquals("walker (a)", r.toString())
        for (f in RecordedFixtures.all()) {
            f.pathReason?.let { assertEquals(f.pathStatus, it.status, "$f") }
        }
    }

    @Test
    fun `a record's labels name only its own certificates, so row (r)'s path resolves to the presented leaf`() {
        for (f in RecordedFixtures.all()) {
            val row = (f.presented + f.snapshot + f.preload).map { sha256(it).hex() }.toSet()
            assertTrue(row.containsAll(f.labels.keys), "$f labels a certificate outside the row")
        }
        // withOuterAlgorithm labels its re-signed copy L too; the original leaf is in the world, not in the row.
        for (r in RecordedFixtures.row("r")) {
            val labelledL = r.labels.filterValues { it == "L" }.keys
            assertEquals(setOf(sha256(r.presented[0]).hex()), labelledL, "$r")
        }
        val w = Chain()
        val outside = w.world.cert("X", w.world.name("Outside"), w.root.subject, signer = w.root.key)
        val r = w.record(listOf(w.leaf, w.i), listOf(w.root), listOf("L", "I", "R"))
        assertEquals(setOf("L", "I", "R"), r.labels.values.toSet())
        assertTrue(outside.bytesHashHex !in r.labels)
        assertTrue(outside.bytesHashHex in w.world.labelsByHash)
    }

    @Test
    fun `a record requires every path label to name exactly one of its own certificates`() {
        val w = Chain()
        val outside = w.world.cert("X", w.world.name("Outside"), w.root.subject, signer = w.root.key)
        val twin = w.world.withOuterAlgorithm(w.leaf, DerWriter.seq(DerWriter.oid(SymOids.SIGNATURE), NULL))
        val rejected =
            listOf(
                "outside the row" to { w.record(listOf(w.leaf, w.i), listOf(w.root), listOf("L", "I", "X")) },
                "a typo" to { w.record(listOf(w.leaf, w.i), listOf(w.root), listOf("L", "J", "R")) },
                "one label for three" to { w.record(listOf(w.leaf, w.i), listOf(w.root), listOf("L->I->R")) },
                "two certificates labelled L" to {
                    w.record(listOf(w.leaf, twin, w.i), listOf(w.root), listOf("L", "I", "R"))
                },
            )
        for ((case, build) in rejected) assertFailsWith<IllegalArgumentException>(case) { build() }
        assertTrue(outside.bytesHashHex in w.world.labelsByHash)

        // The same certificate presented and in the snapshot is one certificate.
        w.record(listOf(w.leaf, w.i, w.root), listOf(w.root), listOf("L", "I", "R"))
        // An unlabelled certificate is named by its first 8 hex digits, as label() names it.
        val chain = listOf(w.leaf, w.i, w.root)
        val byHash = WalkColumn(WalkColumn.Kind.FOUND, chain.map { it.bytesHashHex.take(8) }).render()
        unlabelled(chain.take(2), chain.drop(2), byHash, w.world.ok)
        assertFailsWith<IllegalArgumentException> { unlabelled(chain.take(2), chain.drop(2), "Found(L)", w.world.ok) }
    }

    @Test
    fun `only a Found column carries a leaf key`() {
        val key = "ab".repeat(32)
        assertFailsWith<IllegalArgumentException> { WalkColumn(WalkColumn.Kind.BUDGET, leafKey = key) }
        assertFailsWith<IllegalArgumentException> {
            WalkColumn(WalkColumn.Kind.NOT_FOUND, leafKey = key, reason = PathReason.UNANCHORED)
        }
        assertFailsWith<IllegalArgumentException> { WalkColumn.parse("Budget leafKey=$key") }
        assertFailsWith<IllegalArgumentException> { WalkColumn.parse("NotFound(UNANCHORED) leafKey=$key") }
        assertEquals(key, WalkColumn.parse("Found leafKey=$key").leafKey)
        assertEquals(key, WalkColumn.parse("Found(L→I) leafKey=$key").leafKey)
    }

    /** A leaf, intermediate and root, recorded with a Found column over [path]. */
    private class Chain {
        val world = FixtureWorld()
        val root = world.root("R", "Root")
        val i = world.cert("I", world.name("Intermediate"), root.subject, signer = root.key)
        val leaf = world.cert("L", world.name("leaf.example"), i.subject, signer = i.key, key = world.leafKey())

        fun record(
            presented: List<FixtureCert>,
            snapshot: List<FixtureCert>,
            path: List<String>,
        ): RecordedFixture = world.fixture("t", "", presented, snapshot, WalkColumn(WalkColumn.Kind.FOUND, path))
    }

    private fun unlabelled(
        presented: List<FixtureCert>,
        snapshot: List<FixtureCert>,
        walk: String,
        links: Set<Pair<CertId, KeyId>>,
    ): RecordedFixture =
        RecordedFixture(
            id = "t",
            variant = "",
            presented = presented.map { it.der },
            snapshot = snapshot.map { it.der },
            preload = emptyList(),
            links = links,
            labels = emptyMap(),
            walk = walk,
            pathStatus = PathStatus.FOUND,
            pathReason = null,
        )

    private companion object {
        val NULL: ByteArray = DerWriter.bytes(0x05, 0x00)
    }
}

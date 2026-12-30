// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.testing

import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktTestingApi
import dev.revokt.testing.WalkColumn.Companion.budget
import dev.revokt.testing.WalkColumn.Companion.found
import dev.revokt.testing.WalkColumn.Companion.notFound

/**
 * Row (as), proposed in #237: an issuer's nameConstraints, an anchor's included, bind every certificate below it, as
 * mozilla::pkix applies them ([NameConstraints]; the directoryName, rfc822Name and CN-ID cases are in
 * [WalkerRowsAsPkix]). A violation is a dead end before the link is verified; spending the comparison budget ends
 * the walk `Budget`. The leaf presents the dNSName `leaf.example` unless a case says otherwise.
 */
@RevoktTestingApi
public object WalkerRowsAs {
    public fun san(vararg names: ByteArray): ByteArray = san(names.toList())

    /** A subjectAltName extension holding [names] (GeneralName TLVs). */
    public fun san(names: List<ByteArray>): ByteArray = DerWriter.extension("2.5.29.17", DerWriter.seq(names))

    public fun dns(name: String): ByteArray = DerWriter.tlv(0x82, DerWriter.ascii(name))

    /** A nameConstraints extension with [permitted] and [excluded] bases (GeneralName TLVs). */
    public fun nameConstraints(
        permitted: List<ByteArray> = emptyList(),
        excluded: List<ByteArray> = emptyList(),
    ): ByteArray {
        fun subtrees(
            tag: Int,
            bases: List<ByteArray>,
        ): ByteArray =
            if (bases.isEmpty()) {
                ByteArray(
                    0,
                )
            } else {
                DerWriter.tlv(tag, bases.map { DerWriter.seq(it) }.reduce(ByteArray::plus))
            }
        return DerWriter.extension(
            "2.5.29.30",
            DerWriter.seq(subtrees(0xa0, permitted), subtrees(0xa1, excluded)),
            critical = true,
        )
    }

    @Suppress("FunctionNaming") // the row id, (as), is a Kotlin keyword
    public fun `as`(): List<RecordedFixture> =
        onTheIssuer() +
            listOf(
                subCa(),
                anchor(),
                wildcardInside(),
                wildcardOutside(),
                exhausted(),
                ownSubtrees(),
                unreadableSan(),
                sharedBudget(),
            ) +
            WalkerRowsAsPkix.all()

    /** leaf → I → R with nameConstraints on I. */
    private fun onTheIssuer(): List<RecordedFixture> =
        listOf(
            Triple("permitted leaf.example", nameConstraints(permitted = listOf(dns("leaf.example"))), true),
            Triple("permitted .example", nameConstraints(permitted = listOf(dns(".example"))), true),
            Triple("excluded leaf.example", nameConstraints(excluded = listOf(dns("leaf.example"))), false),
            Triple("permitted other.example", nameConstraints(permitted = listOf(dns("other.example"))), false),
            Triple("unreadable: no subtrees", DerWriter.extension("2.5.29.30", DerWriter.seq()), false),
        ).map { (variant, nc, passes) ->
            val h = Honest(leafExtensions = listOf(san(dns("leaf.example"))), intermediateExtensions = listOf(nc))
            h.fixture(
                "as",
                variant,
                presented = listOf(h.leaf, h.intermediate),
                walk =
                    if (passes) {
                        found(h.path).copy(verifications = 2, candidatesExplored = 2)
                    } else {
                        notFound(PathReason.ALL_CANDIDATES_INVALID).copy(verifications = 0, candidatesExplored = 1)
                    },
            )
        }

    /**
     * #234's review scenario with a name-constrained sub-CA: S, permitted `attacker.example` only, signs C, a CA
     * certificate for a key recovered from the leaf's signature. The real leaf's `leaf.example` violates S's
     * constraint, so `[L, C, S]` is `UNANCHORED`.
     */
    private fun subCa(): RecordedFixture {
        val h = Honest(leafExtensions = listOf(san(dns("leaf.example"))))
        val s =
            h.w.cert(
                "S",
                h.w.name("Constrained sub-CA"),
                h.root.subject,
                signer = h.root.key,
                extensions = listOf(nameConstraints(permitted = listOf(dns("attacker.example")))),
            )
        val c = h.w.cert("C", h.intermediate.subject, s.subject, signer = s.key).also { h.w.verifies(h.leaf, it.key) }
        return h.fixture(
            "as",
            "name-constrained sub-CA certifying a recovered key",
            presented = listOf(h.leaf, c, s),
            walk =
                notFound(PathReason.UNANCHORED).copy(verifications = 1, candidatesExplored = 2),
        )
    }

    /** An anchor's nameConstraints bind too: R permits `other.example` only, so `leaf → I → R` stops at R. */
    private fun anchor(): RecordedFixture {
        val w = FixtureWorld()
        val name = w.name("Root")
        val key = w.key()
        val root =
            w.cert(
                "R",
                name,
                name,
                key,
                signer = key,
                extensions = listOf(nameConstraints(permitted = listOf(dns("other.example")))),
            )
        val i = w.cert("I", w.name("Intermediate"), root.subject, signer = root.key)
        val leaf =
            w.cert(
                "L",
                w.name("leaf.example"),
                i.subject,
                signer = i.key,
                key = w.leafKey(),
                extensions = listOf(san(dns("leaf.example"))),
            )
        return w.fixture(
            "as",
            "an anchor's nameConstraints",
            listOf(leaf, i),
            listOf(root),
            notFound(PathReason.UNANCHORED).copy(verifications = 1, candidatesExplored = 2),
        )
    }

    /** A wildcard leaf name is inside a permitted subtree that holds every expansion: `*.leaf.example` in `leaf.example`. */
    private fun wildcardInside(): RecordedFixture = wildcard("leaf.example", passes = true)

    /** …and outside one an expansion could leave: `*.leaf.example` against `a.leaf.example`. */
    private fun wildcardOutside(): RecordedFixture = wildcard("a.leaf.example", passes = false)

    private fun wildcard(
        permitted: String,
        passes: Boolean,
    ): RecordedFixture {
        val h =
            Honest(
                leafExtensions = listOf(san(dns("*.leaf.example"))),
                intermediateExtensions = listOf(nameConstraints(permitted = listOf(dns(permitted)))),
            )
        return h.fixture(
            "as",
            "wildcard leaf name, permitted $permitted",
            presented = listOf(h.leaf, h.intermediate),
            walk =
                if (passes) {
                    found(h.path).copy(verifications = 2, candidatesExplored = 2)
                } else {
                    notFound(PathReason.ALL_CANDIDATES_INVALID).copy(verifications = 0, candidatesExplored = 1)
                },
        )
    }

    /**
     * A leaf whose subjectAltName does not read (a non-ASCII dNSName) under an issuer with a dNSName-permitted subtree:
     * no name constraint admits an unreadable list, so I is a dead end, `ALL_CANDIDATES_INVALID`.
     */
    private fun unreadableSan(): RecordedFixture {
        val h =
            Honest(
                leafExtensions = listOf(san(DerWriter.tlv(0x82, DerWriter.bytes(0x6c, 0xe9, 0x2e, 0x78)))),
                intermediateExtensions = listOf(nameConstraints(permitted = listOf(dns("leaf.example")))),
            )
        return h.fixture(
            "as",
            "an unreadable leaf subjectAltName",
            presented = listOf(h.leaf, h.intermediate),
            walk = notFound(PathReason.ALL_CANDIDATES_INVALID).copy(verifications = 0, candidatesExplored = 1),
            // Outside the walker-only harness's walk, step 3 cuts the leaf: it is outside §9.2's keyability profile.
            status = PathStatus.PARSE_FAILED,
            reason = PathReason.PRODUCER_UNKEYABLE,
        )
    }

    /**
     * The budget is the walk's, not a candidate's: 300 leaf names against two related candidates of 501 permitted
     * subtrees each, 150,300 comparisons apiece. J, a junk certificate whose key verifies nothing, conforms and is
     * tried; the honest I's check then passes 250,000 in total, so the walk is `Budget`.
     */
    private fun sharedBudget(): RecordedFixture {
        val names = List(300) { dns("n$it.leaf.example") }
        val subtrees = nameConstraints(permitted = List(500) { dns("s$it.leaf.example") } + dns("leaf.example"))
        val h = Honest(leafExtensions = listOf(san(names)), intermediateExtensions = listOf(subtrees))
        val j = h.w.cert("J", h.intermediate.subject, h.w.name("Junk issuer"), extensions = listOf(subtrees))
        return h.fixture(
            "as",
            "the comparison budget shared by two candidates",
            presented = listOf(h.leaf, j, h.intermediate),
            walk = budget().copy(verifications = 1, candidatesExplored = 2),
        )
    }

    /**
     * An honest chain with 500 leaf names, each in a permitted subtree of its own: 250,000 comparisons, all the budget has.
     * The leaf's subject, a directoryName, is compared with none of them, so the walk still finds the path.
     */
    private fun ownSubtrees(): RecordedFixture {
        val names = List(500) { dns("n$it.example") }
        val h =
            Honest(
                leafExtensions = listOf(san(names)),
                intermediateExtensions = listOf(nameConstraints(permitted = names)),
            )
        return h.fixture(
            "as",
            "500 names, each in a subtree of its own",
            presented = listOf(h.leaf, h.intermediate),
            walk = found(h.path).copy(verifications = 2, candidatesExplored = 2),
        )
    }

    /**
     * 500 leaf names against 501 permitted subtrees, each name inside the last: 250,500 comparisons, past [NameConstraints.MAX_COMPARISONS], so
     * the walk ends `Budget`, with no path.
     */
    private fun exhausted(): RecordedFixture {
        val names = List(500) { dns("n$it.leaf.example") }
        // Every name is inside the last subtree, so each one is compared with all 501 (a permitted match does not stop
        // the loop in webpki either).
        val subtrees = List(500) { dns("s$it.leaf.example") } + dns("leaf.example")
        val h =
            Honest(
                leafExtensions = listOf(san(names)),
                intermediateExtensions = listOf(nameConstraints(permitted = subtrees)),
            )
        return h.fixture(
            "as",
            "the comparison budget",
            presented = listOf(h.leaf, h.intermediate),
            walk = budget().copy(verifications = 0, candidatesExplored = 1),
        )
    }
}

// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.engine.walker

import dev.revokt.FallbackReason
import dev.revokt.KeyabilityClause
import dev.revokt.NoIssuerReason
import dev.revokt.NoIssuerReason.ALL_CANDIDATES_INVALID
import dev.revokt.NoIssuerReason.NO_CANDIDATE
import dev.revokt.NoIssuerReason.UNANCHORED
import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.engine.walker.Want.Companion.budget
import dev.revokt.engine.walker.Want.Companion.found
import dev.revokt.engine.walker.Want.Companion.noIssuer
import kotlin.test.assertEquals

/**
 * The decision columns of rows (aq), (ar) and (as), the rules an issuer is held to (spec §5.1 "Why this is sound",
 * name-constraints.md), over the rows of [WalkerFixturesAq], [WalkerFixturesAr] and [WalkerFixturesAs]: one table for
 * each row, one line for each case, in the row's case order.
 *
 * A refused issuer gives `NO_ISSUER` with the walker's reason and no key. The issuer is presented, so its `REVOKED`
 * still counts when its key signed the leaf (§5.1 step 7 "With no path"). The fallback offers the path the rule refuses,
 * and decision step 6 refuses it for the same rule: `FallbackNotUsed(FAILED)`. An issuer that is not strict DER is
 * skipped before the walk explores it (§9.2), so the walker's reason is `NO_CANDIDATE`.
 */
internal object WalkerIssuerRows {
    /** One case: its [variant], the expected decision, the [honest] issuer's label and the path the fallback [offers], if any. */
    private class Case(
        val variant: String,
        val want: Want,
        val honest: String = "I",
        val offers: List<String>? = null,
        val disabled: Want = want.onDisabledPath(),
    )

    private val honestPath = arrayOf("L", "I", "R")
    private val deepPath = arrayOf("L", "I1", "I2", "R")

    private fun passes(
        variant: String,
        vararg path: String = honestPath,
    ) = Case(variant, found(*path), honest = path[1])

    /** The path [path] is refused for [reason]; its issuer, the honest one, is presented. */
    private fun refused(
        variant: String,
        reason: NoIssuerReason = ALL_CANDIDATES_INVALID,
        vararg path: String = honestPath,
    ) = Case(variant, noIssuer(reason, verdict = Verdicts.NO_ISSUER_HONEST), honest = path[1], offers = path.toList())

    /** The path [path], through a key that is not the honest issuer's, is refused; the honest issuer is not presented. */
    private fun attackRefused(
        variant: String,
        reason: NoIssuerReason,
        vararg path: String,
    ) = Case(variant, noIssuer(reason), offers = path.toList())

    /**
     * The leaf is outside the keyability profile at [clause]: walked, never queried, `PARSE_FAILED` whatever the walk
     * found (§5.1 step 3).
     */
    private fun unkeyable(
        variant: String,
        clause: KeyabilityClause,
        passes: Boolean,
    ) = Case(
        variant,
        Want(
            PathStatus.PARSE_FAILED,
            Verdicts.PARSE_FAILED,
            PathReason.PRODUCER_UNKEYABLE,
            walkerReason = if (passes) null else ALL_CANDIDATES_INVALID,
            path = if (passes) honestPath.toList() else emptyList(),
            notUsed = if (passes) null else FallbackReason.FAILED,
            keyabilityClause = clause,
        ),
        offers = honestPath.toList(),
    )

    private val aqTable =
        listOf(
            refused("intermediate without basicConstraints"),
            refused("cA omitted (its DEFAULT FALSE)"),
            refused("cA explicitly FALSE"),
            refused("cA 01, not DER: skipped", NO_CANDIDATE),
            refused("two basicConstraints with cA TRUE: fails closed"),
            attackRefused(
                "recovered key in a CA certificate signed by an end entity under the real root",
                UNANCHORED,
                "L",
                "C",
                "F",
                "R",
            ),
            attackRefused("the same with F not related to C2", UNANCHORED, "L", "C2", "F", "R"),
            passes("end-entity certificate under the real root, honest intermediate after it"),
            attackRefused(
                "end-entity certificate under the real root, intermediate omitted",
                ALL_CANDIDATES_INVALID,
                "L",
                "E",
                "R",
            ),
            // The OID is still recorded, so step 6 reports it, and the outcome depended on it (§8).
            Case(
                "end-entity certificate with a probe-listed own signature OID",
                Want(
                    PathStatus.NO_ISSUER,
                    Verdicts.NO_ISSUER,
                    PathReason.UNSUPPORTED_ALGORITHM,
                    ALL_CANDIDATES_INVALID,
                    notUsed = FallbackReason.FAILED,
                    findings = listOf(unsupported(true)),
                ),
                offers = listOf("L", "E2", "R"),
            ),
            refused("non-CA certificate below the leaf's issuer", UNANCHORED, *deepPath),
            passes("anchor without basicConstraints"),
        )

    private val arTable =
        listOf(
            refused("pathLenConstraint 0 on the second intermediate", UNANCHORED, *deepPath),
            passes("pathLenConstraint 1 on the second intermediate", *deepPath),
            refused("pathLenConstraint 128 on the second intermediate", UNANCHORED, *deepPath),
            passes("pathLenConstraint 0 on the leaf's issuer"),
            passes("keyUsage with keyCertSign"),
            refused("keyUsage without keyCertSign"),
            refused("keyUsage with no bits"),
            refused("keyUsage with 8 unused bits: not DER, skipped", NO_CANDIDATE),
            passes("extKeyUsage serverAuth"),
            passes("extKeyUsage clientAuth and serverAuth"),
            refused("extKeyUsage emailProtection"),
            refused("extKeyUsage anyExtendedKeyUsage"),
            refused("extKeyUsage empty"),
            attackRefused(
                "constrained sub-CA certifying a recovered key, pathLenConstraint 0",
                UNANCHORED,
                "L",
                "C",
                "S",
                "R",
            ),
            attackRefused(
                "constrained sub-CA certifying a recovered key, extKeyUsage emailProtection",
                UNANCHORED,
                "L",
                "C",
                "S",
                "R",
            ),
            // §10 residual 15: an unconstrained CA can certify any key, and only that key is asked about.
            Case(
                "constrained sub-CA certifying a recovered key, no limit, an unconstrained CA",
                found("L", "C", "S", "R", verdict = Verdicts.OTHER_KEY),
            ),
        )

    private val asTable =
        listOf(
            passes("permitted leaf.example"),
            passes("permitted .example"),
            refused("excluded leaf.example"),
            refused("permitted other.example"),
            refused("unreadable: no subtrees"),
            attackRefused("name-constrained sub-CA certifying a recovered key", UNANCHORED, "L", "C", "S", "R"),
            refused("an anchor's nameConstraints", UNANCHORED),
            passes("wildcard leaf name, permitted leaf.example"),
            refused("wildcard leaf name, permitted a.leaf.example"),
            // The fallback's path spends the bound too (§5.1 Limits), so it is refused and no key is asked about.
            Case("the comparison budget", budget(FallbackReason.FAILED), offers = honestPath.toList()),
            passes("500 names, each in a subtree of its own"),
            unkeyable("an unreadable leaf subjectAltName", KeyabilityClause.EXTENSION, passes = false),
            // The walk's bound is spent on two candidates. The fallback's path has a bound of its own and one of them.
            Case(
                "the comparison budget shared by two candidates",
                Want(
                    PathStatus.PATH_BUDGET_EXCEEDED,
                    Verdicts.BUDGET_HONEST,
                    PathReason.EXPLORATION_BUDGET,
                    usedFallback = true,
                    path = honestPath.toList(),
                ),
                offers = honestPath.toList(),
                disabled = budget(FallbackReason.DISABLED),
            ),
            passes("permitted directoryName, the leaf's subject"),
            passes("permitted directoryName, the subject as a PrintableString"),
            passes("permitted directoryName, the empty Name"),
            refused("permitted directoryName, another case"),
            refused("permitted directoryName, longer than the subject"),
            passes("permitted directoryName, one of two"),
            refused("excluded directoryName, another Name"),
            refused("excluded directoryName, the empty Name"),
            unkeyable(
                "a subjectAltName directoryName outside the permitted Name",
                KeyabilityClause.EXTENSION,
                passes = false,
            ),
            passes("permitted rfc822Name, the host"),
            passes("permitted rfc822Name, a domain"),
            refused("permitted rfc822Name, the parent host"),
            passes("permitted rfc822Name, the mailbox in another case"),
            refused("permitted rfc822Name, another mailbox"),
            refused("excluded rfc822Name, the host"),
            refused("permitted rfc822Name, an invalid presented mailbox"),
            passes("no subjectAltName, the subject's emailAddress inside"),
            refused("no subjectAltName, the subject's emailAddress outside"),
            refused("no subjectAltName, an emailAddress that is not an IA5String"),
            passes("a subjectAltName: the subject's emailAddress is not presented"),
            refused("no subjectAltName, the CN-ID outside"),
            passes("no subjectAltName, the CN-ID inside"),
            refused("a subjectAltName of a mailbox only, the CN-ID outside"),
            refused("an IPv4 CN-ID outside"),
            passes("an IPv4 CN-ID inside"),
            passes("the last of two CNs inside"),
            refused("the last of two CNs outside"),
            unkeyable("a BMPString CN is no CN-ID", KeyabilityClause.NAME, passes = true),
            passes("a CN that is no host name"),
            passes("an anchor's directoryName, both inside"),
            refused("an anchor's directoryName, the leaf outside", UNANCHORED),
            refused("an anchor's directoryName, the intermediate outside", UNANCHORED),
        )

    fun aq(): List<DecisionRow> = rows(WalkerFixturesAq.aq(), aqTable)

    fun ar(): List<DecisionRow> = rows(WalkerFixturesAr.ar(), arTable)

    fun `as`(): List<DecisionRow> = rows(WalkerFixturesAs.`as`(), asTable)

    private fun rows(
        fixtures: List<WalkerFixture>,
        table: List<Case>,
    ): List<DecisionRow> {
        assertEquals(table.map { it.variant }, fixtures.map { it.variant }, "the table's cases are the row's")
        return fixtures.zip(table) { f, c ->
            // The fallback's labels are read as the row's certificates.
            val labels = DecisionRow(f, c.want, c.disabled)
            DecisionRow(
                f,
                c.want,
                c.disabled,
                honest = c.honest,
                fallback = { FakeFallback { c.offers?.map(labels::der) } },
            )
        }
    }
}

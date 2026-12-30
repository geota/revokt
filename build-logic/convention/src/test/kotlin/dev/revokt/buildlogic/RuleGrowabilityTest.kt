// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.buildlogic

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** The growability contract's rules (#73) against the committed fixture, one change at a time. */
class RuleGrowabilityTest {
    /** The committed fixture, read from the root project (the test's working directory is build-logic/convention). */
    private val committed = File("../../$RULE_FIXTURE").readText()

    private fun problems(head: String, minor: String = "0.1", base: String = committed) = RuleGrowability.problems(base, head, minor)

    /** [committed] with one rule row's cells replaced, by column name. */
    private fun withRule(text: String, rule: String, vararg cells: Pair<String, String>): String {
        val lines = text.lines()
        val header = lines.dropWhile { it != "[rules]" }[1].split("\t")
        return lines.joinToString("\n") { line ->
            val row = line.split("\t")
            if (row.size == header.size && row[0] == rule) {
                val values = header.zip(row).toMap().toMutableMap().apply { putAll(cells) }
                header.joinToString("\t") { values.getValue(it) }
            } else {
                line
            }
        }
    }

    private fun addAfter(text: String, anchorRow: String, row: String) =
        text.lines().joinToString("\n") { if (it.startsWith("$anchorRow\t")) "$it\n$row" else it }

    private fun assertOne(found: List<String>, vararg fragments: String) {
        assertEquals(1, found.size, "expected one problem, got $found")
        for (f in fragments) assertTrue(f in found.single(), "'$f' not in ${found.single()}")
    }

    /** [text] with the renames of B304 undone ([old]) or made: a rule's name, and the name that a rule, a layer and a dataset share. */
    private fun spelled(text: String, old: Boolean): String =
        text.lines().joinToString("\n") { line ->
            val cells = line.split("\t")
            cells.withIndex().joinToString("\t") { (column, cell) ->
                val renames =
                    when {
                        cells.size == 11 && column == 0 -> RULES + DATED
                        cells.size == 11 && column == 2 || cells.size == 4 && column == 1 -> listOf(DATED)
                        else -> emptyList()
                    }
                renames.firstOrNull { cell == if (old) it.second else it.first }?.let { if (old) it.first else it.second } ?: cell
            }
        }

    private val before = spelled(committed, old = true)
    private val after = spelled(committed, old = false)

    @Test
    fun `the renames of B304 are allowed, all of them and each rule's alone`() {
        assertTrue(before != after)
        assertEquals(emptyList(), problems(after, minor = "0.4", base = before))
        for ((old, new) in RULES) {
            assertEquals(emptyList(), problems(before.replace("\n$old\t", "\n$new\t"), minor = "0.4", base = before), old)
        }
        // A fixture that has not made them yet still compares equal, and the way back is a removal.
        assertEquals(emptyList(), problems(before, minor = "0.4", base = before))
        assertTrue(problems(before, minor = "0.4", base = after).any { "rule DISTRUST_CONDITION was removed" in it })
    }

    @Test
    fun `a rename of B304 that changes anything else is rejected for that change`() {
        val changes =
            mapOf(
                "class" to "NON_ANSWER",
                "layer" to "CRLITE",
                "exemptable" to "false",
                "emptyPath" to "true",
                "basicReason" to "REVOKED",
                "introducedIn" to "0.3",
                "flippedIn.STRICT" to "0.4",
                "DEFAULT" to "ALLOW",
            )
        for ((column, value) in changes) {
            assertOne(problems(withRule(after, "DISTRUST_AFTER", column to value), minor = "0.4", base = before), "rule DISTRUST_AFTER", column)
        }
        val lines = after.lines().toMutableList()
        val a = lines.indexOfFirst { it.startsWith("DISTRUST_CONDITION\t") }
        val b = lines.indexOfFirst { it.startsWith("DISTRUST_AFTER\t") }
        lines[a] = lines[b].also { lines[b] = lines[a] }
        assertOne(problems(lines.joinToString("\n"), minor = "0.4", base = before), "reordered", "DISTRUST_AFTER now stands where DISTRUST_CONDITION stood")
        val stale = after.replace("STRICT\tDISTRUST_AFTER\t-\t-", "STRICT\tDISTRUST_AFTER\t-\t1")
        assertOne(problems(stale, minor = "0.4", base = before), "row STRICT/DISTRUST_AFTER")
    }

    @Test
    fun `the staleness column's rename is allowed, and its cells are still compared`() {
        val old = committed.replace("\tfireStaleAfterMillis", "\trejectStaleAfterMillis")
        val new = old.replace("\trejectStaleAfterMillis", "\tfireStaleAfterMillis")
        assertTrue(old != new)
        assertEquals(emptyList(), problems(new, minor = "0.4", base = old))
        val longer = new.replace("STRICT\tCRLITE\t259200000\t2592000000", "STRICT\tCRLITE\t259200000\t2592000001")
        assertOne(problems(longer, minor = "0.4", base = old), "row STRICT/CRLITE", "fireStaleAfterMillis")
        val unlisted = old.replace("\trejectStaleAfterMillis", "\tstaleRuleAfterMillis")
        assertOne(problems(unlisted, minor = "0.4", base = old), "[datasets] columns changed", "added [staleRuleAfterMillis]")
    }

    @Test
    fun `a rename that B304 does not list, or onto a name the base has, is rejected`() {
        val unlisted = problems(after.replace("\nCRLSET\t", "\nCHROME_SET\t"), minor = "0.4", base = before)
        assertTrue(unlisted.any { "rule CRLSET was removed" in it }, "$unlisted")
        val other = problems(before.replace("\nPOLICY\t", "\nCONDITION\t"), minor = "0.4", base = before)
        assertTrue(other.any { "rule POLICY was removed" in it }, "$other")
        // With both names in the base, the old one going is a removal and no rename.
        val both = addAfter(before, "CT", after.lines().first { it.startsWith("CT_NOT_MET\t") })
        val dropped = both.lines().filterNot { it.startsWith("CT\t") }.joinToString("\n")
        assertOne(problems(dropped, minor = "0.4", base = both), "rule CT was removed")
    }

    @Test
    fun `an unchanged fixture is allowed`() {
        assertEquals(emptyList(), problems(committed))
    }

    @Test
    fun `a new rule with ALLOW, introduced in the current minor and appended to its class group, is allowed`() {
        val head = addAfter(committed, "CT_LIST_UNUSABLE", "NEW_ANSWER\tNON_ANSWER\tCRLITE\ttrue\tfalse\tUNDETERMINED_REVOCATION_STATUS\t0.2\t-\t-\tALLOW\tALLOW")
        assertEquals(emptyList(), problems(head, minor = "0.2"))
    }

    @Test
    fun `a new rule that rejects from 1_0, or carries an old introducedIn or a flippedIn, is rejected by name`() {
        val rejecting = addAfter(committed, "CT_LIST_UNUSABLE", "NEW_ANSWER\tNON_ANSWER\tCRLITE\ttrue\tfalse\tUNDETERMINED_REVOCATION_STATUS\t1.2\t-\t-\tALLOW\tREJECT")
        assertOne(problems(rejecting, minor = "1.2"), "new rule NEW_ANSWER", "STRICT is REJECT", "from 1.0")
        val old = addAfter(committed, "CT_LIST_UNUSABLE", "NEW_ANSWER\tNON_ANSWER\tCRLITE\ttrue\tfalse\tUNDETERMINED_REVOCATION_STATUS\t0.1\t-\t-\tALLOW\tALLOW")
        assertOne(problems(old, minor = "0.2"), "new rule NEW_ANSWER", "introducedIn is 0.1")
        val flipped = addAfter(committed, "CT_LIST_UNUSABLE", "NEW_ANSWER\tNON_ANSWER\tCRLITE\ttrue\tfalse\tUNDETERMINED_REVOCATION_STATUS\t0.2\t0.2\t-\tALLOW\tALLOW")
        assertOne(problems(flipped, minor = "0.2"), "new rule NEW_ANSWER", "flippedIn.DEFAULT")
    }

    @Test
    fun `before 1_0 a new rule may ship REJECT in any preset, as M2's rules do (B131)`() {
        // The committed fixture against itself without the 0.4 rows: the diff this minor makes.
        val rules04 =
            setOf(
                "DENYLIST", "ONECRL", "CRLSET", "ISSUER_UNKNOWN_TO_MOZILLA", "MTC_UNCHECKED", "DISTRUST_CONDITION",
                "DISTRUST_CONDITION_UNCHECKED", "DISTRUST_AFTER", "DISTRUST_AFTER_UNCHECKED", "CT_NOT_MET", "CT_UNVERIFIED", "CT_LIST_UNUSABLE",
            )
        val m2Datasets = setOf("INTERMEDIATES", "ONECRL", "CRLSET", "DENYLIST", "DISTRUST_AFTER", "CT_LOGS")
        val before =
            committed.lines().filterNot { line ->
                val cells = line.split("\t")
                cells[0] in rules04 || (cells.size == 4 && cells[1] in m2Datasets)
            }.joinToString("\n")
        assertTrue(before != committed)
        assertEquals(emptyList(), problems(committed, minor = "0.4", base = before))
        // Any 0.x minor: the rule is not tied to M2's names or to the evidence class.
        val early = addAfter(committed, "CT_LIST_UNUSABLE", "NEW_ANSWER\tNON_ANSWER\tCRLITE\ttrue\tfalse\tUNDETERMINED_REVOCATION_STATUS\t0.2\t-\t-\tREJECT\tALLOW")
        assertEquals(emptyList(), problems(early, minor = "0.2"))
        // From 1.0 the same rows break the one-minor rule, once per preset that rejects.
        val later = committed.replace("\t0.4\t", "\t1.1\t")
        assertEquals(18, problems(later, minor = "1.1", base = before).count { "is REJECT" in it && "set it to ALLOW" in it })
        // A REJECT row still needs flippedIn null, and an outcome is ALLOW or REJECT.
        val flipped = addAfter(committed, "CT_NOT_MET", "NEW_EVIDENCE\tEVIDENCE\tCRLITE\tfalse\tfalse\tREVOKED\t0.4\t0.4\t-\tREJECT\tREJECT")
        assertOne(problems(flipped, minor = "0.4"), "new rule NEW_EVIDENCE", "flippedIn.DEFAULT")
        val unknown = addAfter(committed, "CT_NOT_MET", "NEW_EVIDENCE\tEVIDENCE\tCRLITE\tfalse\tfalse\tREVOKED\t0.4\t-\t-\tDENY\tREJECT")
        assertOne(problems(unknown, minor = "0.4"), "new rule NEW_EVIDENCE: DEFAULT is DENY")
    }

    @Test
    fun `a new rule inserted inside its class group, not at its end, is rejected by name`() {
        val head = addAfter(committed, "NOT_ENROLLED", "NEW_ANSWER\tNON_ANSWER\tCRLITE\ttrue\tfalse\tUNDETERMINED_REVOCATION_STATUS\t0.2\t-\t-\tALLOW\tALLOW")
        assertOne(problems(head, minor = "0.2"), "new rule NEW_ANSWER", "before NO_SCTS", "append it after the last NON_ANSWER rule")
    }

    @Test
    fun `the contract starts afresh at a new major, judged by the base's version, and holds through the major`() {
        val removed = committed.lines().filterNot { it.startsWith("STALE\t") }.joinToString("\n")
        val bump = RuleGrowability.decide(committed, removed, "1.0", "abc123", required = true, baseCommitExists = true, baseMinor = "0.9")
        assertTrue(bump is RuleGrowability.Outcome.Pass && "afresh" in bump.note!!)
        // Later in 1.x, with a 1.x base, the same removal fails, though every rule was introduced in 0.1.
        val later = RuleGrowability.decide(committed, removed, "1.3", "abc123", required = true, baseCommitExists = true, baseMinor = "1.2")
        assertTrue(later is RuleGrowability.Outcome.Fail && "rule STALE was removed" in later.message)
        // A base from before revokt.version lived in gradle.properties is compared.
        val unknown = RuleGrowability.decide(committed, removed, "1.0", "abc123", required = true, baseCommitExists = true, baseMinor = null)
        assertTrue(unknown is RuleGrowability.Outcome.Fail)
    }

    @Test
    fun `a duplicated rule row is reported once, and never thrown`() {
        val notCovered = committed.lines().first { it.startsWith("NOT_COVERED\t") }
        assertOne(problems(committed.replace(notCovered, "$notCovered\n$notCovered")), "[rules] has the row NOT_COVERED more than once")
        val stale = committed.lines().first { it.startsWith("STALE\t") }
        assertOne(problems(committed.replace(stale, "$stale\n$stale")), "[rules] has the row STALE more than once")
    }

    @Test
    fun `values that are not minors are reported, not thrown`() {
        assertOne(problems(withRule(committed, "STALE", "introducedIn" to "x")), "rule STALE: introducedIn 'x' is not a minor")
        assertOne(problems(committed, minor = "main.0"), "the current minor 'main.0' is not major.minor")
    }

    @Test
    fun `the one-minor ALLOW to REJECT flip is allowed once, setting flippedIn, in the minor after the rule's introduction`() {
        // A rule introduced in 0.1 with ALLOW in STRICT (made so in the base), flipped in 0.2.
        val base = withRule(committed, "NO_SCTS", "STRICT" to "ALLOW")
        val flipped = withRule(base, "NO_SCTS", "STRICT" to "REJECT", "flippedIn.STRICT" to "0.2")
        assertEquals(emptyList(), problems(flipped, minor = "0.2", base = base))
    }

    @Test
    fun `a flip without flippedIn, in the wrong minor, or a second time, is rejected`() {
        val base = withRule(committed, "NO_SCTS", "STRICT" to "ALLOW")
        val unmarked = withRule(base, "NO_SCTS", "STRICT" to "REJECT")
        assertOne(problems(unmarked, minor = "0.2", base = base), "rule NO_SCTS", "flippedIn.STRICT must record it: set it to 0.2")
        val late = withRule(base, "NO_SCTS", "STRICT" to "REJECT", "flippedIn.STRICT" to "0.3")
        assertOne(problems(late, minor = "0.3", base = base), "rule NO_SCTS", "introduced in 0.1")
        // Already flipped once (in the base), then back to ALLOW and flipped again.
        val once = withRule(committed, "NO_SCTS", "STRICT" to "ALLOW", "flippedIn.STRICT" to "0.2")
        val again = withRule(once, "NO_SCTS", "STRICT" to "REJECT")
        assertOne(problems(again, minor = "0.2", base = once), "rule NO_SCTS", "flips at most once")
    }

    @Test
    fun `REJECT to ALLOW, and a changed flippedIn without a flip, are rejected`() {
        assertOne(problems(withRule(committed, "REVOKED", "DEFAULT" to "ALLOW")), "rule REVOKED", "DEFAULT changed from REJECT to ALLOW")
        assertOne(problems(withRule(committed, "STALE", "flippedIn.DEFAULT" to "0.1")), "rule STALE", "without a flip")
    }

    @Test
    fun `exemptable may turn true, and never false`() {
        assertEquals(emptyList(), problems(withRule(committed, "ENGINE_ERROR", "exemptable" to "true")))
        assertOne(problems(withRule(committed, "NO_DATA", "exemptable" to "false")), "rule NO_DATA", "exemptable changed from true to false")
    }

    @Test
    fun `the frozen columns are frozen, each failure naming the rule and the column`() {
        val changes =
            mapOf(
                "class" to "NON_ANSWER",
                "layer" to "CRLITE",
                "emptyPath" to "true",
                "basicReason" to "UNSPECIFIED",
                "introducedIn" to "0.0",
            )
        for ((column, value) in changes) {
            assertOne(problems(withRule(committed, "PARSE_FAILED", column to value)), "rule PARSE_FAILED", column)
        }
    }

    @Test
    fun `a removed or reordered rule is rejected`() {
        val removed = committed.lines().filterNot { it.startsWith("NOT_COVERED\t") }.joinToString("\n")
        assertOne(problems(removed), "rule NOT_COVERED was removed")
        val lines = committed.lines().toMutableList()
        val a = lines.indexOfFirst { it.startsWith("NOT_ENROLLED\t") }
        val b = lines.indexOfFirst { it.startsWith("NO_SCTS\t") }
        lines[a] = lines[b].also { lines[b] = lines[a] }
        assertOne(problems(lines.joinToString("\n")), "reordered", "NO_SCTS now stands where NOT_ENROLLED stood")
    }

    @Test
    fun `preset rows are frozen, and a new dataset's rows are allowed only outside the staleness map`() {
        assertOne(problems(committed.replace("DEFAULT\tCRLITE\t86400000", "DEFAULT\tCRLITE\t43200000")), "[presets] row DEFAULT", "signedSourceFailingAfterMillis")
        assertOne(problems(committed.replace("STRICT\tCRLITE\t259200000\t2592000000", "STRICT\tCRLITE\t259200000\t2592000001")), "row STRICT/CRLITE", "fireStaleAfterMillis")
        val outside = "$committed\nDEFAULT\tNEW_SET\t-\t-\nSTRICT\tNEW_SET\t-\t-\n"
        assertEquals(emptyList(), problems(outside))
        val stale = "$committed\nSTRICT\tNEW_SET\t259200000\t-\n"
        assertOne(problems(stale), "[datasets] row STRICT/NEW_SET was added", "set both staleness columns")
    }

    @Test
    fun `a renamed or added column is rejected before anything else, naming the columns`() {
        assertOne(problems(committed.replace("\tbasicReason\t", "\treason\t")), "[rules] columns changed", "added [reason]", "removed [basicReason]")
        val added =
            committed.replace("signedSourceFailingAfterMillis\n", "signedSourceFailingAfterMillis\textra\n")
                .replace(Regex("(?m)^((?:DEFAULT|STRICT)\tCRLITE\t86400000)$"), "$1\tx")
        assertOne(problems(added), "[presets] columns changed", "added [extra]")
    }

    @Test
    fun `malformed rows, duplicated rows and unknown sections are reported, not thrown`() {
        val trailingTab = committed.replace("NOT_COVERED\tNON_ANSWER", "NOT_COVERED\tNON_ANSWER\t")
        assertOne(problems(trailingTab), "remove stray tabs")
        val duplicated = committed.replace("STRICT\tCRLITE\t259200000\t2592000000", "STRICT\tCRLITE\t259200000\t2592000000\nSTRICT\tCRLITE\t259200000\t2592000000")
        assertOne(problems(duplicated), "[datasets] has the row STRICT/CRLITE more than once")
        assertOne(problems("$committed\n[extra]\na\tb\n1\t2\n"), "unknown section [extra]")
    }

    @Test
    fun `a head without a section or with a renamed key column is reported, not thrown`() {
        val noRules = committed.substringAfter("[presets]").let { "[presets]$it" }
        assertOne(problems(noRules), "the [rules] section is missing")
        assertOne(problems(committed.replace("rule\tclass\t", "name\tclass\t")), "[rules] columns changed", "removed [rule]")
        assertOne(problems(committed.replace("\tintroducedIn\t", "\tintroduced\t")), "[rules] columns changed")
    }

    @Test
    fun `a base without a section compares the sections it has`() {
        val noDatasets = committed.substringBefore("[datasets]")
        assertEquals(emptyList(), problems(committed, base = noDatasets))
    }

    @Test
    fun `with no base fixture, the decision is to pass when the base exists or was not required, and to fail when a required base is missing`() {
        val introduced = RuleGrowability.decide(null, committed, "0.1", "abc123", required = true, baseCommitExists = true)
        assertTrue(introduced is RuleGrowability.Outcome.Pass && "being introduced" in introduced.note!!)
        val missing = RuleGrowability.decide(null, committed, "0.1", "abc123", required = true, baseCommitExists = false)
        assertTrue(missing is RuleGrowability.Outcome.Fail && "git fetch --depth=1 origin abc123" in missing.message)
        val local = RuleGrowability.decide(null, committed, "0.1", "origin/main", required = false, baseCommitExists = false)
        assertTrue(local is RuleGrowability.Outcome.Pass && "no base commit" in local.note!!)
    }

    @Test
    fun `with a base, the decision passes a permitted diff silently and fails a forbidden one naming the fixture`() {
        assertEquals(RuleGrowability.Outcome.Pass(null), RuleGrowability.decide(committed, committed, "0.1", "abc123", required = true, baseCommitExists = true))
        val forbidden = RuleGrowability.decide(committed, withRule(committed, "REVOKED", "DEFAULT" to "ALLOW"), "0.1", "abc123", required = true, baseCommitExists = true)
        assertTrue(forbidden is RuleGrowability.Outcome.Fail && RULE_FIXTURE in forbidden.message && "rule REVOKED" in forbidden.message)
    }

    @Test
    fun `the current minor is the version's major and minor`() {
        assertEquals("0.1", RuleGrowability.minorOf("0.1.0-SNAPSHOT"))
        assertEquals("1.12", RuleGrowability.minorOf("1.12.3"))
        assertEquals("0.2", RuleGrowability.minorOf("0.2-SNAPSHOT"))
    }

    @Test
    fun `check enforces the contract from 0 3 on, and on a version it cannot read`() {
        for (v in listOf("0.1.0-SNAPSHOT", "0.2.0", "0.2-SNAPSHOT")) assertEquals(false, RuleGrowability.enforcedAt(v), v)
        for (v in listOf("0.3.0-SNAPSHOT", "0.4.1", "1.0.0", "2.0-SNAPSHOT", "x.y", "")) assertEquals(true, RuleGrowability.enforcedAt(v), v)
    }

    private companion object {
        /** The renames of B304, old to new, spelled out here so that the gate's own list cannot vouch for itself. */
        val RULES =
            listOf(
                "POLICY" to "DISTRUST_CONDITION",
                "POLICY_UNCHECKED" to "DISTRUST_CONDITION_UNCHECKED",
                "CT" to "CT_NOT_MET",
                "DISTRUST_UNCHECKED" to "DISTRUST_AFTER_UNCHECKED",
            )
        val DATED = "DISTRUST" to "DISTRUST_AFTER"
    }
}

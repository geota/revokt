// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.Dataset
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.engine.evaluate.DistrustPlatformTest.Companion.LOOSE
import dev.revokt.engine.walker.PlatformPaths
import dev.revokt.engine.walker.StepFour
import dev.revokt.engine.walker.bytesHash
import dev.revokt.testing.FixtureCert
import okio.ByteString.Companion.toByteString
import org.junit.jupiter.api.Timeout
import java.security.cert.CertificateException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Spec §4.2 "Which path counts", stated a second time ([Oracle]) and compared with the evaluator over every combination of
 * one to three paths of one leaf: each in date or not, past its root's date or not, listed by OneCRL or not, accepted by the
 * platform or not, in every order; under no condition and under one that hits no path, the first or the second, or whose hit is
 * that the key of one of those two roots cannot be read. The platform names the first path, with its root or without, or fails, or has no host.
 */
@Timeout(180)
class DistrustOracleTest : NoPathFixtures() {
    /** One path to its own root. [placed] is false for a path the platform names that ends below an issuer revokt lacks. */
    private data class Way(
        val inDate: Boolean,
        val dated: Boolean,
        val listed: Boolean,
        val accepted: Boolean,
        val placed: Boolean = true,
        val strict: Boolean = true,
    )

    private enum class Mode { NAMED, FAILS, NO_HOST }

    private data class Outcome(
        val reported: Int,
        val rules: Set<Rule>,
        val asked: List<Int>,
    )

    /** The rule, step by step as §4.2 numbers it. [distrusted] is the path whose root the condition hits, [NO_PATH] for none. */
    private class Oracle(
        private val ways: List<Way>,
        private val named: Boolean,
        private val distrusted: Int?,
        private val dates: Boolean,
        private val decoys: Boolean = false,
    ) {
        private val condition = distrusted != null
        private val asked = ArrayList<Int>()
        private val confirmed = HashSet<Int>()
        private val asks = condition || dates

        /** The condition hits [i]'s root, which is on the path only when the platform named it. */
        private fun policy(i: Int) = i == distrusted && ways[i].placed

        /** The condition is on issuers, and those above the last certificate of [i] are missing. */
        private fun open(i: Int) = condition && !ways[i].placed

        private fun dated(i: Int) = dates && ways[i].dated && ways[i].placed

        private fun full(i: Int) = ways[i].inDate && ways[i].placed

        private fun hit(i: Int) = ways[i].listed || dated(i) || policy(i)

        private fun clean(i: Int) = ways[i].inDate && !hit(i) && !open(i) && (!dates || ways[i].placed)

        private fun ask(i: Int) {
            asked += i
            if (ways[i].accepted) confirmed += i
        }

        /** The re-walk met no path that ends it before it came to the decoys, which come last. */
        private var reachedDecoys = false

        /** 2, up to the end of the re-walk: the paths found. */
        private fun search(): List<Int> {
            if (named || !asks) confirmed += 0
            if (clean(0)) {
                if (0 !in confirmed) ask(0)
                if (0 in confirmed || !dates) return listOf(0)
            }
            val found = mutableListOf(0)
            for (i in 1 until ways.size) {
                found += i
                if (!clean(i)) continue
                if (!asks) return found
                if (asked.none { it > 0 }) ask(i)
                if (i in confirmed) return found
            }
            reachedDecoys = decoys
            return found
        }

        /** 1: the aggregated paths, and the one reported as without the dates. */
        private fun aggregated(found: List<Int>) =
            found.filter { !asks || !(condition || found.any(::dated)) || it == 0 || it in confirmed }

        private fun plain(found: List<Int>): Int {
            val live = aggregated(found).filter { ways[it].inDate }
            return live.firstOrNull { !hit(it) && !open(it) }
                ?: live.firstOrNull { !hit(it) }
                ?: live.firstOrNull()
                ?: aggregated(found).firstOrNull(::hit)
                ?: found.firstOrNull { ways[it].listed }
                ?: 0
        }

        /** 2, after the re-walk: the first path if it is still reported, then those past their date. */
        private fun lastQuestions(found: List<Int>) {
            val firstOpen = 0 !in confirmed && 0 !in asked && ways[0].inDate && (dates || !open(0))
            if (asks && firstOpen && plain(found) == 0) ask(0)
            for (i in found.drop(1).filter { dates && full(it) && dated(it) }) {
                if (asked.size < 2 && confirmed.none(::full)) ask(i)
            }
        }

        private fun lists(
            found: List<Int>,
            plain: Int,
        ) = if (found.any { it in aggregated(found) && ways[it].inDate }) {
            ways[plain].listed
        } else {
            found.any { ways[it].listed }
        }

        /** 3 and 4: whether `DISTRUST_AFTER` fires. */
        private fun distrusts(
            found: List<Int>,
            plain: Int,
            reported: Int,
        ): Boolean {
            if (dated(plain) || dated(reported)) return true
            return aggregated(found).none { ways[it].inDate } && found.any { full(it) && dated(it) }
        }

        /** Whether an aggregated path is in date, once [outcome] ran. */
        var inDate = false
            private set

        /** Whether the budget was spent with no aggregated path in date, once [outcome] ran. */
        val spent get() = reachedDecoys && !inDate

        /** Whether a confirmed path held in full answers for the chain, a clean one or one past its date, once [outcome] ran. */
        var answered = false
            private set

        fun outcome(): Outcome {
            val found = search()
            lastQuestions(found)
            inDate = aggregated(found).any { ways[it].inDate }
            val plain = plain(found)
            val held = found.filter { dates && it in confirmed && full(it) }
            val cleared = held.any(::clean)
            val instead = held.firstOrNull().takeIf { held.all(::dated) }
            answered = cleared || instead != null
            val reported = instead ?: plain
            val tested = listOf(plain, reported).all { it in confirmed && ways[it].inDate && !open(it) }
            val rules =
                setOfNotNull(
                    Rule.ONECRL.takeIf { lists(found, plain) || ways[reported].listed },
                    Rule.DISTRUST_AFTER.takeIf { distrusts(found, plain, reported) },
                    Rule.DISTRUST_CONDITION.takeIf { policy(plain) || policy(reported) },
                    Rule.DISTRUST_AFTER_UNCHECKED.takeIf { dates && reported !in held && !cleared },
                    Rule.DISTRUST_CONDITION_UNCHECKED.takeIf { condition && !tested },
                )
            return Outcome(reported, rules, asked)
        }
    }

    /**
     * The rule over [ways] of which some hold a CA certificate that is not strict DER. The strict ones answer as [Oracle]
     * says. Then a hit hidden above a loose one is `NOT_DER`: the platform's own path's, or, with no path in date that
     * counts, any path's unless one in date carries nothing new.
     */
    private fun expected(
        ways: List<Way>,
        mode: Mode,
        asked: Asked?,
        dates: Boolean = true,
        decoys: Boolean = false,
    ): Outcome {
        val strict = ways.indices.filter { ways[it].strict }
        val named = mode == Mode.NAMED
        // A key that cannot be read can be the distrusted one.
        val at = asked?.let { strict.indexOf(maxOf(it.distrusted, it.unread)) }
        val oracle = Oracle(strict.map { ways[it] }, named && ways[0].strict, at, dates, decoys)
        val plain = oracle.outcome()
        // With no path in date every presented certificate is tested by L1 and L2 (onecrl.md §4 "In date").
        val beside = setOf(Rule.ONECRL).filter { !oracle.inDate && ways.any(Way::listed) }
        val base = Outcome(strict[plain.reported], plain.rules + beside, plain.asked.map(strict::get))
        val taken =
            setOfNotNull(
                Rule.PATH_BUDGET_EXCEEDED.takeIf { oracle.spent },
                Rule.NOT_DER.takeIf { hidden(ways, named, oracle, base.rules, dates) },
            )
        if (taken.isEmpty()) return base
        // With no path reported a condition was tested on none (§4.1). Every rule already fired stays.
        val open = setOfNotNull(Rule.DISTRUST_CONDITION_UNCHECKED.takeIf { asked != null })
        return Outcome(NO_PATH, base.rules + open + taken, base.asked)
    }

    /** Whether a hit is hidden above a loose certificate of [ways], beside what [oracle] says and the rules [fired]. */
    private fun hidden(
        ways: List<Way>,
        named: Boolean,
        oracle: Oracle,
        fired: Set<Rule>,
        dates: Boolean,
    ): Boolean {
        if (ways.all { it.strict }) return false
        val own = named && !ways[0].strict && !oracle.answered
        if (own && Rule.DISTRUST_AFTER in ways[0].adds(emptySet(), dates)) return true
        // A spent budget leaves no second search.
        if (oracle.inDate || oracle.spent) return false
        return hides(ways.filter { it.placed }.map { it.inDate to it.adds(fired, dates) })
    }

    /** The rules a path adds to those [fired]. */
    private fun Way.adds(
        fired: Set<Rule>,
        dates: Boolean,
    ): Set<Rule> =
        setOfNotNull(
            Rule.ONECRL.takeIf { listed },
            Rule.DISTRUST_AFTER.takeIf { dates && dated && inDate && placed },
        ) - fired

    /** Whether one of [paths], each in date or not with what it adds, adds something and none in date adds nothing. */
    private fun hides(paths: List<Pair<Boolean, Set<Rule>>>) =
        paths.any { it.second.isNotEmpty() } && paths.none { (inDate, adds) -> inDate && adds.isEmpty() }

    /** A condition that distrusts the root of path [distrusted] and cannot read the key of that of [unread], [NO_PATH] for none. */
    private data class Asked(
        val distrusted: Int = NO_PATH,
        val unread: Int = NO_PATH,
    )

    /** The certificates of three paths, and the policy whose condition is [asked] about them. */
    private inner class Chains(
        private val asked: Asked?,
    ) {
        private val cw = ConditionWorld()
        private val roots =
            List(PATHS) {
                when (it) {
                    asked?.distrusted -> cw.root("R$it", cw.p256())
                    asked?.unread -> cw.unreadRoot("R$it")
                    else -> cw.root("R$it")
                }
            }
        private val unrelated = cw.root("Unrelated")
        private val ca = cw.ca("I", roots[0])
        private val end = cw.leaf(ca)

        /** 40 certificates out of date for the leaf's issuer, under a root with no date: more than one search explores. */
        private val undated = cw.root("Undated")
        private val decoyed =
            cw.expired {
                val fill = cw.ca("Fill", undated)
                List(20) { n -> cw.w.cert("X_$n", ca.subject, fill.subject, ca.key, fill.key) } +
                    List(20) { n -> cw.w.cert("F_$n", fill.subject, undated.subject, fill.key, undated.key) }
            }
        private val live = roots.mapIndexed(::under)
        private val old = cw.expired { roots.mapIndexed(::under) }
        private val loose = listOf(live, old).map { all -> all.map { cw.w.withOuterAlgorithm(it, LOOSE) } }
        val policy =
            if (asked == null) RevoktPolicy.DEFAULT else RevoktPolicy.DEFAULT.distrusting(Conditions.P256_ISSUERS)

        private fun under(
            i: Int,
            root: FixtureCert,
        ) = cw.cross(ca, root).also { if (i == asked?.unread) cw.unreadSigned(it) }

        private fun certificate(
            ways: List<Way>,
            i: Int,
        ) = if (ways[i].strict) {
            if (ways[i].inDate) live[i] else old[i]
        } else {
            loose[if (ways[i].inDate) 0 else 1][i]
        }

        /** The evaluator's outcome over [ways] for this policy, enforced and as [shadow] beside a policy with no condition. */
        fun evaluated(
            ways: List<Way>,
            mode: Mode,
            dates: Boolean,
            shadow: Boolean,
            decoys: Boolean = false,
        ): Outcome {
            val certs = ways.indices.map { certificate(ways, it) }
            val byHash = certs.withIndex().associate { (i, c) -> c.bytesHash to i }
            val anchors = roots.filterIndexed { i, _ -> i >= ways.size || ways[i].placed } + undated
            val f = cw.fixture(listOf(end) + certs + decoyed.filter { decoys }, anchors)
            val questions = ArrayList<Int>()
            val first = listOfNotNull(end, certs[0], roots[0].takeIf { ways[0].placed }).map { it.der }
            val paths =
                PlatformPaths { _, path ->
                    when {
                        path != null -> {
                            val i = byHash.getValue(path[1].toByteString().sha256())
                            questions += i
                            path.takeIf { ways[i].accepted }
                        }

                        mode == Mode.NAMED -> {
                            first
                        }

                        else -> {
                            null
                        }
                    } ?: throw CertificateException("not for this host")
                }
            val lists =
                layers(
                    Dataset.ONECRL to
                        listing(
                            *certs
                                .filterIndexed {
                                    i,
                                    _,
                                    ->
                                    ways[i].listed
                                }.toTypedArray(),
                        ),
                )
            val past = roots.filterIndexed { i, _ -> i < ways.size && ways[i].dated } + unrelated
            val host = "h.test".takeIf { mode != Mode.NO_HOST }
            val run =
                Run(
                    f.presented,
                    if (shadow) RevoktPolicy.DEFAULT else policy,
                    if (dates) lists.distrusting(*past.toTypedArray()) else lists,
                    host = host,
                    origins = cw.origins(anchors),
                ) { decideOver(f, stepFour = StepFour(host, paths))(it) }
            val e = run.evaluate(keepAnswers = true)
            val verdict: Verdict = if (shadow) assertNotNull(e.shadow(policy.form)) else e.verdict
            if (verdict.path.status != PathStatus.FOUND) return Outcome(NO_PATH, verdict.firedRules, questions)
            val reported =
                e
                    .detail()
                    .reportedPathSha256s
                    .getOrNull(1)
                    ?.let(byHash::getValue)
            val anchor = verdict.path.anchorCertSha256?.toByteString()
            // The shadow's own path shows in its anchor alone; a path named without its root ends at the CA.
            val ends = roots.withIndex().associate { (i, r) -> r.bytesHash to i } + byHash
            val shown = if (anchor == null) reported else ends[anchor]
            return Outcome(assertNotNull(shown), verdict.firedRules, questions)
        }
    }

    private val conditions =
        (
            listOf(null, Asked()) +
                listOf(0, 1).flatMap {
                    listOf(Asked(it), Asked(unread = it))
                }
        ).associateWith(::Chains)

    /** Every combination of strict ones, or with [loose] those of which some, not all, are not strict DER. */
    private fun each(
        loose: Boolean = false,
        modes: List<Mode> = Mode.entries,
        check: (List<Way>, Mode) -> Unit,
    ) {
        val flags = listOf(false, true)
        val all =
            flags.flatMap { a -> flags.flatMap { b -> flags.flatMap { c -> flags.map { d -> Way(a, b, c, d) } } } }
        // The platform's own path is in date and not asked about; one without its root has none that could have a date.
        val named =
            flags.flatMap { listed ->
                flags.map { Way(true, it, listed, false) } + Way(true, false, listed, false, placed = false)
            }
        for (mode in modes) {
            // The platform is asked about strict paths only.
            fun with(ways: List<Way>) =
                if (loose) ways + ways.filter { !it.accepted }.map { it.copy(strict = false) } else ways
            val others = with(all)
            val firsts = with(if (mode == Mode.NAMED) named else all).map { listOf(it) }
            val seconds = firsts.flatMap { ways -> others.map { ways + it } }
            val thirds = seconds.flatMap { ways -> others.map { ways + it } }
            for (ways in firsts + seconds + thirds) {
                if (!loose || ways.map { it.strict }.distinct().size == 2) check(ways, mode)
            }
        }
    }

    @Test
    fun `every combination of up to three paths gives what the rule says, enforced and in the shadow`() {
        assertEquals(62_244, compare(loose = false))
    }

    // The same combinations with certificates that are not strict DER: one test for each mode, since all of them in one
    // test come near the time limit on a slow machine.

    @Test
    fun `a certificate that is not strict DER hides no dated root, where the platform names a path`() {
        assertEquals(30_816, compare(loose = true, modes = listOf(Mode.NAMED)))
    }

    @Test
    fun `a certificate that is not strict DER hides no dated root, where the platform fails`() {
        assertEquals(56_832, compare(loose = true, modes = listOf(Mode.FAILS)))
    }

    @Test
    fun `a certificate that is not strict DER hides no dated root, where there is no host`() {
        assertEquals(56_832, compare(loose = true, modes = listOf(Mode.NO_HOST)))
    }

    @Test
    fun `a spent budget stays, whatever root the platform's own path ends at`() {
        assertTrue(compare(loose = false, decoys = true) > 3_000)
        assertTrue(compare(loose = true, decoys = true) > 3_000)
    }

    /** The evaluator against the rule; how many combinations, with [decoys] those of up to two paths. */
    private fun compare(
        loose: Boolean,
        decoys: Boolean = false,
        modes: List<Mode> = Mode.entries,
    ): Int {
        var compared = 0
        each(loose, modes) { ways, mode ->
            if (decoys && ways.size == PATHS) return@each
            for ((asked, chains) in conditions) {
                val at = "$mode $asked $ways"
                val expected = expected(ways, mode, asked, decoys = decoys)
                assertEquals(expected, chains.evaluated(ways, mode, dates = true, shadow = false, decoys), at)
                assertTrue(expected.asked.size <= 2, at)
                if (asked != null) {
                    val shadow = chains.evaluated(ways, mode, dates = true, shadow = true, decoys)
                    assertEquals(expected.rules, shadow.rules, "shadow $at")
                    assertEquals(expected.reported, shadow.reported, "shadow $at")
                    // The policy enforced beside it has no condition, and the two share the answer about a path.
                    val both = expected(ways, mode, null, decoys = decoys).asked + expected.asked
                    assertEquals(both.distinct(), shadow.asked, "shadow $at")
                }
                compared++
            }
        }
        return compared
    }

    @Test
    fun `dates that touch no path of the chain change nothing but DISTRUST_AFTER_UNCHECKED`() {
        each { ways, mode ->
            if (ways.none { it.dated }) {
                for (chains in conditions.values) {
                    val with = chains.evaluated(ways, mode, dates = true, shadow = false)
                    val without = chains.evaluated(ways, mode, dates = false, shadow = false)
                    assertEquals(without.rules, with.rules - Rule.DISTRUST_AFTER_UNCHECKED, "$mode $ways")
                    assertEquals(without.reported, with.reported, "$mode $ways")
                }
            }
        }
    }

    private companion object {
        const val PATHS = 3
        const val NO_PATH = -1
    }
}

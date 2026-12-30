// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.ChainSource
import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.EvaluationRequest
import dev.revokt.EvaluatorRig
import dev.revokt.Exemption
import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.TerminalKind
import dev.revokt.Verdict
import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.walker.ExpectedWalk
import dev.revokt.engine.walker.FakeFallback
import dev.revokt.engine.walker.RewalkEnd
import dev.revokt.engine.walker.StepFour
import dev.revokt.engine.walker.WalkerCerts
import dev.revokt.engine.walker.WalkerFixture
import dev.revokt.engine.walker.bytesHash
import dev.revokt.engine.walker.keyHash
import dev.revokt.testing.FixtureCert
import dev.revokt.testing.FixtureOids
import dev.revokt.testing.WalkerRowsAs
import okio.ByteString.Companion.toByteString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * onecrl.md §4 "In date" (B181), fixtures (id1) to (id8), at [NOW], 2027-01-15T08:00:00Z: a path the walker built through
 * an expired or not yet valid certificate is no clean path, and it costs a chain with nothing listed nothing.
 */
class InDateLayerTest : NoPathFixtures() {
    private val b = h.w.root("B", "Root B")

    /** I again, name and key, issued by the anchor B. */
    private fun twin(
        validity: ByteArray,
        issuer: FixtureCert = b,
    ): FixtureCert =
        h.w.withValidity(validity) {
            h.w.cert("I_x", h.intermediate.subject, issuer.subject, h.intermediate.key, issuer.key)
        }

    private val expired = twin(EXPIRED)

    /** I again under A: the JDK takes this issuer and the walker does not, so alone it gives no path, as (np1). */
    private val jdkOnly =
        h.w.cert(
            "I_c",
            h.intermediate.subject,
            h.root.subject,
            h.intermediate.key,
            h.root.key,
            extensions = listOf(codeSigning),
        )
    private val listsI = Dataset.ONECRL to listing(h.intermediate)

    private fun evaluate(
        presented: List<FixtureCert>,
        vararg evidence: Pair<Dataset, PathEvidence>,
        policy: RevoktPolicy = RevoktPolicy.DEFAULT,
        anchors: List<FixtureCert> = listOf(h.root, b),
    ): Evaluated = evaluated(presented.map { it.der }, *evidence, policy = policy, anchors = anchors, links = h.w.ok)

    private fun assertRejected(
        e: Evaluated,
        rule: Rule,
        at: String = "",
    ) {
        assertEquals(setOf(rule), assertIs<Verdict.Rejected>(e.verdict, at).firedRules, at)
        assertEquals(PathStatus.FOUND, e.verdict.path.status, at)
    }

    @Test
    fun `walker (id1) a certificate out of date does not stand in for a listed one on either walk`() {
        for (validity in listOf(EXPIRED, FUTURE)) {
            val x = twin(validity)
            for (policy in presets) {
                val first = evaluate(listOf(h.leaf, x, h.intermediate), listsI, policy = policy)
                assertRejected(first, Rule.ONECRL, "first walk")
                assertEquals(hashes(h.leaf, h.intermediate, h.root), first.detail().reportedPathSha256s)
                assertEquals(listOf(hit(Rule.ONECRL, h.intermediate, true)), hits(first.verdict))
                assertEquals(2, first.detail().pathsFound)
                val again = evaluate(listOf(h.leaf, h.intermediate, x), listsI, policy = policy)
                assertRejected(again, Rule.ONECRL, "re-walk")
                assertEquals(hashes(h.leaf, h.intermediate, h.root), again.detail().reportedPathSha256s)
                assertEquals(2, again.detail().pathsFound)
            }
        }
        // The same certificate in date is a clean path, as (pl2) has it.
        assertIs<Verdict.Accepted>(evaluate(listOf(h.leaf, h.intermediate, twin(CURRENT)), listsI).verdict)
    }

    @Test
    fun `walker (id1) both ends of the validity period are in date`() {
        fun accepted(validity: ByteArray): Boolean =
            evaluate(listOf(h.leaf, h.intermediate, twin(validity)), listsI).verdict is Verdict.Accepted
        assertTrue(accepted(validity("270115080000Z", "270115080000Z")))
        assertTrue(!accepted(validity("260101000000Z", "270115075959Z")))
        assertTrue(!accepted(validity("270115080001Z", "280101000000Z")))
    }

    @Test
    fun `walker (id2) with nothing listed a chain with a spare out of date reports its in-date path`() {
        for (validity in listOf(EXPIRED, FUTURE)) {
            for (policy in presets) {
                val e =
                    evaluate(
                        listOf(h.leaf, twin(validity), h.intermediate),
                        Dataset.ONECRL to listing(),
                        policy = policy,
                    )
                assertEquals(emptySet(), assertIs<Verdict.Accepted>(e.verdict).firedRules)
                assertEquals(hashes(h.leaf, h.intermediate, h.root), e.detail().reportedPathSha256s)
                assertEquals(RewalkEnd.COMPLETE, e.detail().rewalkEnd)
                assertEquals(listOf(h.intermediate.keyHash), keys(e.verdict), "one key: the leaf has one issuer key")
            }
        }
        // A second one out of date does not end the re-walk.
        val two = evaluate(listOf(h.leaf, expired, twin(FUTURE), h.intermediate), Dataset.ONECRL to listing())
        assertEquals(hashes(h.leaf, h.intermediate, h.root), two.detail().reportedPathSha256s)
        // The good chain first: nothing is walked again.
        val good = evaluate(listOf(h.leaf, h.intermediate, expired), Dataset.ONECRL to listing())
        assertNull(good.detail().rewalkEnd)
    }

    @Test
    fun `walker (id3) with nothing listed and every path out of date the verdict, path and key stay`() {
        val f = fixture(ders(h.leaf, expired), listOf(h.root, b), h.w.ok)
        for (policy in presets) {
            val e = Run.of(f, policy, onecrl()).evaluate()
            assertEquals(emptySet(), assertIs<Verdict.Accepted>(e.verdict).firedRules)
            assertEquals(PathStatus.FOUND, e.verdict.path.status)
            assertEquals(hashes(h.leaf, expired, b), e.detail().reportedPathSha256s)
            assertEquals(1, e.detail().pathsFound)
        }
        // Its leaf-issuer key is still the one CRLite is asked about.
        val engine = StubEngine.always(CrliteQueryResult.REVOKED)
        val revoked = Run.of(f, snapshot = onecrl(), engine = engine).evaluate().verdict
        assertEquals(Rule.REVOKED, assertIs<Verdict.Rejected>(revoked).rejectingRule)
        assertEquals(listOf(h.intermediate.keyHash), engine.queries.map { it.issuerSpkiHash.toByteString() })
    }

    @Test
    fun `walker (id4) with no path in date a listed certificate no path holds is still tested`() {
        val chain = listOf(h.leaf, expired, jdkOnly)
        for (listed in listOf(jdkOnly, h.root)) {
            val e = evaluate(chain, Dataset.ONECRL to listing(listed))
            assertRejected(e, Rule.ONECRL, listed.label)
            assertEquals(listOf(hit(Rule.ONECRL, listed, false)), hits(e.verdict))
            assertEquals(hashes(h.leaf, expired, b), e.detail().reportedPathSha256s)
        }
        // Beside a hit on a path that is out of date, each rule fires, and a certificate on it is one finding.
        val both =
            evaluate(chain, Dataset.ONECRL to listing(expired), Dataset.DENYLIST to deny(jdkOnly))
        assertEquals(setOf(Rule.ONECRL, Rule.DENYLIST), assertIs<Verdict.Rejected>(both.verdict).firedRules)
        assertEquals(
            listOf(hit(Rule.ONECRL, expired, true), hit(Rule.DENYLIST, jdkOnly, false)),
            hits(both.verdict),
        )
        assertIs<Verdict.Accepted>(evaluate(chain, Dataset.ONECRL to listing()).verdict)
        // Hits on two paths out of date: the rules of both fire.
        val second = twin(FUTURE)
        val two = arrayOf(Dataset.ONECRL to listing(expired), Dataset.DENYLIST to deny(second))
        val apart = evaluate(listOf(h.leaf, expired, second), *two)
        assertEquals(setOf(Rule.ONECRL, Rule.DENYLIST), assertIs<Verdict.Rejected>(apart.verdict).firedRules)
        // With a path in date the unused certificate is not looked at, as in (np5).
        val inDate = evaluate(chain + h.intermediate, Dataset.ONECRL to listing(jdkOnly))
        assertIs<Verdict.Accepted>(inDate.verdict)
    }

    /** As [listing], under the denylist, whose hits name no record. */
    private fun deny(c: FixtureCert): PathEvidence =
        PathEvidence { path, i -> if (path[i]?.bytesHash == c.bytesHash) listOf(null) else emptyList() }

    @Test
    fun `walker (id4) a listed anchor counts for a certificate the parser rejects unless its key is ruled out`() {
        val unread = listOf(TestDer.seq(TestDer.oid("1.2.3.4"), TestDer.tlv(0xa4, TestDer.tlv(0x04))))
        val rsa = h.w.root("RSA", "RSA Root", h.w.key(FixtureOids.RSA_KEY))
        val listed = Dataset.ONECRL to listing(rsa)
        val nobody = h.w.name("Nobody")

        fun rejectedBy(
            signer: FixtureCert?,
            oid: String,
        ): ByteArray =
            h.w.cert("U", h.w.name("Unread"), nobody, signer = signer?.key, sigOid = oid, extensions = unread).der

        fun beside(
            extra: ByteArray,
            evidence: Pair<Dataset, PathEvidence> = listed,
        ): Evaluated = evaluated(ders(h.leaf, expired) + extra, evidence, anchors = listOf(rsa, b), links = h.w.ok)
        assertRejected(beside(rejectedBy(rsa, FixtureOids.SHA256_RSA)), Rule.ONECRL)
        // INVALID under an algorithm the verifier may refuse: the anchor may have signed it, as with no path.
        assertRejected(beside(rejectedBy(null, SHA1_RSA)), Rule.ONECRL)
        assertIs<Verdict.Accepted>(beside(rejectedBy(null, SHA1_RSA), Dataset.ONECRL to listing()).verdict)
        // Nothing says who issued a certificate that cannot be split.
        for (extra in listOf(unreadable, oversize)) {
            assertRejected(beside(extra), Rule.ONECRL)
            assertIs<Verdict.Accepted>(beside(extra, Dataset.ONECRL to listing()).verdict)
        }
        // Its key is ruled out: an honest chain keeps its accept.
        assertIs<Verdict.Accepted>(beside(rejectedBy(null, FixtureOids.SHA256_RSA)).verdict)
    }

    /** The leaf, 20 certificates out of date for I under a filler CA and 20 for that CA: more than 256 explorations. */
    private val spending: List<FixtureCert> =
        h.w.withValidity(EXPIRED) {
            val fill = h.w.cert("F", h.w.name("Fill"), b.subject, signer = b.key)
            val twins =
                List(20) { n -> h.w.cert("X_$n", h.intermediate.subject, fill.subject, h.intermediate.key, fill.key) }
            listOf(h.leaf) + twins + List(20) { n -> h.w.cert("F_$n", fill.subject, b.subject, fill.key, b.key) }
        }

    private fun assertSpent(
        e: Evaluated,
        vararg rules: Rule,
    ) {
        assertEquals(RewalkEnd.BUDGET, e.detail().rewalkEnd)
        assertEquals(rules.toSet() + Rule.PATH_BUDGET_EXCEEDED, assertIs<Verdict.Rejected>(e.verdict).firedRules)
        assertEquals(PathStatus.PATH_BUDGET_EXCEEDED, e.verdict.path.status)
        assertEquals(PathReason.EXPLORATION_BUDGET, e.verdict.path.reason)
        assertNull(e.verdict.path.anchorCertSha256)
        assertEquals(emptyList(), e.detail().reportedPathSha256s)
    }

    @Test
    fun `walker (id4) a re-walk that spends its budget with no path in date is PATH_BUDGET_EXCEEDED, any hit kept`() {
        for (listed in listOf(h.intermediate, h.root)) {
            val e = evaluate(spending + h.intermediate, Dataset.ONECRL to listing(listed))
            assertSpent(e, Rule.ONECRL)
            assertEquals(listOf(hit(Rule.ONECRL, listed, false)), hits(e.verdict))
        }
        // A hit on the path that is no longer reported.
        val onPath = evaluate(spending, Dataset.ONECRL to listing(spending[1]))
        assertSpent(onPath, Rule.ONECRL)
        assertEquals(listOf(hit(Rule.ONECRL, spending[1], false)), hits(onPath.verdict))
        assertSpent(evaluate(spending + h.intermediate, Dataset.ONECRL to listing()))
        // The first walk's key is still queried.
        val f = fixture(spending.map { it.der }, listOf(h.root, b), h.w.ok)
        val engine = StubEngine.always(CrliteQueryResult.REVOKED)
        assertSpent(Run.of(f, snapshot = onecrl(), engine = engine).evaluate(), Rule.REVOKED)
        // A path in date ends the re-walk, or stands when one was found before the budget was spent.
        val current = evaluate(listOf(h.leaf, h.intermediate) + spending.drop(1), listsI)
        assertEquals(setOf(Rule.ONECRL), assertIs<Verdict.Rejected>(current.verdict).firedRules)
        assertEquals(RewalkEnd.BUDGET, current.detail().rewalkEnd)
        assertEquals(PathStatus.FOUND, current.verdict.path.status)
    }

    @Test
    fun `walker (id4) a listed certificate only the preload holds is not hidden by paths out of date`() {
        fun over(presented: List<FixtureCert>): Evaluated {
            val anchors = listOf(h.root.der, b.der)
            val walk = ExpectedWalk(ExpectedWalk.Kind.FOUND)
            val held = listOf(h.intermediate.der)
            val f = WalkerFixture("id4", "", presented.map { it.der }, anchors, h.w.ok, walk, preload = held)
            return Run.of(f, snapshot = onecrl(h.intermediate)).evaluate()
        }
        // The re-walk reaches it, or it ends on its budget.
        assertRejected(over(listOf(h.leaf, expired)), Rule.ONECRL)
        assertSpent(over(spending))
    }

    @Test
    fun `walker (id4) an ordinary chain under a wrong clock stays within the budget, with many preload candidates`() {
        // For I's name the preload holds 40 certificates: 30 for other keys, and I's own cross-signed by ten CAs, which
        // the preload holds too, each under both anchors.
        val preload =
            h.w.withValidity(EXPIRED) {
                val name = h.intermediate.subject
                val others = List(30) { n -> h.w.cert("O_$n", name, b.subject, signer = b.key) }
                val crosses =
                    List(10) { n ->
                        val ca = h.w.cert("C_$n", h.w.name("Cross $n"), b.subject, signer = b.key)
                        val again = h.w.cert("D_$n", ca.subject, h.root.subject, ca.key, h.root.key)
                        listOf(h.w.cert("X_$n", name, ca.subject, h.intermediate.key, ca.key), ca, again)
                    }
                others + crosses.flatten()
            }
        val walk = ExpectedWalk(ExpectedWalk.Kind.FOUND)
        val anchors = listOf(h.root.der, b.der)
        val f = WalkerFixture("id4", "", ders(h.leaf, expired), anchors, h.w.ok, walk, preload = preload.map { it.der })
        val e = Run.of(f, snapshot = onecrl()).evaluate()
        assertEquals(RewalkEnd.COMPLETE, e.detail().rewalkEnd)
        assertEquals(21, e.detail().pathsFound)
        assertEquals(emptySet(), assertIs<Verdict.Accepted>(e.verdict).firedRules)
        assertEquals(PathStatus.FOUND, e.verdict.path.status)
    }

    @Test
    fun `a spent budget keeps an unkeyable leaf's PARSE_FAILED`() {
        val uri = WalkerRowsAs.san(TestDer.tlv(0x86, TestDer.ascii("https://leaf.example/")))
        val subject = h.w.name("leaf.example")
        val issuer = h.intermediate
        val unkeyable = h.w.cert("G", subject, issuer.subject, h.w.leafKey(), issuer.key, extensions = listOf(uri))
        val chain = listOf(unkeyable) + spending.drop(1)
        assertSpent(evaluate(chain, Dataset.ONECRL to listing()), Rule.PARSE_FAILED)
    }

    private fun exempting(exemption: Exemption): RevoktPolicy =
        RevoktPolicy.DEFAULT
            .newBuilder()
            .exempt(Rule.ONECRL, exemption)
            .build()

    @Test
    fun `an exempted hit on the leaf does not end the search at a path out of date`() {
        val policy = exempting { true }
        val leafListed = Dataset.ONECRL to listing(h.leaf)
        for (chain in listOf(listOf(h.leaf, expired, h.intermediate), listOf(h.leaf, expired, jdkOnly))) {
            val e = evaluate(chain, leafListed, Dataset.DENYLIST to deny(chain.last()), policy = policy)
            val v = assertIs<Verdict.Rejected>(e.verdict, chain.last().label)
            assertEquals(setOf(Rule.ONECRL, Rule.DENYLIST), v.firedRules)
            assertEquals(Rule.DENYLIST, v.rejectingRule)
        }
        // The exemption still holds where the leaf's is the only hit, and a first path in date still ends the search.
        assertIs<Verdict.Accepted>(
            evaluate(listOf(h.leaf, expired, h.intermediate), leafListed, policy = policy).verdict,
        )
        val inDate = listOf(h.leaf, twin(CURRENT), h.intermediate)
        val e = evaluate(inDate, leafListed, Dataset.DENYLIST to deny(h.intermediate), policy = policy)
        assertIs<Verdict.Accepted>(e.verdict)
        assertNull(e.detail().rewalkEnd)
    }

    @Test
    fun `a hit on the leaf that depends on the path out of date still fires`() {
        // As a CRLSet serial listed under one encoding of the issuer's key only.
        val underExpired =
            PathEvidence { path, i ->
                if (i == 0 && path[1]?.bytesHash == expired.bytesHash) listOf(null) else emptyList()
            }
        val e = evaluate(listOf(h.leaf, expired, h.intermediate), Dataset.CRLSET to underExpired)
        assertRejected(e, Rule.CRLSET)
        assertEquals(hashes(h.leaf, h.intermediate, h.root), e.detail().reportedPathSha256s)
        assertEquals(listOf(hit(Rule.CRLSET, h.leaf, false)), hits(e.verdict))
    }

    @Test
    fun `an exemption by anchor does not match the anchor of a path out of date`() {
        val underB = exempting(Exemption.anchorCertIn(listOf(b.bytesHash.toByteArray())))
        // The real chain runs through a listed certificate to A; the server adds one B issued, out of date.
        val hidden = evaluate(listOf(h.leaf, expired, jdkOnly), Dataset.ONECRL to listing(jdkOnly), policy = underB)
        assertRejected(hidden, Rule.ONECRL)
        assertEquals(
            b.bytesHash,
            hidden.verdict.path.anchorCertSha256!!
                .toByteString(),
            "Verdict.path is unchanged",
        )
        val leaf = evaluate(listOf(h.leaf, expired, jdkOnly), Dataset.ONECRL to listing(h.leaf), policy = underB)
        assertRejected(leaf, Rule.ONECRL)
        // A private CA whose expired intermediate the platform went around keeps its exemption: the path in date is found.
        for (spare in listOf(listOf(expired, twin(CURRENT)), listOf(twin(CURRENT), expired))) {
            val private =
                evaluate(listOf(h.leaf) + spare, Dataset.ONECRL to listing(*spare.toTypedArray()), policy = underB)
            assertEquals(setOf(Rule.ONECRL), assertIs<Verdict.Accepted>(private.verdict).firedRules)
        }
        // On a path in date it matches, and on one out of date for no rule, one that L1/L2 do not fire either (B288).
        val current = twin(CURRENT)
        assertIs<Verdict.Accepted>(
            evaluate(listOf(h.leaf, current), Dataset.ONECRL to listing(current), policy = underB).verdict,
        )
        val noScts =
            RevoktPolicy.STRICT
                .newBuilder()
                .exemptAnchors(listOf(b.bytesHash.toByteArray()))
                .build()

        fun unenrolled(issuer: FixtureCert): Evaluated {
            val f = fixture(ders(h.leaf, issuer), listOf(h.root, b), h.w.ok)
            val engine = StubEngine.always(CrliteQueryResult.NOT_ENROLLED)
            return Run.of(f, noScts, snapshot = onecrl(), engine = engine).evaluate()
        }
        assertIs<Verdict.Accepted>(unenrolled(current).verdict)
        assertRejected(unenrolled(expired), Rule.NOT_ENROLLED)
    }

    @Test
    fun `walker (id5) the platform's path, a verified path and a fallback path are taken as they are`() {
        val f = fixture(ders(h.leaf, h.intermediate, expired), listOf(h.root, b), h.w.ok)
        val old = hashes(h.leaf, expired, b)
        val step = StepFour("h.test") { _, _ -> ders(h.leaf, expired, b) }
        val platform = Run(f.presented, snapshot = listsNothing(), decide = decideOver(f, stepFour = step)).evaluate()
        assertEquals(old, platform.detail().reportedPathSha256s)
        assertNull(platform.detail().rewalkEnd)
        // A listed certificate on the platform's path: the walk's alternative must be in date.
        val listed = StepFour("h.test") { _, _ -> ders(h.leaf, h.intermediate, h.root) }
        val hit = Run(f.presented, snapshot = layers(listsI), decide = decideOver(f, stepFour = listed)).evaluate()
        assertRejected(hit, Rule.ONECRL)
        assertEquals(ChainSource.MIXED, hit.verdict.path.source)
        val rig = EvaluatorRig(f, generation = layers(listsI))
        val request = EvaluationRequest.Builder().verifiedPath(ders(h.leaf, expired, b)).build()
        assertIs<Verdict.Accepted>(rig.evaluate(request))
        // The listed I is presented, but not on the one path there is.
        val lone = h.w.cert("L_n", h.w.name("leaf.example"), h.w.name("Unseen"), h.w.leafKey())
        val g = fixture(ders(lone, h.intermediate), listOf(h.root, b), h.w.ok)
        val fallback = FakeFallback.finds(lone, expired, b)
        val fell = Run.of(g, snapshot = layers(listsI), fallback = fallback).evaluate()
        assertTrue(fell.detail().usedFallback)
        assertIs<Verdict.Accepted>(fell.verdict)
    }

    private fun listsNothing() = layers(Dataset.ONECRL to listing())

    @Test
    fun `walker (id6) the leaf's dates are not looked at`() {
        val old =
            h.w.withValidity(EXPIRED) {
                h.w.cert("L_o", h.w.name("leaf.example"), h.intermediate.subject, h.w.leafKey(), h.intermediate.key)
            }
        val unused = twin(CURRENT)
        val e = evaluate(listOf(old, h.intermediate, unused), Dataset.ONECRL to listing(unused))
        assertIs<Verdict.Accepted>(e.verdict)
        assertNull(e.detail().rewalkEnd)
    }

    @Test
    fun `walker (id6) an anchor's dates are not looked at`() {
        val old = h.w.withValidity(EXPIRED) { h.w.root("O", "Root O") }
        val e = evaluate(listOf(h.leaf, h.intermediate, twin(CURRENT, old)), listsI, anchors = listOf(h.root, old))
        assertIs<Verdict.Accepted>(e.verdict)
        assertEquals(
            old.bytesHash,
            e.verdict.path.anchorCertSha256!!
                .toByteString(),
        )
    }

    /** I under a preload certificate P of its own, whose issuer is nowhere, for each validity in [preload]. */
    private inner class Preloaded(
        vararg preload: ByteArray,
    ) {
        val p =
            preload.mapIndexed { i, v ->
                h.w.withValidity(v) { h.w.cert("P_$i", h.w.name("Preload $i"), h.w.name("Gone $i")) }
            }
        val i = p.map { h.w.cert("I_${it.label}", h.intermediate.subject, it.subject, h.intermediate.key, it.key) }

        fun evaluate(
            vararg listed: FixtureCert,
            extra: List<ByteArray> = emptyList(),
            denied: FixtureCert? = null,
        ): Evaluated {
            val presented = (listOf(h.leaf) + i).map { it.der } + extra
            val walk = ExpectedWalk(ExpectedWalk.Kind.FOUND)
            val f =
                WalkerFixture(
                    "id",
                    "",
                    presented,
                    listOf(h.root.der, b.der),
                    h.w.ok,
                    walk,
                    preload = p.map { it.der },
                )
            val lists = listOfNotNull(Dataset.ONECRL to listing(*listed), denied?.let { Dataset.DENYLIST to deny(it) })
            return Run.of(f, snapshot = layers(*lists.toTypedArray())).evaluate()
        }
    }

    @Test
    fun `walker (id7) a preload terminal's dates count`() {
        val w = Preloaded(EXPIRED, CURRENT)
        assertRejected(w.evaluate(w.i[1]), Rule.ONECRL)
        assertRejected(w.evaluate(w.p[1]), Rule.ONECRL)
        val clean = w.evaluate()
        assertIs<Verdict.Accepted>(clean.verdict)
        assertEquals(hashes(h.leaf, w.i[1], w.p[1]), clean.detail().reportedPathSha256s)
        val alone = Preloaded(EXPIRED)
        assertIs<Verdict.Accepted>(alone.evaluate().verdict)
        assertEquals(TerminalKind.PRELOAD, alone.evaluate().detail().terminalKind)
        // Two paths out of date, a listed terminal on each and neither presented: both rules fire.
        val both = Preloaded(EXPIRED, FUTURE)
        val rejected = assertIs<Verdict.Rejected>(both.evaluate(both.p[0], denied = both.p[1]).verdict)
        assertEquals(setOf(Rule.ONECRL, Rule.DENYLIST), rejected.firedRules)
    }

    @Test
    fun `walker (id7) an ANCHOR path out of date does not hide a hit on a PRELOAD path`() {
        val w = Preloaded(CURRENT)
        assertRejected(w.evaluate(w.p[0]), Rule.ONECRL, "the control: no ANCHOR path")
        val e = w.evaluate(w.p[0], extra = listOf(expired.der))
        assertRejected(e, Rule.ONECRL)
        assertNull(e.verdict.path.anchorCertSha256)
        // Nor does the PRELOAD path, in date, stand in for the ANCHOR path that is not.
        assertRejected(w.evaluate(jdkOnly, extra = listOf(expired.der, jdkOnly.der)), Rule.ONECRL)
        // An ANCHOR path in date is a clean path, as before.
        assertIs<Verdict.Accepted>(w.evaluate(w.p[0], extra = listOf(twin(CURRENT).der)).verdict)
    }

    @Test
    fun `walker (id8) a path out of date does not stand for one hidden by a certificate that is not strict DER`() {
        // B177's chain: leaf → I → P with P preloaded, and I again under Q, listed, in an envelope that is not DER.
        val w = Preloaded(CURRENT, EXPIRED, CURRENT)
        val copy = { c: FixtureCert -> h.w.withOuterAlgorithm(c, longForm()) }

        fun over(vararg listed: FixtureCert): Verdict {
            val presented = listOf(h.leaf.der, w.i[1].der, copy(w.i[2]).der)
            val f =
                WalkerFixture(
                    "id8",
                    "",
                    presented,
                    listOf(h.root.der),
                    h.w.ok,
                    ExpectedWalk(ExpectedWalk.Kind.FOUND),
                    preload = listOf(w.p[1].der, w.p[2].der),
                )
            return Run.of(f, snapshot = onecrl(*listed)).evaluate().verdict
        }
        assertIs<Verdict.Rejected>(over(w.p[2]))
        assertIs<Verdict.Accepted>(over())
    }

    @Test
    fun `walker (id8) nor does it hide the listed parent, only in the preload, of one that is not strict DER`() {
        val gone = h.w.cert("P", h.w.name("Preload P"), h.w.name("Gone"))
        val anchored = h.w.cert("P_a", h.w.name("Preload Q"), h.root.subject, signer = h.root.key)
        val other = h.w.cert("P_c", h.w.name("Preload R"), h.w.name("Gone too"))

        fun under(p: FixtureCert): FixtureCert =
            h.w.cert("I_${p.label}", h.intermediate.subject, p.subject, h.intermediate.key, p.key)
        val clean = under(other)

        fun over(
            p: FixtureCert,
            beside: List<FixtureCert>,
            vararg listed: FixtureCert,
        ): Verdict {
            val presented = listOf(h.leaf, expired, h.w.withOuterAlgorithm(under(p), longForm())) + beside
            val anchors = listOf(h.root.der, b.der)
            val walk = ExpectedWalk(ExpectedWalk.Kind.FOUND)
            val held = listOf(p.der, other.der)
            val f = WalkerFixture("id8", "", presented.map { it.der }, anchors, h.w.ok, walk, preload = held)
            return Run.of(f, snapshot = onecrl(*listed)).evaluate().verdict
        }
        for ((p, listed) in listOf(gone to gone, anchored to anchored, anchored to h.root)) {
            for (beside in listOf(emptyList(), listOf(clean))) {
                val v = assertIs<Verdict.Rejected>(over(p, beside, listed), listed.label)
                assertEquals(PathStatus.NOT_DER, v.path.status)
                assertEquals(listOf(hit(Rule.ONECRL, listed, false)), hits(v))
                val nothing = over(p, beside)
                assertEquals(emptySet(), assertIs<Verdict.Accepted>(nothing).firedRules)
                assertEquals(PathStatus.FOUND, nothing.path.status)
            }
        }
    }

    @Test
    fun `walker (id8) nor behind a PRELOAD path in date whose hit is exempt`() {
        val held = h.w.cert("P", h.w.name("Preload P"), h.w.name("Gone"))
        val hidden = h.w.cert("P_h", h.w.name("Preload Q"), h.w.name("Gone too"))

        fun under(p: FixtureCert): FixtureCert =
            h.w.cert("I_${p.label}", h.intermediate.subject, p.subject, h.intermediate.key, p.key)
        val presented = listOf(h.leaf, expired, under(held), h.w.withOuterAlgorithm(under(hidden), longForm()))
        val anchors = listOf(h.root.der, b.der)
        val walk = ExpectedWalk(ExpectedWalk.Kind.FOUND)
        val preload = listOf(held.der, hidden.der)
        val f = WalkerFixture("id8", "", presented.map { it.der }, anchors, h.w.ok, walk, preload = preload)

        fun over(vararg evidence: Pair<Dataset, PathEvidence>): Verdict =
            Run.of(f, exempting { true }, layers(Dataset.ONECRL to listing(held), *evidence)).evaluate().verdict
        val v = assertIs<Verdict.Rejected>(over(Dataset.DENYLIST to deny(hidden)))
        assertEquals(PathStatus.NOT_DER, v.path.status)
        assertEquals(listOf(hit(Rule.ONECRL, held, false), hit(Rule.DENYLIST, hidden, false)), hits(v))
        assertEquals(setOf(Rule.ONECRL), assertIs<Verdict.Accepted>(over()).firedRules)
    }

    /** The world's signature algorithm with its header in long form: read by the JDK, not strict DER. */
    private fun longForm(): ByteArray {
        val content = TestDer.oid(dev.revokt.testing.SymOids.SIGNATURE)
        return byteArrayOf(0x30, 0x81.toByte(), content.size.toByte()) + content
    }

    @Test
    fun `a hit in date is reported before one out of date found first`() {
        val listed = Dataset.DENYLIST to deny(h.intermediate)
        val e = evaluate(listOf(h.leaf, expired, h.intermediate), Dataset.ONECRL to listing(expired), listed)
        assertRejected(e, Rule.DENYLIST)
        assertEquals(hashes(h.leaf, h.intermediate, h.root), e.detail().reportedPathSha256s)
    }

    @Test
    fun `a matcher that throws on the in-date path keeps the hit out of date and ENGINE_ERROR`() {
        val throwing =
            PathEvidence { path, i ->
                check(path[i]?.bytesHash != h.intermediate.bytesHash) { "unavailable" }
                if (path[i]?.bytesHash == expired.bytesHash) listOf("rec") else emptyList()
            }
        val e = evaluate(listOf(h.leaf, expired, h.intermediate), Dataset.ONECRL to throwing)
        assertEquals(setOf(Rule.ONECRL, Rule.ENGINE_ERROR), assertIs<Verdict.Rejected>(e.verdict).firedRules)
    }

    @Test
    fun `a matcher that throws on the ANCHOR path in date does not fire a PRELOAD path's hit`() {
        val anchored =
            FoundPath(listOf(WalkerCerts.cert(h.leaf.der), WalkerCerts.cert(h.root.der)), TerminalKind.ANCHOR)
        val preloaded = FoundPath(listOf(WalkerCerts.cert(h.leaf.der), WalkerCerts.cert(b.der)), TerminalKind.PRELOAD)
        val evidence =
            PathEvidence { path, i ->
                check(path[i]?.bytesHash != h.root.bytesHash) { "unavailable" }
                if (path[i]?.bytesHash == b.bytesHash) listOf("rec") else emptyList()
            }
        val result = pathLayer(listOf(anchored, preloaded), mapOf(Dataset.ONECRL to evidence))
        assertEquals(0, result.reported)
        assertEquals(emptySet(), result.rules)
        assertEquals("unavailable", result.failure?.message)
    }

    @Test
    fun `with no path in date a matcher that throws on a path or beside it is ENGINE_ERROR`() {
        // On a path only: a matcher asked again about the same certificate answers.
        for (at in listOf(expired, jdkOnly)) {
            var asked = false
            val once =
                PathEvidence { path, i ->
                    val first = path[i]?.bytesHash == at.bytesHash && !asked
                    if (first) asked = true
                    check(!first) { "unavailable" }
                    emptyList()
                }
            val e = evaluate(listOf(h.leaf, expired, jdkOnly), Dataset.ONECRL to once)
            assertEquals(setOf(Rule.ENGINE_ERROR), e.verdict.firedRules, at.label)
        }
    }

    private companion object {
        fun validity(
            notBefore: String,
            notAfter: String,
        ): ByteArray =
            TestDer.seq(TestDer.tlv(0x17, TestDer.ascii(notBefore)), TestDer.tlv(0x17, TestDer.ascii(notAfter)))

        val EXPIRED = validity("250101000000Z", "270101000000Z")
        val FUTURE = validity("270201000000Z", "290101000000Z")
        val CURRENT = validity("260101000000Z", "280101000000Z")
    }
}

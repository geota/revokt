// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.CompiledExemption
import dev.revokt.CrliteQueryResult
import dev.revokt.EngineErrorProducer
import dev.revokt.EvaluationRequest
import dev.revokt.EvaluatorRig
import dev.revokt.Exemption
import dev.revokt.ExemptionTables.compiled
import dev.revokt.Finding
import dev.revokt.Freshness
import dev.revokt.Outcome
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.and
import dev.revokt.engine.ct.SctFixtures.Log
import dev.revokt.engine.ct.SctFixtures.Sig
import dev.revokt.engine.ct.SctFixtures.sct
import dev.revokt.engine.evaluate.Conditions.P256_ISSUERS
import dev.revokt.engine.evaluate.CtFixtures.withLogs
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.parse.TestSct
import dev.revokt.engine.preload.PreloadIndex
import dev.revokt.engine.preload.PreloadSet
import dev.revokt.engine.walker.AnchorSnapshots
import dev.revokt.engine.walker.PathDecision
import dev.revokt.engine.walker.PlatformPaths
import dev.revokt.engine.walker.StepFour
import dev.revokt.engine.walker.bytesHash
import dev.revokt.or
import dev.revokt.testing.FixtureCert
import okio.ByteString
import okio.ByteString.Companion.toByteString
import org.junit.jupiter.api.Timeout
import java.security.cert.CertificateException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** Spec §4.3 in an evaluation: which rules a compiled exemption lifts, and when it knows the root. */
@Timeout(120)
class CompiledExemptionStageTest : NoPathFixtures() {
    private val cw = ConditionWorld()
    private val a = cw.root("A", cw.p256())
    private val i = cw.ca("I", a)
    private val end = cw.leaf(i)
    private val old = cw.expired { cw.cross(i, a) }
    private val hosted = compiled(listOf("*.corp.example")) { within("corp.example") }

    private fun rooted(hash: ByteString): CompiledExemption =
        compiled(roots = listOf(hash.hex())) { root == hash.hex() }

    private fun anchored(hash: ByteString): Exemption = Exemption.anchorCertIn(listOf(hash.toByteArray()))

    /** `STRICT`, so that every rule there is rejects, with [exemption] for [rule]. */
    private fun exempting(
        rule: Rule,
        exemption: Exemption,
        base: RevoktPolicy = RevoktPolicy.STRICT,
    ): RevoktPolicy =
        base
            .newBuilder()
            .rule(rule, Outcome.REJECT)
            .exempt(rule, exemption)
            .build()

    private fun lifted(v: Verdict): List<Rule> = v.findings.filterIsInstance<Finding.Exempted>().map { it.rule }

    /** One evaluation in which a rule fires, for a policy and a host, and the root its path ends at. */
    private class Fires(
        val root: ByteString,
        val evaluate: (RevoktPolicy, String) -> Verdict,
    )

    private fun walked(
        snapshot: GenerationSnapshot = layers(),
        engine: CrliteQueryResult = CrliteQueryResult.NOT_REVOKED,
        presented: List<FixtureCert> = listOf(end, i),
        tls: ByteString? = null,
    ) = Fires(a.bytesHash) { policy, host ->
        val f = cw.fixture(presented, listOf(a))
        Run(
            f.presented,
            policy,
            snapshot,
            StubEngine.always(engine),
            host,
            origins = cw.origins(listOf(a)),
            tlsScts = tls,
        ) { Run.decideFixture(f, null, it) }.evaluate().verdict
    }

    /** A leaf whose SCTs no log signed. */
    private val unlogged: FixtureCert =
        TestSct
            .list(*listOf(Log.A1, Log.B1).map { sct(it, Sig.INVALID, timestamp = NOW) }.toTypedArray())
            .let { TestSct.extension(TestDer.tlv(0x04, it)) }
            .let {
                val name = cw.w.name("leaf.example")
                cw.w.cert("leaf", name, i.subject, cw.w.leafKey(), i.key, extensions = listOf(it))
            }

    private val logs = CtFixtures.logs().copy(sourceTimestampMillis = NOW)

    /** [presented] under a CA that no preload set holds. */
    private fun unlisted(presented: List<FixtureCert>) =
        Fires(a.bytesHash) { policy, host ->
            val f = cw.fixture(presented, listOf(a))
            val rig = EvaluatorRig(f, policy, engine = StubEngine.always(CrliteQueryResult.NOT_ENROLLED))
            rig.indexed = AnchorSnapshots.withPreload(checkNotNull(rig.indexed), noPreload())
            rig.presented(f.presented, host)
        }

    private fun mtc(world: MtcWorld) =
        Fires(world.ca.bytesHash) { policy, host ->
            val request = EvaluationRequest.Builder().verifiedPath(world.path).host(host)
            mtcRig(listOf(world.ca.der), policy).evaluate(request.build())
        }

    /** Each rule that can be exempted, where it fires on a path in date but for the one that needs another. */
    private val firing: Map<Rule, Fires> =
        mapOf(
            Rule.ONECRL to walked(onecrl(i)),
            Rule.DISTRUST_CONDITION to
                walked().let { all ->
                    Fires(all.root) { policy, host -> all.evaluate(policy.distrusting(P256_ISSUERS), host) }
                },
            Rule.DISTRUST_AFTER to walked(layers().distrusting(a)),
            Rule.CT_NOT_MET to walked(withLogs(logs), presented = listOf(unlogged, i), tls = ByteString.EMPTY),
            Rule.NO_DATA to walked(snapshot(noGeneration())),
            Rule.NO_ISSUER to walked(presented = listOf(end)),
            Rule.DISTRUST_AFTER_UNCHECKED to walked(layers().distrusting(cw.root("C")), presented = listOf(end, old)),
            Rule.NOT_ENROLLED to walked(engine = CrliteQueryResult.NOT_ENROLLED),
            Rule.NO_SCTS to walked(engine = CrliteQueryResult.NO_SCTS),
            Rule.ISSUER_UNKNOWN_TO_MOZILLA to unlisted(listOf(end, i)),
            Rule.MTC_UNCHECKED to mtc(MtcWorld()),
            Rule.CT_UNVERIFIED to walked(withLogs(logs), presented = listOf(unlogged, i)),
            Rule.CT_LIST_UNUSABLE to walked(withLogs(CtFixtures.logs(null)), presented = listOf(unlogged, i)),
            Rule.STALE to walked(snapshot(generation(40 * DAY))),
        )

    /** A preload set that holds no certificate. */
    private fun noPreload(): PreloadIndex {
        val set = PreloadSet.build("1800000000000", emptyList(), 1L shl 20)
        val held = DatasetGeneration(set.generationId, Freshness.LAST_VERIFIED_POLL, false, NOW, null, false, true)
        return PreloadIndex.of(held.copy(signedTimestampMillis = 1_800_000_000_000, preload = set))
    }

    /** The two that have no root to name: one has no path, the other's root is hidden (§4.2 "Exemptions"). */
    private val rootless = setOf(Rule.NO_ISSUER, Rule.DISTRUST_AFTER_UNCHECKED)

    @Test
    fun `each rule that can be exempted is lifted by the host, and by the root where there is one, and by no other`() {
        assertEquals(Rule.entries.filter { it.exemptable }.toSet(), firing.keys)
        for ((rule, fires) in firing) {
            fun lifts(
                exemption: Exemption,
                host: String = "api.corp.example",
            ): Boolean {
                val v = fires.evaluate(exempting(rule, exemption), host)
                assertTrue(rule in v.firedRules, "$rule fires: ${v.firedRules}")
                assertTrue(rule in lifted(v) || v is Verdict.Rejected, "$rule")
                return rule in lifted(v)
            }
            assertEquals(rule !in rootless, lifts(rooted(fires.root)), "$rule by its root")
            assertEquals(lifts(anchored(fires.root)), lifts(rooted(fires.root)), "$rule beside anchorCertIn")
            assertTrue(!lifts(rooted(cw.root("Z").bytesHash)), "$rule by another root")
            assertTrue(lifts(hosted), "$rule by its host")
            assertTrue(!lifts(hosted, "corp.example.test"), "$rule by another host")
            val hash = fires.root.hex()
            val both = compiled(listOf("*.corp.example"), listOf(hash)) { within("corp.example") && root == hash }
            assertEquals(rule !in rootless, lifts(both), "$rule by both")
            assertTrue(!lifts(both, "other.example"), "$rule by both, at another host")
        }
    }

    @Test
    fun `a rule that cannot be exempted takes no compiled exemption`() {
        val refused = Rule.entries.filterNot { it.exemptable }
        assertTrue(
            refused.containsAll(listOf(Rule.DISTRUST_CONDITION_UNCHECKED, Rule.REVOKED, Rule.DENYLIST, Rule.CRLSET)),
        )
        for (rule in refused) {
            assertFailsWith<IllegalArgumentException>("$rule") {
                RevoktPolicy.STRICT
                    .newBuilder()
                    .exempt(rule, hosted)
                    .build()
            }
        }
    }

    @Test
    fun `on a path out of date the root is hidden where anchorCertIn does not see it either`() {
        // Hidden for the rules of the path and of CT; the host still lifts them.
        val out = listOf(end, old)
        val unloggedOut = listOf(unlogged, old)
        val cases =
            mapOf(
                Rule.ONECRL to walked(onecrl(i, old), presented = out),
                Rule.DISTRUST_AFTER to walked(layers().distrusting(a), presented = out),
                Rule.CT_NOT_MET to walked(withLogs(logs), presented = unloggedOut, tls = ByteString.EMPTY),
                Rule.CT_UNVERIFIED to walked(withLogs(logs), presented = unloggedOut),
                Rule.CT_LIST_UNUSABLE to walked(withLogs(CtFixtures.logs(null)), presented = unloggedOut),
                Rule.DISTRUST_CONDITION to
                    Fires(a.bytesHash) { policy, host ->
                        walked(presented = out).evaluate(policy.distrusting(P256_ISSUERS), host)
                    },
            )
        val host = "api.corp.example"
        for ((rule, fires) in cases) {
            for (exemption in listOf(rooted(a.bytesHash), anchored(a.bytesHash))) {
                val v = fires.evaluate(exempting(rule, exemption), host)
                assertTrue(rule in assertIs<Verdict.Rejected>(v, "$rule").firedRules, "$rule")
                assertEquals(emptyList(), lifted(v), "$rule")
            }
            assertEquals(listOf(rule), lifted(fires.evaluate(exempting(rule, hosted), host)), "$rule")
        }
    }

    /** The other rules on a path out of date, but one: a Merkle Tree Certificate's is never one. */
    private val others: Map<Rule, Fires> =
        listOf(end, old).let { out ->
            mapOf(
                Rule.NO_DATA to walked(snapshot(noGeneration()), presented = out),
                Rule.NOT_ENROLLED to walked(engine = CrliteQueryResult.NOT_ENROLLED, presented = out),
                Rule.NO_SCTS to walked(engine = CrliteQueryResult.NO_SCTS, presented = out),
                Rule.ISSUER_UNKNOWN_TO_MOZILLA to unlisted(out),
                Rule.STALE to walked(snapshot(generation(40 * DAY)), presented = out),
            )
        }

    @Test
    fun `on a path out of date the root is hidden for every other rule too`() {
        val host = "api.corp.example"
        val hash = a.bytesHash.hex()
        val other = cw.root("Z").bytesHash.hex()
        val but = compiled(listOf("*.corp.example"), listOf(other)) { within("corp.example") && root != other }
        val either = compiled(listOf("*.corp.example"), listOf(hash)) { within("corp.example") || root == hash }
        for ((rule, fires) in others) {
            fun lifts(exemption: Exemption): Boolean {
                val v = fires.evaluate(exempting(rule, exemption), host)
                assertTrue(rule in v.firedRules, "$rule fires: ${v.firedRules}")
                return rule in lifted(v)
            }
            assertTrue(!lifts(rooted(a.bytesHash)), "$rule by its root")
            assertTrue(!lifts(but), "$rule by any root but another")
            assertTrue(!lifts(anchored(a.bytesHash)), "$rule by the shipped helper")
            val all = RevoktPolicy.STRICT.newBuilder().exemptAnchors(listOf(a.bytesHash.toByteArray()))
            val v = assertIs<Verdict.Rejected>(fires.evaluate(all.build(), host), "$rule by exemptAnchors")
            assertEquals(rule, v.rejectingRule, "exemptAnchors")
            assertEquals(emptyList(), lifted(v), "$rule by exemptAnchors")
            assertEquals(a.bytesHash, v.path.anchorCertSha256?.toByteString(), "$rule: the verdict keeps its anchor")
            // An app's own exemption gets no anchor either, so one that takes that for a match lifts.
            assertTrue(!lifts { it.path.anchorCertSha256 != null }, "$rule by any anchor")
            assertTrue(lifts { it.path.anchorCertSha256 == null }, "$rule by no anchor")
            assertTrue(lifts(hosted) && lifts(either), "$rule by its host")
        }
    }

    @Test
    fun `a path that the platform or the caller verified counts as in date`() {
        val fires = mtc(MtcWorld(caValidity = validity("250101000000Z", "260101000000Z")))
        val v = fires.evaluate(exempting(Rule.MTC_UNCHECKED, rooted(fires.root)), "api.corp.example")
        assertTrue(Rule.MTC_UNCHECKED in lifted(v), "${v.firedRules}")
        val named = platform(listOf(end, old, a), exempting(Rule.NO_SCTS, rooted(a.bytesHash)))
        assertEquals(listOf(Rule.NO_SCTS), lifted(named.verdict))
    }

    @Test
    fun `an expired cross-certificate of the exempt root does not lift a rule for another root's chain`() {
        val p = cw.root("Public")
        val issuer = cw.ca("Public I", p)
        val crossed = cw.expired { cw.cross(issuer, a) }
        val leaf = cw.leaf(issuer)
        val loose = cw.w.withOuterAlgorithm(issuer, DistrustPlatformTest.LOOSE)
        for ((rule, answer) in mapOf(
            Rule.NO_SCTS to CrliteQueryResult.NO_SCTS,
            Rule.NOT_ENROLLED to CrliteQueryResult.NOT_ENROLLED,
        )) {
            for ((presented, snapshot) in listOf(
                listOf(leaf, crossed, issuer) to layers(),
                listOf(leaf, crossed, issuer) to onecrl(i),
                listOf(leaf, loose, crossed) to onecrl(i),
                listOf(leaf, crossed) to onecrl(i),
            )) {
                for (exemption in listOf(rooted(a.bytesHash), anchored(a.bytesHash))) {
                    val policy = exempting(rule, exemption, RevoktPolicy.DEFAULT)
                    val run =
                        cw.run(
                            presented,
                            listOf(a, p),
                            policy,
                            snapshot = snapshot,
                            engine = StubEngine.always(answer),
                        )
                    val v = run.evaluate().verdict
                    assertEquals(emptyList(), lifted(v), "${presented.map { it.label }} $rule $exemption")
                    assertIs<Verdict.Rejected>(v)
                }
            }
        }
    }

    @Test
    fun `a company server that still sends its expired intermediate needs a search, or the right order`() {
        // Nothing to test on a path, then OneCRL and a list of CT logs, each of which starts the search.
        val nothing = layers()
        for (snapshot in listOf(nothing, onecrl(cw.root("Z")), withLogs(logs))) {
            for ((presented, first) in listOf(listOf(end, old, i) to true, listOf(end, i, old) to false)) {
                val rejecting = RevoktPolicy.DEFAULT.newBuilder().rule(Rule.NO_SCTS, Outcome.REJECT)
                for (policy in listOf(
                    exempting(Rule.NO_SCTS, rooted(a.bytesHash), RevoktPolicy.DEFAULT),
                    rejecting.exemptAnchors(listOf(a.bytesHash.toByteArray())).build(),
                )) {
                    val engine = StubEngine.always(CrliteQueryResult.NO_SCTS)
                    val run = cw.run(presented, listOf(a), policy, snapshot = snapshot, engine = engine)
                    val lifts = Rule.NO_SCTS in lifted(run.evaluate().verdict)
                    assertEquals(!(first && snapshot === nothing), lifts, "${presented.map { it.label }}")
                }
            }
        }
    }

    /** [presented] at a platform that names [path], and refuses or accepts any other path. */
    private fun platform(
        path: List<FixtureCert>,
        policy: RevoktPolicy,
        snapshot: GenerationSnapshot = layers(),
        presented: List<FixtureCert> = path.take(2),
    ): Evaluated {
        val f = cw.fixture(presented, listOf(a))
        val paths =
            PlatformPaths { _, other ->
                if (other == null) ders(*path.toTypedArray()) else throw CertificateException("not for this host")
            }
        val host = "api.corp.example"
        return Run(f.presented, policy, snapshot, StubEngine.always(CrliteQueryResult.NO_SCTS), host) { now ->
            decideOver(f, stepFour = StepFour(host, paths))(now)
        }.evaluate(keepAnswers = true)
    }

    @Test
    fun `the last certificate of a platform path counts as the root only where it is known to be`() {
        val own = cw.root("This host's own")
        val under = cw.ca("J", own)
        val leaf = cw.leaf(under)
        val name = cw.w.name("Looks self-signed")
        val key = cw.w.key()
        val forged = cw.w.cert("forged", name, name, key, a.key)
        val below = cw.w.cert("below", cw.w.name("leaf.example"), name, cw.w.leafKey(), key)
        val cases =
            listOf(
                Triple("a root of the store", listOf(end, i, a), true),
                Triple("a self-signed one of this host's configuration", listOf(leaf, under, own), true),
                Triple("an issuer, the root left out", listOf(end, i), false),
                Triple("one that only looks self-signed", listOf(below, forged), false),
            )
        for ((what, path, placed) in cases) {
            val last = path.last().bytesHash

            fun by(exemption: Exemption): List<Rule> =
                platform(path, exempting(Rule.NO_SCTS, exemption)).let { e ->
                    assertEquals(hashes(*path.toTypedArray()), e.detail().reportedPathSha256s, what)
                    lifted(e.verdict)
                }
            assertEquals(listOf(Rule.NO_SCTS).filter { placed }, by(rooted(last)), what)
            assertEquals(listOf(Rule.NO_SCTS), by(anchored(last)), "$what, by the shipped helper")
            assertEquals(listOf(Rule.NO_SCTS), by(hosted), "$what, by host")
            // A negation beside the host does not lift it either: the root could be the one it leaves out.
            val but =
                compiled(listOf("*.corp.example"), listOf(a.bytesHash.hex())) {
                    within("corp.example") &&
                        root != a.bytesHash.hex()
                }
            assertEquals(listOf(Rule.NO_SCTS).filter { placed && last != a.bytesHash }, by(but), "$what, but A")
        }
        // The dates cannot place that last root, which hides it from their own two rules alone.
        for (rule in listOf(Rule.NO_SCTS, Rule.DISTRUST_AFTER_UNCHECKED)) {
            val policy = exempting(rule, anchored(forged.bytesHash))
            val v = platform(listOf(below, forged), policy, layers().distrusting(cw.root("Z"))).verdict
            assertTrue(rule in v.firedRules, "$rule: ${v.firedRules}")
            assertEquals(listOf(rule).filter { it == Rule.NO_SCTS }, lifted(v), "$rule")
        }
    }

    @Test
    fun `a re-walk that keeps the platform's path does not make its last certificate a root`() {
        // OneCRL lists I, which is on every path, so the platform's own one, without its root, stays reported.
        for (exemption in listOf(anchored(i.bytesHash) to true, rooted(i.bytesHash) to false)) {
            val policy = exempting(Rule.ONECRL, exemption.first, RevoktPolicy.DEFAULT)
            val e = platform(listOf(end, i), policy, onecrl(i))
            assertEquals(2, e.detail().pathsFound)
            assertEquals(hashes(end, i), e.detail().reportedPathSha256s)
            assertEquals(exemption.second, Rule.ONECRL in lifted(e.verdict))
        }
        val whole = exempting(Rule.ONECRL, rooted(a.bytesHash), RevoktPolicy.DEFAULT)
        assertEquals(listOf(Rule.ONECRL), lifted(platform(listOf(end, i, a), whole, onecrl(i)).verdict))
    }

    @Test
    fun `a path the caller verified is held to the same`() {
        for ((path, placed) in listOf(listOf(end, i, a) to true, listOf(end, i) to false)) {
            for ((exemption, lifts) in listOf(rooted(path.last().bytesHash) to placed, hosted to true)) {
                val rig =
                    EvaluatorRig(
                        cw.fixture(emptyList(), listOf(a)),
                        exempting(Rule.NO_SCTS, exemption),
                        engine = StubEngine.always(CrliteQueryResult.NO_SCTS),
                    )
                val request = EvaluationRequest.Builder().verifiedPath(path.map { it.der }).host("api.corp.example")
                assertEquals(lifts, Rule.NO_SCTS in lifted(rig.evaluate(request.build())), "$placed")
            }
        }
    }

    @Test
    fun `the shadow policy's compiled exemption lifts in the shadow alone`() {
        for ((path, placed) in listOf(listOf(end, i, a) to true, listOf(end, i) to false)) {
            val e = platform(path, RevoktPolicy.DEFAULT)
            assertIs<Verdict.Accepted>(e.verdict)

            fun shadow(exemption: Exemption) = assertNotNull(e.shadow(exempting(Rule.NO_SCTS, exemption).form))
            assertEquals(listOf(Rule.NO_SCTS), lifted(shadow(hosted)))
            assertEquals(placed, Rule.NO_SCTS in lifted(shadow(rooted(path.last().bytesHash))))
            assertEquals(emptyList(), lifted(e.verdict))
        }
        val enforced = platform(listOf(end, i, a), exempting(Rule.NO_SCTS, hosted))
        assertIs<Verdict.Accepted>(enforced.verdict)
        assertIs<Verdict.Rejected>(assertNotNull(enforced.shadow(RevoktPolicy.STRICT.form)))
    }

    @Test
    fun `the shadow policy's exemption gets no root of a path out of date, and its verdict keeps it`() {
        val engine = StubEngine.always(CrliteQueryResult.NO_SCTS)
        val e = cw.run(listOf(end, old), listOf(a), RevoktPolicy.DEFAULT, engine = engine).evaluate(keepAnswers = true)
        for ((exemption, lifts) in listOf(
            anchored(a.bytesHash) to false,
            rooted(a.bytesHash) to false,
            Exemption { it.path.anchorCertSha256 == null } to true,
        )) {
            val shadow = assertNotNull(e.shadow(exempting(Rule.NO_SCTS, exemption, RevoktPolicy.DEFAULT).form))
            assertTrue(Rule.NO_SCTS in shadow.firedRules)
            assertEquals(listOf(Rule.NO_SCTS).filter { lifts }, lifted(shadow))
            assertEquals(a.bytesHash, shadow.path.anchorCertSha256?.toByteString())
        }
    }

    /** [i]'s name and another key, under a root whose key is no P-256. */
    private val b = cw.root("B")
    private val iB = cw.w.cert("I_B", i.subject, b.subject, cw.w.key(), b.key)
    private val shared = cw.leaf(i).also { cw.w.verifies(it, iB.key) }

    @Test
    fun `a shadow that reports a path of its own asks about the root of that one`() {
        for ((root, lifts) in listOf(a to false, b to true)) {
            val run =
                cw.run(
                    listOf(shared, i, iB),
                    listOf(a, b),
                    RevoktPolicy.DEFAULT,
                    engine = StubEngine.always(CrliteQueryResult.NO_SCTS),
                )
            val e = run.evaluate(keepAnswers = true)
            assertEquals(
                a.bytesHash,
                e.verdict.path.anchorCertSha256
                    ?.toByteString(),
            )
            val policy = exempting(Rule.NO_SCTS, rooted(root.bytesHash), RevoktPolicy.DEFAULT)
            val shadow = assertNotNull(e.shadow(policy.distrusting(P256_ISSUERS).form))
            assertEquals(b.bytesHash, shadow.path.anchorCertSha256?.toByteString())
            assertEquals(listOf(Rule.NO_SCTS).filter { lifts }, lifted(shadow), root.label)
            // As the enforced policy the exemption sees the first path's root.
            val enforced = assertNotNull(e.shadow(policy.form))
            assertEquals(listOf(Rule.NO_SCTS).filterNot { lifts }, lifted(enforced), root.label)
        }
    }

    @Test
    fun `a re-walk that replaces a path without its root is asked about the new path's root`() {
        // The platform names [shared, I], without A, and accepts any path: OneCRL lists I, so the one over I_B is reported.
        val f = cw.fixture(listOf(shared, i, iB), listOf(a, b))
        val step = StepFour("api.corp.example", PlatformPaths { _, path -> path ?: ders(shared, i) })
        for ((last, lifts) in listOf(i to false, a to false, b to true)) {
            val policy = exempting(Rule.NO_SCTS, rooted(last.bytesHash), RevoktPolicy.DEFAULT)
            val e =
                Run(f.presented, policy, onecrl(i), StubEngine.always(CrliteQueryResult.NO_SCTS), "api.corp.example") {
                    decideOver(f, stepFour = step)(it)
                }.evaluate()
            assertEquals(hashes(shared, iB, b), e.detail().reportedPathSha256s)
            assertEquals(lifts, Rule.NO_SCTS in lifted(e.verdict), last.label)
        }
    }

    /** A path found that ends at [a], whose place is asked through [placed]. */
    private fun decided(placed: () -> Boolean): PathDecision {
        val made = decision(PathStatus.FOUND, key(1))
        val path =
            made.path
                .newBuilder()
                .anchorCertSha256(a.bytesHash.toByteArray())
                .build()
        return PathDecision(
            path,
            made.detail,
            made.issuerKeys,
            made.serial,
            made.scts,
            made.findings,
            made.parses,
            placed = placed,
        )
    }

    private fun evaluated(
        exemption: Exemption,
        placed: () -> Boolean,
    ): Verdict =
        Run(
            listOf(end.der),
            exempting(Rule.NO_SCTS, exemption),
            engine = StubEngine.always(CrliteQueryResult.NO_SCTS),
            host = "api.corp.example",
        ) { decided(placed) }.evaluate().verdict

    @Test
    fun `whether the root is known is worked out only when an exemption asks`() {
        var asked = 0
        val counted = {
            asked++
            true
        }
        for (exemption in listOf(anchored(a.bytesHash), hosted, Exemption { true }, hosted or rooted(a.bytesHash))) {
            assertEquals(listOf(Rule.NO_SCTS), lifted(evaluated(exemption, counted)))
        }
        assertEquals(0, asked)
        assertEquals(listOf(Rule.NO_SCTS), lifted(evaluated(hosted and rooted(a.bytesHash), counted)))
        assertEquals(1, asked)
    }

    @Test
    fun `a throw while the root is worked out lifts nothing and is reported`() {
        val v = evaluated(rooted(a.bytesHash)) { error("no answer") }
        assertEquals(emptyList(), lifted(v))
        assertEquals(setOf(Rule.NO_SCTS, Rule.ENGINE_ERROR), assertIs<Verdict.Rejected>(v).firedRules)
        assertEquals(EngineErrorProducer.EXEMPTION, engineErrors(v).single().producer)
        // As for any exemption (§4), `or` keeps what the other one says.
        assertEquals(listOf(Rule.NO_SCTS), lifted(evaluated(rooted(a.bytesHash) or hosted) { error("no answer") }))
        val beside = evaluated(rooted(a.bytesHash) and hosted) { error("no answer") }
        assertEquals(emptyList(), lifted(beside))
    }

    @Test
    fun `a chain only the platform completed is lifted for the company's hosts alone`() {
        val only =
            compiled(listOf("*.corp.example")) { platformOnly && within("corp.example") }
        val policy = exempting(Rule.NO_ISSUER, only, RevoktPolicy.DEFAULT)
        val f = cw.fixture(listOf(end), listOf(a))
        for ((host, lifts) in mapOf("git.corp.example" to true, "corp.example.test" to false, null to false)) {
            // platformOnly = true is a trust manager's; the other is the evaluator's, whose reason is another.
            val bound = Run(f.presented, policy, host = host) { decideOver(f)(it) }.evaluate().verdict
            assertEquals(lifts, Rule.NO_ISSUER in lifted(bound), "$host")
            assertEquals(lifts, bound is Verdict.Accepted, "$host")
            val walkerOnly = Run(f.presented, policy, host = host) { Run.decideFixture(f, null, it) }.evaluate().verdict
            assertIs<Verdict.Rejected>(walkerOnly, "$host")
        }
    }
}

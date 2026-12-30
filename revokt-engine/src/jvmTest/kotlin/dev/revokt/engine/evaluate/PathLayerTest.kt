// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(dev.revokt.RevoktInternalApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.AnchorSnapshot
import dev.revokt.ChainSource
import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.EngineErrorProducer
import dev.revokt.EvaluationRequest
import dev.revokt.EvaluatorRig
import dev.revokt.Exemption
import dev.revokt.Finding
import dev.revokt.Outcome
import dev.revokt.PathBuilderFallback
import dev.revokt.PathStatus
import dev.revokt.RevoktLimits
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.TerminalKind
import dev.revokt.Verdict
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.walker.CandidateIndex
import dev.revokt.engine.walker.Cert
import dev.revokt.engine.walker.DecideContext
import dev.revokt.engine.walker.ExpectedWalk
import dev.revokt.engine.walker.PathDecision
import dev.revokt.engine.walker.PathDetail
import dev.revokt.engine.walker.PathMatchCertificate
import dev.revokt.engine.walker.PlatformPaths
import dev.revokt.engine.walker.StepFour
import dev.revokt.engine.walker.WalkerCerts
import dev.revokt.engine.walker.WalkerFixture
import dev.revokt.engine.walker.WalkerHarness
import dev.revokt.engine.walker.bytesHash
import dev.revokt.engine.walker.decide
import dev.revokt.engine.walker.fixture
import dev.revokt.engine.walker.keyHash
import dev.revokt.engine.walker.lruMap
import dev.revokt.testing.FixtureCert
import dev.revokt.testing.FixtureWorld
import dev.revokt.testing.Honest
import dev.revokt.testing.SymVerifier
import okio.ByteString
import okio.ByteString.Companion.toByteString
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * The L1/L2 path layer (onecrl.md §4; spec §5.1 decision step 8, §4 "Path aggregation"): where it runs (every found path
 * today, each certificate the terminal included, with the bytes the path holds), the `PathHit` findings and their
 * order, the clean-path aggregation, and the `ONECRL` exemption through `anchorCertIn` (§8). Fixtures (pl1), (pl3), (pl4)
 * and (pl8); the re-walk's rows, (pl2) and (pl5) to (pl9), are `RewalkTest`'s. Every dataset is a fake [PathEvidence].
 */
@OptIn(RevoktTestingApi::class)
class PathLayerTest {
    private val h = Honest()
    private val honest =
        h.fixture("honest", presented = listOf(h.leaf, h.intermediate), walk = ExpectedWalk.found(h.path))

    private fun cert(c: FixtureCert): Cert = WalkerCerts.cert(c.der)

    private fun anchored(vararg certs: FixtureCert): FoundPath = FoundPath(certs.map(::cert), TerminalKind.ANCHOR)

    /** A fake dataset that hits each listed certificate, by DER hash, with its record ids. */
    private fun listing(vararg listed: Pair<FixtureCert, List<String?>>): PathEvidence {
        val records = listed.associate { (c, ids) -> c.bytesHash to ids }
        return PathEvidence { path, i -> records[requireNotNull(path[i]).bytesHash].orEmpty() }
    }

    private fun listing(
        c: FixtureCert,
        record: String?,
    ): PathEvidence = listing(c to listOf(record))

    /** A snapshot with a CRLite generation and one generation per L1/L2 dataset given, carrying its evidence. */
    private fun layers(vararg evidence: Pair<Dataset, PathEvidence>): GenerationSnapshot =
        GenerationSnapshot(
            EPOCH,
            mapOf(Dataset.CRLITE to generation().served()) +
                evidence.map { (dataset, e) -> dataset to generation().copy(pathEvidence = e) },
        )

    private fun hit(
        rule: Rule,
        c: FixtureCert,
        onReportedPath: Boolean,
        recordId: String?,
        dataset: Dataset = Dataset.valueOf(rule.name),
    ): Finding.PathHit =
        Finding.PathHit
            .Builder()
            .rule(rule)
            .dataset(dataset)
            .certSha256(c.bytesHash.toByteArray())
            .onReportedPath(onReportedPath)
            .recordId(recordId)
            .build()

    private fun hits(v: Verdict): List<Finding.PathHit> = v.findings.filterIsInstance<Finding.PathHit>()

    private fun exempted(v: Verdict): List<Rule> = v.findings.filterIsInstance<Finding.Exempted>().map { it.rule }

    /** A second chain beside [h]'s: the leaf's issuer name under another key, issued by anchor B. */
    private class Second(
        h: Honest,
    ) {
        val anchor: FixtureCert = h.w.root("B", "Root B")
        val intermediate: FixtureCert =
            h.w.cert("I_B", h.intermediate.subject, anchor.subject, signer = anchor.key)
    }

    // The layer over paths in the order found.

    @Test
    fun `walker (pl3) a denylist hit on path 1 and a OneCRL hit on path 2 fire DENYLIST alone, path 1 reported`() {
        val b = Second(h)
        val result =
            pathLayer(
                listOf(anchored(h.leaf, h.intermediate, h.root), anchored(h.leaf, b.intermediate, b.anchor)),
                mapOf(
                    Dataset.DENYLIST to listing(h.intermediate, null),
                    Dataset.ONECRL to listing(b.intermediate, "rec-b"),
                ),
            )
        assertEquals(0, result.reported)
        assertEquals(setOf(Rule.DENYLIST), result.rules, "a hit off the reported path fires no rule by itself")
        assertEquals(
            listOf(hit(Rule.DENYLIST, h.intermediate, true, null), hit(Rule.ONECRL, b.intermediate, false, "rec-b")),
            result.hits,
        )
    }

    @Test
    fun `a clean path is reported and nothing fires, the hit elsewhere kept off the reported path`() {
        val b = Second(h)
        val paths = listOf(anchored(h.leaf, h.intermediate, h.root), anchored(h.leaf, b.intermediate, b.anchor))
        val result = pathLayer(paths, mapOf(Dataset.ONECRL to listing(h.intermediate, "rec-i")))
        assertEquals(1, result.reported, "the first clean path")
        assertEquals(emptySet(), result.rules)
        assertEquals(listOf(hit(Rule.ONECRL, h.intermediate, false, "rec-i")), result.hits)
        // Whether a path is clean never depends on what hit: a CRLSet hit makes path 1 unclean as a OneCRL one does.
        val crlSet = pathLayer(paths, mapOf(Dataset.CRLSET to listing(h.intermediate, "BlockedSPKIs")))
        assertEquals(1, crlSet.reported)
        assertEquals(emptySet(), crlSet.rules)
    }

    @Test
    fun `a hit made on another path is off the reported path, though its certificate is on both`() {
        // I's serial is listed under A's key only, so I is hit under A and not under B.
        val b = h.w.root("B", "Root B")
        val underA =
            PathEvidence { path, i ->
                val parent = path.getOrNull(i + 1)?.spkiHash
                if (path[i]?.bytesHash == h.intermediate.bytesHash &&
                    parent == h.root.keyHash
                ) {
                    listOf("s")
                } else {
                    emptyList()
                }
            }
        val paths = listOf(anchored(h.leaf, h.intermediate, h.root), anchored(h.leaf, h.intermediate, b))
        val result = pathLayer(paths, mapOf(Dataset.CRLSET to underA))
        assertEquals(1, result.reported)
        assertEquals(emptySet(), result.rules)
        assertEquals(listOf(hit(Rule.CRLSET, h.intermediate, false, "s")), result.hits)
        val alone = pathLayer(paths.take(1), mapOf(Dataset.CRLSET to underA))
        assertEquals(listOf(hit(Rule.CRLSET, h.intermediate, true, "s")), alone.hits)
    }

    @Test
    fun `only anchor paths aggregate when present, otherwise preload paths aggregate`() {
        val b = Second(h)
        val preload = FoundPath(listOf(cert(h.leaf), cert(h.intermediate)), TerminalKind.PRELOAD)
        val anchor = anchored(h.leaf, b.intermediate, b.anchor)
        val evidence = mapOf(Dataset.ONECRL to listing(b.intermediate, "rec-b"))
        val anchoredResult = pathLayer(listOf(preload, anchor), evidence)
        assertEquals(1, anchoredResult.reported)
        assertEquals(setOf(Rule.ONECRL), anchoredResult.rules)
        val preloadResult = pathLayer(listOf(preload), evidence)
        assertEquals(0, preloadResult.reported)
        assertEquals(emptySet(), preloadResult.rules)
    }

    @Test
    fun `when every path hits, the first is reported and each rule with a hit on it fires`() {
        val b = Second(h)
        val result =
            pathLayer(
                listOf(anchored(h.leaf, h.intermediate, h.root), anchored(h.leaf, b.intermediate, b.anchor)),
                mapOf(
                    Dataset.DENYLIST to listing(b.intermediate, null),
                    Dataset.ONECRL to listing(h.intermediate to listOf("rec-i"), b.intermediate to listOf("rec-b")),
                    Dataset.CRLSET to listing(h.root, "BlockedSPKIs"),
                ),
            )
        assertEquals(0, result.reported)
        assertEquals(setOf(Rule.ONECRL, Rule.CRLSET), result.rules, "DENYLIST hit path 2 only")
    }

    @Test
    fun `hits run by path, leaf to terminal, then rule precedence, one per rule, certificate and record`() {
        val b = Second(h)
        val result =
            pathLayer(
                listOf(anchored(h.leaf, h.intermediate, h.root), anchored(h.leaf, b.intermediate, h.root)),
                // Given out of precedence order: the layer reads each in Rule.PRECEDENCE order of its rule.
                linkedMapOf(
                    Dataset.CRLSET to listing(h.intermediate to listOf("c1"), b.intermediate to listOf("c2")),
                    Dataset.ONECRL to listing(h.leaf to listOf("a", "b")),
                    Dataset.DENYLIST to listing(h.leaf to listOf(null), h.root to listOf(null)),
                ),
            )
        assertEquals(
            listOf(
                hit(Rule.DENYLIST, h.leaf, true, null),
                hit(Rule.ONECRL, h.leaf, true, "a"),
                hit(Rule.ONECRL, h.leaf, true, "b"),
                hit(Rule.CRLSET, h.intermediate, true, "c1"),
                // The terminal is tested; the leaf and root on path 2 are the same findings, kept once.
                hit(Rule.DENYLIST, h.root, true, null),
                hit(Rule.CRLSET, b.intermediate, false, "c2"),
            ),
            result.hits,
        )
        assertEquals(setOf(Rule.DENYLIST, Rule.ONECRL, Rule.CRLSET), result.rules)
    }

    @Test
    fun `each dataset with a generation tests on its own, the path with the bytes it holds and the index tested`() {
        val path = anchored(h.leaf, h.intermediate, h.root)
        assertSame(PathLayerResult.NONE, pathLayer(listOf(path), emptyMap()), "no generation tests nothing")
        assertSame(PathLayerResult.NONE, pathLayer(emptyList(), mapOf(Dataset.ONECRL to listing(h.leaf, "r"))))
        val seen = ArrayList<Pair<List<ByteString>, Int>>()
        val crlSet =
            PathEvidence { p, i ->
                seen += p.map { requireNotNull(it).bytesHash } to i
                if (i == 1) listOf("BlockedSPKIs") else emptyList()
            }
        val result = pathLayer(listOf(path), mapOf(Dataset.CRLSET to crlSet))
        assertEquals(setOf(Rule.CRLSET), result.rules, "a hit needs no other dataset")
        assertEquals(listOf(0, 1, 2).map { h.path.map { c -> c.bytesHash } to it }, seen)
    }

    @Test
    fun `an incomplete path is never the clean alternative to a path with a hit`() {
        val unavailable = FoundPath(listOf(cert(h.leaf), null, cert(h.root)), TerminalKind.ANCHOR)
        val listed = anchored(h.leaf, h.intermediate, h.root)
        val result = pathLayer(listOf(unavailable, listed), mapOf(Dataset.ONECRL to listing(h.intermediate, "rec-i")))
        assertIs<IllegalStateException>(result.failure)
        assertEquals(1, result.reported)
        assertEquals(setOf(Rule.ONECRL), result.rules)
        assertEquals(listOf(hit(Rule.ONECRL, h.intermediate, true, "rec-i")), result.hits)
    }

    // The layer in the evaluation, over today's decisions.

    @Test
    fun `walker (pl1) an intermediate OneCRL-listed by issuer and serial rejects with ONECRL and one PathHit`() {
        val i = cert(h.intermediate)
        val byIssuerAndSerial =
            PathEvidence { path, n ->
                val c = requireNotNull(path[n])
                if (c.issuerRaw.contentEquals(i.issuerRaw) && c.serial.contentEquals(i.serial)) {
                    listOf("rec-i")
                } else {
                    emptyList()
                }
            }
        val v = Run.of(honest, snapshot = layers(Dataset.ONECRL to byIssuerAndSerial)).evaluate().verdict
        assertEquals(Rule.ONECRL, assertIs<Verdict.Rejected>(v).rejectingRule)
        assertEquals(setOf(Rule.ONECRL), v.firedRules)
        assertEquals(listOf(hit(Rule.ONECRL, h.intermediate, true, "rec-i")), hits(v))
        assertEquals(PathStatus.FOUND, v.path.status)
    }

    @Test
    fun `walker (pl1) the anchor listed by subject and key hash is tested with the snapshot's bytes`() {
        val root = cert(h.root)
        var held: ByteString? = null
        val bySubjectAndKey =
            PathEvidence { path, n ->
                val c = requireNotNull(path[n])
                if (c.subjectRaw.contentEquals(root.subjectRaw) && c.spkiHash == root.spkiHash) {
                    held = c.bytesHash
                    listOf("rec-root")
                } else {
                    emptyList()
                }
            }
        val v = Run.of(honest, snapshot = layers(Dataset.ONECRL to bySubjectAndKey)).evaluate().verdict
        assertEquals(Rule.ONECRL, assertIs<Verdict.Rejected>(v).rejectingRule)
        assertEquals(listOf(hit(Rule.ONECRL, h.root, true, "rec-root")), hits(v))
        assertEquals(h.root.bytesHash, held, "the anchor is read with the bytes the snapshot holds")
    }

    @Test
    fun `walker (pl1) a denylisted intermediate rejects with DENYLIST under exempt(ONECRL, anchorCertIn(A)) too`() {
        val i = cert(h.intermediate)
        val bySpki =
            PathEvidence { path, n ->
                if (requireNotNull(path[n]).spkiHash == i.spkiHash) listOf(null) else emptyList()
            }
        val policy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .exempt(Rule.ONECRL, Exemption.anchorCertIn(listOf(h.root.bytesHash.toByteArray())))
                .build()
        val snapshot = layers(Dataset.DENYLIST to bySpki, Dataset.ONECRL to listing(h.intermediate, "rec-i"))
        val v = Run.of(honest, policy, snapshot).evaluate().verdict
        assertEquals(Rule.DENYLIST, assertIs<Verdict.Rejected>(v).rejectingRule)
        assertEquals(setOf(Rule.DENYLIST, Rule.ONECRL), v.firedRules)
        assertEquals(listOf(Rule.ONECRL), exempted(v))
        assertEquals(
            listOf(hit(Rule.DENYLIST, h.intermediate, true, null), hit(Rule.ONECRL, h.intermediate, true, "rec-i")),
            hits(v),
        )
    }

    @Test
    fun `walker (pl3) ONECRL on the reported path is exempt through anchorCertIn on its anchor, and only there`() {
        val snapshot = layers(Dataset.ONECRL to listing(h.intermediate, "rec-i"))

        fun under(anchor: ByteString): Verdict {
            val policy =
                RevoktPolicy.DEFAULT
                    .newBuilder()
                    .exempt(Rule.ONECRL, Exemption.anchorCertIn(listOf(anchor.toByteArray())))
                    .build()
            return Run.of(honest, policy, snapshot).evaluate().verdict
        }
        val exempt = under(h.root.bytesHash)
        assertIs<Verdict.Accepted>(exempt)
        assertEquals(setOf(Rule.ONECRL), exempt.firedRules)
        assertEquals(listOf(Rule.ONECRL), exempted(exempt))
        assertEquals(listOf(hit(Rule.ONECRL, h.intermediate, true, "rec-i")), hits(exempt), "the hit is still reported")
        assertEquals(Rule.ONECRL, assertIs<Verdict.Rejected>(under(h.intermediate.bytesHash)).rejectingRule)
        // exemptAnchors never writes an evidence rule's exemption (spec §4), so it leaves the hit rejected.
        val anchors =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .exemptAnchors(listOf(h.root.bytesHash.toByteArray()))
                .build()
        assertEquals(
            Rule.ONECRL,
            assertIs<Verdict.Rejected>(Run.of(honest, anchors, snapshot).evaluate().verdict).rejectingRule,
        )
        // An ALLOW outcome applies after the aggregation, to the rule fired on the reported path.
        val allow =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .rule(Rule.ONECRL, Outcome.ALLOW)
                .build()
        val allowed = Run.of(honest, allow, snapshot).evaluate().verdict
        assertIs<Verdict.Accepted>(allowed)
        assertEquals(setOf(Rule.ONECRL), allowed.firedRules)
    }

    @Test
    fun `walker (pl4) a OneCRL-listed leaf rejects on the path found, while its issuer has two clean certificates`() {
        val b = Second(h)
        val f =
            h.fixture(
                "pl4",
                presented = listOf(h.leaf, h.intermediate, b.intermediate),
                walk = ExpectedWalk.found(h.path),
                snapshot = listOf(h.root, b.anchor),
            )
        val evaluated = Run.of(f, snapshot = layers(Dataset.ONECRL to listing(h.leaf, "rec-leaf"))).evaluate()
        val v = evaluated.verdict
        assertEquals(Rule.ONECRL, assertIs<Verdict.Rejected>(v).rejectingRule)
        assertEquals(listOf(hit(Rule.ONECRL, h.leaf, true, "rec-leaf")), hits(v))
        assertEquals(1, evaluated.decision!!.detail.pathsFound)
    }

    @Test
    fun `walker (pl8) Evaluator evaluate with a verifiedPath through a listed intermediate rejects with ONECRL`() {
        val rig = EvaluatorRig(honest, generation = layers(Dataset.ONECRL to listing(h.intermediate, "rec-i")))
        val v =
            rig.evaluate(
                EvaluationRequest
                    .Builder()
                    .verifiedPath(h.path.map { it.der })
                    .build(),
            )
        assertEquals(Rule.ONECRL, assertIs<Verdict.Rejected>(v).rejectingRule)
        assertEquals(ChainSource.PLATFORM, v.path.source)
        assertEquals(listOf(hit(Rule.ONECRL, h.intermediate, true, "rec-i")), hits(v))
        assertEquals(1, rig.detail(v).pathsFound)
        // The same request presented, through the public evaluator: the walk's path is tested.
        val presented = rig.presented(listOf(h.leaf.der, h.intermediate.der))
        assertEquals(Rule.ONECRL, assertIs<Verdict.Rejected>(presented).rejectingRule)
    }

    @Test
    fun `walker (pl8) a fallback path with a hit is evaluated alone`() {
        val w = FixtureWorld()
        val root = w.root("R", "Root")
        val intermediate = w.cert("I", w.name("Intermediate"), root.subject) // no link: the walk cannot verify it
        val leaf = w.cert("L", w.name("leaf.example"), intermediate.subject, w.leafKey(), signer = intermediate.key)
        val walk = ExpectedWalk(ExpectedWalk.Kind.NOT_FOUND)
        val f = w.fixture("pl8", "fallback", listOf(leaf, intermediate), listOf(root), walk)
        val fallback =
            object : PathBuilderFallback {
                override fun build(
                    chainDer: List<ByteArray>,
                    anchors: AnchorSnapshot,
                    nowMillis: Long,
                ): List<ByteArray> = listOf(leaf.der, intermediate.der, root.der)
            }
        val evaluated =
            Run
                .of(
                    f,
                    snapshot = layers(Dataset.ONECRL to listing(intermediate, "rec-i")),
                    fallback = fallback,
                ).evaluate()
        val v = evaluated.verdict
        assertTrue(evaluated.decision!!.detail.usedFallback)
        assertEquals(Rule.ONECRL, assertIs<Verdict.Rejected>(v).rejectingRule)
        assertEquals(listOf(hit(Rule.ONECRL, intermediate, true, "rec-i")), hits(v))
    }

    /** Decide [presented] over [honest]'s anchors, with a step-4 platform that returns [platformPath]. */
    private fun decideStepFour(
        presented: List<ByteArray>,
        platformPath: List<ByteArray>,
    ): (Long) -> PathDecision =
        { now ->
            val sym = SymVerifier(honest.ok, honest.unsupported)
            decide(
                presented,
                CandidateIndex(honest.snapshot),
                WalkerHarness.snapshot(honest.snapshot),
                DecideContext(
                    sym,
                    sym.unsupportedOids(),
                    lruMap(RevoktLimits.CROSS_CALL_MEMO_ENTRIES),
                    null,
                    now,
                    platformOnly = true,
                    stepFour = StepFour("h.test", PlatformPaths { _, _ -> platformPath }),
                ),
            )
        }

    /** A certificate the parser rejects as `OVERSIZE`, which has no strict-DER clause, so decide keeps the path. */
    private val oversized = ByteArray(RevoktLimits.MAX_CERT_BYTES + 1)

    /** Each position [d] holds is the certificate parsed from [ders] at that position, by every match key. */
    private fun assertHeldFrom(
        d: PathDecision,
        ders: List<ByteArray>,
    ) {
        assertEquals(ders.map { it.toByteString().sha256() }, d.detail.reportedPathSha256s)
        assertEquals(ders.size, d.reportedPath.size)
        ders.forEachIndexed { i, der ->
            val held = assertNotNull(d.reportedPath[i], "position $i")
            val actual = WalkerCerts.cert(der)
            assertEquals(actual.bytesHash, held.bytesHash, "position $i")
            assertEquals(actual.spkiHash, held.spkiHash, "position $i")
            assertContentEquals(actual.subjectRaw, held.subjectRaw, "position $i")
            assertContentEquals(actual.issuerRaw, held.issuerRaw, "position $i")
            assertContentEquals(actual.serial, held.serial, "position $i")
        }
    }

    @Test
    fun `a PLATFORM chain is tested with the bytes it holds, a certificate neither presented nor an anchor included`() {
        // The server presents its leaf alone; the platform completes the path from its own store.
        val presented = listOf(h.leaf.der)
        val snapshot =
            layers(Dataset.ONECRL to listing(h.intermediate to listOf("rec-i"), h.root to listOf("rec-root")))
        val v =
            Run(presented, snapshot = snapshot, decide = decideStepFour(presented, h.path.map { it.der }))
                .evaluate()
                .verdict
        // The hit runs step 5's walk as the re-walk, which finds no path from the leaf alone: the source stays.
        assertEquals(ChainSource.PLATFORM, v.path.source)
        assertEquals(Rule.ONECRL, assertIs<Verdict.Rejected>(v).rejectingRule)
        assertEquals(setOf(Rule.ONECRL), v.firedRules, "tested, not unevaluable")
        assertEquals(
            listOf(hit(Rule.ONECRL, h.intermediate, true, "rec-i"), hit(Rule.ONECRL, h.root, true, "rec-root")),
            hits(v),
        )
    }

    @Test
    fun `a PLATFORM or fallback decision holds each position's certificate parsed from that position's DER`() {
        val platform = h.path.map { it.der }
        assertHeldFrom(decideStepFour(listOf(h.leaf.der), platform)(NOW), platform)
        val w = FixtureWorld()
        val root = w.root("R", "Root")
        val intermediate = w.cert("I", w.name("Intermediate"), root.subject) // no link: the walk cannot verify it
        val leaf = w.cert("L", w.name("leaf.example"), intermediate.subject, w.leafKey(), signer = intermediate.key)
        val f = w.fixture("held", "fallback", listOf(leaf), listOf(root), ExpectedWalk(ExpectedWalk.Kind.NOT_FOUND))
        val path = listOf(leaf.der, intermediate.der, root.der)
        val fallback =
            object : PathBuilderFallback {
                override fun build(
                    chainDer: List<ByteArray>,
                    anchors: AnchorSnapshot,
                    nowMillis: Long,
                ): List<ByteArray> = path
            }
        val d = Run.decideFixture(f, fallback, NOW)
        assertTrue(d.detail.usedFallback)
        assertHeldFrom(d, path)
    }

    @Test
    fun `a PLATFORM path with an unparsable later certificate is ENGINE_ERROR beside the hits on the others`() {
        val presented = listOf(h.leaf.der)
        val platform = listOf(h.leaf.der, h.intermediate.der, oversized, h.root.der)
        val snapshot = layers(Dataset.DENYLIST to listing(h.leaf to listOf(null), h.root to listOf(null)))
        val v = Run(presented, snapshot = snapshot, decide = decideStepFour(presented, platform)).evaluate().verdict
        assertEquals(ChainSource.PLATFORM, v.path.source)
        assertEquals(PathStatus.FOUND, v.path.status)
        assertEquals(listOf(h.intermediate.keyHashHex), v.path.issuerSpkiSha256s.map { it.toByteString().hex() })
        assertEquals(CrliteQueryResult.NOT_REVOKED, v.crlite?.result, "the issuer key is valid: step 7 answered")
        assertEquals(Rule.DENYLIST, assertIs<Verdict.Rejected>(v).rejectingRule)
        assertEquals(setOf(Rule.DENYLIST, Rule.ENGINE_ERROR), v.firedRules)
        assertEquals(listOf(hit(Rule.DENYLIST, h.leaf, true, null), hit(Rule.DENYLIST, h.root, true, null)), hits(v))
        assertEquals(listOf(EngineErrorProducer.BOUNDARY), engineErrors(v).map { it.producer })
    }

    @Test
    fun `a verified path with an unparsable later certificate is ENGINE_ERROR beside the hits on the others`() {
        val snapshot = layers(Dataset.DENYLIST to listing(h.leaf to listOf(null), h.root to listOf(null)))
        val rig = EvaluatorRig(honest, generation = snapshot)
        val v =
            rig.evaluate(
                EvaluationRequest
                    .Builder()
                    .verifiedPath(listOf(h.leaf.der, h.intermediate.der, oversized, h.root.der))
                    .build(),
            )
        assertEquals(ChainSource.PLATFORM, v.path.source)
        assertEquals(PathStatus.FOUND, v.path.status)
        assertEquals(listOf(h.intermediate.keyHashHex), v.path.issuerSpkiSha256s.map { it.toByteString().hex() })
        assertEquals(CrliteQueryResult.NOT_REVOKED, v.crlite?.result, "the issuer key is valid: step 7 answered")
        assertEquals(Rule.DENYLIST, assertIs<Verdict.Rejected>(v).rejectingRule)
        assertEquals(setOf(Rule.DENYLIST, Rule.ENGINE_ERROR), v.firedRules)
        assertEquals(listOf(hit(Rule.DENYLIST, h.leaf, true, null), hit(Rule.DENYLIST, h.root, true, null)), hits(v))
        assertEquals(listOf(EngineErrorProducer.BOUNDARY), engineErrors(v).map { it.producer })
    }

    @Test
    fun `a path's preloaded issuer is read with the bytes the index holds`() {
        val fixture =
            WalkerFixture(
                id = "preloaded-issuer",
                variant = "",
                presented = listOf(h.leaf.der),
                snapshot = honest.snapshot,
                ok = honest.ok,
                walk = ExpectedWalk.found(h.path),
                preload = listOf(h.intermediate.der),
            )
        val seen = ArrayList<ByteString>()
        val evidence =
            PathEvidence { path, i ->
                seen += requireNotNull(path[i]).bytesHash
                emptyList()
            }
        val verdict = Run.of(fixture, snapshot = layers(Dataset.ONECRL to evidence)).evaluate().verdict
        assertIs<Verdict.Accepted>(verdict)
        assertEquals(PathStatus.FOUND, verdict.path.status)
        assertEquals(h.path.map { it.bytesHash }, seen)
    }

    @Test
    fun `step 2's anchor leaf is tested`() {
        val f = h.fixture("anchor-leaf", presented = listOf(h.root), walk = ExpectedWalk.found(listOf(h.root)))
        val v = Run.of(f, snapshot = layers(Dataset.DENYLIST to listing(h.root, null))).evaluate().verdict
        assertEquals(Rule.DENYLIST, assertIs<Verdict.Rejected>(v).rejectingRule)
        assertEquals(listOf(hit(Rule.DENYLIST, h.root, true, null)), hits(v))
    }

    @Test
    fun `with no L1 or L2 generation nothing is tested, and a path held without certificates is unevaluable`() {
        val v = Run.of(honest).evaluate().verdict
        assertIs<Verdict.Accepted>(v)
        assertEquals(emptyList(), hits(v))
        // A reported path whose certificates the decision does not hold costs nothing then; with a generation it is
        // the boundary's.
        val unknown = decisionWithPath(listOf(key(9)))
        assertIs<Verdict.Accepted>(Run(honest.presented, decide = { unknown }).evaluate().verdict)
        val snapshot = layers(Dataset.ONECRL to listing(h.intermediate, "rec-i"))
        for (policy in listOf(RevoktPolicy.DEFAULT, RevoktPolicy.STRICT)) {
            val failed = Run(honest.presented, policy, snapshot, decide = { unknown }).evaluate().verdict
            assertEquals(setOf(Rule.ENGINE_ERROR), failed.firedRules, "never read as a clean path")
            assertEquals(listOf(EngineErrorProducer.BOUNDARY), engineErrors(failed).map { it.producer })
            // ENGINE_ERROR is unevaluable (§8): DEFAULT allows it, STRICT rejects.
            assertEquals(policy == RevoktPolicy.STRICT, failed is Verdict.Rejected, "$policy")
        }
    }

    @Test
    fun `a path held by a PATH_BUDGET_EXCEEDED decision, the fallback's, is tested beside its own rule`() {
        val budget = decisionWithPath(h.path.map { it.bytesHash }, PathStatus.PATH_BUDGET_EXCEEDED, h.path.map(::cert))
        val snapshot = layers(Dataset.ONECRL to listing(h.intermediate, "rec-i"))
        val verdict = Run(honest.presented, snapshot = snapshot) { budget }.evaluate().verdict
        assertEquals(Rule.ONECRL, assertIs<Verdict.Rejected>(verdict).rejectingRule)
        assertEquals(setOf(Rule.ONECRL, Rule.PATH_BUDGET_EXCEEDED), verdict.firedRules)
    }

    @Test
    fun `a throwing dataset does not erase an earlier hit or prevent a later match`() {
        val boom = PathEvidence { _, i -> if (i == 1) error("evidence") else emptyList() }
        val snapshot =
            layers(
                Dataset.DENYLIST to listing(h.intermediate, null),
                Dataset.ONECRL to boom,
                Dataset.CRLSET to listing(h.root, "BlockedSPKIs"),
            )
        val v = Run.of(honest, RevoktPolicy.DEFAULT, snapshot).evaluate().verdict
        assertEquals(Rule.DENYLIST, assertIs<Verdict.Rejected>(v).rejectingRule)
        assertEquals(setOf(Rule.DENYLIST, Rule.CRLSET, Rule.ENGINE_ERROR), v.firedRules)
        assertEquals(
            listOf(hit(Rule.DENYLIST, h.intermediate, true, null), hit(Rule.CRLSET, h.root, true, "BlockedSPKIs")),
            hits(v),
        )
        assertEquals(listOf(EngineErrorProducer.BOUNDARY), engineErrors(v).map { it.producer })
        assertEquals(1, v.findings.filterIsInstance<Finding.Crlite>().size, "step 7 answered before")
    }

    @Test
    fun `a dataset that throws on a certificate leaves the next dataset to test that certificate`() {
        val boom = PathEvidence { _, i -> if (i == 1) error("evidence") else emptyList() }
        val snapshot = layers(Dataset.ONECRL to boom, Dataset.CRLSET to listing(h.intermediate, "BlockedSPKIs"))
        val v = Run.of(honest, RevoktPolicy.DEFAULT, snapshot).evaluate().verdict
        assertEquals(Rule.CRLSET, assertIs<Verdict.Rejected>(v).rejectingRule)
        assertEquals(setOf(Rule.CRLSET, Rule.ENGINE_ERROR), v.firedRules)
        assertEquals(listOf(hit(Rule.CRLSET, h.intermediate, true, "BlockedSPKIs")), hits(v))
    }

    @Test
    fun `an unavailable certificate does not erase hits on the readable certificates`() {
        val path =
            decisionWithPath(
                listOf(h.leaf.bytesHash, key(9), h.root.bytesHash),
                certs = listOf(cert(h.leaf), null, cert(h.root)),
            )
        val snapshot = layers(Dataset.DENYLIST to listing(h.leaf to listOf(null), h.root to listOf(null)))
        val v = Run(honest.presented, snapshot = snapshot, decide = { path }).evaluate().verdict
        assertEquals(Rule.DENYLIST, assertIs<Verdict.Rejected>(v).rejectingRule)
        assertEquals(setOf(Rule.DENYLIST, Rule.ENGINE_ERROR), v.firedRules)
        assertEquals(listOf(hit(Rule.DENYLIST, h.leaf, true, null), hit(Rule.DENYLIST, h.root, true, null)), hits(v))
        assertEquals(listOf(EngineErrorProducer.BOUNDARY), engineErrors(v).map { it.producer })
    }

    @Test
    fun `a FOUND decision with an issuer key but no reported path is ENGINE_ERROR, never clean`() {
        val snapshot = layers(Dataset.DENYLIST to listing(h.leaf, null))
        for (policy in listOf(RevoktPolicy.DEFAULT, RevoktPolicy.STRICT)) {
            val v =
                Run(
                    honest.presented,
                    policy,
                    snapshot,
                    decide = { decisionWithPath(emptyList()) },
                ).evaluate().verdict
            assertEquals(PathStatus.FOUND, v.path.status)
            assertEquals(setOf(Rule.ENGINE_ERROR), v.firedRules, "$policy")
            assertEquals(listOf(EngineErrorProducer.BOUNDARY), engineErrors(v).map { it.producer }, "$policy")
            assertEquals(policy == RevoktPolicy.STRICT, v is Verdict.Rejected, "$policy")
        }
        // A decision that legitimately has no path has nothing to test, and the layer adds nothing to it.
        val budget = decisionWithPath(emptyList(), PathStatus.PATH_BUDGET_EXCEEDED)
        val v = Run(honest.presented, snapshot = snapshot, decide = { budget }).evaluate().verdict
        assertEquals(setOf(Rule.PATH_BUDGET_EXCEEDED), v.firedRules)
        assertEquals(emptyList(), engineErrors(v))
    }

    @Test
    fun `a held certificate that is not the one the reported path names is unavailable, never tested`() {
        val b = Second(h)
        val path =
            decisionWithPath(
                h.path.map { it.bytesHash },
                certs = listOf(cert(h.leaf), cert(b.intermediate), cert(h.root)),
            )
        val snapshot = layers(Dataset.ONECRL to listing(b.intermediate, "rec-b"))
        val v = Run(honest.presented, snapshot = snapshot, decide = { path }).evaluate().verdict
        assertEquals(setOf(Rule.ENGINE_ERROR), v.firedRules, "neither clean nor a hit on another certificate")
        assertEquals(emptyList(), hits(v))
        assertEquals(listOf(EngineErrorProducer.BOUNDARY), engineErrors(v).map { it.producer })
    }

    @Test
    fun `a throwing CRLite engine leaves the layer to run`() {
        val engine = StubEngine { error("engine") }
        val snapshot = layers(Dataset.ONECRL to listing(h.intermediate, "rec-i"))
        val v = Run.of(honest, snapshot = snapshot, engine = engine).evaluate().verdict
        assertEquals(setOf(Rule.ONECRL, Rule.ENGINE_ERROR), v.firedRules)
        assertEquals(Rule.ONECRL, assertIs<Verdict.Rejected>(v).rejectingRule)
        assertEquals(listOf(hit(Rule.ONECRL, h.intermediate, true, "rec-i")), hits(v))
    }

    @Test
    fun `the shadow reads the same hits under its own policy and exemptions`() {
        val snapshot = layers(Dataset.ONECRL to listing(h.intermediate, "rec-i"))
        val evaluated = Run.of(honest, snapshot = snapshot).evaluate(keepAnswers = true)
        assertEquals(Rule.ONECRL, assertIs<Verdict.Rejected>(evaluated.verdict).rejectingRule)
        val shadowPolicy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .exempt(Rule.ONECRL, Exemption.anchorCertIn(listOf(h.root.bytesHash.toByteArray())))
                .build()
        val shadow = assertIs<Verdict.Accepted>(evaluated.shadow(shadowPolicy.form))
        assertEquals(listOf(Rule.ONECRL), exempted(shadow))
        assertEquals(hits(evaluated.verdict), hits(shadow))
        assertEquals(Rule.ONECRL, assertIs<Verdict.Rejected>(evaluated.shadow(RevoktPolicy.STRICT.form)).rejectingRule)
    }

    @Test
    fun `the evaluation's findings hold the hits after the CRLite findings`() {
        val snapshot = layers(Dataset.ONECRL to listing(h.intermediate, "rec-i"))
        val v = Run.of(honest, snapshot = snapshot).evaluate().verdict
        val kinds = v.findings.map { it::class.simpleName }
        assertEquals(kinds.indexOf("Crlite") + 1, kinds.indexOf("PathHit"))
        assertEquals(CrliteQueryResult.NOT_REVOKED, v.crlite?.result)
    }

    /**
     * A `FOUND` (or [status]) decision whose reported path is [hashes], keyed by one issuer key, holding [certs] for it
     * (none by default).
     */
    private fun decisionWithPath(
        hashes: List<ByteString>,
        status: PathStatus = PathStatus.FOUND,
        certs: List<PathMatchCertificate?> = emptyList(),
    ): PathDecision {
        val base = decision(status, key(1), presented = honest.presented.size)
        return PathDecision(
            base.path,
            PathDetail(anchorSnapshotId = WalkerHarness.SNAPSHOT_ID, pathsFound = 1, reportedPathSha256s = hashes),
            base.issuerKeys,
            base.serial,
            base.scts,
            base.findings,
            base.parses,
            certs,
        )
    }
}

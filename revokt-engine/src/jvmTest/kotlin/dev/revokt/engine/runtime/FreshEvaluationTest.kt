// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.runtime

import dev.revokt.AnchorSnapshot
import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.Enforcement
import dev.revokt.EvaluatorRig
import dev.revokt.Exemption
import dev.revokt.FakeX509Certificate
import dev.revokt.KeyabilityClause
import dev.revokt.LogLevel
import dev.revokt.Outcome
import dev.revokt.PathBuilderFallback
import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktEvent
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktListener
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.SignatureVerifier
import dev.revokt.Verdict
import dev.revokt.engine.evaluate.DAY
import dev.revokt.engine.evaluate.EPOCH
import dev.revokt.engine.evaluate.NOW
import dev.revokt.engine.evaluate.StubEngine
import dev.revokt.engine.evaluate.generation
import dev.revokt.engine.evaluate.noGeneration
import dev.revokt.engine.evaluate.snapshot
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser
import dev.revokt.engine.walker.ExpectedWalk
import dev.revokt.engine.walker.WalkerCerts
import dev.revokt.engine.walker.WalkerHarness
import dev.revokt.engine.walker.decide
import dev.revokt.engine.walker.fixture
import dev.revokt.engine.walker.k5Name
import dev.revokt.engine.walker.nestedInSequence
import dev.revokt.testing.Honest
import okio.ByteString
import okio.ByteString.Companion.toByteString
import org.junit.jupiter.api.Timeout
import java.security.cert.X509Certificate
import java.util.concurrent.CompletableFuture
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotSame
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TestTimeSource

/** Fresh evaluations and anchor refresh scheduling (spec §5.1; trust-managers.md). */
@Timeout(60)
@Suppress("LargeClass") // The test plan's one FreshEvaluationTest row, which the spec cites by test name.
class FreshEvaluationTest {
    private val counters = LiveCounters()
    private val listeners = Listeners(counters)
    private val time = TestTimeSource()
    private val h = Honest()
    private val honest =
        h.fixture("honest", presented = listOf(h.leaf, h.intermediate), walk = ExpectedWalk.found(h.path))
    private val chain: Array<X509Certificate> = certificates(h.leaf.der, h.intermediate.der)

    /** Every event, delivered on the handshake thread. */
    private val events = ArrayList<RevoktEvent>()

    init {
        listeners.add(
            object : RevoktListener {
                override fun onVerdict(event: RevoktEvent) {
                    events += event
                }
            },
        ) { it.run() }
    }

    private fun certificates(vararg ders: ByteArray): Array<X509Certificate> =
        ders.map { der -> FakeX509Certificate({ der }) }.toTypedArray()

    /** A trust manager's handshakes over [honest]  its decisions counted in [decides]. */
    private inner class Manager(
        engine: StubEngine = StubEngine.always(CrliteQueryResult.NOT_REVOKED),
        policy: RevoktPolicy = RevoktPolicy.DEFAULT,
        fallback: PathBuilderFallback? = null,
        clock: () -> Long = { NOW },
        verifier: (SignatureVerifier) -> SignatureVerifier = { it },
        private val throwOnDecide: () -> Boolean = { false },
    ) {
        var decides = 0
        var policyPair = PolicyPair(policy, 0)
        var shadowPair: RevoktPolicy? = null
        val rig =
            EvaluatorRig(
                honest,
                engine = engine,
                fallback = fallback,
                clock = clock,
                verifier = verifier,
                decidePresented = { c, index, snapshot, context ->
                    decides++
                    check(!throwOnDecide()) { "decide threw" }
                    decide(c, index, snapshot, context)
                },
            )
        val handshakes = rig.handshakes(counters, listeners, shadow = { shadowPair }, policy = { policyPair })

        fun handshake(
            presented: Array<X509Certificate> = chain,
            host: String? = null,
            enforcement: Enforcement = Enforcement.ENFORCE,
        ): Verdict = handshakes.evaluate(presented, host, rig.indexed!!, enforcement)

        /** The `DEBUG` line of the last evaluation that ran. */
        fun lastDebug(): String = rig.logged.last { it.first == LogLevel.DEBUG }.second
    }

    private fun counted() = counters.snapshot(0)

    @Test
    fun `each handshake decides, counts and emits`() {
        val r = Manager(StubEngine.always(CrliteQueryResult.NO_SCTS))
        val first = r.handshake()
        val second = r.handshake()
        assertNotSame(first, second)
        assertEquals(2, r.decides)
        assertEquals(2, events.size)
        val s = counted()
        assertEquals(2, s.evaluations)
        assertEquals(2, s.fired.getValue(Rule.NO_SCTS))
        assertEquals(2, s.chainSources.values.sum())
    }

    @Test
    fun `Rule model ENFORCE with a revoked chain twice - two rejects, two events`() {
        val engine = StubEngine.always(CrliteQueryResult.REVOKED)
        val r = Manager(engine)
        repeat(2) {
            // The trust manager's step 4 throws on each: the verdict is Rejected both times.
            assertEquals(Rule.REVOKED, assertIs<Verdict.Rejected>(r.handshake()).rejectingRule)
            time += 59.seconds / 2
        }
        val s = counted()
        assertEquals(2, s.rejects.getValue(Rule.REVOKED))
        assertEquals(2, events.size)
        assertEquals(2, engine.queries.size)
    }

    @Test
    fun `a generation install is visible on the next evaluation`() {
        var answer = CrliteQueryResult.NOT_REVOKED
        val engine = StubEngine { answer }
        val r = Manager(engine)
        assertIs<Verdict.Accepted>(r.handshake())
        // The install activates the new data, then publishes its snapshot with generationEpoch + 1.
        answer = CrliteQueryResult.REVOKED
        r.rig.generation = snapshotOf(EPOCH + 1)
        val after = r.handshake()
        assertEquals(Rule.REVOKED, assertIs<Verdict.Rejected>(after).rejectingRule, "the stale accept is not served")
        assertEquals(EPOCH + 1, after.generationEpoch)
        assertEquals(2, r.decides)
        assertEquals(2, engine.queries.size)
    }

    @Test
    fun `a OneCRL install is tested on the next evaluation's path`() {
        val r = Manager()
        assertIs<Verdict.Accepted>(r.handshake())
        // The next evaluation decides again: its walk's path holds the presented intermediate and the snapshot's root,
        // and the new generation's evidence sees their bytes.
        val seen = ArrayList<ByteString>()
        val listed =
            h.intermediate.der
                .toByteString()
                .sha256()
        val evidence =
            PathEvidence { path, i ->
                val cert = requireNotNull(path[i])
                seen += cert.bytesHash
                if (cert.bytesHash == listed) listOf("rec-i") else emptyList()
            }
        r.rig.generation =
            GenerationSnapshot(
                EPOCH + 1,
                snapshot().datasets + (Dataset.ONECRL to generation().copy(pathEvidence = evidence)),
            )
        val after = r.handshake()
        assertEquals(
            Rule.ONECRL,
            assertIs<Verdict.Rejected>(after).rejectingRule,
            "the path is tested under the install",
        )
        assertEquals(2, r.decides)
        assertEquals(h.path.map { it.der.toByteString().sha256() }, seen)
    }

    @Test
    fun `a fallback-completed path is tested from each evaluation's own fallback call`() {
        var calls = 0
        val fallback =
            object : PathBuilderFallback {
                override fun build(
                    chainDer: List<ByteArray>,
                    anchors: AnchorSnapshot,
                    nowMillis: Long,
                ): List<ByteArray> {
                    calls++
                    return h.path.map { it.der }
                }
            }
        val r = Manager(fallback = fallback)
        val expected = h.path.map { WalkerCerts.cert(it.der) }
        val seen = ArrayList<ByteString>()
        val evidence =
            PathEvidence { path, i ->
                val keys = requireNotNull(path[i])
                val cert = expected[i]
                assertEquals(cert.bytesHash, keys.bytesHash)
                assertEquals(cert.spkiHash, keys.spkiHash)
                assertContentEquals(cert.subjectRaw, keys.subjectRaw)
                assertContentEquals(cert.issuerRaw, keys.issuerRaw)
                assertContentEquals(cert.serial, keys.serial)
                seen += keys.bytesHash
                emptyList()
            }
        // An ordinary chain completed by the fallback's certificate store rather than the presented chain: the
        // intermediate is neither presented nor an anchor.
        val leaf = certificates(h.leaf.der)
        repeat(2) {
            val old = r.rig.generation
            r.rig.generation =
                GenerationSnapshot(
                    old.generationEpoch + 1,
                    old.datasets + (Dataset.ONECRL to generation().copy(pathEvidence = evidence)),
                )
            val verdict = r.handshake(presented = leaf)
            assertIs<Verdict.Accepted>(verdict)
            assertEquals(PathStatus.FOUND, verdict.path.status)
            assertEquals(expected.map { it.bytesHash }, seen)
            seen.clear()
        }
        assertEquals(2, r.decides)
        assertEquals(2, calls, "each evaluation calls the fallback")
    }

    @Test
    fun `a clock-only staleness transition applies on the next evaluation`() {
        var now = NOW
        val threshold = 3 * DAY
        val policy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .rule(Rule.STALE, Outcome.REJECT)
                .fireStaleAfterMillis(Dataset.CRLITE, threshold)
                .build()
        val r = Manager(policy = policy, clock = { now })
        val fresh = r.handshake()
        assertIs<Verdict.Accepted>(fresh)
        assertFalse(fresh.dataStates.getValue(Dataset.CRLITE).stale)
        now += threshold + 1
        val stale = r.handshake()
        assertEquals(Rule.STALE, assertIs<Verdict.Rejected>(stale).rejectingRule)
        assertTrue(stale.dataStates.getValue(Dataset.CRLITE).stale)
        assertEquals(threshold + 1, stale.dataStates.getValue(Dataset.CRLITE).ageMillis)
        assertEquals(fresh.generationEpoch, stale.generationEpoch)
        assertEquals(2, r.decides)
    }

    @Test
    fun `the generation is read once`() {
        val r = Manager()
        r.handshake()
        assertEquals(1, r.rig.generationReads, "one generation read per handshake")
        r.handshake()
        assertEquals(2, r.rig.generationReads)
        assertEquals(EPOCH, assertIs<Verdict.Accepted>(r.handshake()).generationEpoch)
    }

    @Test
    fun `pending allows are counted per evaluation and NO_DATA fires when pending ends`() {
        val requiring =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .requiredDatasets(setOf(Dataset.CRLITE))
                .rule(Rule.NO_DATA, Outcome.REJECT)
                .build()
        val r = Manager(policy = requiring)
        r.rig.generation = GenerationSnapshot(EPOCH, mapOf(Dataset.CRLITE to noGeneration(pending = true)))
        val pending = r.handshake()
        assertIs<Verdict.Accepted>(pending, "a pending dataset allows")
        assertEquals(1, counted().evaluationsWhilePending.getValue(Dataset.CRLITE))
        assertIs<Verdict.Accepted>(r.handshake())
        assertEquals(2, counted().evaluationsWhilePending.getValue(Dataset.CRLITE))
        // The start task ends with no generation: pending clears and generationEpoch advances (CrliteRuntime).
        r.rig.generation = GenerationSnapshot(EPOCH + 1, mapOf(Dataset.CRLITE to noGeneration(pending = false)))
        assertEquals(Rule.NO_DATA, assertIs<Verdict.Rejected>(r.handshake()).rejectingRule)
    }

    @Test
    fun `a policy change applies on the next call`() {
        val r = Manager(StubEngine.always(CrliteQueryResult.NO_SCTS))
        assertIs<Verdict.Accepted>(r.handshake())
        r.policyPair = PolicyPair(RevoktPolicy.STRICT, 1)
        assertEquals(Rule.NO_SCTS, assertIs<Verdict.Rejected>(r.handshake()).rejectingRule)
        // A setter call with the same policy still publishes a new event epoch.
        r.policyPair = PolicyPair(RevoktPolicy.STRICT, 2)
        r.handshake()
        assertEquals(2, events.last().policyEpoch)
    }

    @Test
    fun `a shadow policy change applies on the next call`() {
        val r = Manager(StubEngine.always(CrliteQueryResult.NO_SCTS))
        r.handshake()
        assertNull(events.last().shadowVerdict)
        r.shadowPair = RevoktPolicy.STRICT
        r.handshake()
        assertEquals(Rule.NO_SCTS, events.last().shadowVerdict?.rejectingRule, "the new shadow policy applies")
        r.shadowPair = null
        r.handshake()
        assertNull(events.last().shadowVerdict)
        assertEquals(1, counted().shadowWouldRejects.getValue(Rule.NO_SCTS))
    }

    @Test
    fun `each evaluation counts its shadow verdict`() {
        val r = Manager(StubEngine.always(CrliteQueryResult.NO_SCTS))
        r.shadowPair = RevoktPolicy.STRICT
        r.handshake()
        r.handshake()
        assertEquals(2, counted().shadowWouldRejects.getValue(Rule.NO_SCTS))
    }

    @Test
    fun `each call uses its own normalized host`() {
        val r = Manager()
        r.handshake(host = "Example.COM.")
        r.handshake(host = "example.com")
        r.handshake(host = "other.example")
        r.handshake(host = null)
        assertEquals(4, r.decides)
        assertEquals(listOf("example.com", "example.com", "other.example", null), events.map { it.host })
    }

    @Test
    fun `another anchor snapshot is used`() {
        val r = Manager()
        r.handshake()
        val other = EvaluatorRig.indexed(honest.snapshot, WalkerHarness.SNAPSHOT_ID + 1)
        r.handshakes.evaluate(chain, null, other, Enforcement.ENFORCE)
        assertEquals(2, r.decides)
        assertTrue("anchorSnapshotId=${WalkerHarness.SNAPSHOT_ID + 1}" in r.lastDebug())
    }

    @Test
    fun `another chain is evaluated`() {
        val r = Manager()
        r.handshake()
        r.handshake(certificates(h.leaf.der))
        assertEquals(2, r.decides)
    }

    @Test
    fun `each call reports the anchorSnapshotId and emits one event`() {
        val r = Manager()
        r.handshake(host = "a.test")
        assertTrue("anchorSnapshotId=${WalkerHarness.SNAPSHOT_ID}" in r.lastDebug(), r.lastDebug())
        val second = r.handshake(host = "b.test")
        assertTrue("anchorSnapshotId=${WalkerHarness.SNAPSHOT_ID}" in r.lastDebug(), r.lastDebug())
        assertEquals(2, events.size, "each evaluation emits")
        assertEquals(PathStatus.FOUND, second.path.status)
        assertEquals(2, r.decides)
    }

    @Test
    fun `each call writes one DEBUG line`() {
        val r = Manager()
        r.handshake()
        val lines = r.rig.logged.count { it.first == LogLevel.DEBUG }
        r.handshake()
        assertEquals(lines + 1, r.rig.logged.count { it.first == LogLevel.DEBUG })
        r.handshake(host = "other.test")
        assertEquals(lines + 2, r.rig.logged.count { it.first == LogLevel.DEBUG })
    }

    @Test
    fun `each call builds an exemption context from its live chain`() {
        val seen = ArrayList<List<Pair<ByteArray, Boolean>>>()
        val exempting =
            RevoktPolicy.STRICT
                .newBuilder()
                .requiredDatasets(emptySet())
                .exempt(
                    Rule.NO_SCTS,
                    Exemption { context ->
                        val c = checkNotNull(context.chain)
                        seen += List(c.size) { c.der(it) to c.parsed(it) }
                        true
                    },
                ).build()
        val r = Manager(StubEngine.always(CrliteQueryResult.NO_SCTS), policy = exempting)
        r.handshake(host = "a.test")
        // A live chain of other certificate objects with the same encodings: the same chain hash.
        r.handshake(certificates(h.leaf.der, h.intermediate.der), host = "b.test")
        assertEquals(2, seen.size)
        for (entries in seen) {
            assertContentEquals(h.leaf.der, entries[0].first)
            assertContentEquals(h.intermediate.der, entries[1].first)
            assertEquals(listOf(true, true), entries.map { it.second }, "parsed from the live chain")
        }
    }

    @Test
    fun `each exemption parses only what decide parsed`() {
        val recorded = ArrayList<List<Pair<ByteArray, Boolean>>>()
        val r = Manager(StubEngine.always(CrliteQueryResult.NO_SCTS), policy = recordingExemption(recorded))
        // A presented certificate the parser rejects is dropped by decide, and never parsed on the next call.
        val garbage = byteArrayOf(0x30, 0x03, 0x02, 0x01, 0x01)
        val presented = certificates(h.leaf.der, garbage, h.intermediate.der)
        r.handshake(presented, host = "a.test")
        r.handshake(certificates(h.leaf.der, garbage, h.intermediate.der), host = "b.test")
        assertEquals(
            listOf(listOf(true, false, true), listOf(true, false, true)),
            recorded.map { e ->
                e.map { it.second }
            },
        )
    }

    /** A policy that rejects [rule] and exempts it, recording what each exemption's `PresentedChain` held. */
    private fun recordingExemption(
        seen: MutableList<List<Pair<ByteArray, Boolean>>>,
        rule: Rule = Rule.NO_SCTS,
    ): RevoktPolicy =
        RevoktPolicy.STRICT
            .newBuilder()
            .requiredDatasets(emptySet())
            .exempt(
                rule,
                Exemption { context ->
                    val c = checkNotNull(context.chain)
                    seen += List(c.size) { c.der(it) to c.parsed(it) }
                    true
                },
            ).build()

    @Test
    fun `each evaluation on an anchor leaf parses only the leaf`() {
        val seen = ArrayList<List<Pair<ByteArray, Boolean>>>()
        val r = Manager(StubEngine.always(CrliteQueryResult.NO_SCTS), policy = recordingExemption(seen))
        // Decision step 2: the leaf is an anchor by bytes, so decide never reads the other certificate.
        r.handshake(certificates(h.root.der, h.intermediate.der), host = "a.test")
        r.handshake(certificates(h.root.der, h.intermediate.der), host = "b.test")
        assertEquals(listOf(listOf(true, false), listOf(true, false)), seen.map { e -> e.map { it.second } })
    }

    @Test
    fun `each exemption reads what decide read, a certificate read but not parsed included`() {
        val seen = ArrayList<List<Pair<ByteArray, Boolean>>>()
        val r = Manager(StubEngine.always(CrliteQueryResult.NO_SCTS), policy = recordingExemption(seen, Rule.NO_ISSUER))
        // An issuer whose getEncoded() revokt's parser rejects (STRUCTURE): decide reads it once, as it is, and drops it.
        val encoded = byteArrayOf(0x30, 0x03, 0x02, 0x01, 0x01)

        fun issuer() = FakeX509Certificate({ encoded })
        r.handshake(arrayOf(FakeX509Certificate({ h.leaf.der }), issuer()), host = "a.test")
        r.handshake(arrayOf(FakeX509Certificate({ h.leaf.der }), issuer()), host = "b.test")
        assertEquals(2, seen.size)
        for ((n, entries) in seen.withIndex()) {
            assertContentEquals(encoded, entries[1].first, "the bytes decide read ($n)")
            assertEquals(false, entries[1].second, "dropped, not parsed ($n)")
        }
    }

    @Test
    fun `a strict-DER issuer that is not a Certificate is never rebuilt from its TBS and signature`() {
        val seen = ArrayList<List<Pair<ByteArray, Boolean>>>()
        val r = Manager(StubEngine.always(CrliteQueryResult.NO_SCTS), policy = recordingExemption(seen, Rule.NO_ISSUER))
        // The real issuer nested in a SEQUENCE, with its own TBS and signature behind the getters: revokt parses the
        // presented encoding once (STRUCTURE) and drops it, as webpki and mozilla::pkix do, so the leaf has no issuer.
        val parsed = (CertificateParser.parse(h.intermediate.der) as CertificateParse.Parsed).certificate
        val encoded = nestedInSequence(h.intermediate.der)
        var getters = 0

        fun issuer() =
            FakeX509Certificate(
                { encoded },
                tbs = { parsed.tbsBytes.also { getters++ } },
                sig = { parsed.envelope.signature.also { getters++ } },
            )

        fun presented() = arrayOf<X509Certificate>(FakeX509Certificate({ h.leaf.der }), issuer())
        r.handshake(presented(), host = "a.test")
        r.handshake(presented(), host = "b.test")
        assertEquals(2, seen.size, "NO_ISSUER fired on the first evaluation and on the next call")
        for ((n, entries) in seen.withIndex()) {
            assertContentEquals(encoded, entries[1].first, "the presented encoding ($n)")
            assertEquals(false, entries[1].second, "dropped, not parsed ($n)")
        }
        assertEquals(0, getters, "getTBSCertificate() and getSignature() are never read")
    }

    @Test
    fun `Rule model the K5 leaf on repeated evaluation is the same PARSE_FAILED(PRODUCER_UNKEYABLE) clause`() {
        val leaf6 =
            h.w.cert(
                "L6",
                k5Name("leaf.example"),
                h.intermediate.subject,
                signer = h.intermediate.key,
                key = h.w.leafKey(),
            )
        val engine = StubEngine.always(CrliteQueryResult.REVOKED)
        val r = Manager(engine)
        val k6 = certificates(leaf6.der, h.intermediate.der)
        val first = r.handshake(k6, host = "a.test")
        val second = r.handshake(k6, host = "b.test")
        for (v in listOf(first, second)) {
            assertEquals(PathStatus.PARSE_FAILED, v.path.status)
            assertEquals(PathReason.PRODUCER_UNKEYABLE, v.path.reason)
            assertNull(v.crlite)
        }
        assertTrue("keyabilityClause=${KeyabilityClause.NAME}" in r.lastDebug())
        assertEquals(emptyList(), engine.queries, "never queried, on the next call either")
        assertEquals(2, counted().parseFailed.getValue(PathReason.PRODUCER_UNKEYABLE))
    }

    @Test
    fun `a transient decide error does not survive the next call`() {
        var throwing = true
        val r = Manager(throwOnDecide = { throwing })
        val first = r.handshake()
        assertTrue(Rule.ENGINE_ERROR in first.firedRules)
        throwing = false
        val second = r.handshake()
        assertEquals(2, r.decides, "decided again")
        assertTrue(Rule.ENGINE_ERROR !in second.firedRules)
        r.handshake()
    }

    @Test
    fun `an ENGINE_ERROR verdict is recomputed on every call`() {
        val engine = StubEngine.always(CrliteQueryResult.ENGINE_ERROR)
        val r = Manager(engine)
        val first = r.handshake()
        assertIs<Verdict.Accepted>(first, "DEFAULT allows ENGINE_ERROR")
        assertTrue(Rule.ENGINE_ERROR in first.firedRules)
        r.handshake()
        assertEquals(2, engine.queries.size)
        assertEquals(2, events.size)
    }

    @Test
    fun `a shadow-only ENGINE_ERROR is counted per evaluation`() {
        val shadow =
            RevoktPolicy.STRICT
                .newBuilder()
                .exempt(Rule.NO_SCTS, Exemption { error("shadow exemption threw") })
                .build()
        val r = Manager(StubEngine.always(CrliteQueryResult.NO_SCTS))
        r.shadowPair = shadow
        val first = r.handshake()
        assertIs<Verdict.Accepted>(first)
        val shadowVerdict = checkNotNull(events.single().shadowVerdict)
        assertTrue(Rule.ENGINE_ERROR in shadowVerdict.firedRules)
        val counted = counted().shadowWouldRejects.values.sum()
        assertEquals(1, counted)
        assertNotSame(first, r.handshake())
        assertEquals(
            counted * 2,
            counted().shadowWouldRejects.values.sum(),
            "the shadow error is counted on both evaluations",
        )
        assertEquals(2, counted().evaluations)
    }

    @Test
    fun `counters apply the enforcement of each evaluation`() {
        val r = Manager(StubEngine.always(CrliteQueryResult.REVOKED))
        r.handshake(enforcement = Enforcement.OBSERVE)
        r.handshake(enforcement = Enforcement.ENFORCE)
        val s = counted()
        assertEquals(1, s.wouldRejects.getValue(Rule.REVOKED))
        assertEquals(1, s.rejects.getValue(Rule.REVOKED))
    }

    private fun snapshotOf(epoch: Long): GenerationSnapshot = GenerationSnapshot(epoch, snapshot().datasets)

    @Test
    fun `a generation publish reports its new epoch`() {
        val r = Manager()
        r.rig.generation = snapshotOf(EPOCH)
        r.handshake()
        r.rig.generation = snapshotOf(EPOCH + 1)
        assertEquals(EPOCH + 1, assertIs<Verdict.Accepted>(r.handshake()).generationEpoch)
        assertEquals(EPOCH + 1, assertIs<Verdict.Accepted>(r.handshake()).generationEpoch)
    }

    /** An [AnchorRefresh] launcher that records each rebuild it is asked to start and runs none. */
    @Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `refreshAnchors(): CompletableFuture<Void>`.
    private class Launches : AnchorRefresh.Launcher {
        val futures = ArrayList<CompletableFuture<Void>>()
        val deferred = ArrayList<Pair<Long, Runnable>>()

        override fun launch(future: CompletableFuture<Void>) {
            futures += future
        }

        val tracked = ArrayList<CompletableFuture<Void>>()

        override fun track(future: CompletableFuture<Void>) {
            tracked += future
        }

        override fun defer(
            delayMillis: Long,
            task: Runnable,
        ) {
            deferred += delayMillis to task
        }
    }

    /** A snapshot of one root that the honest chain does not chain to: its walks end `UNANCHORED` or `NO_CANDIDATE`. */
    private val unanchored =
        EvaluatorRig.indexed(
            listOf(h.w.root("X", "Other root").der),
            WalkerHarness.SNAPSHOT_ID + 7,
        )

    @Test
    fun `a walker reason of UNANCHORED schedules one refreshAnchors(), a second within the interval none`() {
        val r = Manager()
        val launches = Launches()
        val refresh = AnchorRefresh(time, launches)
        val untriggered = r.handshakes.evaluate(chain, "a.test", unanchored, Enforcement.ENFORCE)
        val first =
            r.handshakes.evaluate(
                chain,
                null,
                unanchored,
                Enforcement.ENFORCE,
                refresh = refresh,
            )
        // Read before the promotion: the reported reason is PLATFORM_ONLY, the walker's own UNANCHORED.
        assertEquals(PathReason.PLATFORM_ONLY, first.path.reason)
        assertTrue("walkerReason=UNANCHORED" in r.lastDebug(), r.lastDebug())
        assertEquals(1, launches.futures.size, "one rebuild scheduled")
        assertEquals(untriggered.firedRules, first.firedRules, "the triggering verdict stands")
        assertEquals(untriggered.path.status, first.path.status)
        assertIs<Verdict.Accepted>(first)
        refresh.finish(launches.futures.single(), null, null)
        // Repeated evaluations within the refresh interval schedule none.
        r.handshakes.evaluate(chain, null, unanchored, Enforcement.ENFORCE, refresh = refresh)
        time += 59.seconds
        r.handshakes.evaluate(chain, "b.test", unanchored, Enforcement.ENFORCE, refresh = refresh)
        assertEquals(1, launches.futures.size, "a second within ANCHOR_REFRESH_MIN_INTERVAL schedules none")
        time += 1.seconds
        r.handshakes.evaluate(chain, "c.test", unanchored, Enforcement.ENFORCE, refresh = refresh)
        assertEquals(2, launches.futures.size, "one once the interval has passed")
        assertEquals(5, r.decides, "every call decides and triggers")
    }

    @Test
    fun `a walker reason of NO_CANDIDATE schedules one rebuild, and a FOUND walk none`() {
        val r = Manager()
        val launches = Launches()
        val refresh = AnchorRefresh(time, launches)
        r.handshakes.evaluate(chain, null, r.rig.indexed!!, Enforcement.ENFORCE, refresh = refresh)
        assertEquals(0, launches.futures.size, "FOUND")
        val leafOnly = certificates(h.leaf.der)
        r.handshakes.evaluate(leafOnly, null, unanchored, Enforcement.ENFORCE, refresh = refresh)
        assertTrue("walkerReason=NO_CANDIDATE" in r.lastDebug(), r.lastDebug())
        assertEquals(1, launches.futures.size)
    }

    @Test
    fun `the walker-reason trigger never starts a rebuild while one is in flight`() {
        val r = Manager()
        val launches = Launches()
        val refresh = AnchorRefresh(time, launches)
        r.handshakes.evaluate(chain, null, unanchored, Enforcement.ENFORCE, refresh = refresh)
        assertEquals(1, launches.futures.size)
        // The rebuild outlives the interval: still none while it is in flight.
        time += 61.seconds
        r.handshakes.evaluate(chain, "a.test", unanchored, Enforcement.ENFORCE, refresh = refresh)
        assertEquals(1, launches.futures.size, "in flight")
        refresh.finish(launches.futures.single(), IllegalStateException("rebuild failed"), 5L)
        r.handshakes.evaluate(chain, "b.test", unanchored, Enforcement.ENFORCE, refresh = refresh)
        assertEquals(2, launches.futures.size, "the failed rebuild ended; the interval had passed")
    }

    @Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `refreshAnchors(): CompletableFuture<Void>`.
    @Test
    fun `a launcher that cannot start a rebuild leaves the verdict standing and nothing in flight`() {
        val r = Manager()
        var refusals = 0
        val refresh =
            AnchorRefresh(
                time,
                object : AnchorRefresh.Launcher {
                    override fun launch(future: CompletableFuture<Void>) {
                        refusals++
                        error("closed")
                    }

                    override fun track(future: CompletableFuture<Void>) = error("closed")

                    override fun defer(
                        delayMillis: Long,
                        task: Runnable,
                    ) = error("closed")
                },
            )
        val verdict =
            r.handshakes.evaluate(
                chain,
                null,
                unanchored,
                Enforcement.ENFORCE,
                refresh = refresh,
            )
        assertIs<Verdict.Accepted>(verdict)
        r.handshakes.evaluate(chain, "a.test", unanchored, Enforcement.ENFORCE, refresh = refresh)
        assertEquals(2, refusals, "a refused launch starts no interval")
    }

    @Test
    fun `requests within the interval share one deferred rebuild, and the trigger drops its request meanwhile`() {
        val r = Manager()
        val launches = Launches()
        val refresh = AnchorRefresh(time, launches)
        val first = refresh.request()
        refresh.finish(first, null, null)
        time += 20.seconds
        val second = refresh.request()
        assertSame(second, refresh.request(), "one deferred rebuild, shared")
        assertEquals(listOf(40_000L), launches.deferred.map { it.first }, "deferred to the interval's end")
        // At the interval's end, before the timer runs: the trigger leaves the start to the deferred rebuild.
        time += 40.seconds
        r.handshakes.evaluate(chain, null, unanchored, Enforcement.ENFORCE, refresh = refresh)
        assertEquals(1, launches.futures.size, "the trigger dropped its request")
        launches.deferred
            .single()
            .second
            .run()
        assertSame(second, launches.futures.last(), "the timer started the deferred rebuild")
    }

    @Test
    fun `a request while a rebuild is in flight gets a deferred one, at the later of its end and the interval's`() {
        val launches = Launches()
        val refresh = AnchorRefresh(time, launches)
        val first = refresh.request()
        val second = refresh.request()
        assertTrue(second !== first, "not the rebuild in flight, which may have read the store before this request")
        assertSame(second, refresh.request())
        assertEquals(listOf(second), launches.tracked, "registered with the binding the moment it was created")
        assertEquals(emptyList(), launches.deferred, "no timer while the first is in flight")
        time += 15.seconds
        refresh.finish(first, null, null)
        assertEquals(listOf(45_000L), launches.deferred.map { it.first }, "the interval ends after the first did")
        // A rebuild that outlives the interval: the deferred one starts as soon as it ends.
        launches.deferred
            .single()
            .second
            .run()
        val third = refresh.request()
        time += 70.seconds
        refresh.finish(second, null, null)
        assertEquals(0L, launches.deferred.last().first)
        launches.deferred
            .last()
            .second
            .run()
        assertSame(third, launches.futures.last())
    }

    @Suppress("ForbiddenVoid") // CompletableFuture<Void>: spec §4 `refreshAnchors(): CompletableFuture<Void>`.
    @Test
    fun `a deferred rebuild whose timer finds the launcher closed fails with closed`() {
        val deferred = ArrayList<Runnable>()
        val refresh =
            AnchorRefresh(
                time,
                object : AnchorRefresh.Launcher {
                    var closed = false

                    override fun launch(future: CompletableFuture<Void>) {
                        check(!closed) { "closed: no loader to rebuild the anchor snapshot on" }
                        closed = true
                    }

                    override fun track(future: CompletableFuture<Void>) = Unit

                    override fun defer(
                        delayMillis: Long,
                        task: Runnable,
                    ) {
                        deferred += task
                    }
                },
            )
        val first = refresh.request()
        refresh.finish(first, null, null)
        val second = refresh.request()
        deferred.single().run()
        val e = assertFailsWith<java.util.concurrent.ExecutionException> { second.get() }
        assertEquals("closed", e.cause?.message)
    }
}

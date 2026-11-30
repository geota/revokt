// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.runtime

import dev.revokt.CrliteQueryResult
import dev.revokt.Enforcement
import dev.revokt.EngineErrorProducer
import dev.revokt.EvaluatorRig
import dev.revokt.FakeX509Certificate
import dev.revokt.Finding
import dev.revokt.RevoktEvent
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktListener
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.engine.evaluate.StubEngine
import dev.revokt.engine.walker.ExpectedWalk
import dev.revokt.engine.walker.fixture
import dev.revokt.testing.Honest
import org.junit.jupiter.api.Timeout
import java.security.cert.X509Certificate
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * The shadow policy on the trust managers' path ([Handshakes]; spec §4 `shadowPolicy`, `RevoktStatus.shadowWouldRejects`,
 * `RevoktEvent.shadowVerdict`, §5.1 flow steps 2, 3a and 3b, §8 "What `shadowPolicy` yields"): the §9 `Rule` model's
 * [0.3] shadow item, the pair read once per handshake, and the shadow skipped when the enforced boundary caught a throw.
 * The re-run itself is `ShadowEvaluateTest`; the setter, its validation and `OFF` are `ShadowPolicyTest` (revokt-jsse).
 */
@Timeout(60)
class ShadowHandshakeTest {
    private val counters = StatusCounters()
    private val listeners = Listeners(counters)
    private val h = Honest()
    private val honest =
        h.fixture("honest", presented = listOf(h.leaf, h.intermediate), walk = ExpectedWalk.found(h.path))
    private val chain: Array<X509Certificate> =
        listOf(h.leaf.der, h.intermediate.der).map { der -> FakeX509Certificate({ der }) }.toTypedArray()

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

    @Test
    fun `Rule model shadowPolicy STRICT under DEFAULT-ENFORCE with a NO_SCTS chain - Accepted, shadow Rejected`() {
        val rig = EvaluatorRig(honest, engine = StubEngine.always(CrliteQueryResult.NO_SCTS))
        val handshakes = rig.handshakes(counters, listeners, shadow = { PolicyPair(RevoktPolicy.STRICT, 1) })
        val verdict = handshakes.evaluate(chain, null, rig.indexed!!, Enforcement.ENFORCE)
        assertIs<Verdict.Accepted>(verdict)
        val event = events.single()
        assertSame(verdict, event.verdict)
        assertEquals(Rule.NO_SCTS, assertIs<Verdict.Rejected>(event.shadowVerdict).rule)
        assertTrue(!event.enforced)
        val s = counters.status(0)
        assertEquals(1, s.shadowWouldRejects.getValue(Rule.NO_SCTS))
        assertEquals(1, s.shadowWouldRejects.values.sum())
        assertEquals(0, s.rejects.values.sum(), "rejects unchanged")
        assertEquals(0, s.wouldRejects.values.sum())
        assertEquals(1, s.evaluations)
        assertEquals(mapOf(Rule.NO_SCTS to 1L), s.fired.filterValues { it > 0 }, "fired is the enforced verdict's")
    }

    @Test
    fun `under OBSERVE the shadow counts too, and the enforced reject stays a would-reject`() {
        val rig = EvaluatorRig(honest, engine = StubEngine.always(CrliteQueryResult.REVOKED))
        val handshakes = rig.handshakes(counters, listeners, shadow = { PolicyPair(RevoktPolicy.STRICT, 1) })
        val verdict = handshakes.evaluate(chain, null, rig.indexed!!, Enforcement.OBSERVE)
        assertEquals(Rule.REVOKED, assertIs<Verdict.Rejected>(verdict).rule)
        assertEquals(Rule.REVOKED, events.single().shadowVerdict?.rule)
        val s = counters.status(0)
        assertEquals(1, s.shadowWouldRejects.getValue(Rule.REVOKED))
        assertEquals(1, s.wouldRejects.getValue(Rule.REVOKED))
        assertEquals(0, s.rejects.values.sum())
    }

    @Test
    fun `the policy pair is read once per handshake, decides the verdict, and its epoch is the event's policyEpoch`() {
        val rig = EvaluatorRig(honest, engine = StubEngine.always(CrliteQueryResult.NO_SCTS))
        var reads = 0
        var pair = PolicyPair(RevoktPolicy.DEFAULT, 0)
        val handshakes =
            rig.handshakes(
                counters,
                listeners,
                policy = {
                    reads++
                    pair
                },
            )
        assertIs<Verdict.Accepted>(handshakes.evaluate(chain, null, rig.indexed!!, Enforcement.ENFORCE))
        assertEquals(0, events.single().policyEpoch)
        // A setter publishes a new pair: the next handshake reads it once and evaluates under it.
        pair = PolicyPair(RevoktPolicy.STRICT, 7)
        val verdict = handshakes.evaluate(chain, null, rig.indexed!!, Enforcement.ENFORCE)
        assertEquals(Rule.NO_SCTS, assertIs<Verdict.Rejected>(verdict).rule, "STRICT rejects NO_SCTS")
        assertEquals(7, events.last().policyEpoch)
        assertEquals(2, reads, "one read per handshake")
        assertEquals(0, rig.policyReads, "the evaluator's own supplier is not read on this path")
    }

    @Test
    fun `a handshake handed the pair it read with the enforcement evaluates under it and reads no supplier`() {
        val rig = EvaluatorRig(honest, engine = StubEngine.always(CrliteQueryResult.NO_SCTS))
        var reads = 0
        val handshakes =
            rig.handshakes(
                counters,
                listeners,
                policy = {
                    reads++
                    PolicyPair(RevoktPolicy.STRICT, 9)
                },
            )
        // The trust manager's one read of (enforcement, policy pair): DEFAULT at epoch 3, while the supplier has STRICT.
        val verdict =
            handshakes.evaluate(chain, null, rig.indexed!!, Enforcement.ENFORCE, PolicyPair(RevoktPolicy.DEFAULT, 3))
        assertIs<Verdict.Accepted>(verdict, "DEFAULT allows NO_SCTS")
        assertEquals(3, events.single().policyEpoch)
        assertEquals(0, reads, "the supplier is not read when the pair is handed in")
    }

    @Test
    fun `the pair is read once per handshake, beside the policy, and a null shadow runs nothing`() {
        val rig = EvaluatorRig(honest, engine = StubEngine.always(CrliteQueryResult.NO_SCTS))
        var reads = 0
        var pair: PolicyPair<RevoktPolicy?> = PolicyPair(null, 0)
        val handshakes =
            rig.handshakes(
                counters,
                listeners,
                shadow = {
                    reads++
                    pair
                },
            )
        handshakes.evaluate(chain, null, rig.indexed!!, Enforcement.ENFORCE)
        assertEquals(1, reads)
        assertEquals(1, rig.policyReads)
        assertNull(events.single().shadowVerdict, "no shadow policy, no shadow verdict")
        assertEquals(
            0,
            counters
                .status(0)
                .shadowWouldRejects.values
                .sum(),
        )
        pair = PolicyPair(RevoktPolicy.STRICT, 1)
        handshakes.evaluate(chain, null, rig.indexed!!, Enforcement.ENFORCE)
        assertEquals(2, reads)
        assertEquals(Rule.NO_SCTS, events.last().shadowVerdict?.rule)
    }

    @Test
    fun `a handshake whose enforced boundary caught a throw runs no shadow, and its event has none`() {
        val rig = EvaluatorRig(honest, engine = StubEngine { error("engine") })
        val handshakes = rig.handshakes(counters, listeners, shadow = { PolicyPair(RevoktPolicy.STRICT, 1) })
        val verdict = handshakes.evaluate(chain, null, rig.indexed!!, Enforcement.ENFORCE)
        assertTrue(
            verdict.findings.any { it is Finding.EngineError && it.producer == EngineErrorProducer.BOUNDARY },
        )
        assertNull(events.single().shadowVerdict)
        assertEquals(
            0,
            counters
                .status(0)
                .shadowWouldRejects.values
                .sum(),
        )
    }
}

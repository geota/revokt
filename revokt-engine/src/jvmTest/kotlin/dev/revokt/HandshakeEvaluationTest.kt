// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import dev.revokt.engine.evaluate.StubEngine
import dev.revokt.engine.runtime.Handshakes
import dev.revokt.engine.walker.ExpectedWalk
import dev.revokt.engine.walker.FakeFallback
import dev.revokt.engine.walker.Honest
import dev.revokt.engine.walker.WalkerFixturesS1ToAj
import dev.revokt.engine.walker.WalkerHarness
import org.junit.jupiter.api.Timeout
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.ObjectInputStream
import java.io.ObjectOutputStream
import java.security.cert.CertPathValidatorException
import java.security.cert.CertPathValidatorException.BasicReason
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * The trust managers' evaluation (`RevoktEvaluator.handshake`, `Handshakes`; spec §5.1 flow steps 2 and 3, decision
 * step 6's `PLATFORM_ONLY`, §5.5) beside `Evaluator.evaluate`, and `RevoktCertificateException` (§4, the §9 `Rule`
 * model item [0.3]: its cause's reason is the rule's declared one, for every rule). The TLS side is
 * `RevoktTrustManagerTest` (revokt-jsse).
 */
@OptIn(RevoktTestingApi::class, RevoktInternalApi::class)
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class HandshakeEvaluationTest {
    private val h = Honest()

    private val honest =
        h.fixture("honest", presented = listOf(h.leaf, h.intermediate), walk = ExpectedWalk.found(h.path))

    private val chain = listOf(h.leaf.der, h.intermediate.der)

    @Test
    fun `a walk NotFound is NO_ISSUER(PLATFORM_ONLY) on a handshake, the walker's reason kept on the detail`() {
        val f = WalkerFixturesS1ToAj.ae().single()
        for (fallback in listOf(null, FakeFallback.fails())) {
            val rig = EvaluatorRig(f, fallback = fallback)
            val v = rig.handshake(f.presented)
            assertEquals(PathStatus.NO_ISSUER, v.path.status, "fallback $fallback")
            assertEquals(PathReason.PLATFORM_ONLY, v.path.reason)
            assertEquals(NoIssuerReason.UNANCHORED, rig.detail(v).walkerReason)
            // The same chain through Evaluator.evaluate, which has no step 1, keeps the walker's reason.
            assertEquals(PathReason.UNANCHORED, rig.presented(f.presented).path.reason)
        }
    }

    @Test
    fun `a revoked key on a found path is Rejected(REVOKED), reading generation and policy once and no lifecycle`() {
        val rig = EvaluatorRig(honest, engine = StubEngine.always(CrliteQueryResult.REVOKED))
        // A handshake has read the lifecycle itself: the evaluation does not, whatever the evaluator's supplier says.
        rig.lifecycle = RevoktLifecycle.CLOSED
        val v = rig.handshake(chain)
        assertEquals(Rule.REVOKED, assertIs<Verdict.Rejected>(v).rule)
        assertEquals(PathStatus.FOUND, v.path.status)
        assertEquals(WalkerHarness.SNAPSHOT_ID, rig.detail(v).anchorSnapshotId)
        assertEquals(0, rig.lifecycleReads)
        assertEquals(1, rig.generationReads)
        assertEquals(1, rig.policyReads)
        assertEquals(LogLevel.DEBUG to "handshake: FOUND: ${rig.detail(v)}", rig.logged.single())
    }

    @Test
    fun `the handshake host is normalised once to host', and a host of a dot is no host`() {
        val hosts = ArrayList<String?>()
        val policy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .rule(Rule.NO_SCTS, Outcome.REJECT)
                .exempt(
                    Rule.NO_SCTS,
                    Exemption {
                        hosts += it.host
                        it.host == "leaf.example"
                    },
                ).build()
        val rig = EvaluatorRig(honest, policy = policy, engine = StubEngine.always(CrliteQueryResult.NO_SCTS))
        assertIs<Verdict.Accepted>(rig.handshake(chain, host = "LEAF.Example."))
        assertIs<Verdict.Rejected>(rig.handshake(chain, host = "."))
        assertIs<Verdict.Rejected>(rig.handshake(chain, host = null))
        assertEquals(listOf("leaf.example", null, null), hosts)
    }

    @Test
    fun `a throw inside decide is the verdict's ENGINE_ERROR, never an escape`() {
        val rig = EvaluatorRig(honest, decidePresented = { _, _, _, _ -> error("decide threw") })
        val v = rig.handshake(chain)
        assertTrue(Rule.ENGINE_ERROR in v.rules, "$v")
        assertEquals(PathStatus.NOT_WALKED, v.path.status)
    }

    @Test
    fun `a throw reading the chain, an Error included, is the verdict's ENGINE_ERROR, and the read runs once`() {
        val rig = EvaluatorRig(honest, engine = StubEngine.always(CrliteQueryResult.REVOKED))
        for (thrown in listOf<Throwable>(
            AssertionError("getEncoded"),
            NoClassDefFoundError("stripped"),
            IllegalStateException("parser"),
        )) {
            val v = rig.handshakeReading({ throw thrown })
            assertTrue(Rule.ENGINE_ERROR in v.rules, "$thrown: $v")
            assertEquals(PathStatus.NOT_WALKED, v.path.status)
        }
        var reads = 0
        val v =
            rig.handshakeReading({
                reads++
                chain
            })
        assertEquals(Rule.REVOKED, assertIs<Verdict.Rejected>(v).rule)
        assertEquals(1, reads)
        // A fatal error is not the boundary's.
        assertFailsWith<OutOfMemoryError> { rig.handshakeReading({ throw OutOfMemoryError("fatal") }) }
    }

    @Test
    fun `the chain is read through the read fallback, and over MAX_PRESENTED only the leaf is parsed`() {
        val parsed = FakeX509Certificate({ ByteArray(8) }, tbs = { raise(AssertionError("parsed")) })
        val leaf = FakeX509Certificate({ h.leaf.der })
        // At the cap the issuer is parsed, and its unparseable bytes send it to the platform canon, here an Error.
        assertFailsWith<AssertionError> { Handshakes.read(listOf(leaf, parsed)) }
        val over = Handshakes.read(listOf(leaf) + List(RevoktLimits.MAX_PRESENTED) { parsed })
        assertEquals(RevoktLimits.MAX_PRESENTED + 1, over.size)
        assertContentEquals(h.leaf.der, over[0])
        assertTrue(over.drop(1).all { it.contentEquals(ByteArray(8)) }, "the issuers stay as encoded, unparsed")
        // No bytes: a null element, a getEncoded() that throws an Exception or returns null.
        val none =
            Handshakes.read(
                listOf(
                    null,
                    FakeX509Certificate({
                        throw java.security.cert.CertificateEncodingException("x")
                    }),
                    FakeX509Certificate({ null }),
                ),
            )
        assertTrue(none.all { it.isEmpty() }, "empty encodings")
        // An Error from getEncoded() propagates, to the boundary.
        assertFailsWith<AssertionError> { Handshakes.read(listOf(FakeX509Certificate({ raise(AssertionError("x")) }))) }
    }

    @Test
    fun `RevoktCertificateException carries the verdict and the declared reason for every rule`() {
        for (rule in Rule.entries) {
            val verdict =
                Verdict.Rejected
                    .Builder()
                    .rules(setOf(rule))
                    .rule(rule)
                    .path(
                        Finding.Path
                            .Builder()
                            .status(PathStatus.NO_ISSUER)
                            .reason(PathReason.PLATFORM_ONLY)
                            .source(ChainSource.RECONSTRUCTED)
                            .build(),
                    ).build()
            val e = RevoktCertificateException(verdict)
            assertSame(verdict, e.verdict)
            val cause = assertIs<CertPathValidatorException>(e.cause, "$rule")
            val declared = if (rule == Rule.REVOKED) BasicReason.REVOKED else BasicReason.UNDETERMINED_REVOCATION_STATUS
            assertEquals(declared, cause.reason, "$rule")
            assertEquals(-1, cause.index)
            assertNull(cause.certPath)
            assertEquals("revokt rejected the chain: $rule (path NO_ISSUER(PLATFORM_ONLY))", e.message)
            // @Transient: the verdict does not survive serialisation, the rest does.
            val bytes = ByteArrayOutputStream().also { ObjectOutputStream(it).use { out -> out.writeObject(e) } }
            val read = ObjectInputStream(ByteArrayInputStream(bytes.toByteArray())).use { it.readObject() }
            val copy = assertIs<RevoktCertificateException>(read)
            assertNull(copy.verdict)
            assertEquals(e.message, copy.message)
            assertEquals(declared, assertIs<CertPathValidatorException>(copy.cause).reason)
        }
    }
}

/** Throws [t]: a getter that throws, as an expression. */
private fun raise(t: Throwable): Nothing = throw t

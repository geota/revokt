// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import dev.revokt.engine.evaluate.StubEngine
import dev.revokt.engine.evaluate.noGeneration
import dev.revokt.engine.evaluate.snapshot
import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.runtime.PlatformCertificates
import dev.revokt.engine.walker.ByteChain
import dev.revokt.engine.walker.ExpectedWalk
import dev.revokt.engine.walker.FakeFallback
import dev.revokt.engine.walker.PresentedCertificates
import dev.revokt.engine.walker.WalkerFixturesS1ToAj
import dev.revokt.engine.walker.WalkerHarness
import dev.revokt.engine.walker.fixture
import dev.revokt.testing.Honest
import org.junit.jupiter.api.Timeout
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.ObjectInputStream
import java.io.ObjectOutputStream
import java.security.cert.CertPathValidatorException
import java.security.cert.CertPathValidatorException.BasicReason
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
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
        assertEquals(Rule.REVOKED, assertIs<Verdict.Rejected>(v).rejectingRule)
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
        assertTrue(Rule.ENGINE_ERROR in v.firedRules, "$v")
        assertEquals(PathStatus.NOT_WALKED, v.path.status)
    }

    /** [chain] in bytes, whose read of certificate [at] throws what [thrown] gives. */
    private class ThrowingAt(
        chain: List<ByteArray>,
        private val at: Int,
        private val thrown: () -> Throwable,
    ) : PresentedCertificates {
        private val inner = ByteChain(chain)

        override val size: Int get() = inner.size

        override fun encodedSize(i: Int): Long = inner.encodedSize(i)

        override fun bytes(i: Int): ByteArray = if (i == at) raise(thrown()) else inner.bytes(i)

        override fun parse(i: Int): CertificateParse = if (i == at) raise(thrown()) else inner.parse(i)

        override fun unparsedBytes(i: Int): ByteArray = if (i == at) raise(thrown()) else inner.unparsedBytes(i)

        override fun wasRead(i: Int): Boolean = inner.wasRead(i)
    }

    @Test
    fun `a throw reading the leaf, an Error included, is the verdict's ENGINE_ERROR, and a fatal error propagates`() {
        val rig = EvaluatorRig(honest, engine = StubEngine.always(CrliteQueryResult.REVOKED))
        val throws =
            listOf<() -> Throwable>(
                { AssertionError("e") },
                { NoClassDefFoundError("x") },
                { IllegalStateException("p") },
            )
        for (thrown in throws) {
            val v = rig.handshakeOf(ThrowingAt(chain, 0, thrown))
            assertTrue(Rule.ENGINE_ERROR in v.firedRules, "$v")
            assertEquals(PathStatus.NOT_WALKED, v.path.status)
        }
        assertFailsWith<OutOfMemoryError> { rig.handshakeOf(ThrowingAt(chain, 0) { OutOfMemoryError("fatal") }) }
    }

    @Test
    fun `an issuer whose read throws is a dropped candidate, so a revoked leaf is still REVOKED`() {
        val rig = EvaluatorRig(honest, engine = StubEngine.always(CrliteQueryResult.REVOKED))
        // The honest chain with one more certificate appended, whose read throws (a parser bug, or an Error).
        val appended = chain + listOf(h.root.der)
        for (thrown in listOf<() -> Throwable>({ IllegalStateException("parser") }, { AssertionError("e") })) {
            val v = rig.handshakeOf(ThrowingAt(appended, 2, thrown))
            assertEquals(Rule.REVOKED, assertIs<Verdict.Rejected>(v).rejectingRule, "$v")
            assertEquals(1, rig.detail(v).candidatesDropped)
        }
        // On the platform's certificates: one whose getEncoded() throws an Error, which step 3's size count meets first.
        val unsized = FakeX509Certificate({ raise(AssertionError("encoded")) })
        val sized = PlatformCertificates(listOf(leafOf(h.leaf.der), leafOf(h.intermediate.der), unsized))
        assertEquals(Rule.REVOKED, assertIs<Verdict.Rejected>(rig.handshakeOf(sized)).rejectingRule)
        // A fatal error reading an issuer still propagates.
        assertFailsWith<OutOfMemoryError> { rig.handshakeOf(ThrowingAt(appended, 2) { OutOfMemoryError("fatal") }) }
    }

    @Test
    fun `step 3 cuts on the presented encodings before any issuer is parsed, by count and by bytes`() {
        val rig = EvaluatorRig(honest)

        // An issuer the parser rejects as STRUCTURE, its TLVs strict DER (§9.2): read once, then dropped.
        fun junk(size: Int) = FakeX509Certificate({ derJunk(size) })

        fun parsedIssuers(c: PlatformCertificates) = (1 until c.size).count { c.wasRead(it) }
        val leaf = leafOf(h.leaf.der)
        val count = PlatformCertificates(listOf(leaf) + List(RevoktLimits.MAX_PRESENTED) { junk(8) })
        val byCount = rig.handshakeOf(count)
        assertEquals(PathStatus.PATH_BUDGET_EXCEEDED, byCount.path.status)
        assertEquals(PathReason.EXPLORATION_BUDGET, byCount.path.reason)
        assertEquals(0, parsedIssuers(count), "no issuer parsed over MAX_PRESENTED")
        // Five issuers of 250,000 bytes (under MAX_CERT_BYTES each) are over MAX_PRESENTED_BYTES together.
        val bytes = PlatformCertificates(listOf(leaf) + List(5) { junk(250_000) })
        val byBytes = rig.handshakeOf(bytes)
        assertEquals(PathStatus.PATH_BUDGET_EXCEEDED, byBytes.path.status)
        assertEquals(PathReason.EXPLORATION_BUDGET, byBytes.path.reason)
        assertEquals(0, parsedIssuers(bytes), "no issuer parsed over MAX_PRESENTED_BYTES")
        // Under both caps every issuer is read and parsed, then dropped.
        val within = PlatformCertificates(listOf(leaf) + List(4) { junk(250_000) })
        val under = rig.handshakeOf(within)
        assertEquals(PathStatus.NO_ISSUER, under.path.status)
        assertEquals(4, parsedIssuers(within))
        assertEquals(4, rig.detail(under).candidatesDropped)
    }

    @Test
    fun `an exemption over a chain cut at step 3 parses no issuer, and sees their encodings unparsed`() {
        // PATH_BUDGET_EXCEEDED is not exemptable; NO_DATA fires with no generation and is, so an exemption runs.
        val seen = ArrayList<PresentedChain>()
        val policy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .exempt(
                    Rule.NO_DATA,
                    Exemption {
                        seen += checkNotNull(it.chain)
                        false
                    },
                ).build()
        val rig = EvaluatorRig(honest, policy = policy, generation = snapshot(noGeneration()))
        val junk = FakeX509Certificate({ ByteArray(8) })
        val certificates = PlatformCertificates(listOf(leafOf(h.leaf.der)) + List(RevoktLimits.MAX_PRESENTED) { junk })
        val v = rig.handshakeOf(certificates)
        assertEquals(PathStatus.PATH_BUDGET_EXCEEDED, v.path.status)
        assertTrue(Rule.NO_DATA in v.firedRules, "$v")
        val chainSeen = seen.single()
        assertTrue(
            (1 until certificates.size).none { certificates.wasRead(it) },
            "neither decide nor the exemption chain parsed an issuer past the cut",
        )
        assertEquals(RevoktLimits.MAX_PRESENTED + 1, chainSeen.size)
        assertTrue(chainSeen.parsed(0))
        assertFalse(chainSeen.parsed(1))
        assertTrue(chainSeen.der(1).contentEquals(ByteArray(8)), "the issuer's encoding as presented")
    }

    @Test
    fun `an issuer whose read throws is left out of the fallback's input, and the fallback still runs`() {
        val f = WalkerFixturesS1ToAj.ae().single()
        val fallback = FakeFallback.finds(h.leaf, h.intermediate, h.root)
        val rig = EvaluatorRig(f, fallback = fallback)
        val presented = f.presented + listOf(h.root.der)
        val v = rig.handshakeOf(ThrowingAt(presented, presented.size - 1) { AssertionError("issuer") })
        assertEquals(1, fallback.calls)
        assertEquals(f.presented.size, assertNotNull(fallback.seen).first.size, "only the throwing issuer is left out")
        assertTrue(rig.detail(v).usedFallback, "the fallback path is evaluated, not a failed build")
        assertEquals(PathStatus.FOUND, v.path.status)
    }

    @Test
    fun `an Error from getEncoded() while the exemption chain is built is an empty entry, not ENGINE_ERROR`() {
        val seen = ArrayList<PresentedChain>()
        val policy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .exempt(
                    Rule.NO_DATA,
                    Exemption {
                        seen += checkNotNull(it.chain)
                        false
                    },
                ).build()
        val rig = EvaluatorRig(honest, policy = policy, generation = snapshot(noGeneration()))
        // Over MAX_PRESENTED decide reads no issuer, so the exemption chain is the first to ask for these encodings.
        val failing = FakeX509Certificate({ raise(AssertionError("encoded")) })
        val v =
            rig.handshakeOf(
                PlatformCertificates(listOf(leafOf(h.leaf.der)) + List(RevoktLimits.MAX_PRESENTED) { failing }),
            )
        assertFalse(Rule.ENGINE_ERROR in v.firedRules, "$v")
        val chainSeen = seen.single()
        assertTrue(chainSeen.der(1).isEmpty())
        assertFalse(chainSeen.parsed(1))
    }

    @Test
    fun `getEncoded() is asked once, so an issuer step 3 counted as no bytes is never read later`() {
        var calls = 0
        // Throws on the first call, then answers: the read must keep the first answer, a dropped issuer.
        val flaky = FakeX509Certificate({ if (calls++ == 0) raise(AssertionError("first")) else ByteArray(8) })
        val rig = EvaluatorRig(honest)
        val certificates = PlatformCertificates(listOf(leafOf(h.leaf.der), flaky))
        val v = rig.handshakeOf(certificates)
        assertEquals(1, calls)
        assertFalse(certificates.wasRead(1), "never parsed")
        assertEquals(1, rig.detail(v).candidatesDropped)
    }

    @Test
    fun `a platform certificate with no bytes reads as an empty encoding, and the leaf is parsed once`() {
        val rig = EvaluatorRig(honest, engine = StubEngine.always(CrliteQueryResult.REVOKED))
        val none =
            listOf(
                null,
                FakeX509Certificate({ raise(java.security.cert.CertificateEncodingException("x")) }),
                FakeX509Certificate({ null }),
            )
        for (leaf in none) {
            val v = rig.handshakeOf(PlatformCertificates(listOf(leaf, leafOf(h.intermediate.der))))
            assertEquals(PathStatus.PARSE_FAILED, v.path.status)
            assertEquals(PathReason.STRUCTURE, v.path.reason)
        }
        // An Error from the leaf's getEncoded() is the boundary's.
        val error = rig.handshakeOf(PlatformCertificates(listOf(FakeX509Certificate({ raise(AssertionError("x")) }))))
        assertTrue(Rule.ENGINE_ERROR in error.firedRules)
        // The leaf's getEncoded() is taken once, and its parse is the read's own.
        var encodes = 0
        val counted = FakeX509Certificate({ encodes++.let { h.leaf.der } })
        val v = rig.handshakeOf(PlatformCertificates(listOf(counted, leafOf(h.intermediate.der))))
        assertEquals(Rule.REVOKED, assertIs<Verdict.Rejected>(v).rejectingRule)
        assertEquals(1, encodes)
    }

    /** [size] bytes of strict-DER TLVs that are not a Certificate: a SEQUENCE holding one OCTET STRING. */
    private fun derJunk(size: Int): ByteArray {
        var inner = size - 4
        while (true) {
            val der = TestDer.tlv(0x30, TestDer.tlv(0x04, ByteArray(inner)))
            if (der.size == size) return der
            inner -= der.size - size
        }
    }

    /** A platform certificate whose `getEncoded()` is [der]. */
    private fun leafOf(der: ByteArray): FakeX509Certificate = FakeX509Certificate({ der })

    @Test
    fun `RevoktCertificateException carries the verdict and the declared reason for every rule`() {
        for (rule in Rule.entries) {
            val verdict =
                Verdict.Rejected
                    .Builder()
                    .firedRules(setOf(rule))
                    .rejectingRule(rule)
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
            val revocations = setOf(Rule.REVOKED, Rule.DENYLIST, Rule.ONECRL, Rule.CRLSET)
            val declared =
                when (rule) {
                    in revocations -> BasicReason.REVOKED
                    Rule.DISTRUST_CONDITION, Rule.DISTRUST_AFTER, Rule.CT_NOT_MET -> BasicReason.UNSPECIFIED
                    else -> BasicReason.UNDETERMINED_REVOCATION_STATUS
                }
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

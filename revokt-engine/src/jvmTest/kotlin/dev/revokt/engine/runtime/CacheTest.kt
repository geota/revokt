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
import dev.revokt.Finding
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
import dev.revokt.VerifyResult
import dev.revokt.engine.evaluate.EPOCH
import dev.revokt.engine.evaluate.PathEntry
import dev.revokt.engine.evaluate.PathKey
import dev.revokt.engine.evaluate.StubEngine
import dev.revokt.engine.evaluate.generation
import dev.revokt.engine.evaluate.noGeneration
import dev.revokt.engine.evaluate.snapshot
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser
import dev.revokt.engine.parse.TestCert
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.walker.ExpectedWalk
import dev.revokt.engine.walker.PathDecision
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
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TestTimeSource

/**
 * A trust manager's path and verdict caches on the handshake path ([Handshakes] over [TrustManagerCaches]; spec §5.1
 * flow steps 2, 3a and 3b, "Caches" in trust-managers.md, §4 `RevoktStatus.verdictCacheHits`): the `CacheTest` row of
 * test-plan.md §9 and the `Rule` model's [0.3] cache items, on a fake `TimeSource`. Each key component, each TTL and
 * each no-cache rule has a test that fails when it is dropped. The `caches { }` member and the wiring into
 * `RevoktTrustManager` are `CacheWiringTest`'s (revokt-jsse); the walker-reason trigger is tested here over
 * [AnchorRefresh] with recorded launches, and `refreshAnchors()` itself in `RefreshAnchorsTest` (revokt-jsse).
 */
@Timeout(60)
@Suppress("LargeClass") // The test plan's one CacheTest row, which the spec cites by test name.
class CacheTest {
    private val counters = StatusCounters()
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

    private fun caches(
        pathEntries: Int = 256,
        verdictEntries: Int = 1_024,
    ) = TrustManagerCaches(pathEntries, verdictEntries, time)

    /** A trust manager's handshakes over [honest] and its own caches, its decisions counted in [decides]. */
    private inner class Manager(
        engine: StubEngine = StubEngine.always(CrliteQueryResult.NOT_REVOKED),
        policy: RevoktPolicy = RevoktPolicy.DEFAULT,
        fallback: PathBuilderFallback? = null,
        verifier: (SignatureVerifier) -> SignatureVerifier = { it },
        private val throwOnDecide: () -> Boolean = { false },
    ) {
        var decides = 0
        var policyPair = PolicyPair(policy, 0)
        var shadowPair: PolicyPair<RevoktPolicy?> = PolicyPair(null, 0)
        val caches = caches()
        val rig =
            EvaluatorRig(
                honest,
                engine = engine,
                fallback = fallback,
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
            cache: TrustManagerCaches = caches,
        ): Verdict = handshakes.evaluate(presented, host, rig.indexed!!, enforcement, caches = cache)

        /** The `DEBUG` line of the last evaluation that ran (a verdict-cache hit runs none). */
        fun lastDebug(): String = rig.logged.last { it.first == LogLevel.DEBUG }.second
    }

    private fun status() = counters.status(0)

    @Test
    fun `a verdict-cache hit returns the cached verdict, counts as a miss does with verdictCacheHits, emits nothing`() {
        val r = Manager(StubEngine.always(CrliteQueryResult.NO_SCTS))
        val first = r.handshake()
        val second = r.handshake()
        assertSame(first, second, "the cached verdict")
        assertEquals(1, r.decides, "no second decide: no parse")
        assertEquals(1, events.size, "a hit emits no event")
        assertEquals(1, r.caches.verdictCacheHits)
        assertEquals(0, r.caches.pathCacheHits, "a verdict-cache hit never reaches the path cache")
        val s = status()
        assertEquals(1, s.verdictCacheHits)
        assertEquals(2, s.evaluations)
        assertEquals(2, s.fired.getValue(Rule.NO_SCTS))
        assertEquals(2, s.chainSources.values.sum())
    }

    @Test
    fun `Rule model ENFORCE with a revoked chain twice within the verdict-cache TTL - two rejects, one event`() {
        val engine = StubEngine.always(CrliteQueryResult.REVOKED)
        val r = Manager(engine)
        repeat(2) {
            // The trust manager's step 4 throws on each: the verdict is Rejected both times.
            assertEquals(Rule.REVOKED, assertIs<Verdict.Rejected>(r.handshake()).rule)
            time += 59.seconds / 2
        }
        val s = status()
        assertEquals(2, s.rejects.getValue(Rule.REVOKED))
        assertEquals(1, events.size)
        assertEquals(1, engine.queries.size, "the hit queries nothing")
    }

    @Test
    fun `a verdict-cache entry expires 60 s after insertion and a hit does not extend it`() {
        val r = Manager()
        r.handshake()
        time += 30.seconds
        r.handshake()
        assertEquals(1, r.caches.verdictCacheHits)
        time += 30.seconds - 1.nanoseconds
        r.handshake()
        assertEquals(2, r.caches.verdictCacheHits, "59.999999999 s after insertion: still live")
        time += 1.nanoseconds
        r.handshake()
        assertEquals(2, r.caches.verdictCacheHits, "60 s after insertion it has expired, however often it was hit")
        assertEquals(2, events.size, "the expired entry is a miss: a second event")
        assertEquals(1, r.caches.pathCacheHits, "and a path-cache hit")
    }

    @Test
    fun `a path-cache entry expires 10 min after insertion and a hit does not extend it`() {
        val r = Manager()
        r.handshake(host = "a.test")
        time += 5.minutes
        // Another host: a verdict-cache miss, a path-cache hit on the JVM.
        r.handshake(host = "b.test")
        assertEquals(1, r.caches.pathCacheHits)
        time += 5.minutes - 1.nanoseconds
        r.handshake(host = "c.test")
        assertEquals(2, r.caches.pathCacheHits, "just under 10 min: still live")
        assertEquals(1, r.decides)
        time += 1.nanoseconds
        r.handshake(host = "d.test")
        assertEquals(2, r.caches.pathCacheHits, "10 min after insertion it has expired")
        assertEquals(2, r.decides, "decided again")
    }

    @Test
    fun `pathEntries = 2 - a third distinct chain evicts the least recently used`() {
        val r = Manager()
        val cache = caches(pathEntries = 2)
        val a = chain
        val b = certificates(h.leaf.der)
        val c = certificates(h.leaf.der, h.intermediate.der, h.intermediate.der)
        var host = 0

        fun shake(presented: Array<X509Certificate>) = r.handshake(presented, "h${host++}.test", cache = cache)
        shake(a)
        shake(b)
        shake(a) // a is now the most recently used
        assertEquals(2, r.decides)
        shake(c) // evicts b
        shake(a)
        assertEquals(3, r.decides, "a survived")
        shake(b)
        assertEquals(4, r.decides, "b was evicted")
    }

    @Test
    fun `verdictEntries = 1 - a second chain evicts the first`() {
        val r = Manager()
        val cache = caches(verdictEntries = 1)
        r.handshake(cache = cache)
        r.handshake(certificates(h.leaf.der), cache = cache)
        r.handshake(cache = cache)
        assertEquals(0, cache.verdictCacheHits)
        assertEquals(3, events.size)
    }

    @Test
    fun `a generation install misses the verdict cache and hits the path cache`() {
        var answer = CrliteQueryResult.NOT_REVOKED
        val engine = StubEngine { answer }
        val r = Manager(engine)
        assertIs<Verdict.Accepted>(r.handshake())
        // The install activates the new data, then publishes its snapshot with generationEpoch + 1.
        answer = CrliteQueryResult.REVOKED
        r.rig.generation = snapshotOf(EPOCH + 1)
        val after = r.handshake()
        assertEquals(Rule.REVOKED, assertIs<Verdict.Rejected>(after).rule, "the stale accept is not served")
        assertEquals(EPOCH + 1, after.generationEpoch)
        assertEquals(0, r.caches.verdictCacheHits)
        assertEquals(1, r.caches.pathCacheHits, "the path cache is valid across installs")
        assertEquals(1, r.decides)
        assertEquals(2, engine.queries.size, "a path-cache hit still queries step 7")
    }

    @Test
    fun `a OneCRL install hits the path cache, and the L1-L2 layer tests the hit's path under it`() {
        val r = Manager()
        assertIs<Verdict.Accepted>(r.handshake())
        // The entry holds the path's hashes only: the hit reads the intermediate from the live chain and the root from
        // the index, and the new generation's evidence sees their bytes.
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
                snapshot().coverageEndMillis,
            )
        val after = r.handshake()
        assertEquals(Rule.ONECRL, assertIs<Verdict.Rejected>(after).rule, "the cached path is tested anew")
        assertEquals(1, r.caches.pathCacheHits)
        assertEquals(1, r.decides)
        assertEquals(h.path.map { it.der.toByteString().sha256() }, seen)
    }

    @Test
    fun `a fallback-completed path supplies the same detached evidence keys across a generation change`() {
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
        // An ordinary chain completed by the fallback's certificate store rather than the presented chain.
        val leaf = certificates(h.leaf.der)
        repeat(2) {
            val old = r.rig.generation
            r.rig.generation =
                GenerationSnapshot(
                    old.generationEpoch + 1,
                    old.datasets + (Dataset.ONECRL to generation().copy(pathEvidence = evidence)),
                    old.coverageEndMillis,
                )
            val verdict = r.handshake(presented = leaf)
            assertIs<Verdict.Accepted>(verdict)
            assertEquals(PathStatus.FOUND, verdict.path.status)
            assertEquals(expected.map { it.bytesHash }, seen)
            seen.clear()
        }
        assertEquals(1, r.caches.pathCacheHits)
        assertEquals(1, r.decides)
        assertEquals(1, calls)
    }

    @Test
    fun `the generation the key holds is the one the evaluation read, read once`() {
        val r = Manager()
        r.handshake()
        assertEquals(1, r.rig.generationReads, "one read per handshake, shared by the key and the evaluation")
        r.handshake()
        assertEquals(2, r.rig.generationReads)
        assertEquals(EPOCH, assertIs<Verdict.Accepted>(r.handshake()).generationEpoch)
    }

    @Test
    fun `a cached pending allow is not served once NO_DATA should fire`() {
        val requiring =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .requiredDatasets(setOf(Dataset.CRLITE))
                .rule(Rule.NO_DATA, Outcome.REJECT)
                .build()
        val r = Manager(policy = requiring)
        r.rig.generation = GenerationSnapshot(EPOCH, mapOf(Dataset.CRLITE to noGeneration(pending = true)), null)
        val pending = r.handshake()
        assertIs<Verdict.Accepted>(pending, "a pending dataset allows")
        assertEquals(1, status().pendingAllows.getValue(Dataset.CRLITE))
        assertIs<Verdict.Accepted>(r.handshake())
        assertEquals(1, status().pendingAllows.getValue(Dataset.CRLITE), "pendingAllows counts verdicts computed")
        // The start task ends with no generation: pending clears and generationEpoch advances (CrliteRuntime).
        r.rig.generation = GenerationSnapshot(EPOCH + 1, mapOf(Dataset.CRLITE to noGeneration(pending = false)), null)
        assertEquals(Rule.NO_DATA, assertIs<Verdict.Rejected>(r.handshake()).rule)
    }

    @Test
    fun `a policy change misses the verdict cache only`() {
        val r = Manager(StubEngine.always(CrliteQueryResult.NO_SCTS))
        assertIs<Verdict.Accepted>(r.handshake())
        r.policyPair = PolicyPair(RevoktPolicy.STRICT, 1)
        assertEquals(Rule.NO_SCTS, assertIs<Verdict.Rejected>(r.handshake()).rule)
        assertEquals(0, r.caches.verdictCacheHits)
        assertEquals(1, r.caches.pathCacheHits)
        // A setter call with the same policy still publishes a new epoch, and the key is the epoch.
        r.policyPair = PolicyPair(RevoktPolicy.STRICT, 2)
        r.handshake()
        assertEquals(0, r.caches.verdictCacheHits)
        assertEquals(2, r.caches.pathCacheHits)
    }

    @Test
    fun `a shadow-policy change misses the verdict cache only`() {
        val r = Manager(StubEngine.always(CrliteQueryResult.NO_SCTS))
        r.handshake()
        assertNull(events.last().shadowVerdict)
        r.shadowPair = PolicyPair(RevoktPolicy.STRICT, 1)
        r.handshake()
        assertEquals(Rule.NO_SCTS, events.last().shadowVerdict?.rule, "the shadow verdict is not the cached null")
        r.shadowPair = PolicyPair(null, 2)
        r.handshake()
        assertNull(events.last().shadowVerdict)
        assertEquals(0, r.caches.verdictCacheHits)
        assertEquals(2, r.caches.pathCacheHits)
        assertEquals(1, status().shadowWouldRejects.getValue(Rule.NO_SCTS))
    }

    @Test
    fun `a verdict-cache hit counts the cached shadow verdict as a miss does`() {
        val r = Manager(StubEngine.always(CrliteQueryResult.NO_SCTS))
        r.shadowPair = PolicyPair(RevoktPolicy.STRICT, 1)
        r.handshake()
        r.handshake()
        assertEquals(1, r.caches.verdictCacheHits)
        assertEquals(2, status().shadowWouldRejects.getValue(Rule.NO_SCTS))
    }

    @Test
    fun `the same chain under another host misses the verdict cache and, on the JVM, hits the path cache`() {
        val r = Manager()
        r.handshake(host = "Example.COM.")
        r.handshake(host = "example.com")
        assertEquals(1, r.caches.verdictCacheHits, "host' is the key: folded and the trailing dot stripped")
        r.handshake(host = "other.example")
        r.handshake(host = null)
        assertEquals(1, r.caches.verdictCacheHits)
        assertEquals(2, r.caches.pathCacheHits)
        assertEquals(1, r.decides)
    }

    @Test
    fun `another anchor snapshot misses both caches`() {
        val r = Manager()
        r.handshake()
        val other = EvaluatorRig.indexed(honest.snapshot, WalkerHarness.SNAPSHOT_ID + 1)
        r.handshakes.evaluate(chain, null, other, Enforcement.ENFORCE, caches = r.caches)
        assertEquals(0, r.caches.verdictCacheHits)
        assertEquals(0, r.caches.pathCacheHits)
        assertEquals(2, r.decides)
        assertTrue("anchorSnapshotId=${WalkerHarness.SNAPSHOT_ID + 1}" in r.lastDebug())
    }

    @Test
    fun `another chain misses both caches`() {
        val r = Manager()
        r.handshake()
        r.handshake(certificates(h.leaf.der))
        assertEquals(0, r.caches.verdictCacheHits)
        assertEquals(0, r.caches.pathCacheHits)
        assertEquals(2, r.decides)
    }

    @Test
    fun `a path-cache hit reports cacheHit and the key's anchorSnapshotId, counts, and emits one event`() {
        val r = Manager()
        r.handshake(host = "a.test")
        assertTrue("cacheHit=false, anchorSnapshotId=${WalkerHarness.SNAPSHOT_ID}" in r.lastDebug(), r.lastDebug())
        val hit = r.handshake(host = "b.test")
        assertTrue("cacheHit=true, anchorSnapshotId=${WalkerHarness.SNAPSHOT_ID}" in r.lastDebug(), r.lastDebug())
        assertEquals(1, r.caches.pathCacheHits)
        assertEquals(2, events.size, "a path-cache hit is a verdict-cache miss: it emits its event")
        assertEquals(PathStatus.FOUND, hit.path.status)
        assertEquals(1, r.decides)
    }

    @Test
    fun `a path-cache entry holds no presented certificate bytes`() {
        val r = Manager()
        r.handshake()
        val key = PathKey(chainHashOf(h.leaf.der, h.intermediate.der), WalkerHarness.SNAPSHOT_ID, host = null)
        val entry = checkNotNull(r.caches.paths[key])
        // Every value the entry holds, one level into its lists: none is, or holds, a presented certificate's encoding.
        val held =
            PathEntry::class.java.declaredFields.flatMap { field ->
                field.isAccessible = true
                val value = field.get(entry)
                ((value as? List<*>) ?: listOf(value)).mapNotNull {
                    when (it) {
                        is ByteArray -> field.name to it.toByteString()
                        is ByteString -> field.name to it
                        else -> null
                    }
                }
            }
        for (der in listOf(h.leaf.der, h.intermediate.der).map { it.toByteString() }) {
            for ((name, bytes) in held) assertTrue(bytes.indexOf(der) < 0, "$name holds a presented certificate")
        }
    }

    private fun chainHashOf(vararg ders: ByteArray): ByteString {
        val digest = java.security.MessageDigest.getInstance("SHA-256")
        for (der in ders) {
            digest.update(
                java.nio.ByteBuffer
                    .allocate(4)
                    .putInt(der.size)
                    .array(),
            )
            digest.update(der)
        }
        return digest.digest().toByteString()
    }

    /** A verifier that throws on every verification under one of [spkis], and asks [v] otherwise. */
    private fun throwingFor(vararg spkis: ByteArray): (SignatureVerifier) -> SignatureVerifier =
        { v ->
            object : SignatureVerifier by v {
                override fun verify(
                    sigAlg: ByteArray,
                    spki: ByteArray,
                    message: ByteArray,
                    signature: ByteArray,
                ): VerifyResult =
                    if (spkis.any { it.contentEquals(spki) }) {
                        error("verifier threw")
                    } else {
                        v.verify(sigAlg, spki, message, signature)
                    }
            }
        }

    private fun spkiOf(der: ByteArray): ByteArray =
        assertIs<CertificateParse.Parsed>(CertificateParser.parse(der)).certificate.rawSpki()

    @Test
    fun `a path-cache hit's verdict and counters equal the miss's, decide's findings and verifierErrors included`() {
        // A decoy issuer, tried first, whose verification throws (INVALID plus a VerifierError on a branch the walk
        // left), and a presented candidate whose outer and TBS AlgorithmIdentifiers differ (AlgorithmIdMismatch):
        // decide findings no other field records. The path is FOUND through the intermediate, so it is cached.
        val decoy = h.w.cert("Decoy", h.intermediate.subject, h.root.subject, signer = h.root.key)
        val mismatched = TestCert(outerAlgorithm = TestDer.seq(TestDer.oid(WalkerCerts.SHA256_RSA))).der
        val r = Manager(verifier = throwingFor(spkiOf(decoy.der)))

        fun presented() = certificates(h.leaf.der, decoy.der, h.intermediate.der, mismatched)
        val miss = r.handshake(presented(), host = "a.test")
        val afterMiss = status()
        val hit = r.handshake(presented(), host = "b.test")
        assertEquals(1, r.caches.pathCacheHits)
        assertEquals(PathStatus.FOUND, miss.path.status)
        assertTrue(miss.findings.any { it is Finding.VerifierError }, "${miss.findings}")
        assertTrue(miss.findings.any { it is Finding.AlgorithmIdMismatch }, "${miss.findings}")
        assertEquals(miss, hit, "equal but for the timing field")
        assertEquals(miss.findings, hit.findings)
        val afterHit = status()
        assertTrue(afterMiss.verifierErrors > 0)
        assertEquals(2 * afterMiss.verifierErrors, afterHit.verifierErrors)
        assertEquals(2 * afterMiss.candidatesDropped, afterHit.candidatesDropped)
        assertEquals(2 * afterMiss.fallbackUsed, afterHit.fallbackUsed)
        assertEquals(afterMiss.fired.mapValues { 2 * it.value }, afterHit.fired)
        assertEquals(afterMiss.noIssuer.mapValues { 2 * it.value }, afterHit.noIssuer)
        assertEquals(afterMiss.chainSources.mapValues { 2 * it.value }, afterHit.chainSources)
        assertEquals(2 * afterMiss.evaluations, afterHit.evaluations)
    }

    @Test
    fun `a decision a verifier error left short of FOUND caches neither its path nor its verdict`() {
        // Every verification under the intermediate's key throws: NO_ISSUER(PLATFORM_ONLY) with a VerifierError, which
        // DEFAULT allows with no CRLite query. A transient error is not remembered (spec §5.1 step 6).
        val r = Manager(verifier = throwingFor(spkiOf(h.intermediate.der)))
        val first = r.handshake()
        assertEquals(PathReason.PLATFORM_ONLY, first.path.reason)
        assertTrue(first.findings.any { it is Finding.VerifierError })
        r.handshake()
        assertEquals(2, r.decides, "decided again: no path-cache entry")
        assertEquals(0, r.caches.pathCacheHits)
        assertEquals(0, r.caches.verdictCacheHits, "and no verdict-cache entry")
        assertEquals(2, events.size)
    }

    @Test
    fun `a verdict-cache hit writes no DEBUG line, and a path-cache hit writes one`() {
        val r = Manager()
        r.handshake()
        val lines = r.rig.logged.count { it.first == LogLevel.DEBUG }
        r.handshake()
        assertEquals(1, r.caches.verdictCacheHits)
        assertEquals(lines, r.rig.logged.count { it.first == LogLevel.DEBUG }, "no evaluation ran")
        r.handshake(host = "other.test")
        assertEquals(lines + 1, r.rig.logged.count { it.first == LogLevel.DEBUG })
    }

    @Test
    fun `a path-cache hit rebuilds an exemption's PresentedChain from the live chain`() {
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
        assertEquals(1, r.caches.pathCacheHits)
        assertEquals(2, seen.size)
        for (entries in seen) {
            assertContentEquals(h.leaf.der, entries[0].first)
            assertContentEquals(h.intermediate.der, entries[1].first)
            assertEquals(listOf(true, true), entries.map { it.second }, "parsed from the live chain")
        }
    }

    @Test
    fun `a path-cache hit's exemption parses only what the miss's decide parsed`() {
        val recorded = ArrayList<List<Pair<ByteArray, Boolean>>>()
        val r = Manager(StubEngine.always(CrliteQueryResult.NO_SCTS), policy = recordingExemption(recorded))
        // A presented certificate the parser rejects is dropped by decide, and never parsed on the hit.
        val garbage = byteArrayOf(0x30, 0x03, 0x02, 0x01, 0x01)
        val presented = certificates(h.leaf.der, garbage, h.intermediate.der)
        r.handshake(presented, host = "a.test")
        r.handshake(certificates(h.leaf.der, garbage, h.intermediate.der), host = "b.test")
        assertEquals(1, r.caches.pathCacheHits)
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
    fun `a path-cache hit on an anchor leaf parses only the leaf, as the miss did`() {
        val seen = ArrayList<List<Pair<ByteArray, Boolean>>>()
        val r = Manager(StubEngine.always(CrliteQueryResult.NO_SCTS), policy = recordingExemption(seen))
        // Decision step 2: the leaf is an anchor by bytes, so decide never reads the other certificate.
        r.handshake(certificates(h.root.der, h.intermediate.der), host = "a.test")
        r.handshake(certificates(h.root.der, h.intermediate.der), host = "b.test")
        assertEquals(1, r.caches.pathCacheHits)
        assertEquals(listOf(listOf(true, false), listOf(true, false)), seen.map { e -> e.map { it.second } })
    }

    @Test
    fun `a path-cache hit's exemption reads what the miss's decide read, a certificate read but not parsed included`() {
        val seen = ArrayList<List<Pair<ByteArray, Boolean>>>()
        val r = Manager(StubEngine.always(CrliteQueryResult.NO_SCTS), policy = recordingExemption(seen, Rule.NO_ISSUER))
        // An issuer whose getEncoded() revokt's parser rejects (STRUCTURE): decide reads it once, as it is, and drops it.
        val encoded = byteArrayOf(0x30, 0x03, 0x02, 0x01, 0x01)

        fun issuer() = FakeX509Certificate({ encoded })
        r.handshake(arrayOf(FakeX509Certificate({ h.leaf.der }), issuer()), host = "a.test")
        r.handshake(arrayOf(FakeX509Certificate({ h.leaf.der }), issuer()), host = "b.test")
        assertEquals(1, r.caches.pathCacheHits)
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
        assertEquals(1, r.caches.pathCacheHits)
        assertEquals(2, seen.size, "NO_ISSUER fired on the miss and on the hit")
        for ((n, entries) in seen.withIndex()) {
            assertContentEquals(encoded, entries[1].first, "the presented encoding ($n)")
            assertEquals(false, entries[1].second, "dropped, not parsed ($n)")
        }
        assertEquals(0, getters, "getTBSCertificate() and getSignature() are never read")
    }

    @Test
    fun `Rule model the K5 leaf on a path-cache hit is the same PARSE_FAILED(PRODUCER_UNKEYABLE) clause`() {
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
        val miss = r.handshake(k6, host = "a.test")
        val hit = r.handshake(k6, host = "b.test")
        assertEquals(1, r.caches.pathCacheHits)
        for (v in listOf(miss, hit)) {
            assertEquals(PathStatus.PARSE_FAILED, v.path.status)
            assertEquals(PathReason.PRODUCER_UNKEYABLE, v.path.reason)
            assertNull(v.crlite)
        }
        assertTrue("keyabilityClause=${KeyabilityClause.NAME}" in r.lastDebug())
        assertTrue("cacheHit=true" in r.lastDebug())
        assertEquals(emptyList(), engine.queries, "never queried, on the hit either")
        assertEquals(2, status().parseFailed.getValue(PathReason.PRODUCER_UNKEYABLE))
    }

    @Test
    fun `a decide that throws caches nothing`() {
        var throwing = true
        val r = Manager(throwOnDecide = { throwing })
        val first = r.handshake()
        assertTrue(Rule.ENGINE_ERROR in first.rules)
        throwing = false
        val second = r.handshake()
        assertEquals(2, r.decides, "decided again: no path-cache entry")
        assertEquals(0, r.caches.verdictCacheHits, "and no verdict-cache entry")
        assertTrue(Rule.ENGINE_ERROR !in second.rules)
        r.handshake()
        assertEquals(1, r.caches.verdictCacheHits, "the clean verdict is cached")
    }

    @Test
    fun `a decision the boundary refuses, FOUND with no leaf-issuer key, is not cached`() {
        var keyless = true
        var decides = 0
        val rig =
            EvaluatorRig(
                honest,
                decidePresented = { c, index, snapshot, context ->
                    decides++
                    val d = decide(c, index, snapshot, context)
                    if (keyless) {
                        PathDecision(
                            d.path,
                            d.detail,
                            emptyList(),
                            d.serial,
                            d.scts,
                            d.findings,
                            false,
                            d.parses,
                        )
                    } else {
                        d
                    }
                },
            )
        val handshakes = rig.handshakes(counters, listeners)
        val cache = caches()
        val first = handshakes.evaluate(chain, null, rig.indexed!!, Enforcement.ENFORCE, caches = cache)
        assertTrue(Rule.ENGINE_ERROR in first.rules, "no keys is never a clean answer")
        keyless = false
        val second = handshakes.evaluate(chain, null, rig.indexed!!, Enforcement.ENFORCE, caches = cache)
        assertTrue(Rule.ENGINE_ERROR !in second.rules)
        assertEquals(2, decides, "the refused decision was not path-cached")
        assertEquals(0, cache.pathCacheHits)
    }

    @Test
    fun `a build that throws caches nothing`() {
        var builds = 0
        val throwing =
            object : PathBuilderFallback {
                override fun build(
                    chainDer: List<ByteArray>,
                    anchors: AnchorSnapshot,
                    nowMillis: Long,
                ): List<ByteArray>? {
                    builds++
                    error("build threw")
                }
            }
        // No signature verifies, so the walk finds nothing and step 6 asks the fallback.
        val refusing: (SignatureVerifier) -> SignatureVerifier = { v ->
            object : SignatureVerifier by v {
                override fun verify(
                    sigAlg: ByteArray,
                    spki: ByteArray,
                    message: ByteArray,
                    signature: ByteArray,
                ): VerifyResult = VerifyResult.INVALID
            }
        }
        val r = Manager(fallback = throwing, verifier = refusing)
        val first = r.handshake()
        assertEquals(PathReason.PLATFORM_ONLY, first.path.reason)
        r.handshake()
        assertEquals(2, builds)
        assertEquals(2, r.decides)
        assertEquals(0, r.caches.verdictCacheHits)
        assertEquals(0, r.caches.pathCacheHits)
        assertEquals(2, events.size)
    }

    @Test
    fun `a fallback that fails without a throw is cached`() {
        val failing =
            object : PathBuilderFallback {
                override fun build(
                    chainDer: List<ByteArray>,
                    anchors: AnchorSnapshot,
                    nowMillis: Long,
                ): List<ByteArray>? = null
            }
        val refusing: (SignatureVerifier) -> SignatureVerifier = { v ->
            object : SignatureVerifier by v {
                override fun verify(
                    sigAlg: ByteArray,
                    spki: ByteArray,
                    message: ByteArray,
                    signature: ByteArray,
                ): VerifyResult = VerifyResult.INVALID
            }
        }
        val r = Manager(fallback = failing, verifier = refusing)
        r.handshake(host = "a.test")
        r.handshake(host = "b.test")
        r.handshake(host = "b.test")
        assertEquals(1, r.decides)
        assertEquals(1, r.caches.pathCacheHits)
        assertEquals(1, r.caches.verdictCacheHits)
    }

    @Test
    fun `an ENGINE_ERROR verdict is never cached, even where it allows, while its path is`() {
        val engine = StubEngine.always(CrliteQueryResult.ENGINE_ERROR)
        val r = Manager(engine)
        val first = r.handshake()
        assertIs<Verdict.Accepted>(first, "DEFAULT allows ENGINE_ERROR")
        assertTrue(Rule.ENGINE_ERROR in first.rules)
        r.handshake()
        assertEquals(0, r.caches.verdictCacheHits)
        assertEquals(1, r.caches.pathCacheHits, "decide did not throw: its path is cached")
        assertEquals(2, engine.queries.size)
        assertEquals(2, events.size)
    }

    @Test
    fun `a shadow-only ENGINE_ERROR is stored as null - counted once, on its miss`() {
        val shadow =
            RevoktPolicy.STRICT
                .newBuilder()
                .exempt(Rule.NO_SCTS, Exemption { error("shadow exemption threw") })
                .build()
        val r = Manager(StubEngine.always(CrliteQueryResult.NO_SCTS))
        r.shadowPair = PolicyPair(shadow, 1)
        val first = r.handshake()
        assertIs<Verdict.Accepted>(first)
        val shadowVerdict = checkNotNull(events.single().shadowVerdict)
        assertTrue(Rule.ENGINE_ERROR in shadowVerdict.rules)
        val counted = status().shadowWouldRejects.values.sum()
        assertEquals(1, counted)
        assertSame(first, r.handshake(), "the enforced verdict is cached")
        assertEquals(1, r.caches.verdictCacheHits)
        assertEquals(
            counted,
            status().shadowWouldRejects.values.sum(),
            "the shadow-only ENGINE_ERROR is not counted again",
        )
        assertEquals(2, status().evaluations)
    }

    @Test
    fun `the verdict cache does not depend on the enforcement, which the counters apply on each hit`() {
        val r = Manager(StubEngine.always(CrliteQueryResult.REVOKED))
        r.handshake(enforcement = Enforcement.OBSERVE)
        r.handshake(enforcement = Enforcement.ENFORCE)
        assertEquals(1, r.caches.verdictCacheHits)
        val s = status()
        assertEquals(1, s.wouldRejects.getValue(Rule.REVOKED))
        assertEquals(1, s.rejects.getValue(Rule.REVOKED))
    }

    @Test
    fun `without caches nothing is cached`() {
        val r = Manager()
        r.handshakes.evaluate(chain, null, r.rig.indexed!!, Enforcement.ENFORCE)
        r.handshakes.evaluate(chain, null, r.rig.indexed!!, Enforcement.ENFORCE)
        assertEquals(2, r.decides)
        assertEquals(0, status().verdictCacheHits)
        assertEquals(2, events.size)
    }

    @Test
    fun `a TtlCache entry is absolute from insertion`() {
        val cache =
            dev.revokt.engine.evaluate
                .TtlCache<String, String>(2, 10.milliseconds, time)
        cache.put("a", "1")
        time += 5.milliseconds
        assertEquals("1", cache["a"])
        time += 5.milliseconds
        assertNull(cache["a"])
        cache.put("a", "2")
        assertEquals("2", cache["a"], "a put after expiry replaces it with a fresh entry")
        assertEquals(1, cache.size)
    }

    private fun snapshotOf(epoch: Long): GenerationSnapshot =
        GenerationSnapshot(epoch, snapshot().datasets, snapshot().coverageEndMillis)

    @Test
    fun `a generation publish with the same datasets still misses, since the key is the epoch`() {
        val r = Manager()
        r.rig.generation = snapshotOf(EPOCH)
        r.handshake()
        r.rig.generation = snapshotOf(EPOCH + 1)
        r.handshake()
        assertEquals(0, r.caches.verdictCacheHits)
        r.handshake()
        assertEquals(1, r.caches.verdictCacheHits)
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
        val untriggered = r.handshakes.evaluate(chain, "a.test", unanchored, Enforcement.ENFORCE, caches = caches())
        val first =
            r.handshakes.evaluate(
                chain,
                null,
                unanchored,
                Enforcement.ENFORCE,
                caches = r.caches,
                refresh = refresh,
            )
        // Read before the promotion: the reported reason is PLATFORM_ONLY, the walker's own UNANCHORED.
        assertEquals(PathReason.PLATFORM_ONLY, first.path.reason)
        assertTrue("walkerReason=UNANCHORED" in r.lastDebug(), r.lastDebug())
        assertEquals(1, launches.futures.size, "one rebuild scheduled")
        assertEquals(untriggered.rules, first.rules, "the triggering verdict stands")
        assertEquals(untriggered.path.status, first.path.status)
        assertIs<Verdict.Accepted>(first)
        refresh.finish(launches.futures.single(), null, null)
        // A verdict-cache hit, then a path-cache hit once the verdict expired, both within the interval: none.
        r.handshakes.evaluate(chain, null, unanchored, Enforcement.ENFORCE, caches = r.caches, refresh = refresh)
        time += 59.seconds
        r.handshakes.evaluate(chain, "b.test", unanchored, Enforcement.ENFORCE, caches = r.caches, refresh = refresh)
        assertEquals(1, launches.futures.size, "a second within ANCHOR_REFRESH_MIN_INTERVAL schedules none")
        time += 1.seconds
        r.handshakes.evaluate(chain, "c.test", unanchored, Enforcement.ENFORCE, caches = r.caches, refresh = refresh)
        assertEquals(2, launches.futures.size, "one once the interval has passed")
        assertEquals(2, r.decides, "every call after the first two was a cache hit, and each triggered")
    }

    @Test
    fun `a walker reason of NO_CANDIDATE schedules one rebuild, and a FOUND walk none`() {
        val r = Manager()
        val launches = Launches()
        val refresh = AnchorRefresh(time, launches)
        r.handshakes.evaluate(chain, null, r.rig.indexed!!, Enforcement.ENFORCE, caches = r.caches, refresh = refresh)
        assertEquals(0, launches.futures.size, "FOUND")
        val leafOnly = certificates(h.leaf.der)
        r.handshakes.evaluate(leafOnly, null, unanchored, Enforcement.ENFORCE, caches = r.caches, refresh = refresh)
        assertTrue("walkerReason=NO_CANDIDATE" in r.lastDebug(), r.lastDebug())
        assertEquals(1, launches.futures.size)
    }

    @Test
    fun `the walker-reason trigger never starts a rebuild while one is in flight`() {
        val r = Manager()
        val launches = Launches()
        val refresh = AnchorRefresh(time, launches)
        r.handshakes.evaluate(chain, null, unanchored, Enforcement.ENFORCE, caches = r.caches, refresh = refresh)
        assertEquals(1, launches.futures.size)
        // The rebuild outlives the interval: still none while it is in flight.
        time += 61.seconds
        r.handshakes.evaluate(chain, "a.test", unanchored, Enforcement.ENFORCE, caches = r.caches, refresh = refresh)
        assertEquals(1, launches.futures.size, "in flight")
        refresh.finish(launches.futures.single(), IllegalStateException("rebuild failed"), 5L)
        r.handshakes.evaluate(chain, "b.test", unanchored, Enforcement.ENFORCE, caches = r.caches, refresh = refresh)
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
                caches = r.caches,
                refresh = refresh,
            )
        assertIs<Verdict.Accepted>(verdict)
        r.handshakes.evaluate(chain, "a.test", unanchored, Enforcement.ENFORCE, caches = r.caches, refresh = refresh)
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
        r.handshakes.evaluate(chain, null, unanchored, Enforcement.ENFORCE, caches = r.caches, refresh = refresh)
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

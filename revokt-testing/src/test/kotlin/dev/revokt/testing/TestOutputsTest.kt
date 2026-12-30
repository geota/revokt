// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktTestingApi::class)

package dev.revokt.testing

import dev.revokt.ChainSource
import dev.revokt.CompiledExemption
import dev.revokt.CrliteChannel
import dev.revokt.CrliteQueryResult
import dev.revokt.CtStatus
import dev.revokt.CtUnjudged
import dev.revokt.Dataset
import dev.revokt.DiagnosticCode
import dev.revokt.Enforcement
import dev.revokt.EngineErrorProducer
import dev.revokt.EvaluationRequest
import dev.revokt.ExemptionContext
import dev.revokt.FallbackReason
import dev.revokt.FetchRequest
import dev.revokt.Finding
import dev.revokt.Freshness
import dev.revokt.HttpFetcher
import dev.revokt.KeyAlgorithm
import dev.revokt.Layer
import dev.revokt.MozillaRemoteSettings
import dev.revokt.Outcome
import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.PolicyDiagnostic
import dev.revokt.PresentedChain
import dev.revokt.RevoktCounters
import dev.revokt.RevoktEvent
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLifecycle
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktState
import dev.revokt.RevoktTestingApi
import dev.revokt.RevoktWarning
import dev.revokt.Rule
import dev.revokt.SeedSource
import dev.revokt.Severity
import dev.revokt.SignatureVerifier
import dev.revokt.SyncOutcome
import dev.revokt.SyncResult
import dev.revokt.SyncStopReason
import dev.revokt.TrustManagerStatus
import dev.revokt.UnevaluatedReason
import dev.revokt.Verdict
import dev.revokt.VerifyResult
import dev.revokt.WarningCode
import dev.revokt.jsse.Revokt
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Timeout
import java.io.IOException
import java.lang.reflect.Modifier
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The output-type factories (spec testing.md "The output-type factories", test-plan.md `TestOutputsTest`): each value
 * revokt produces, read from a `FakeRevokt` instance, rebuilt property by property equals it; the starting values; the
 * checks of testing.md's "Checks" list and nothing more; copies; and no public or testing-API builder on revokt-engine.
 */
@Timeout(60)
class TestOutputsTest {
    private val opened = ArrayList<AutoCloseable>()

    @AfterEach
    fun closeAll() {
        opened.asReversed().forEach { it.close() }
    }

    private val delegate = FakePki.delegate()

    private fun Revokt.Builder.started(): Revokt =
        build().also {
            opened += it
            it.start()
        }

    private fun server(leaf: FakePki.Leaf): LoopbackServer = LoopbackServer(leaf).also { opened += it }

    // ---- what revokt produces, rebuilt property by property ----

    @Test
    fun `verdicts, findings, events, statuses and the state read from a FakeRevokt rebuild equal`() {
        val contexts = CopyOnWriteArrayList<ExemptionContext>()
        val policy =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .requiredDatasets(emptySet())
                .rule(Rule.NO_SCTS, Outcome.REJECT)
                .exempt(Rule.NO_SCTS) { context ->
                    contexts += context
                    true
                }.build()
        val revokt =
            FakeRevokt
                .builder()
                .enforcement(Enforcement.OBSERVE)
                .policy(policy)
                .shadowPolicy(RevoktPolicy.STRICT)
                .started()
        val events = Events()
        revokt.addListener(events) { it.run() }
        val revoked = FakePki.leaf()
        FakeRevokt.setRevoked(revokt, listOf(revoked.revoked))
        val manager = revokt.trustManager(delegate)
        assertNull(server(revoked).handshake(manager))
        assertNull(server(FakePki.leaf()).handshake(manager))
        assertNull(server(FakePki.leaf(sct = true)).handshake(manager))
        val exempted = revokt.evaluate(FakePki.leaf().chain, "Foo.Example.", delegate)

        val verdicts = events.all.map { it.verdict } + exempted
        assertTrue(verdicts.any { it is Verdict.Rejected } && verdicts.any { it is Verdict.Accepted })
        assertTrue(verdicts.flatMap { it.findings }.any { it is Finding.Exempted })
        verdicts.forEach { assertEquals(it, rebuild(it)) }
        events.all.forEach { assertEquals(it, rebuild(it)) }
        assertTrue(events.all.all { it.shadowVerdict != null })

        val context = contexts.last()
        assertEquals("foo.example", context.host)
        assertEquals(context, rebuild(context))
        assertEquals(context.chain, rebuild(checkNotNull(context.chain)))

        assertEquals(revokt.counters(), rebuild(revokt.counters()))
        val tm = assertNotNull(manager.status())
        assertEquals(tm, rebuild(tm))
        assertEquals(revokt.state.value, rebuild(revokt.state.value))
    }

    @Test
    fun `the walk's findings rebuild equal`() {
        val unsupported =
            object : SignatureVerifier {
                override fun verify(
                    sigAlg: ByteArray,
                    spki: ByteArray,
                    message: ByteArray,
                    signature: ByteArray,
                ): VerifyResult = VerifyResult.UNSUPPORTED

                override fun unsupportedOids(): Set<String> = setOf(ECDSA_SHA256)
            }
        val throwing =
            object : SignatureVerifier {
                override fun verify(
                    sigAlg: ByteArray,
                    spki: ByteArray,
                    message: ByteArray,
                    signature: ByteArray,
                ): VerifyResult = error("verifier fault")

                override fun unsupportedOids(): Set<String> = emptySet()
            }
        val throwingExemption =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .requiredDatasets(emptySet())
                .exempt(Rule.NO_ISSUER) { error("exemption fault") }
                .rule(Rule.NO_ISSUER, Outcome.REJECT)
                .build()
        val findings = ArrayList<Finding>()
        for (verifier in listOf(unsupported, throwing)) {
            val revokt =
                FakeRevokt
                    .builder()
                    .enforcement(Enforcement.OBSERVE)
                    .signatureVerifier(verifier)
                    .pkixFallback(false)
                    .policy(throwingExemption)
                    .started()
            val verdict = revokt.evaluate(FakePki.leaf().chain, null, delegate)
            assertEquals(verdict, rebuild(verdict))
            findings += verdict.findings
        }
        // A certificate whose outer signature algorithm is not its TBS one, which the JDK will not parse: through the
        // evaluator, over its bytes.
        val revokt = FakeRevokt.builder().enforcement(Enforcement.OBSERVE).started()
        val mismatched = mismatchedAlgorithm(FakePki.leaf().certificate.encoded)
        val request =
            EvaluationRequest
                .Builder()
                .presented(listOf(mismatched, FakePki.ca.certificate.encoded))
                .nowMillis(System.currentTimeMillis())
                .build()
        val verdict = revokt.evaluator.evaluate(request)
        assertEquals(verdict, rebuild(verdict))
        findings += verdict.findings
        for (type in listOf(
            Finding.UnsupportedAlgorithm::class,
            Finding.VerifierError::class,
            Finding.FallbackNotUsed::class,
            Finding.AlgorithmIdMismatch::class,
            Finding.EngineError::class,
        )) {
            assertTrue(findings.any { type.isInstance(it) }, "$type in $findings")
        }
    }

    @Test
    fun `diagnostics, warnings, sync results, fetch requests and the state after a sync rebuild equal`() {
        val withSeed =
            FakeRevokt
                .builder()
                .enforcement(Enforcement.OBSERVE)
                .channel(CrliteChannel.DEFAULT)
                .seed(SeedSource.of { ByteArray(0).inputStream() })
                .started()
        val warnings = withSeed.state.value.warnings
        assertTrue(warnings.isNotEmpty())
        warnings.forEach { assertEquals(it, rebuild(it)) }
        assertEquals(withSeed.state.value, rebuild(withSeed.state.value))
        val unchanged = withSeed.syncBlocking()
        assertEquals(unchanged, rebuild(unchanged))

        val requests = CopyOnWriteArrayList<FetchRequest>()
        val fetcher =
            HttpFetcher { request ->
                requests += request
                throw IOException("no network in this test")
            }
        val fetching =
            FakeRevokt
                .builder()
                .enforcement(Enforcement.OBSERVE)
                .channel(CrliteChannel.DEFAULT)
                .remoteSettings(MozillaRemoteSettings.DEFAULT)
                .http(fetcher)
                .build()
                .also { opened += it }
        val diagnostics = fetching.validate(Enforcement.ENFORCE)
        assertTrue(diagnostics.any { it.code == DiagnosticCode.FORMAT_UNSUPPORTED })
        diagnostics.forEach { assertEquals(it, rebuild(it)) }
        fetching.start()
        // The start task's sync fails at the fetch, and the explicit one meets its backoff: both stop, with a failure.
        val stopped = fetching.syncBlocking()
        assertNotNull(stopped.stopReason)
        assertEquals(stopped, rebuild(stopped))
        assertTrue(requests.isNotEmpty())
        requests.forEach { assertEquals(it, rebuild(it)) }
        assertEquals(fetching.state.value, rebuild(fetching.state.value))
    }

    // ---- starting values ----

    @Test
    fun `a value built from only the factory's arguments has the stated starting values`() {
        val path = TestOutputs.path(PathStatus.FOUND, ChainSource.RECONSTRUCTED).build()
        assertNull(path.reason)
        assertEquals(emptyList(), path.issuerSpkiSha256s)
        assertNull(path.anchorCertSha256)
        val accepted = TestOutputs.accepted(path).build()
        assertEquals(emptySet(), accepted.firedRules)
        assertEquals(emptyList(), accepted.findings)
        assertEquals(0, accepted.elapsedNanos)
        assertNull(accepted.crlite)
        assertEquals(emptyMap(), accepted.dataStates)
        val rejected = TestOutputs.rejected(Rule.REVOKED, path).build()
        assertEquals(setOf(Rule.REVOKED), rejected.firedRules)
        assertEquals(Rule.REVOKED, rejected.rejectingRule)
        val crlite = TestOutputs.crlite(CrliteQueryResult.REVOKED).build()
        assertNull(crlite.issuerSpkiSha256)
        assertNull(crlite.coverageEndMillis)
        val state = TestOutputs.dataState(Dataset.CRLITE).build()
        assertEquals(
            listOf(null, null, false, null, null, false, null, false, emptySet<Rule>()),
            listOf(
                state.generationId,
                state.freshness,
                state.fromSeed,
                state.sourceTimestampMillis,
                state.ageMillis,
                state.pending,
                state.seedFormat,
                state.stale,
                state.firedRules,
            ),
        )
        val context = TestOutputs.exemptionContext(Rule.NO_ISSUER, chainOf(), path, 5).build()
        assertNull(context.host)
        assertEquals(emptyMap(), context.dataStates)
        val sync = TestOutputs.syncResult(SyncOutcome.UNCHANGED, 7).build()
        val stopped = listOf(sync.sourceId, sync.dataset, sync.stopReason, sync.httpStatus, sync.cause)
        assertEquals(
            listOf(emptyMap<Dataset, String>(), emptyList<RevoktWarning>()),
            listOf(sync.installed, sync.warnings),
        )
        assertEquals(listOf(null, null, null, null, null), stopped)
        val event = TestOutputs.revoktEvent(1, 2, ByteArray(32), accepted, Enforcement.ENFORCE).build()
        assertEquals(0, event.policyEpoch)
        assertNull(event.host)
        assertNull(event.leafSerial)
        assertNull(event.shadowVerdict)
        val status = TestOutputs.revoktCounters().build()
        assertEquals(Rule.entries, status.rejects.keys.toList())
        assertTrue(status.rejects.values.all { it == 0L })
        assertEquals(Dataset.entries, status.evaluationsWhilePending.keys.toList())
        assertEquals(UnevaluatedReason.entries, status.unevaluated.keys.toList())
        assertEquals(PathReason.entries.filter { it.status == PathStatus.NO_ISSUER }, status.noIssuer.keys.toList())
        assertEquals(0, status.evaluations)
        assertEquals(0, status.trustManagerCount)
        val tm = TestOutputs.trustManagerStatus().build()
        assertEquals(
            listOf<Any?>(0, null, null, 0L, null),
            listOf(
                tm.anchorCount,
                tm.anchorSnapshotId,
                tm.anchorSnapshotAgeMillis,
                tm.anchorRefreshFailures,
                tm.lastAnchorRefreshFailedAtMillis,
            ),
        )
        val revoktState = TestOutputs.revoktState(RevoktLifecycle.CREATED, Enforcement.OFF).build()
        assertFalse(revoktState.storageFallback || revoktState.ready || revoktState.signedSourceFailing)
        assertEquals(emptyMap(), revoktState.dataStates)
        assertNull(revoktState.lastSync)
        val request = TestOutputs.fetchRequest("https://example.test/", 0).build()
        assertEquals(30_000L, request.timeoutMillis, "RevoktLimits.FETCH_TIMEOUT")
        assertEquals(emptyMap(), request.headers)
        assertEquals(0, request.maxBodyBytes)
    }

    @Test
    fun `an event is enforced exactly for a Rejected verdict under ENFORCE`() {
        val path = TestOutputs.path(PathStatus.FOUND, ChainSource.RECONSTRUCTED).build()
        for (verdict in listOf(TestOutputs.accepted(path).build(), TestOutputs.rejected(Rule.REVOKED, path).build())) {
            for (enforcement in Enforcement.entries) {
                val event = TestOutputs.revoktEvent(1, 2, ByteArray(32), verdict, enforcement).build()
                assertEquals(
                    verdict is Verdict.Rejected && enforcement == Enforcement.ENFORCE,
                    event.rejectedUnderEnforce,
                )
            }
        }
    }

    @Test
    fun `an ExemptionContext host is normalised, and a chain keeps a certificate that does not parse`() {
        val path = TestOutputs.path(PathStatus.FOUND, ChainSource.RECONSTRUCTED).build()
        val context = TestOutputs.exemptionContext(Rule.NO_ISSUER, chainOf(), path, 5).host("Foo.Example.").build()
        assertEquals("foo.example", context.host)
        assertNull(
            TestOutputs
                .exemptionContext(Rule.NO_ISSUER, chainOf(), path, 5)
                .host(".")
                .build()
                .host,
        )
        val leaf = FakePki.leaf().certificate
        val chain = TestOutputs.presentedChain(listOf(leaf.encoded, byteArrayOf(0x30, 0x00)))
        assertTrue(chain.parsed(0))
        assertFalse(chain.parsed(1))
        for (field in listOf(chain.subject(1), chain.issuer(1), chain.spkiSha256(1), chain.serial(1))) {
            assertContentEquals(ByteArray(0), field)
        }
        assertEquals(emptyList(), chain.dnsNames(1))
        assertEquals(TestOutputs.presentedChain(listOf(leaf.encoded)), TestOutputs.presentedChainOf(listOf(leaf)))
    }

    @Test
    fun `a compiled exemption takes the path's anchor for its root`() {
        val hash = "0a".repeat(32)
        val exemption =
            CompiledExemption.parse(
                """{"exemptionFormat":1,"facts":1,"expression":"x","axes":{"root.certSha256":[["$hash"]]},"exempts":"8"}""",
            )
        for ((byte, lifts) in listOf(0x0a to true, 0x0b to false, null to false)) {
            val anchor = byte?.let { b -> ByteArray(32) { b.toByte() } }
            val path = TestOutputs.path(PathStatus.FOUND, ChainSource.RECONSTRUCTED).anchorCertSha256(anchor).build()
            val context = TestOutputs.exemptionContext(Rule.NO_SCTS, chainOf(), path, 5).build()
            assertEquals(lifts, exemption.isExempt(context), "$byte")
        }
    }

    // ---- the checks, and nothing more ----

    @Test
    fun `each check of testing md's list throws IllegalArgumentException`() {
        val found = TestOutputs.path(PathStatus.FOUND, ChainSource.RECONSTRUCTED).build()
        assertFailsWith<IllegalArgumentException> {
            TestOutputs
                .rejected(
                    Rule.REVOKED,
                    found,
                ).firedRules(setOf(Rule.STALE))
                .build()
        }
        assertFailsWith<IllegalArgumentException> {
            TestOutputs.rejected(Rule.STALE, found).findings(listOf(TestOutputs.exempted(Rule.STALE))).build()
        }
        val noIssuerReason = PathReason.entries.first { it.status == PathStatus.NO_ISSUER }
        val parseReason = PathReason.entries.first { it.status == PathStatus.PARSE_FAILED }
        assertFailsWith<IllegalArgumentException> {
            TestOutputs.path(PathStatus.FOUND, ChainSource.RECONSTRUCTED).reason(noIssuerReason).build()
        }
        for (status in listOf(PathStatus.NO_ISSUER, PathStatus.PARSE_FAILED, PathStatus.PATH_BUDGET_EXCEEDED)) {
            assertFailsWith<IllegalArgumentException> { TestOutputs.path(status, ChainSource.RECONSTRUCTED).build() }
        }
        assertFailsWith<IllegalArgumentException> {
            TestOutputs.path(PathStatus.NO_ISSUER, ChainSource.RECONSTRUCTED).reason(parseReason).build()
        }
        assertFailsWith<IllegalArgumentException> { TestOutputs.algorithmIdMismatch(-1) }
        assertFailsWith<IllegalArgumentException> { TestOutputs.engineError("m", EngineErrorProducer.ENGINE) }
        val skippedCode = SyncStopReason.entries.first { it.outcome == SyncOutcome.SKIPPED }
        val failedCode = SyncStopReason.entries.first { it.outcome == SyncOutcome.FAILED }
        assertFailsWith<IllegalArgumentException> {
            TestOutputs.syncResult(SyncOutcome.UNCHANGED, 1).stopReason(failedCode).build()
        }
        for (stopped in listOf(SyncOutcome.SKIPPED, SyncOutcome.FAILED)) {
            assertFailsWith<IllegalArgumentException> { TestOutputs.syncResult(stopped, 1).build() }
        }
        assertFailsWith<IllegalArgumentException> {
            TestOutputs
                .syncResult(
                    SyncOutcome.FAILED,
                    1,
                ).stopReason(skippedCode)
                .build()
        }
        assertFailsWith<IllegalArgumentException> { TestOutputs.fetchRequest("https://example.test/", -1).build() }
        for (timeout in listOf(0L, -1L)) {
            assertFailsWith<IllegalArgumentException> {
                TestOutputs.fetchRequest("https://example.test/", 1).timeoutMillis(timeout).build()
            }
        }
    }

    @Test
    fun `values beside each check build, and so does a value revokt would never produce`() {
        val found = TestOutputs.path(PathStatus.FOUND, ChainSource.RECONSTRUCTED).build()
        TestOutputs
            .rejected(
                Rule.STALE,
                found,
            ).firedRules(setOf(Rule.STALE, Rule.NO_SCTS))
            .findings(listOf(TestOutputs.exempted(Rule.NO_SCTS)))
            .build()
        for (status in listOf(PathStatus.NO_ISSUER, PathStatus.PARSE_FAILED, PathStatus.PATH_BUDGET_EXCEEDED)) {
            val reason = PathReason.entries.first { it.status == status }
            assertEquals(
                reason,
                TestOutputs
                    .path(status, ChainSource.RECONSTRUCTED)
                    .reason(reason)
                    .build()
                    .reason,
            )
        }
        assertEquals(0, TestOutputs.algorithmIdMismatch(0).certIndex)
        assertEquals("fake", TestOutputs.engineError("m", EngineErrorProducer.ENGINE, "fake").engineName)
        for (producer in EngineErrorProducer.entries.filter { it != EngineErrorProducer.ENGINE }) {
            assertNull(TestOutputs.engineError("m", producer).engineName)
        }
        for (failure in SyncStopReason.entries) {
            assertEquals(
                failure,
                TestOutputs
                    .syncResult(failure.outcome, 1)
                    .stopReason(failure)
                    .build()
                    .stopReason,
            )
        }
        assertEquals(
            1,
            TestOutputs
                .fetchRequest("https://example.test/", 0)
                .timeoutMillis(1)
                .build()
                .timeoutMillis,
        )
        // Nothing beyond the list: ready in CREATED, a Path with keys but no anchor, a stale flag without an age.
        assertTrue(
            TestOutputs
                .revoktState(RevoktLifecycle.CREATED, Enforcement.ENFORCE)
                .ready(true)
                .build()
                .ready,
        )
        TestOutputs
            .path(
                PathStatus.NOT_WALKED,
                ChainSource.RECONSTRUCTED,
            ).issuerSpkiSha256s(listOf(ByteArray(3)))
            .build()
        assertTrue(
            TestOutputs
                .dataState(Dataset.CRLITE)
                .stale(true)
                .build()
                .stale,
        )
        TestOutputs.accepted(found).firedRules(setOf(Rule.REVOKED)).build()
    }

    // ---- copies ----

    /** `Finding` is not sealed (spec §4), so no `when` fails to compile when a subtype has no factory: this fails. */
    @Test
    fun `every finding has a factory`() {
        val made =
            TestOutputs::class.java.methods.filterNot { it.isSynthetic }.flatMapTo(HashSet()) { factory ->
                val built =
                    factory.returnType.methods
                        .filter { it.name == "build" && !it.isSynthetic }
                        .map { it.returnType }
                built + factory.returnType
            }
        val findings = Finding::class.java.declaredClasses.filter { Finding::class.java.isAssignableFrom(it) }
        assertEquals(12, findings.size)
        assertEquals(emptyList(), findings.filterNot { it in made })
    }

    @Test
    @OptIn(RevoktInternalApi::class)
    fun `a path hit equals the one revokt builds from the same properties, and copies its hash`() {
        val sha256 = ByteArray(32) { 5 }
        val hit = TestOutputs.pathHit(Rule.ONECRL, Dataset.ONECRL, sha256, true, "record-1")
        val revokts =
            Finding.PathHit
                .Builder()
                .rule(Rule.ONECRL)
                .dataset(Dataset.ONECRL)
                .certSha256(ByteArray(32) { 5 })
                .onReportedPath(true)
                .recordId("record-1")
                .build()
        assertEquals(revokts, hit)
        assertEquals(hit, rebuild(hit))
        sha256[0] = 9
        assertContentEquals(ByteArray(32) { 5 }, hit.certSha256)
        val denylist = TestOutputs.pathHit(Rule.DENYLIST, Dataset.DENYLIST, sha256, false)
        assertNull(denylist.recordId)
        assertFalse(denylist.onReportedPath)
    }

    @Test
    @OptIn(RevoktInternalApi::class)
    fun `a distrusted certificate equals the one revokt builds from the same properties, and copies its hash`() {
        val sha256 = ByteArray(32) { 5 }
        val finding = TestOutputs.distrustedCertificate(sha256, KeyAlgorithm.EC_P256, true, false, true)
        val revokts =
            Finding.DistrustedCertificate
                .Builder()
                .certSha256(ByteArray(32) { 5 })
                .key(KeyAlgorithm.EC_P256)
                .isIssuer(true)
                .onReportedPath(false)
                .restedOnUnknown(true)
                .build()
        assertEquals(revokts, finding)
        assertEquals(finding, rebuild(finding))
        assertEquals(revokts.hashCode(), finding.hashCode())
        sha256[0] = 9
        assertContentEquals(ByteArray(32) { 5 }, finding.certSha256)
        assertTrue("key=EC_P256" in finding.toString(), finding.toString())
        for (other in listOf(
            TestOutputs.distrustedCertificate(finding.certSha256, KeyAlgorithm.EC_P256, true, true, true),
            TestOutputs.distrustedCertificate(finding.certSha256, KeyAlgorithm.EC_P256, true, false, false),
            TestOutputs.distrustedCertificate(finding.certSha256, null, true, false, true),
        )) {
            assertNotEquals(finding, other)
            assertEquals(other, rebuild(other))
        }
    }

    @Test
    @OptIn(RevoktInternalApi::class)
    fun `a Certificate Transparency finding equals the one revokt builds from the same properties`() {
        val finding = TestOutputs.ct(CtStatus.SCT_NOT_JUDGED, setOf(CtUnjudged.BUDGET))
        val revokts =
            Finding.Ct
                .Builder()
                .status(CtStatus.SCT_NOT_JUDGED)
                .unjudged(setOf(CtUnjudged.BUDGET))
                .build()
        assertEquals(revokts, finding)
        assertEquals(finding, rebuild(finding))
        assertEquals(emptySet(), TestOutputs.ct(CtStatus.MET).unjudged)
        assertEquals(Layer.PATH, TestOutputs.verifierError("1.2", "m").where)
        val thrown = TestOutputs.verifierError("1.2", "m", Layer.CT)
        assertEquals(Layer.CT, thrown.where)
        assertEquals(thrown, rebuild(thrown))
    }

    @Test
    fun `a collection or array changed after it is set leaves the value unchanged`() {
        val key = ByteArray(32) { 1 }
        val keys = mutableListOf(key)
        val pathBuilder =
            TestOutputs
                .path(
                    PathStatus.FOUND,
                    ChainSource.RECONSTRUCTED,
                ).issuerSpkiSha256s(keys)
                .anchorCertSha256(key)
        keys.clear()
        key[0] = 9
        val path = pathBuilder.build()
        assertContentEquals(ByteArray(32) { 1 }, path.issuerSpkiSha256s.single())
        assertContentEquals(ByteArray(32) { 1 }, path.anchorCertSha256)

        val rules = mutableSetOf(Rule.NO_SCTS)
        val findings = mutableListOf<Finding>(TestOutputs.exempted(Rule.NO_SCTS))
        val states = mutableMapOf(Dataset.CRLITE to TestOutputs.dataState(Dataset.CRLITE).build())
        val accepted =
            TestOutputs
                .accepted(path)
                .firedRules(rules)
                .findings(findings)
                .dataStates(states)
        rules.clear()
        findings.clear()
        states.clear()
        val verdict = accepted.build()
        assertEquals(setOf(Rule.NO_SCTS), verdict.firedRules)
        assertEquals(1, verdict.findings.size)
        assertEquals(setOf(Dataset.CRLITE), verdict.dataStates.keys)

        val hash = ByteArray(32) { 2 }
        val crlite = TestOutputs.crlite(CrliteQueryResult.REVOKED).issuerSpkiSha256(hash)
        hash[0] = 9
        assertContentEquals(ByteArray(32) { 2 }, crlite.build().issuerSpkiSha256)

        val der = FakePki.leaf().certificate.encoded
        val ders = mutableListOf(der.copyOf())
        val chain = TestOutputs.presentedChain(ders)
        ders[0][0] = 0
        ders.clear()
        assertContentEquals(der, chain.der(0))

        val counts = mutableMapOf(Rule.REVOKED to 3L)
        val status = TestOutputs.revoktCounters().rejects(counts)
        counts[Rule.REVOKED] = 9L
        assertEquals(3L, status.build().rejects.getValue(Rule.REVOKED))

        val chainHash = ByteArray(32) { 3 }
        val serial = byteArrayOf(4)
        val event = TestOutputs.revoktEvent(1, 2, chainHash, verdict, Enforcement.OBSERVE).leafSerial(serial)
        chainHash[0] = 9
        serial[0] = 9
        val built = event.build()
        assertContentEquals(ByteArray(32) { 3 }, built.chainSha256)
        assertContentEquals(byteArrayOf(4), built.leafSerial)

        val installed = mutableMapOf(Dataset.CRLITE to "a")
        val warnings = mutableListOf(TestOutputs.revoktWarning(WarningCode.SEED_UNREADABLE, "m"))
        val sync = TestOutputs.syncResult(SyncOutcome.INSTALLED, 1).installed(installed).warnings(warnings)
        installed.clear()
        warnings.clear()
        assertEquals(mapOf(Dataset.CRLITE to "a"), sync.build().installed)
        assertEquals(1, sync.build().warnings.size)

        val oids = mutableSetOf("1.2.3")
        val diagnostics =
            mutableListOf(TestOutputs.policyDiagnostic(DiagnosticCode.FORMAT_UNSUPPORTED, Severity.ERROR, "m"))
        val state =
            TestOutputs
                .revoktState(
                    RevoktLifecycle.STARTED,
                    Enforcement.ENFORCE,
                ).unsupportedOids(oids)
                .diagnostics(diagnostics)
        oids.clear()
        diagnostics.clear()
        assertEquals(setOf("1.2.3"), state.build().unsupportedOids)
        assertEquals(1, state.build().diagnostics.size)

        val headers = mutableMapOf("User-Agent" to "t")
        val request = TestOutputs.fetchRequest("https://example.test/", 1).headers(headers)
        headers.clear()
        assertEquals(mapOf("User-Agent" to "t"), request.build().headers)
    }

    // ---- revokt-engine builds no output type on its public or testing surface ----

    @Test
    fun `revokt-engine's jar has no public or testing-API constructor, builder or newBuilder on any output type`() {
        val types =
            listOf(
                Verdict.Accepted::class.java,
                Verdict.Rejected::class.java,
                PresentedChain::class.java,
                ExemptionContext::class.java,
                PolicyDiagnostic::class.java,
                RevoktWarning::class.java,
                SyncResult::class.java,
                RevoktEvent::class.java,
                RevoktCounters::class.java,
                TrustManagerStatus::class.java,
                RevoktState::class.java,
                FetchRequest::class.java,
            ) + Finding::class.java.declaredClasses.filter { Finding::class.java.isAssignableFrom(it) }
        assertEquals(12, types.size - 12, "every Finding subtype")
        for (type in types) {
            assertEquals(emptyList(), type.constructors.filter { !it.isSynthetic }, "$type has a public constructor")
            assertEquals(
                emptyList(),
                type.methods.filter { it.name == "newBuilder" },
                "$type has a public newBuilder()",
            )
            assertFalse(MARKER_TESTING in classAnnotations(type), "$type is testing API")
            val builder = assertNotNull(type.declaredClasses.singleOrNull { it.simpleName == "Builder" }, "$type")
            assertTrue(Modifier.isPublic(builder.modifiers))
            val markers = classAnnotations(builder)
            assertTrue(MARKER_INTERNAL in markers, "$builder is public without @RevoktInternalApi")
            assertFalse(MARKER_TESTING in markers, "$builder is testing API")
        }
    }

    private companion object {
        const val ECDSA_SHA256 = "1.2.840.10045.4.3.2"
        const val MARKER_INTERNAL = "Ldev/revokt/RevoktInternalApi;"
        const val MARKER_TESTING = "Ldev/revokt/RevoktTestingApi;"

        fun chainOf(): PresentedChain = TestOutputs.presentedChainOf(FakePki.leaf().chain)

        /**
         * [der] with its outer signature AlgorithmIdentifier changed to ECDSA with SHA-384, the TBS one unchanged: the
         * same length, so only the OID's last arc changes.
         */
        fun mismatchedAlgorithm(der: ByteArray): ByteArray {
            val sha256 = DerWriter.oid(ECDSA_SHA256)
            val sha384 = DerWriter.oid("1.2.840.10045.4.3.3")
            val last =
                der.indices.last { i ->
                    i + sha256.size <= der.size &&
                        sha256.indices.all { der[i + it] == sha256[it] }
                }
            return der.copyOf().also { sha384.copyInto(it, last) }
        }

        fun rebuild(v: Verdict): Verdict =
            when (v) {
                is Verdict.Accepted -> {
                    TestOutputs
                        .accepted(rebuild(v.path))
                        .firedRules(v.firedRules)
                        .findings(v.findings.map(::rebuild))
                        .elapsedNanos(v.elapsedNanos)
                        .crlite(v.crlite?.let(::rebuild))
                        .dataStates(v.dataStates.mapValues { rebuild(it.value) })
                        .build()
                }

                is Verdict.Rejected -> {
                    TestOutputs
                        .rejected(v.rejectingRule, rebuild(v.path))
                        .firedRules(v.firedRules)
                        .findings(v.findings.map(::rebuild))
                        .elapsedNanos(v.elapsedNanos)
                        .crlite(v.crlite?.let(::rebuild))
                        .dataStates(v.dataStates.mapValues { rebuild(it.value) })
                        .build()
                }
            }

        fun rebuild(p: Finding.Path): Finding.Path =
            TestOutputs
                .path(p.status, p.source)
                .reason(p.reason)
                .issuerSpkiSha256s(p.issuerSpkiSha256s)
                .anchorCertSha256(p.anchorCertSha256)
                .build()

        fun rebuild(c: Finding.Crlite): Finding.Crlite =
            TestOutputs
                .crlite(c.result)
                .issuerSpkiSha256(c.issuerSpkiSha256)
                .coverageEndMillis(c.coverageEndMillis)
                .build()

        fun rebuild(d: Finding.DataState): Finding.DataState =
            TestOutputs
                .dataState(d.dataset)
                .generationId(d.generationId)
                .freshness(d.freshness)
                .fromSeed(d.fromSeed)
                .sourceTimestampMillis(d.sourceTimestampMillis)
                .ageMillis(d.ageMillis)
                .pending(d.pending)
                .seedFormat(d.seedFormat)
                .stale(d.stale)
                .firedRules(d.firedRules)
                .build()

        fun rebuild(f: Finding): Finding =
            when (f) {
                is Finding.Path -> {
                    rebuild(f)
                }

                is Finding.Crlite -> {
                    rebuild(f)
                }

                is Finding.DataState -> {
                    rebuild(f)
                }

                is Finding.UnsupportedAlgorithm -> {
                    TestOutputs.unsupportedAlgorithm(f.oid, f.where, f.outcomeDepended)
                }

                is Finding.VerifierError -> {
                    TestOutputs.verifierError(f.oid, f.message, f.where)
                }

                is Finding.Ct -> {
                    TestOutputs.ct(f.status, f.unjudged)
                }

                is Finding.FallbackNotUsed -> {
                    TestOutputs.fallbackNotUsed(f.reason)
                }

                is Finding.AlgorithmIdMismatch -> {
                    TestOutputs.algorithmIdMismatch(f.certIndex)
                }

                is Finding.EngineError -> {
                    TestOutputs.engineError(f.message, f.producer, f.engineName)
                }

                is Finding.Exempted -> {
                    TestOutputs.exempted(f.rule)
                }

                is Finding.DistrustedCertificate -> {
                    TestOutputs.distrustedCertificate(
                        f.certSha256,
                        f.key,
                        f.isIssuer,
                        f.onReportedPath,
                        f.restedOnUnknown,
                    )
                }

                is Finding.PathHit -> {
                    TestOutputs.pathHit(f.rule, f.dataset, f.certSha256, f.onReportedPath, f.recordId)
                }

                else -> {
                    error("no factory for ${f.javaClass.name}")
                }
            }

        fun rebuild(e: RevoktEvent): RevoktEvent =
            TestOutputs
                .revoktEvent(e.sequence, e.atMillis, e.chainSha256, rebuild(e.verdict), e.enforcement)
                .policyEpoch(e.policyEpoch)
                .host(e.host)
                .leafSerial(e.leafSerial)
                .shadowVerdict(e.shadowVerdict?.let(::rebuild))
                .build()

        fun rebuild(chain: PresentedChain): PresentedChain =
            TestOutputs.presentedChain((0 until chain.size).map(chain::der))

        fun rebuild(c: ExemptionContext): ExemptionContext =
            TestOutputs
                .exemptionContext(c.rule, rebuild(checkNotNull(c.chain)), rebuild(c.path), c.nowMillis)
                .host(c.host)
                .dataStates(c.dataStates.mapValues { rebuild(it.value) })
                .build()

        fun rebuild(d: PolicyDiagnostic): PolicyDiagnostic =
            TestOutputs.policyDiagnostic(d.code, d.severity, d.message, d.rule, d.dataset)

        fun rebuild(w: RevoktWarning): RevoktWarning = TestOutputs.revoktWarning(w.code, w.message, w.dataset)

        fun rebuild(r: SyncResult): SyncResult =
            TestOutputs
                .syncResult(r.outcome, r.atMillis)
                .installed(r.installed)
                .sourceId(r.sourceId)
                .dataset(r.dataset)
                .stopReason(r.stopReason)
                .httpStatus(r.httpStatus)
                .cause(r.cause)
                .warnings(r.warnings.map(::rebuild))
                .build()

        fun rebuild(s: RevoktCounters): RevoktCounters =
            TestOutputs
                .revoktCounters()
                .evaluations(s.evaluations)
                .rejects(s.rejects)
                .wouldRejects(s.wouldRejects)
                .shadowWouldRejects(s.shadowWouldRejects)
                .fired(s.fired)
                .exempted(s.exempted)
                .noData(s.noData)
                .stale(s.stale)
                .noIssuer(s.noIssuer)
                .parseFailed(s.parseFailed)
                .chainSources(s.chainSources)
                .fallbackUsed(s.fallbackUsed)
                .verifierErrors(s.verifierErrors)
                .candidatesDropped(s.candidatesDropped)
                .storeFailures(s.storeFailures)
                .trustManagerCount(s.trustManagerCount)
                .droppedEvents(s.droppedEvents)
                .droppedRejectedEvents(s.droppedRejectedEvents)
                .listenerFailures(s.listenerFailures)
                .unevaluated(s.unevaluated)
                .dataWaits(s.dataWaits)
                .dataWaitTimeouts(s.dataWaitTimeouts)
                .dataWaitNanosTotal(s.dataWaitNanosTotal)
                .evaluationsWhilePending(s.evaluationsWhilePending)
                .build()

        fun rebuild(t: TrustManagerStatus): TrustManagerStatus =
            TestOutputs
                .trustManagerStatus()
                .anchorCount(t.anchorCount)
                .anchorSnapshotId(t.anchorSnapshotId)
                .anchorSnapshotAgeMillis(t.anchorSnapshotAgeMillis)
                .anchorRefreshFailures(t.anchorRefreshFailures)
                .lastAnchorRefreshFailedAtMillis(t.lastAnchorRefreshFailedAtMillis)
                .build()

        fun rebuild(s: RevoktState): RevoktState =
            TestOutputs
                .revoktState(s.lifecycle, s.enforcement)
                .storageFallback(s.storageFallback)
                .ready(s.ready)
                .dataStates(s.dataStates.mapValues { rebuild(it.value) })
                .unsupportedOids(s.unsupportedOids)
                .signedSourceFailing(s.signedSourceFailing)
                .signedSourceFailingSinceMillis(s.signedSourceFailingSinceMillis)
                .lastSync(s.lastSync?.let(::rebuild))
                .nextSyncAtMillis(s.nextSyncAtMillis)
                .warnings(s.warnings.map(::rebuild))
                .diagnostics(s.diagnostics.map(::rebuild))
                .build()

        fun rebuild(r: FetchRequest): FetchRequest =
            TestOutputs
                .fetchRequest(r.url, r.maxBodyBytes)
                .headers(r.headers)
                .timeoutMillis(r.timeoutMillis)
                .build()
    }
}

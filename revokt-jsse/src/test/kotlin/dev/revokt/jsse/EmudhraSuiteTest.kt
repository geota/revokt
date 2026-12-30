// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.Enforcement
import dev.revokt.Finding
import dev.revokt.Freshness
import dev.revokt.LogLevel
import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLogger
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.engine.crlset.CrlSetFile
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.json.JsonObject
import dev.revokt.jsse.Emudhra.G3B_AAA
import dev.revokt.jsse.Emudhra.G3B_EMSIGN
import dev.revokt.jsse.Emudhra.G3B_SPKI
import dev.revokt.jsse.Emudhra.NOW
import dev.revokt.jsse.Emudhra.hex
import dev.revokt.jsse.Emudhra.sha256
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Timeout
import java.io.File
import java.security.cert.X509Certificate
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.Collections
import javax.security.auth.x500.X500Principal
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * `EmudhraSuiteTest` (test-plan.md "M2: intermediate preloading"; intermediates.md "The eMudhra suite", B124, B139,
 * §10 residual 19): the October 2026 eMudhra compromise replayed from recorded public data ([Emudhra]) under `DEFAULT`
 * and `STRICT`, through every M2 layer that applies, by `Revokt.evaluate` over a plain delegate whose platform accepts
 * ([AcceptingPlainTrust]), with the bundled denylist read at `start()` and CRLite data that fires no data rule.
 *
 * - The eight "EM DV TLS CA - G3B" leaves of the CT seed, presented with G3B's two CCADB certificates, their roots the
 *   anchors: the six that are not strict DER are `NOT_DER` at `TIME`; the two that fail K8 are walked and rejected by
 *   the denylist, with `ONECRL` and `CRLSET` beside it once the recorded list and CRLSet are installed.
 * - Where no real chain exists, stand-ins ([StandIns]) named like each listed intermediate, with its recorded issuer
 *   name and serial, under a stand-in root: `ONECRL` fires on every path through it with it presented; with it omitted
 *   and absent from the preload, the walk ends `NO_ISSUER(PLATFORM_ONLY)`, allowed in `DEFAULT` and rejected in
 *   `STRICT` (residual 19); a key in no preload with the engine answering `NOT_ENROLLED` fires
 *   `ISSUER_UNKNOWN_TO_MOZILLA`. No fixture holds a key recovered from the incident.
 *
 * The preload is the intermediates collection as recorded on 2026-10-23 with the large corpus, else a one-certificate
 * fixture set; neither holds a listed intermediate.
 */
@Timeout(value = 300, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class EmudhraSuiteTest {
    private val opened = ArrayList<Revokt>()
    private val debug: MutableList<String> = Collections.synchronizedList(ArrayList())

    @AfterTest
    fun release() {
        opened.forEach { it.close() }
    }

    private val presets = listOf(RevoktPolicy.DEFAULT, RevoktPolicy.STRICT)

    private fun RevoktPolicy.label(): String = if (this == RevoktPolicy.STRICT) "STRICT" else "DEFAULT"

    /** The served preload: the 2026-10-23 recording with the large corpus, else one unrelated fixture certificate. */
    private val preload: Pair<String, List<ByteArray>> by lazy {
        Emudhra.large?.let(Emudhra::preload)
            ?: (
                "${NOW - HOUR}" to
                    listOf(pemOf(StandIns.root(StandIns.name("revokt eMudhra suite preload")).certificate))
            )
    }

    /**
     * A started instance over [anchors] under [policy], under `OBSERVE` (a verdict is returned either way), at [NOW]:
     * the bundled denylist read by `start()`, then a fresh CRLite generation, the preload [served], and, when asked,
     * the committed OneCRL list and production CRLSet, each published as its install publishes it.
     */
    private fun started(
        policy: RevoktPolicy,
        anchors: List<X509Certificate>,
        engine: AnsweringEngine = AnsweringEngine(),
        served: Pair<String, List<ByteArray>> = preload,
        oneCrl: Boolean = true,
        crlSet: Boolean = true,
    ): Revokt {
        val revokt =
            withBundledDenylist(Emudhra.denylist) {
                val builder =
                    bare()
                        .enforcement(Enforcement.OBSERVE)
                        .policy(policy)
                        .revocationEngine(engine)
                        .clock(Clock.fixed(Instant.ofEpochMilli(NOW), ZoneOffset.UTC))
                        .logger(RevoktLogger { level, message, _ -> if (level == LogLevel.DEBUG) debug += message })
                builder.platformTrust = AcceptingPlainTrust(anchors)
                builder.build().also {
                    opened += it
                    it.start()
                }
            }
        assertNotNull(
            revokt.state.value.dataStates[Dataset.DENYLIST]
                ?.generationId,
            "the bundled denylist loaded",
        )
        revokt.publishGeneration(
            Dataset.CRLITE,
            DatasetGeneration(
                "crlite-1",
                Freshness.RECORD_LAST_MODIFIED,
                false,
                NOW - HOUR,
                null,
                false,
                true,
                crlite = engine.handle("crlite-1"),
            ),
        )
        revokt.installPreloadBodies(served.first, served.second)
        if (oneCrl) revokt.installOneCrl()
        if (crlSet) revokt.installCrlSet()
        return revokt
    }

    private fun Revokt.installOneCrl() {
        val list = Emudhra.oneCrl
        publishGeneration(
            Dataset.ONECRL,
            DatasetGeneration(
                "${list.timestamp}",
                Freshness.LAST_VERIFIED_POLL,
                false,
                NOW - HOUR,
                null,
                false,
                true,
                signedTimestampMillis = list.timestamp,
                pathEvidence = list.set,
            ),
        )
    }

    private fun Revokt.installCrlSet() {
        val crx = Emudhra.crlSet
        publishGeneration(
            Dataset.CRLSET,
            DatasetGeneration(
                crx.generationId,
                Freshness.NOT_AFTER,
                false,
                crx.file.notAfterSeconds * 1000,
                null,
                false,
                true,
                generationFile = crx.name,
                pathEvidence = crx,
            ),
        )
    }

    /** [chain]'s verdict, and its evaluation's `DEBUG` line. */
    private fun Revokt.verdict(chain: List<X509Certificate>): Pair<Verdict, String> {
        debug.clear()
        val verdict = evaluate(chain)
        val line = synchronized(debug) { debug.lastOrNull { "derClause=" in it } }
        return verdict to assertNotNull(line, "the evaluation's DEBUG line: $debug")
    }

    private val Verdict.hits: List<Finding.PathHit> get() = findings.filterIsInstance<Finding.PathHit>()

    private fun Finding.PathHit.cert(): String = hex(certSha256)

    // The recorded data.

    @Test
    fun `the recorded data lists every eMudhra intermediate`() {
        val list = Emudhra.oneCrl
        assertEquals(12, list.emudhra.size, "the bug-2083382 records")
        val byKey = list.emudhra.filter { it["pubKeyHash"] != null }
        val bySerial = list.emudhra.filter { it["serialNumber"] != null }
        assertEquals(
            Emudhra.LISTED.map { it.commonName }.toSet(),
            byKey.map { cn(list.bytes(it, "subject")!!) }.toSet(),
        )
        assertEquals(
            setOf("CN=emSign Root TLS CA - G3,O=eMudhra Technologies Limited,C=IN"),
            bySerial.map { X500Principal(list.bytes(it, "issuerName")).name }.toSet(),
        )
        assertEquals(
            Emudhra.LISTED
                .map {
                    it.serialHex
                }.toSet(),
            bySerial.map { hex(list.bytes(it, "serialNumber")!!) }.toSet(),
        )
        val keys = byKey.map { hex(list.bytes(it, "pubKeyHash")!!) }.toSet()
        assertTrue(G3B_SPKI in keys)
        // The bundled denylist (kSPKIBlockList) holds every listed key; the CRLSet's hits are the K8 replay's.
        val denied = String(Emudhra.denylist)
        assertTrue(keys.all { "\"$it\"" in denied }, "kSPKIBlockList")
    }

    /** The large corpus, or the test skipped as a JUnit assumption when no `-Prevokt.corpus` is given. */
    private fun corpus(): File {
        val corpus = Emudhra.large
        assumeTrue(corpus != null, "eMudhra suite: no large corpus on this run (-Prevokt.corpus)")
        return checkNotNull(corpus)
    }

    @Test
    fun `the CCADB certificates are the stand-ins' models, and the 2026-10-23 recording holds none of them`() {
        val corpus = corpus()
        val list = Emudhra.oneCrl
        val byKey = list.emudhra.filter { it["pubKeyHash"] != null }
        // Each listed intermediate's CCADB certificate under emSign Root TLS CA - G3 is the stand-in's model: its
        // subject, issuer and serial are the records', its key the record's.
        val ccadb = Emudhra.ccadb(corpus, Emudhra.LISTED.map { it.ccadbSha256 })
        for (listed in Emudhra.LISTED) {
            val c = ccadb.getValue(listed.ccadbSha256)
            assertEquals(listed.commonName, cn(c.subjectX500Principal.encoded))
            assertEquals(listed.serialHex, hex(c.serialNumber.toByteArray()), listed.commonName)
            val record = byKey.single { cn(list.bytes(it, "subject")!!) == listed.commonName }
            assertTrue(list.bytes(record, "subject")!!.contentEquals(c.subjectX500Principal.encoded))
            assertEquals(hex(list.bytes(record, "pubKeyHash")!!), sha256(c.publicKey.encoded), listed.commonName)
        }
        // The 2026-10-23 recording (B124): none of those subjects, nothing issued by emSign Root TLS CA - G3.
        val (id, bodies) = preload
        assertEquals("1792771022925", id)
        assertEquals(1_903, bodies.size)
        val recorded = bodies.map { Emudhra.x509(Emudhra.pem(String(it, Charsets.ISO_8859_1))) }
        val subjects = Emudhra.LISTED.map { it.commonName }.toSet()
        assertTrue(recorded.none { cn(it.subjectX500Principal.encoded) in subjects })
        assertTrue(recorded.none { cn(it.issuerX500Principal.encoded) == "emSign Root TLS CA - G3" })
    }

    // The recorded leaves (large corpus).

    private class Recorded(
        val emsign: X509Certificate,
        val aaa: X509Certificate,
        val roots: List<X509Certificate>,
    )

    private fun recorded(): Recorded {
        val corpus = corpus()
        val ccadb = Emudhra.ccadb(corpus, listOf(G3B_EMSIGN, G3B_AAA, Emudhra.EMSIGN_ROOT, Emudhra.AAA_ROOT))
        val recorded =
            Recorded(
                ccadb.getValue(G3B_EMSIGN),
                ccadb.getValue(G3B_AAA),
                listOf(ccadb.getValue(Emudhra.EMSIGN_ROOT), ccadb.getValue(Emudhra.AAA_ROOT)),
            )
        assertEquals(G3B_SPKI, sha256(recorded.emsign.publicKey.encoded))
        assertEquals(G3B_SPKI, sha256(recorded.aaa.publicKey.encoded))
        return recorded
    }

    @Test
    fun `the six leaves that are not strict DER are NOT_DER at TIME in both presets, unwalked`() {
        val g3b = recorded()
        val corpus = corpus()
        val leaves = Emudhra.NOT_DER_LEAVES.map { Emudhra.leaf(corpus, it) }
        for (leaf in leaves) leaf.verify(g3b.emsign.publicKey)
        for (policy in presets) {
            val engine = AnsweringEngine()
            val revokt = started(policy, g3b.roots, engine)
            for (leaf in leaves) {
                val (verdict, line) = revokt.verdict(listOf(leaf, g3b.emsign, g3b.aaa))
                val what = "${policy.label()} ${sha256(leaf.encoded).take(8)}"
                assertIs<Verdict.Rejected>(verdict, what)
                assertEquals(Rule.NOT_DER, verdict.rejectingRule, what)
                assertEquals(PathStatus.NOT_DER, verdict.path.status, what)
                assertTrue("derClause=TIME" in line, "$what: $line")
                assertEquals(emptyList(), verdict.hits, "$what: not walked, so L1/L2 test nothing")
                assertNull(verdict.path.anchorCertSha256, what)
            }
            assertEquals(0, engine.queries.get(), "no CRLite query")
        }
    }

    @Test
    fun `the two leaves that fail K8 are walked and rejected by the denylist, with ONECRL and CRLSET once installed`() {
        val g3b = recorded()
        val corpus = corpus()
        val leaves = Emudhra.K8_LEAVES.map { Emudhra.leaf(corpus, it) }
        for (leaf in leaves) leaf.verify(g3b.emsign.publicKey)
        val list = Emudhra.oneCrl
        val g3bKeyRecord = list.id(list.emudhra.single { list.hex(it, "pubKeyHash") == G3B_SPKI })
        val g3bSerialRecord =
            list.id(
                list.emudhra.single { list.hex(it, "serialNumber") == Emudhra.LISTED[0].serialHex },
            )
        for (policy in presets) {
            val engine = AnsweringEngine()
            val revokt = started(policy, g3b.roots, engine, oneCrl = false, crlSet = false)
            val layers =
                listOf(
                    setOf(Rule.DENYLIST) to {},
                    setOf(Rule.DENYLIST, Rule.ONECRL) to { revokt.installOneCrl() },
                    setOf(Rule.DENYLIST, Rule.ONECRL, Rule.CRLSET) to { revokt.installCrlSet() },
                )
            for ((evidence, install) in layers) {
                install()
                for (leaf in leaves) {
                    val (verdict, _) = revokt.verdict(listOf(leaf, g3b.emsign, g3b.aaa))
                    val what = "${policy.label()} ${sha256(leaf.encoded).take(8)} $evidence"
                    assertK8(verdict, what, evidence, g3b, g3bKeyRecord to g3bSerialRecord)
                }
            }
            assertEquals(0, engine.queries.get(), "an unkeyable leaf is never queried")
        }
    }

    /**
     * A K8 leaf's [verdict] once the [evidence] layers list G3B: walked, unkeyable, rejected by the denylist, every hit
     * on one of G3B's certificates with its record ([records]: OneCRL's subject-and-key, then issuer-and-serial id).
     */
    private fun assertK8(
        verdict: Verdict,
        what: String,
        evidence: Set<Rule>,
        g3b: Recorded,
        records: Pair<String, String>,
    ) {
        assertIs<Verdict.Rejected>(verdict, what)
        assertEquals(Rule.DENYLIST, verdict.rejectingRule, what)
        assertEquals(PathStatus.PARSE_FAILED, verdict.path.status, what)
        assertEquals(PathReason.PRODUCER_UNKEYABLE, verdict.path.reason, what)
        assertEquals(evidence, verdict.firedRules.intersect(EVIDENCE), what)
        assertEquals(emptyList(), verdict.path.issuerSpkiSha256s, "$what: no key queried")
        val anchor = hex(assertNotNull(verdict.path.anchorCertSha256, what))
        assertTrue(anchor in g3b.roots.map { sha256(it.encoded) }, what)
        // Every hit is on one of G3B's certificates, on both paths, each layer with its record.
        val hits = verdict.hits
        assertEquals(evidence, hits.map { it.rule }.toSet(), what)
        assertTrue(hits.all { it.cert() == G3B_EMSIGN || it.cert() == G3B_AAA }, "$what: $hits")
        assertEquals(setOf(G3B_EMSIGN, G3B_AAA), hits.filter { it.rule == Rule.DENYLIST }.map { it.cert() }.toSet())
        // OneCRL lists G3B by subject and key, and its emSign certificate by issuer and serial too.
        if (Rule.ONECRL in evidence) {
            val (byKey, bySerial) = records
            assertEquals(
                setOf(G3B_EMSIGN to byKey, G3B_EMSIGN to bySerial, G3B_AAA to byKey),
                hits.filter { it.rule == Rule.ONECRL }.map { it.cert() to it.recordId }.toSet(),
                what,
            )
        }
        // The CRLSet blocks G3B's key, so it hits both G3B certificates, one on each path.
        if (Rule.CRLSET in evidence) {
            assertEquals(
                setOf(
                    Triple(G3B_EMSIGN, CrlSetFile.BLOCKED_SPKIS, Dataset.CRLSET),
                    Triple(G3B_AAA, CrlSetFile.BLOCKED_SPKIS, Dataset.CRLSET),
                ),
                hits.filter { it.rule == Rule.CRLSET }.map { Triple(it.cert(), it.recordId, it.dataset) }.toSet(),
                what,
            )
        }
    }

    // The stand-ins.

    /** A stand-in for [listed]: its recorded issuer name and serial under a stand-in root, its subject the record's. */
    private class StandIn(
        listed: Emudhra.Listed,
    ) {
        private val list = Emudhra.oneCrl
        val record: JsonObject =
            list.emudhra.single {
                it["serialNumber"] != null && hex(list.bytes(it, "serialNumber")!!) == listed.serialHex
            }
        private val subject =
            list.bytes(
                list.emudhra.single {
                    it["subject"] != null &&
                        cn(list.bytes(it, "subject")!!) == listed.commonName
                },
                "subject",
            )!!
        val root: StandIns.Ca = StandIns.root(list.bytes(record, "issuerName")!!)
        val intermediate: StandIns.Ca = StandIns.intermediate(subject, root, Emudhra.unhex(listed.serialHex))
        val leaf: X509Certificate = StandIns.leaf(intermediate, "stand-in.emudhra.revokt.test")
        val recordId: String = list.id(record)
    }

    private val standIns: List<StandIn> by lazy { Emudhra.LISTED.map(::StandIn) }

    @Test
    fun `a stand-in for each listed intermediate fires ONECRL on every path through it, in both presets`() {
        for (policy in presets) {
            val engine = AnsweringEngine()
            val revokt = started(policy, standIns.map { it.root.certificate }, engine)
            for (s in standIns) {
                for (chain in listOf(
                    listOf(s.leaf, s.intermediate.certificate),
                    listOf(s.leaf, s.intermediate.certificate, s.root.certificate),
                )) {
                    val (verdict, line) = revokt.verdict(chain)
                    val what = "${policy.label()} ${cn(s.intermediate.subject)} (${chain.size} presented)"
                    assertIs<Verdict.Rejected>(verdict, what)
                    assertEquals(Rule.ONECRL, verdict.rejectingRule, what)
                    assertEquals(setOf(Rule.ONECRL), verdict.firedRules, what)
                    assertEquals(PathStatus.FOUND, verdict.path.status, what)
                    assertTrue("terminalKind=ANCHOR" in line, "$what: $line")
                    assertEquals(
                        sha256(s.root.certificate.encoded),
                        hex(assertNotNull(verdict.path.anchorCertSha256)),
                        what,
                    )
                    val hit = verdict.hits.single()
                    assertEquals(Dataset.ONECRL, hit.dataset)
                    assertEquals(sha256(s.intermediate.certificate.encoded), hit.cert(), what)
                    assertEquals(s.recordId, hit.recordId, "$what: the issuer-and-serial record")
                    assertTrue(hit.onReportedPath, what)
                }
            }
        }
    }

    @Test
    fun `on the plain delegate an omitted listed intermediate absent from the preload is NO_ISSUER(PLATFORM_ONLY)`() {
        val s = standIns.first()
        assertEquals("EM DV TLS CA - G3B", cn(s.intermediate.subject))
        for (policy in presets) {
            val engine = AnsweringEngine()
            val revokt = started(policy, listOf(s.root.certificate), engine)
            val (verdict, line) = revokt.verdict(listOf(s.leaf))
            val what = "${policy.label()}: $line"
            assertEquals(PathStatus.NO_ISSUER, verdict.path.status, what)
            assertEquals(PathReason.PLATFORM_ONLY, verdict.path.reason, what)
            assertEquals(setOf(Rule.NO_ISSUER), verdict.firedRules, what)
            assertNull(verdict.path.anchorCertSha256, "$what: an empty reported path")
            assertTrue("reportedPathSha256s=[]" in line, "$what: an empty reported path")
            assertEquals(emptyList(), verdict.hits, "$what: L1/L2 test nothing")
            assertEquals(0, engine.queries.get(), "$what: no CRLite query")
            val crlite = assertNotNull(verdict.dataStates[Dataset.CRLITE], what)
            assertNotNull(crlite.generationId, what)
            assertEquals(emptySet(), crlite.firedRules, "$what: CRLite data present, no data rule")
            if (policy == RevoktPolicy.STRICT) {
                assertEquals(Rule.NO_ISSUER, assertIs<Verdict.Rejected>(verdict, what).rejectingRule)
            } else {
                assertIs<Verdict.Accepted>(verdict, what)
            }
            // The same chain once the served preload holds the intermediate: the walk completes and OneCRL rejects it.
            val holding =
                started(
                    policy,
                    listOf(s.root.certificate),
                    served =
                        "${NOW - HOUR}" to listOf(pemOf(s.intermediate.certificate)),
                )
            val (completed, completedLine) = holding.verdict(listOf(s.leaf))
            assertEquals(PathStatus.FOUND, completed.path.status, completedLine)
            assertTrue("terminalKind=ANCHOR" in completedLine, completedLine)
            assertEquals(Rule.ONECRL, assertIs<Verdict.Rejected>(completed, completedLine).rejectingRule)
        }
    }

    @Test
    fun `a stand-in issuer key in no preload under NOT_ENROLLED is ISSUER_UNKNOWN_TO_MOZILLA`() {
        val s = standIns.first()
        for (policy in presets) {
            val engine = AnsweringEngine(CrliteQueryResult.NOT_ENROLLED)
            val revokt = started(policy, listOf(s.root.certificate), engine, oneCrl = false)
            val (verdict, line) = revokt.verdict(listOf(s.leaf, s.intermediate.certificate))
            val what = "${policy.label()}: $line"
            assertEquals(PathStatus.FOUND, verdict.path.status, what)
            assertEquals(setOf(Rule.ISSUER_UNKNOWN_TO_MOZILLA), verdict.firedRules, what)
            assertFalse(Rule.NOT_ENROLLED in verdict.firedRules, what)
            assertTrue(engine.queries.get() > 0, what)
            assertEquals(
                preload.first,
                verdict.dataStates[Dataset.INTERMEDIATES]?.generationId,
                "$what: the split read the served preload",
            )
            if (policy == RevoktPolicy.STRICT) {
                assertEquals(Rule.ISSUER_UNKNOWN_TO_MOZILLA, assertIs<Verdict.Rejected>(verdict, what).rejectingRule)
            } else {
                assertIs<Verdict.Accepted>(verdict, what)
            }
            // The same query once the served preload holds the issuer: NOT_ENROLLED alone.
            val servedId = "${NOW - HOUR}"
            val holding =
                started(
                    policy,
                    listOf(s.root.certificate),
                    AnsweringEngine(CrliteQueryResult.NOT_ENROLLED),
                    served = servedId to listOf(pemOf(s.intermediate.certificate)),
                    oneCrl = false,
                )
            val (enrolled, enrolledLine) = holding.verdict(listOf(s.leaf, s.intermediate.certificate))
            val held = "${policy.label()} (issuer preloaded): $enrolledLine"
            assertEquals(PathStatus.FOUND, enrolled.path.status, held)
            assertEquals(setOf(Rule.NOT_ENROLLED), enrolled.firedRules, held)
            assertEquals(servedId, enrolled.dataStates[Dataset.INTERMEDIATES]?.generationId, held)
            if (policy == RevoktPolicy.STRICT) {
                assertEquals(Rule.NOT_ENROLLED, assertIs<Verdict.Rejected>(enrolled, held).rejectingRule)
            } else {
                assertIs<Verdict.Accepted>(enrolled, held)
            }
        }
    }

    @Test
    fun `a keyable stand-in with two listed issuers fires ONECRL on both paths in one verdict, in both presets`() {
        val list = Emudhra.oneCrl
        val (first, second) = Emudhra.LISTED.take(2)
        val records =
            listOf(first, second).map { listed ->
                list.emudhra.single { list.hex(it, "serialNumber") == listed.serialHex }
            }
        val subject = list.bytes(list.emudhra.single { list.hex(it, "pubKeyHash") == G3B_SPKI }, "subject")!!
        // Two certificates of one stand-in key, named like G3B, each with a listed issuer name and serial.
        val root = StandIns.root(list.bytes(records[0], "issuerName")!!)
        val a = StandIns.intermediate(subject, root, Emudhra.unhex(first.serialHex))
        val b = StandIns.intermediate(subject, root, Emudhra.unhex(second.serialHex), keys = a.keys)
        val leaf = StandIns.leaf(a, "two-paths.emudhra.revokt.test")
        for (policy in presets) {
            val engine = AnsweringEngine()
            val revokt = started(policy, listOf(root.certificate), engine)
            val (verdict, line) = revokt.verdict(listOf(leaf, a.certificate, b.certificate))
            val what = "${policy.label()}: $line"
            assertEquals(PathStatus.FOUND, verdict.path.status, what)
            assertEquals(Rule.ONECRL, assertIs<Verdict.Rejected>(verdict, what).rejectingRule)
            assertEquals(setOf(Rule.ONECRL), verdict.firedRules, what)
            assertTrue("pathsFound=2" in line, what)
            assertEquals(
                setOf(
                    sha256(a.certificate.encoded) to list.id(records[0]),
                    sha256(b.certificate.encoded) to list.id(records[1]),
                ),
                verdict.hits.map { it.cert() to it.recordId }.toSet(),
                what,
            )
            assertEquals(listOf(true, false), verdict.hits.map { it.onReportedPath }.sortedDescending(), what)
            assertTrue(engine.queries.get() > 0, "$what: a keyable leaf is queried")
        }
    }

    private companion object {
        const val HOUR = 3_600_000L

        val EVIDENCE = setOf(Rule.DENYLIST, Rule.ONECRL, Rule.CRLSET)

        /** The common name of the DER Name [der]. */
        fun cn(der: ByteArray): String? =
            X500Principal(der)
                .getName(X500Principal.RFC2253)
                .split(',')
                .firstOrNull { it.startsWith("CN=") }
                ?.removePrefix("CN=")

        fun pemOf(c: X509Certificate): ByteArray =
            (
                "-----BEGIN CERTIFICATE-----\n" +
                    java.util.Base64
                        .getMimeEncoder(64, "\n".toByteArray())
                        .encodeToString(c.encoded) +
                    "\n-----END CERTIFICATE-----\n"
            ).encodeToByteArray()
    }
}

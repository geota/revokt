// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.jsse

import dev.revokt.Dataset
import dev.revokt.Finding
import dev.revokt.PathStatus
import dev.revokt.RevoktCertificateException
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.testing.FakeRevokt
import dev.revokt.testing.RevokedSerial
import org.junit.jupiter.api.Timeout
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.X509ExtendedTrustManager
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * onecrl.md §4 "With no path" over the JDK's own `PKIX` trust manager and real SunJSSE handshakes: the holder of a
 * listed intermediate's key presents chains the platform accepts and revokt finds no path for, and each of the three
 * L1/L2 datasets still rejects them. Every certificate is signed for real, under placeholder names.
 */
@Timeout(value = 300, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class NoPathEvidenceTest : EvidenceFixtures() {
    private val listed = ca("Listed Intermediate", root)
    private val listedNoSubCa = ca("Listed Intermediate Zero", root, pathLen = 0)
    private val stranger = ca("Test Stranger", null)
    private val platform = platform(root, stranger)

    /** An Extension tagged SET, and one whose extnValue carries a tag of another class: the JDK reads both. */
    private val setExtension = Der.tlv(0x31, Der.oid(UNKNOWN), Der.tlv(0x04, Der.NULL))
    private val valueTags =
        listOf(0x64, 0xa4, 0xe4).map { Der.seq(Der.oid(UNKNOWN), Der.tlv(it, Der.tlv(0x04, Der.NULL))) }

    /** The chains under [i]; the last ones need no sub-CA, so a pathLenConstraint of 0 does not stop them. */
    private fun cases(i: Ca): List<Case> =
        buildList {
            fun under(
                name: String,
                sub: Ca,
                vararg between: Ca,
            ) = add(
                Case(
                    name,
                    listOf(leaf(sub), sub.certificate) + between.map { it.certificate } + i.certificate,
                    PathStatus.NO_ISSUER,
                ),
            )
            if (i !== listedNoSubCa) {
                under("a sub-CA for codeSigning only", ca("Sub", i, extra = listOf(CODE_SIGNING)))
                under("a sub-CA with a name constraint", ca("Sub", i, extra = listOf(EXCLUDED_DIRECTORY)))
                under("a sub-CA with a SET-tagged Extension", ca("Sub", i, extra = listOf(setExtension)))
                val mids = generateSequence(ca("Mid", i)) { ca("Mid of ${it.name}", it) }.take(4).toList().reversed()
                under("four levels down", ca("Sub", mids.first(), extra = listOf(CODE_SIGNING)), *mids.toTypedArray())
            }
            under("a self-issued sub-CA past the pathLenConstraint", ca(i.name, i, extra = listOf(CODE_SIGNING)))
            for (extension in listOf(setExtension) + valueTags) {
                val name = "a leaf with the extension ${hex(extension)}"
                add(Case(name, listOf(leaf(i, extension), i.certificate), PathStatus.NOT_DER))
            }
        }

    @Test
    fun `each dataset rejects every chain through a listed intermediate the platform accepts`() {
        for (rule in listOf(Rule.DENYLIST, Rule.ONECRL, Rule.CRLSET)) {
            started(rule, listed.certificate, listedNoSubCa.certificate).use { revokt ->
                listOf(listed, listedNoSubCa).forEach { assertRejected(revokt, rule, it) }
            }
        }
    }

    private fun assertRejected(
        revokt: Revokt,
        rule: Rule,
        i: Ca,
    ) {
        val honest = revokt.evaluate(listOf(leaf(i), i.certificate), null, platform)
        assertEquals(setOf(rule), honest.firedRules, "the control: a found path")
        cases(i).forEach { assertRejected(revokt, rule, i, it) }
    }

    private fun assertRejected(
        revokt: Revokt,
        rule: Rule,
        i: Ca,
        c: Case,
    ) {
        val at = "$rule, ${i.name}, ${c.name}"
        platform.checkServerTrusted(c.chain.toTypedArray(), "UNKNOWN")
        val v = assertIs<Verdict.Rejected>(revokt.evaluate(c.chain, null, platform), at)
        assertEquals(c.status, v.path.status, at)
        val hits = v.findings.filterIsInstance<Finding.PathHit>()
        if (c.status == PathStatus.NOT_DER) {
            assertEquals(setOf(Rule.NOT_DER), v.firedRules, at)
            assertEquals(emptyList(), hits, at)
            return
        }
        assertEquals(setOf(rule, Rule.NO_ISSUER), v.firedRules, at)
        assertEquals(hex(sha256(i.certificate.encoded)), hex(hits.single().certSha256), at)
        assertEquals(false, hits.single().onReportedPath, at)
    }

    @Test
    fun `a revoked leaf is refused whichever certificate of its issuer the server presents`() {
        val keys = keys()
        val issuer = ca("Issuing CA", root, keys = keys)
        val constrained = ca("Issuing CA", root, keys = keys, extra = listOf(EXCLUDED_DIRECTORY))
        val revoked = leaf(issuer)
        val good = leaf(issuer)
        val chains = listOf(listOf(issuer), listOf(constrained), listOf(constrained, issuer))
        started(null).use { revokt ->
            FakeRevokt.setRevoked(
                revokt,
                listOf(RevokedSerial.of(sha256(keys.public.encoded), revoked.serialNumber.toByteArray())),
            )
            val guarded = listOf(revokt.sslContext(platform))
            for (chain in chains.map { cas -> cas.map { it.certificate } }) {
                val v = assertIs<Verdict.Rejected>(revokt.evaluate(listOf(revoked) + chain, null, platform))
                val noPath = chain == listOf(constrained.certificate)
                val status = if (noPath) PathStatus.NO_ISSUER else PathStatus.FOUND
                val rules = if (noPath) setOf(Rule.REVOKED, Rule.NO_ISSUER) else setOf(Rule.REVOKED)
                assertEquals(Rule.REVOKED, v.rejectingRule)
                assertEquals(status, v.path.status)
                assertEquals(rules, v.firedRules)
                assertRefused(guarded, Case("revoked", listOf(revoked) + chain, status), platform)
                serving(listOf(revoked) + chain) { port ->
                    val causes = generateSequence<Throwable>(connect(guarded.single(), port)) { it.cause }
                    val overTls = causes.firstNotNullOf { (it as? RevoktCertificateException)?.verdict }
                    assertEquals(rules, overTls.firedRules)
                    assertEquals(status, overTls.path.status)
                }
                assertIs<Verdict.Accepted>(revokt.evaluate(listOf(good) + chain, null, platform))
                serving(listOf(good) + chain) { port -> assertNull(connect(guarded.single(), port)) }
            }
        }
    }

    @Test
    fun `with nothing listed the same chains keep NO_ISSUER's verdict`() {
        started(null, listed.certificate).use { revokt ->
            for (c in cases(listed).filter { it.status == PathStatus.NO_ISSUER }) {
                val v = assertIs<Verdict.Accepted>(revokt.evaluate(c.chain, null, platform), c.name)
                assertEquals(setOf(Rule.NO_ISSUER), v.firedRules, c.name)
            }
        }
    }

    @Test
    fun `a TLS handshake over every chain is refused, and the platform alone completes it`() {
        val instances =
            listOf(Rule.DENYLIST, Rule.ONECRL, Rule.CRLSET).map {
                started(it, listed.certificate, listedNoSubCa.certificate)
            }
        try {
            val guarded = instances.map { it.sslContext(platform) }
            for (i in listOf(listed, listedNoSubCa)) cases(i).forEach { assertRefused(guarded, it, platform) }
        } finally {
            instances.forEach { it.close() }
        }
    }

    @Test
    fun `a TLS handshake under a listed anchor the server leaves out is refused, and one under another completes`() {
        val rules = listOf(Rule.DENYLIST, Rule.ONECRL, Rule.CRLSET)
        val instances = rules.map { started(it, root.certificate) }
        val unrelated = rules.map { started(it, stranger.certificate) }
        try {
            val guarded = instances.map { it.sslContext(platform) }
            val others = unrelated.map { it.sslContext(platform) }
            for (c in cases(root).map { Case(it.name, it.chain.dropLast(1), it.status) }) {
                assertRefused(guarded, c, platform)
                if (c.status == PathStatus.NOT_DER) continue
                serving(c.chain) { port -> others.forEach { assertNull(connect(it, port), "${c.name}: unrelated") } }
            }
        } finally {
            (instances + unrelated).forEach { it.close() }
        }
    }

    @Test
    fun `each dataset rejects every chain under a listed anchor that is not presented`() {
        for (rule in listOf(Rule.DENYLIST, Rule.ONECRL, Rule.CRLSET)) {
            started(rule, root.certificate).use { revokt ->
                assertEquals(setOf(rule), revokt.evaluate(listOf(leaf(root)), null, platform).firedRules, "the control")
                for (c in cases(root)) {
                    assertRejected(revokt, rule, root, Case(c.name, c.chain.dropLast(1), c.status))
                }
            }
            // An anchor that is listed and issued nothing here rejects nothing.
            started(rule, stranger.certificate).use { revokt ->
                for (c in cases(root).filter { it.status == PathStatus.NO_ISSUER }) {
                    val v = assertIs<Verdict.Accepted>(revokt.evaluate(c.chain.dropLast(1), null, platform), c.name)
                    assertEquals(setOf(Rule.NO_ISSUER), v.firedRules, c.name)
                }
            }
        }
    }

    @Test
    fun `an honest private CA with small serials is not a CRLSet hit when revokt builds no path`() {
        started(null).use { revokt ->
            revokt.publishGeneration(Dataset.CRLSET, generation(Emudhra.crlSet))
            val rsa = rsaKeys()
            // A signature the verifier refuses does not say which key made it, so there the issuer's name must.
            val table =
                listOf(1L to null, 0x10_0000L to null) +
                    (Signing.UNDER_RSA + Signing.PSS).map { 1L to it }
            for ((first, signing) in table) {
                serial = first
                val top = ca("Private Root", null, keys = if (signing == null) keys() else rsa)
                val constrained =
                    ca("Private Issuing CA", top, extra = listOf(EXCLUDED_DIRECTORY), signing = signing)
                val below = leaf(constrained)
                val plain = ca("Private Plain CA", top)
                val trust = platform(top, bundled = true)
                val none = revokt.evaluate(listOf(below, constrained.certificate), null, trust)
                assertIs<Verdict.Accepted>(none, "serials from $first, ${signing?.name}: ${none.firedRules}")
                assertEquals(setOf(Rule.NO_ISSUER), none.firedRules)
                assertEquals(
                    emptySet(),
                    revokt.evaluate(listOf(leaf(plain), plain.certificate), null, trust).firedRules,
                )
            }
        }
    }

    /**
     * A listed CA's key holder also chooses how to sign. The verifier refuses many signatures the platform verifies, so
     * its `INVALID` alone does not say another key made one. The accepted ones are printed, since they vary by JDK.
     */
    @Test
    fun `no signature algorithm hides a listed anchor or a listed serial from a chain the platform accepts`() {
        val anchors =
            listOf(
                ca("RSA Root", null, keys = rsaKeys()) to Signing.UNDER_RSA + Signing.PSS,
                ca("PSS Root", null, keys = rsaKeys("RSASSA-PSS"), signing = Signing.PSS[0]) to Signing.PSS,
                ca("EC Root", null) to Signing.UNDER_EC,
            )
        val accepted = ArrayList<String>()
        val missed = ArrayList<String>()
        for ((anchor, signings) in anchors) {
            val trust = platform(anchor, stranger)
            val plain = SSLContext.getInstance("TLS").apply { init(null, arrayOf(trust), null) }
            for (signing in signings) {
                // The PKIX fallback finds a path through any signature the platform verifies, so the sub-CA is refused too.
                val sub = ca("Issuing CA", anchor, extra = listOf(CODE_SIGNING), signing = signing)
                val chain = listOf(leaf(sub), sub.certificate)
                if (!accepts(trust, chain)) continue
                val at = "${anchor.name}, ${signing.name}"
                serving(chain) { port -> accepted += at + if (connect(plain, port) == null) "" else " (not over TLS)" }
                missed += missed(anchor, sub, chain, trust).map { "$it, $at" }
            }
        }
        println("${System.getProperty("java.version")} accepts:\n${accepted.joinToString("\n")}")
        assertTrue(accepted.any { it.endsWith("SHA-256, MGF1 SHA-256, salt 20") }, "the platform accepts none of them")
        assertEquals(emptyList(), missed)
    }

    /** The undecided issuer is known by its name, which the platform compares in X500Principal's canonical form. */
    @Test
    fun `a sub-CA that spells the listed anchor's name another way is still that anchor's`() {
        val anchor = ca("Listed Root", null, keys = rsaKeys())
        val trust = platform(anchor, stranger)
        val spellings =
            mapOf(
                "PrintableString" to Der.name("Listed Root", tag = 0x13),
                "case" to Der.name("LISTED root"),
                "repeated spaces" to Der.name(" Listed   Root "),
                "all three" to Der.name("  LISTED   root", tag = 0x13),
            )
        for ((spelling, name) in spellings) {
            val sub =
                ca("Issuing CA", anchor, extra = listOf(CODE_SIGNING), signing = Signing.PSS[1], issuedBy = name)
            val chain = listOf(leaf(sub), sub.certificate)
            assertTrue(accepts(trust, chain), "$spelling: the platform accepts")
            assertEquals(emptyList(), missed(anchor, sub, chain, trust), spelling)
        }
    }

    /** The datasets that list [anchor], or [sub]'s serial under it, and do not reject [chain]. */
    private fun missed(
        anchor: Ca,
        sub: Ca,
        chain: List<X509Certificate>,
        trust: X509ExtendedTrustManager,
    ): List<String> {
        val missed = ArrayList<String>()
        for (rule in listOf(Rule.DENYLIST, Rule.ONECRL, Rule.CRLSET)) {
            started(rule, anchor.certificate).use {
                if (it.evaluate(chain, null, trust) !is Verdict.Rejected) missed += "$rule, anchor"
            }
            // The unrelated anchor in the same store.
            started(rule, stranger.certificate).use {
                assertIs<Verdict.Accepted>(it.evaluate(chain, null, trust), "$rule, unrelated")
            }
        }
        val serials = listOf(sub.certificate.serialNumber.toByteArray())
        val serial = crlSet(sha256(anchor.keys.public.encoded), serials, emptyList())
        started(null).use {
            it.publishGeneration(Dataset.CRLSET, generation(serial))
            if (it.evaluate(chain, null, trust) !is Verdict.Rejected) missed += "CRLSET, serial"
        }
        return missed
    }
}

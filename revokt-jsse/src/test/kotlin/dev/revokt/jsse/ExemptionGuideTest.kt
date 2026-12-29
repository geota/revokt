// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.CompiledExemption
import dev.revokt.CrliteChannel
import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.HttpFetcher
import dev.revokt.KotlinRevocationEngine
import dev.revokt.PathReason
import dev.revokt.RevoktCertificateException
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.SignatureVerifier
import dev.revokt.Verdict
import dev.revokt.VerifyResult
import dev.revokt.engine.generation.DatasetGeneration
import org.junit.jupiter.api.Timeout
import java.io.IOException
import java.net.Socket
import java.security.cert.X509Certificate
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLException
import javax.net.ssl.SSLSocket
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertSame
import kotlin.test.assertTrue

private object ExemptionGuide : GuidePage("docs/guide/exemptions.md")

/** docs/guide/exemptions.md does what it says: its JSON and Kotlin are read from the page and run on real chains. */
@Timeout(value = 120, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class ExemptionGuideTest : GuideFixtures() {
    private val otherRoot = ca("Other Private Root", null, keys = rsaLeafKeys)

    /** The company's root again: its name and its key, in another certificate. */
    private val renewedRoot = ca(privateRoot.name, null, keys = privateRoot.keys)
    private val trusted = platform(privateRoot, otherRoot)
    private val company = ca("Company CA", privateRoot).let { listOf(leaf(it), it.certificate) }
    private val other = ca("Other CA", otherRoot).let { listOf(leaf(it), it.certificate) }

    /** The page's JSON with the root's own hash for the made-up one, as the page says to do. */
    private val companyJson =
        ExemptionGuide.json("company-ca").replace("0123456789abcdef".repeat(4), hash(privateRoot))

    private fun hash(root: Ca): String = hex(sha256(root.certificate.encoded))

    /** revokt under exactly [policy], with a CRLite generation of now that makes [rule] fire for every key. */
    private fun answering(
        rule: Rule,
        policy: RevoktPolicy = RevoktPolicy.DEFAULT,
        feed: Boolean = true,
        configure: Revokt.Builder.() -> Unit = {},
    ): Revokt =
        starting {
            // STRICT asks for a seed; the generation below then takes its place.
            channel(CrliteChannel.COMPAT)
            revocationEngine(KotlinRevocationEngine())
            seed(ScriptedSeed({ TestSeed.bytes }).source)
            if (feed) remoteSettings(TestSeed.remoteSettings)
            http(HttpFetcher { throw IOException("offline") })
            configure()
        }.also {
            val now = System.currentTimeMillis()
            val held = DatasetGeneration("crlite-1", Freshness.RECORD_LAST_MODIFIED, false, now, null, false, true)
            val answer = if (rule == Rule.NO_SCTS) CrliteQueryResult.NO_SCTS else CrliteQueryResult.NOT_ENROLLED
            it.publishGeneration(Dataset.CRLITE, held.copy(crlite = answeringHandle("crlite-1") { answer }))
            if (rule == Rule.ISSUER_UNKNOWN_TO_MOZILLA) it.installPreload("$now", listOf(publicP256Ca[1]))
            it.policy = policy
            assertSame(policy, it.policy)
        }

    private val answers = listOf(Rule.NO_SCTS, Rule.NOT_ENROLLED, Rule.ISSUER_UNKNOWN_TO_MOZILLA)

    @Test
    fun `every block of the guide is an exemption, its JSON or tested Kotlin`() {
        assertEquals(setOf("company-ca", "platform-only"), ExemptionGuide.conditions.keys)
        for ((name, both) in ExemptionGuide.conditions) {
            val exemption = CompiledExemption.parse(both.json)
            assertEquals(both.json, exemption.toJson(), name)
            assertEquals("CompiledExemption(${both.cel})", exemption.toString(), name)
        }
        assertEquals(setOf("company", "platform", "watch", "compare"), ExemptionGuide.snippets.keys)
        for ((name, both) in ExemptionGuide.snippets) assertEquals(both.second, both.first, name)
        val languages = ExemptionGuide.blocks.map { it.language }.toSet()
        assertEquals(setOf("cel", "json", "kotlin", "sh"), languages)
    }

    @Test
    fun `the company's CA works for the company's hosts alone, under STRICT`() {
        for (rule in answers) {
            answering(rule, strictExceptCompany(companyJson)).use { revokt ->
                assertIs<Verdict.Accepted>(revokt.evaluate(company, "git.corp.example", trusted))
                assertIs<Verdict.Accepted>(revokt.evaluate(company, "corp.example", trusted))
                for ((chain, host) in listOf(
                    company to "corp.example.test",
                    company to null,
                    company to "192.0.2.1",
                    other to "git.corp.example",
                )) {
                    assertEquals(rule, assertIs<Verdict.Rejected>(revokt.evaluate(chain, host, trusted), "$host").rule)
                }
            }
            answering(rule, RevoktPolicy.STRICT).use { revokt ->
                assertEquals(rule, assertIs<Verdict.Rejected>(revokt.evaluate(company, "corp.example", trusted)).rule)
            }
        }
    }

    @Test
    fun `a root that is renewed needs its own hash, and one list can hold both`() {
        assertEquals(privateRoot.certificate.publicKey, renewedRoot.certificate.publicKey)
        assertNotEquals(hash(privateRoot), hash(renewedRoot))
        // The same servers, on a device that holds the new root alone.
        val moved = platform(renewedRoot)
        val renewed = companyJson.replace(hash(privateRoot), hash(renewedRoot))
        val both = listOf(hash(privateRoot), hash(renewedRoot)).sorted().joinToString("\",\"")
        val list = companyJson.replace("[[\"${hash(privateRoot)}\"]]", "[[\"$both\"]]")
        for ((json, works) in mapOf(companyJson to false, renewed to true, list to true)) {
            answering(Rule.NOT_ENROLLED, strictExceptCompany(json)).use { revokt ->
                assertEquals(works, revokt.evaluate(company, "git.corp.example", moved) is Verdict.Accepted, json)
            }
        }
    }

    /** The rule a handshake with a server of [chain] ends with, for a client that asks for [host]; null when it completes. */
    private fun handshake(
        revokt: Revokt,
        chain: List<X509Certificate>,
        host: String,
    ): Rule? {
        var rule: Rule? = null
        serving(chain) { port ->
            val socket = Socket("127.0.0.1", port).apply { soTimeout = 30_000 }
            (revokt.sslContext(trusted).socketFactory.createSocket(socket, host, port, true) as SSLSocket).use {
                try {
                    it.startHandshake()
                    assertEquals(1, it.inputStream.read())
                } catch (e: SSLException) {
                    val causes = generateSequence<Throwable>(e) { t -> t.cause }
                    rule =
                        causes
                            .filterIsInstance<RevoktCertificateException>()
                            .first()
                            .verdict
                            ?.rule
                }
            }
        }
        return rule
    }

    @Test
    fun `a public server cannot use an expired certificate of the company's root, over TLS`() {
        val public = ca("Public Issuing CA", otherRoot)
        val crossed = ca(public.name, privateRoot, keys = public.keys, days = EXPIRED).certificate
        val server = leaf(public)
        val attack = listOf(server, crossed, public.certificate)
        assertTrue(accepts(trusted, attack))
        // With Mozilla's feed revokt looks for a path in date past the expired one, and without it does not.
        for (feed in listOf(true, false)) {
            answering(Rule.NOT_ENROLLED, strictExceptCompany(companyJson), feed).use { revokt ->
                val honest = listOf(server, public.certificate)
                assertEquals(null, handshake(revokt, company, "git.corp.example"))
                assertEquals(Rule.NOT_ENROLLED, handshake(revokt, company, "corp.example.test"))
                assertEquals(Rule.NOT_ENROLLED, handshake(revokt, honest, "git.corp.example"))
                assertEquals(Rule.NOT_ENROLLED, handshake(revokt, attack, "git.corp.example"), "feed: $feed")
            }
        }
    }

    /** Verifies nothing, so that only the platform finds the path. */
    private val blind =
        object : SignatureVerifier {
            override fun verify(
                sigAlg: ByteArray,
                spki: ByteArray,
                message: ByteArray,
                signature: ByteArray,
            ): VerifyResult = VerifyResult.INVALID

            override fun unsupportedOids(): Set<String> = emptySet()
        }

    @Test
    fun `a chain that only the platform completed works for the company's hosts alone`() {
        starting {
            signatureVerifier(blind)
            pkixFallback(false)
            policy =
                needingPath(ExemptionGuide.json("platform-only"))
                    .newBuilder()
                    .requiredDatasets(emptySet())
                    .build()
        }.use { revokt ->
            val lifted = revokt.evaluate(company, "git.corp.example", trusted)
            assertEquals(PathReason.PLATFORM_ONLY, lifted.path.reason)
            assertIs<Verdict.Accepted>(lifted)
            for (host in listOf("corp.example.test", null)) {
                val refused = assertIs<Verdict.Rejected>(revokt.evaluate(company, host, trusted), "$host")
                assertEquals(Rule.NO_ISSUER, refused.rule)
            }
        }
    }

    @Test
    fun `watching changes nothing and reports the host and the rules the exemption lifts`() {
        val reports = LinkedBlockingQueue<Pair<String?, List<Rule>>>()
        val executor = Executors.newSingleThreadExecutor()
        answering(Rule.NOT_ENROLLED) { shadowPolicy = strictExceptCompany(companyJson) }.use { revokt ->
            revokt.addListener(Lifted { host, rules -> reports += host to rules }, executor)
            for ((chain, host) in listOf(other to "other.example", company to "git.corp.example")) {
                assertIs<Verdict.Accepted>(revokt.evaluate(chain, host, trusted))
            }
            assertEquals("git.corp.example" to listOf(Rule.NOT_ENROLLED), reports.poll(30, TimeUnit.SECONDS))
        }
        executor.shutdown()
        assertTrue(executor.awaitTermination(30, TimeUnit.SECONDS))
        assertTrue(reports.isEmpty(), "$reports")
    }
}

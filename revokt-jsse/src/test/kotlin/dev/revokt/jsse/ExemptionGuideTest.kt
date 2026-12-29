// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.CompiledExemption
import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.PathReason
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.SignatureVerifier
import dev.revokt.Verdict
import dev.revokt.VerifyResult
import dev.revokt.engine.generation.DatasetGeneration
import org.junit.jupiter.api.Timeout
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

private object ExemptionGuide : GuidePage("docs/guide/exemptions.md")

/** docs/guide/exemptions.md does what it says: its JSON and Kotlin are read from the page and run on real chains. */
@Timeout(value = 120, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class ExemptionGuideTest : GuideFixtures() {
    private val otherRoot = ca("Other Private Root", null, keys = rsaLeafKeys)
    private val trusted = platform(privateRoot, otherRoot)
    private val company = ca("Company CA", privateRoot).let { listOf(leaf(it), it.certificate) }
    private val other = ca("Other CA", otherRoot).let { listOf(leaf(it), it.certificate) }

    /** The page's JSON with the root's own hash for the made-up one, as the page says to do. */
    private val companyJson =
        ExemptionGuide.json("company-ca").replace("0123456789abcdef".repeat(4), hash(privateRoot))

    private fun hash(root: Ca): String = hex(sha256(root.certificate.encoded))

    /** revokt under [policy], with a CRLite generation of now that answers [answer] for every key. */
    private fun answering(
        answer: CrliteQueryResult,
        policy: RevoktPolicy = RevoktPolicy.DEFAULT,
        configure: Revokt.Builder.() -> Unit = {},
    ): Revokt =
        starting {
            revocationEngine(NotEnrolledEngine())
            configure()
        }.also {
            val now = System.currentTimeMillis()
            val held = DatasetGeneration("crlite-1", Freshness.RECORD_LAST_MODIFIED, false, now, null, false, true)
            it.publishGeneration(Dataset.CRLITE, held.copy(crlite = answeringHandle("crlite-1") { answer }))
            // STRICT asks for a seed or a feed, which this instance has in the generation alone.
            it.policy = policy.newBuilder().requiredDatasets(emptySet()).build()
        }

    private val answers =
        mapOf(CrliteQueryResult.NOT_ENROLLED to Rule.NOT_ENROLLED, CrliteQueryResult.NO_SCTS to Rule.NO_SCTS)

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
        for ((answer, rule) in answers) {
            answering(answer, strictExceptCompany(companyJson)).use { revokt ->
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
            answering(answer, RevoktPolicy.STRICT).use { revokt ->
                assertEquals(rule, assertIs<Verdict.Rejected>(revokt.evaluate(company, "corp.example", trusted)).rule)
            }
        }
    }

    @Test
    fun `a root that is renewed needs its own hash, and one list can hold both`() {
        val renewed = companyJson.replace(hash(privateRoot), hash(otherRoot))
        val both = listOf(hash(privateRoot), hash(otherRoot)).sorted().joinToString("\",\"")
        val list = companyJson.replace("[[\"${hash(privateRoot)}\"]]", "[[\"$both\"]]")
        for ((json, works) in mapOf(companyJson to false, renewed to true, list to true)) {
            answering(CrliteQueryResult.NOT_ENROLLED, strictExceptCompany(json)).use { revokt ->
                assertEquals(works, revokt.evaluate(other, "git.corp.example", trusted) is Verdict.Accepted, json)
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
        answering(CrliteQueryResult.NOT_ENROLLED) { shadowPolicy = strictExceptCompany(companyJson) }.use { revokt ->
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

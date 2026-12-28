// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.jsse

import dev.revokt.DistrustCondition
import dev.revokt.RevoktCertificateException
import dev.revokt.Rule
import dev.revokt.Verdict
import org.junit.jupiter.api.Timeout
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** docs/guide/distrusting-keys.md does what it says: its blocks are read from the page and run on real chains. */
@Timeout(value = 300, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class GuideExamplesTest : GuideFixtures() {
    private val chains =
        mapOf(
            "P-256 CA under a public root" to publicP256Ca,
            "P-256 public root" to p256Root,
            "P-256 CA under your private root" to privateP256Ca,
            "only the server's own key is P-256" to p256Leaf,
            "no P-256" to clean,
        )

    @Test
    fun `every block of the guide is a condition, its JSON or tested Kotlin`() {
        assertEquals(setOf("cel", "json", "kotlin"), Guide.blocks.map { it.language }.toSet())
        assertEquals(listOf("p256-issuers", "p256-any-issuer", "p256-anywhere"), Guide.conditions.keys.toList())
        for ((name, c) in Guide.conditions) {
            val parsed = DistrustCondition.parse(c.json)
            assertEquals(c.json, parsed.toJson(), name)
            val shown = c.cel.replace("\"", "\\\"")
            assertTrue("\"expression\":\"$shown\"," in c.json, "$name: the JSON names another expression")
        }
        assertEquals(setOf("watch", "listen", "enforce", "exempt", "explain", "check"), Guide.snippets.keys)
        for ((name, both) in Guide.snippets) assertEquals(both.second, both.first, name)
    }

    @Test
    fun `each condition refuses the servers the guide's table says`() {
        val rows = Guide.lines.filter { it.startsWith("| ") }.map { row -> row.split("|").map { it.trim(' ', '`') } }
        val head = rows.single { it[1] == "Server's chain" }
        for ((column, name) in head.withIndex().filter { it.value in Guide.conditions }) {
            starting { policy = policy.newBuilder().distrustWhen(DistrustCondition.parse(Guide.json(name))).build() }
                .use { revokt ->
                    for ((server, chain) in chains) {
                        val expected = rows.single { it[1] == server }[column]
                        val verdict = revokt.evaluate(chain, null, platform)
                        assertEquals(
                            expected,
                            if (verdict is Verdict.Rejected) "refused" else "works",
                            "$name: $server",
                        )
                        assertEquals(expected == "refused", Rule.POLICY in verdict.rules, "$name: $server")
                    }
                }
        }
        assertEquals(Guide.conditions.size + 3, head.size, "a column for each condition")
        starting().use { revokt ->
            for ((server, chain) in chains) assertIs<Verdict.Accepted>(revokt.evaluate(chain, null, platform), server)
        }
    }

    @Test
    fun `watching refuses nothing and reports the server`() {
        val reports = LinkedBlockingQueue<Set<Rule>>()
        val executor = Executors.newSingleThreadExecutor()
        starting { watch(Guide.json("p256-issuers")) }.use { revokt ->
            revokt.addListener(NewRefusals { _, rules -> reports += rules }, executor)
            for (chain in listOf(clean, privateP256Ca, p256Leaf, publicP256Ca)) {
                assertIs<Verdict.Accepted>(revokt.evaluate(chain, null, platform))
            }
            assertTrue(Rule.POLICY in assertNotNull(reports.poll(30, TimeUnit.SECONDS)))
            assertEquals(1, revokt.status().shadowWouldRejects[Rule.POLICY])
        }
        executor.shutdown()
        assertTrue(executor.awaitTermination(30, TimeUnit.SECONDS))
        assertTrue(reports.isEmpty(), "$reports")
    }

    @Test
    fun `a condition watched from the start lets a private CA through, and a first one set late does not`() {
        val json = Guide.json("p256-issuers")
        for (watched in listOf(true, false)) {
            starting { if (watched) watch(json) }.use { revokt ->
                enforce(revokt, json)
                assertIs<Verdict.Rejected>(revokt.evaluate(publicP256Ca, null, platform))
                assertEquals(watched, revokt.evaluate(privateP256Ca, null, platform) is Verdict.Accepted)
            }
        }
    }

    @Test
    fun `an exempt private CA works, and a public one is still refused`() {
        starting().use { revokt ->
            for (name in Guide.conditions.keys) {
                enforce(revokt, Guide.json(name))
                revokt.policy = revokt.policy.trusting(privateRoot.certificate)
                assertIs<Verdict.Accepted>(revokt.evaluate(privateP256Ca, null, platform), name)
                assertIs<Verdict.Rejected>(revokt.evaluate(publicP256Ca, null, platform), name)
            }
        }
    }

    @Test
    fun `a refused connection carries the text the guide shows, and is told from another failure`() {
        starting().use { revokt ->
            enforce(revokt, Guide.json("p256-anywhere"))
            serving(p256Leaf) { port ->
                val failure = assertNotNull(connect(revokt.sslContext(platform), port))
                assertTrue(refusedByCondition(failure))
                val cause =
                    generateSequence<Throwable>(
                        failure,
                    ) { it.cause }.filterIsInstance<RevoktCertificateException>()
                assertTrue(Guide.lines.any { "`${cause.first().message}`" in it }, cause.first().message)
            }
            serving(listOf(leaf(ca("Unknown Root", null)))) { port ->
                assertFalse(refusedByCondition(assertNotNull(connect(revokt.sslContext(platform), port))))
            }
        }
    }
}

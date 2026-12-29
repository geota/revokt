// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.jsse

import dev.revokt.DistrustCondition
import dev.revokt.RevoktCertificateException
import dev.revokt.Rule
import dev.revokt.Verdict
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.security.cert.X509Certificate
import java.util.Base64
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

    private val p256 = listOf("p256-issuers", "p256-any-issuer", "p256-anywhere")

    @Test
    fun `every block of the guide is a condition, its JSON, a tested command or tested Kotlin`() {
        assertEquals(setOf("cel", "json", "sh", "kotlin"), Guide.blocks.map { it.language }.toSet())
        assertEquals(p256 + "blocked-key", Guide.conditions.keys.toList())
        assertEquals(setOf("hash"), Guide.commands.keys)
        for ((name, c) in Guide.conditions) {
            val parsed = DistrustCondition.parse(c.json)
            assertEquals(c.json, parsed.toJson(), name)
            val shown = c.cel.replace("\"", "\\\"")
            assertTrue("\"expression\":\"$shown\"," in c.json, "$name: the JSON names another expression")
        }
        assertEquals(setOf("hash", "watch", "listen", "enforce", "exempt", "explain", "check"), Guide.snippets.keys)
        for ((name, both) in Guide.snippets) assertEquals(both.second, both.first, name)
    }

    @Test
    fun `each P-256 condition refuses the servers the guide's table says`() {
        val rows = Guide.lines.filter { it.startsWith("| ") }.map { row -> row.split("|").map { it.trim(' ', '`') } }
        val head = rows.single { it[1] == "Server's chain" }
        for ((column, name) in head.withIndex().filter { it.value in p256 }) {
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
        assertEquals(p256.size + 3, head.size, "a column for each condition")
        starting().use { revokt ->
            for ((server, chain) in chains) assertIs<Verdict.Accepted>(revokt.evaluate(chain, null, platform), server)
        }
    }

    /** The guide's condition for one CA's key, with the hash of [ca]'s in place of the made-up one. */
    private fun blocking(ca: X509Certificate): String {
        val shown = Regex("[0-9a-f]{64}").findAll(Guide.json("blocked-key")).map { it.value }.toList()
        assertEquals(listOf(shown[0], shown[0]), shown, "one hash, in the expression and in the table")
        return Guide.json("blocked-key").replace(shown.first(), keyHash(ca))
    }

    @Test
    fun `a blocked CA key refuses every server below it, under a new certificate too, and no other`() {
        starting().use { revokt ->
            val blocked = ca("Blocked CA", publicRoot, keys = rsaKeys())
            val renewed = ca("Blocked CA", publicRoot, keys = blocked.keys).certificate
            assertFalse(
                renewed.encoded.contentEquals(blocked.certificate.encoded),
                "another certificate of the same key",
            )
            val server = leaf(blocked, keys = rsaLeafKeys)
            enforce(revokt, blocking(blocked.certificate))
            for (issuer in listOf(blocked.certificate, renewed)) {
                val verdict = assertIs<Verdict.Rejected>(revokt.evaluate(listOf(server, issuer), null, platform))
                assertEquals(setOf(Rule.POLICY), verdict.rules)
            }
            for (chain in listOf(clean, publicP256Ca, privateP256Ca)) {
                assertIs<Verdict.Accepted>(revokt.evaluate(chain, null, platform))
            }
            // A root, which the server does not send.
            enforce(revokt, blocking(publicRoot.certificate))
            assertIs<Verdict.Rejected>(revokt.evaluate(clean, null, platform))
            assertIs<Verdict.Accepted>(revokt.evaluate(privateP256Ca, null, platform))
        }
    }

    @Test
    fun `the guide's command prints the hash its Kotlin gives`(
        @TempDir dir: File,
    ) {
        val found =
            System
                .getenv("PATH")
                .orEmpty()
                .split(File.pathSeparator)
                .any { File(it, "openssl").canExecute() }
        assumeTrue(found && File("/bin/sh").canExecute(), "no openssl here")
        for (ca in listOf(publicRoot.certificate, publicP256Ca[1])) {
            val pem = Base64.getMimeEncoder().encodeToString(ca.encoded)
            dir.resolve("ca.pem").writeText("-----BEGIN CERTIFICATE-----\n$pem\n-----END CERTIFICATE-----\n")
            val run = ProcessBuilder("/bin/sh", "-c", Guide.commands.getValue("hash")).directory(dir).start()
            val printed = run.inputStream.bufferedReader().readText()
            assertTrue(run.waitFor(30, TimeUnit.SECONDS))
            assertEquals(keyHash(ca), printed.trim().substringAfterLast(' '))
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
            for (name in p256) {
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

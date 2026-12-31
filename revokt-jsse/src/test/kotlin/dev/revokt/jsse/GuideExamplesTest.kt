// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.jsse

import dev.revokt.DistrustCondition
import dev.revokt.RevoktCertificateException
import dev.revokt.Rule
import dev.revokt.Verdict
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.net.Socket
import java.security.KeyPair
import java.security.cert.X509Certificate
import java.security.interfaces.RSAPublicKey
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLEngine
import javax.net.ssl.X509ExtendedTrustManager
import javax.net.ssl.X509TrustManager
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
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
    fun `every block of the guide is a condition, its JSON or tested Kotlin`() {
        assertEquals(setOf("cel", "json", "kotlin"), Guide.blocks.map { it.language }.toSet())
        assertEquals(
            p256 + "blocked-key" + "root-from-a-day" + "short-rsa" + "long-lived" + "one-host" + "company-root",
            Guide.conditions.keys.toList(),
        )
        for ((name, c) in Guide.conditions) {
            val parsed = DistrustCondition.parse(c.json)
            assertEquals(c.json, parsed.toJson(), name)
            val shown = c.cel.replace("\"", "\\\"")
            assertTrue("\"expression\":\"$shown\"," in c.json, "$name: the JSON names another expression")
        }
        val snippets = setOf("hash", "watch", "listen", "enforce", "exempt", "explain", "check", "unchecked")
        assertEquals(snippets, Guide.snippets.keys)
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
                        assertEquals(
                            expected == "refused",
                            Rule.DISTRUST_CONDITION in verdict.firedRules,
                            "$name: $server",
                        )
                    }
                }
        }
        assertEquals(p256.size + 3, head.size, "a column for each condition")
        starting().use { revokt ->
            for ((server, chain) in chains) assertIs<Verdict.Accepted>(revokt.evaluate(chain, null, platform), server)
        }
    }

    @TempDir
    lateinit var dir: File

    private fun pem(certificate: X509Certificate): String {
        val text = Base64.getMimeEncoder().encodeToString(certificate.encoded)
        return "-----BEGIN CERTIFICATE-----\n$text\n-----END CERTIFICATE-----\n"
    }

    /** The guide's hash of [ca]'s key, from a file. */
    private fun keyHash(ca: X509Certificate): String = keyHash(dir.resolve("ca.pem").apply { writeText(pem(ca)) })

    /** The guide's condition for one CA's key, or the one [name]d, with the hash of [ca]'s in place of the made-up one. */
    private fun blocking(
        ca: X509Certificate,
        name: String = "blocked-key",
    ): String {
        val shown = Regex("[0-9a-f]{64}").findAll(Guide.json(name)).map { it.value }.toList()
        assertEquals(listOf(shown[0], shown[0]), shown, "one hash, in the expression and in the table")
        return Guide.json(name).replace(shown.first(), keyHash(ca))
    }

    /** From [day] days after [date] at midnight UTC until some days from now. */
    private fun from(
        date: String,
        day: Long,
    ): LongRange = Duration.between(Instant.now(), Instant.parse("${date}T00:00:00Z")).toDays() + day..CURRENT.last

    /** That the guide's condition [json] refuses exactly the chains of [refused], for the condition alone. */
    private fun assertRefuses(
        json: String,
        refused: List<List<X509Certificate>>,
        works: List<List<X509Certificate>>,
        host: String? = null,
    ) = starting { policy = policy.newBuilder().distrustWhen(DistrustCondition.parse(json)).build() }.use { revokt ->
        for ((i, chain) in refused.withIndex()) {
            assertEquals(
                setOf(Rule.DISTRUST_CONDITION),
                assertIs<Verdict.Rejected>(revokt.evaluate(chain, host, platform), "$host, $i").firedRules,
            )
        }
        for ((i, chain) in works.withIndex()) {
            assertIs<Verdict.Accepted>(revokt.evaluate(chain, host, platform), "$host, $i")
        }
    }

    @Test
    fun `a root is refused for certificates from a day on, and no other root is`() {
        val (_, issuer) = clean
        val ca = ca("New Public CA", publicRoot, keys = rsaKeys())
        val other = ca("New Private CA", privateRoot, keys = rsaKeys())

        fun server(
            under: Ca,
            day: Long,
        ) = listOf(leaf(under, keys = rsaLeafKeys, days = from("2026-10-01", day)), under.certificate)
        assertRefuses(
            blocking(publicRoot.certificate, "root-from-a-day"),
            refused = listOf(clean, server(ca, 2)),
            works = listOf(server(ca, -2), server(other, 2), privateP256Ca),
        )
        // The hash is the root's, not that of a CA below it.
        assertRefuses(blocking(issuer, "root-from-a-day"), refused = emptyList(), works = listOf(clean))
    }

    @Test
    fun `a short RSA key is refused, a server's and a CA's`() {
        val short = rsaKeys(bits = 2_047)
        val good = ca("Public RSA CA", publicRoot, keys = rsaLeafKeys)
        val weak = ca("Short CA", publicRoot, keys = short)
        assertRefuses(
            Guide.json("short-rsa"),
            refused = listOf(listOf(leaf(good, keys = short), good.certificate), listOf(leaf(weak), weak.certificate)),
            works = listOf(clean, publicP256Ca, p256Leaf),
        )
        // The same under pkcs-1, one arc short of rsaEncryption, which the JDK reads as an RSA key.
        val algorithm = Der.seq(Der.oid("1.2.840.113549.1.1"), Der.NULL)

        fun renamed(keys: KeyPair) = KeyPair(Rewritten(keys.public as RSAPublicKey, algorithm), keys.private)
        val hidden = ca("Hidden CA", publicRoot, keys = renamed(short))
        val long = ca("Long CA", publicRoot, keys = renamed(rsaKeys()))
        assertEquals(2_047, (hidden.certificate.publicKey as RSAPublicKey).modulus.bitLength())
        starting().use { revokt ->
            enforce(revokt, Guide.json("short-rsa"))
            for (chain in listOf(
                listOf(leaf(good, keys = renamed(short)), good.certificate),
                listOf(leaf(hidden), hidden.certificate),
            )) {
                assertTrue(accepts(platform, chain), "the JDK accepts it")
                // The leaf's key is outside CRLite's profile too, which DEFAULT allows.
                val v = assertIs<Verdict.Rejected>(revokt.evaluate(chain, null, platform))
                assertEquals(Rule.DISTRUST_CONDITION, v.rejectingRule)
            }
            assertIs<Verdict.Accepted>(revokt.evaluate(listOf(leaf(long), long.certificate), null, platform))
        }
    }

    @Test
    fun `a new certificate valid for over 200 days is refused under a public root`() {
        val public = ca("Public RSA CA", publicRoot, keys = rsaLeafKeys)
        val private = ca("Private RSA CA", privateRoot, keys = rsaLeafKeys)

        fun server(
            under: Ca,
            days: LongRange,
            endsEarlier: Long = 0,
        ) = listOf(leaf(under, keys = rsaLeafKeys, days = days, endsEarlier = endsEarlier), under.certificate)
        assertRefuses(
            Guide.json("long-lived"),
            // 200 days from the start to the end are one second over the limit, which counts both.
            refused = listOf(server(public, -1L..199L)),
            works =
                listOf(
                    server(public, -1L..199L, endsEarlier = 1),
                    server(private, -1L..397L),
                    server(public, from("2026-03-15", -2)),
                    clean,
                ),
        )
    }

    @Test
    fun `one host works under its own root only, and other hosts under any`() {
        val json = blocking(privateRoot.certificate, "one-host")
        // No host: any, so this one's too.
        for (host in listOf("api.example.com", "API.Example.com.", null)) {
            assertRefuses(json, refused = listOf(clean, p256Root), works = listOf(privateP256Ca), host = host)
        }
        for (host in listOf("www.example.com", "x.api.example.com", "192.0.2.1")) {
            assertRefuses(json, refused = emptyList(), works = listOf(clean, p256Root, privateP256Ca), host = host)
        }
    }

    @Test
    fun `a company's root works for the company's hosts only, and other roots for any`() {
        val json = blocking(privateRoot.certificate, "company-root")
        for (host in listOf("corp.example", "a.b.corp.example")) {
            assertRefuses(json, refused = emptyList(), works = listOf(clean, privateP256Ca), host = host)
        }
        for (host in listOf("www.example.com", "evilcorp.example", "192.0.2.1", null)) {
            assertRefuses(json, refused = listOf(privateP256Ca), works = listOf(clean, p256Root), host = host)
        }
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
                assertEquals(setOf(Rule.DISTRUST_CONDITION), verdict.firedRules)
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

    /** This key under another [algorithm] identifier, as some certificates have it. */
    private class Rewritten(
        private val key: RSAPublicKey,
        private val algorithm: ByteArray,
    ) : RSAPublicKey by key {
        override fun getEncoded(): ByteArray =
            Der.seq(algorithm, key.encoded.let { it.copyOfRange(RSA_ALGORITHM_END, it.size) })
    }

    @Test
    fun `the guide's hash is the one revokt matches, of the key's bytes as the certificate has them`() {
        val keys = rsaKeys()
        val algorithms =
            listOf(
                Der.seq(Der.oid("1.2.840.113549.1.1.1")), // without its NULL
                Der.seq(Der.oid("2.5.8.1.1"), Der.NULL), // X.509's own `rsa`
            )
        val written = algorithms.map { KeyPair(Rewritten(keys.public as RSAPublicKey, it), keys.private) }
        val issuers = (listOf(keys) + written).map { ca("Blocked CA", publicRoot, keys = it) }
        val hashes = issuers.map { keyHash(it.certificate) }
        assertEquals(issuers.map { hex(sha256(it.keys.public.encoded)) }, hashes)
        assertEquals(issuers.size, hashes.toSet().size, "each encoding has its own hash")
        val server = leaf(issuers[0], keys = rsaLeafKeys)
        starting().use { revokt ->
            for (blocked in issuers) {
                enforce(revokt, blocking(blocked.certificate))
                val refused =
                    issuers.filter {
                        Rule.DISTRUST_CONDITION in
                            revokt.evaluate(listOf(server, it.certificate), null, platform).firedRules
                    }
                assertEquals(listOf(blocked), refused)
            }
        }
    }

    @Test
    fun `the guide's hash fails for a file that is not one certificate`() {
        val file = dir.resolve("ca.pem")
        for (text in listOf("", "no certificate", pem(clean[0]) + pem(clean[1]), pem(clean[1]).replace("MII", "MIJ"))) {
            file.writeText(text)
            assertFails(text.take(40)) { keyHash(file) }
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
            assertTrue(Rule.DISTRUST_CONDITION in assertNotNull(reports.poll(30, TimeUnit.SECONDS)))
            assertEquals(1, revokt.counters().shadowWouldRejects[Rule.DISTRUST_CONDITION])
        }
        executor.shutdown()
        assertTrue(executor.awaitTermination(30, TimeUnit.SECONDS))
        assertTrue(reports.isEmpty(), "$reports")
    }

    @Test
    fun `a condition lets a private CA through, watched from the start or first set late`() {
        val json = Guide.json("p256-issuers")
        for (watched in listOf(true, false)) {
            starting { if (watched) watch(json) }.use { revokt ->
                enforce(revokt, json)
                assertIs<Verdict.Rejected>(revokt.evaluate(publicP256Ca, null, platform))
                assertIs<Verdict.Accepted>(revokt.evaluate(privateP256Ca, null, platform), "watched: $watched")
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

    /** Accepts any chain, as a platform would that finds the CA a server leaves out. It trusts [platform]'s roots. */
    private class FindsIssuers(
        private val platform: X509TrustManager,
    ) : X509ExtendedTrustManager() {
        override fun checkServerTrusted(
            chain: Array<X509Certificate>,
            authType: String,
        ) = Unit

        override fun checkServerTrusted(
            chain: Array<X509Certificate>,
            authType: String,
            socket: Socket?,
        ) = Unit

        override fun checkServerTrusted(
            chain: Array<X509Certificate>,
            authType: String,
            engine: SSLEngine?,
        ) = Unit

        override fun checkClientTrusted(
            chain: Array<X509Certificate>,
            authType: String,
        ) = error("a client")

        override fun checkClientTrusted(
            chain: Array<X509Certificate>,
            authType: String,
            socket: Socket?,
        ) = error("a client")

        override fun checkClientTrusted(
            chain: Array<X509Certificate>,
            authType: String,
            engine: SSLEngine?,
        ) = error("a client")

        override fun getAcceptedIssuers(): Array<X509Certificate> = platform.acceptedIssuers
    }

    @Test
    fun `a server revokt cannot check is refused until the app allows it, and then a P-256 CA can hide`() {
        val finds = FindsIssuers(platform)
        starting().use { revokt ->
            enforce(revokt, Guide.json("p256-issuers"))
            val hidden = publicP256Ca.take(1)
            val verdict = assertIs<Verdict.Rejected>(revokt.evaluate(hidden, null, finds))
            assertEquals(Rule.DISTRUST_CONDITION_UNCHECKED, verdict.rejectingRule)
            revokt.policy = revokt.policy.connectingUnchecked()
            assertIs<Verdict.Accepted>(revokt.evaluate(hidden, null, finds))
            assertIs<Verdict.Rejected>(revokt.evaluate(publicP256Ca, null, finds))
            assertFalse(isEnforcing(revokt))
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

    private companion object {
        /** The BIT STRING of a 2,048-bit RSA key with the exponent 65537. */
        const val RSA_ALGORITHM_END = 19
    }
}

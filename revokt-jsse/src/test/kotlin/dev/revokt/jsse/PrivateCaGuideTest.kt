// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.jsse

import dev.revokt.Enforcement
import dev.revokt.Exemption
import dev.revokt.RevoktCertificateException
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.jsse.OcspResponder.Answer
import org.junit.jupiter.api.Timeout
import java.security.cert.CertificateRevokedException
import java.security.cert.PKIXRevocationChecker.Option
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

private object PrivateCaGuide : GuidePage("docs/guide/private-ca.md")

/** docs/guide/private-ca.md does what it says: its Kotlin runs in real handshakes, against a responder on loopback. */
@Timeout(value = 120, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class PrivateCaGuideTest : ExemptionFixtures() {
    private val responder = OcspResponder()

    /** A responder that nobody reaches. */
    private val silent = OcspResponder().apply { close() }
    private val issuing = ca("Company CA", privateRoot, extra = listOf(responder.extension))
    private val server = leaf(issuing, responder.extension)
    private val soft = setOf(Option.SOFT_FAIL)

    init {
        responder.issuers += listOf(privateRoot, issuing)
    }

    @AfterTest
    fun stop() = responder.close()

    /** A context of its own, so that no session of another one is resumed. */
    private fun Revokt.asking(options: Set<Option> = emptySet()): SSLContext =
        sslContext(askingTheCa(privateRoot.certificate, options))

    /** Null when [context] completes a handshake with a server of [chain]. */
    private fun handshake(
        context: SSLContext,
        chain: List<X509Certificate> = listOf(server, issuing.certificate),
    ): SSLException? {
        var failure: SSLException? = null
        serving(chain) { failure = connect(context, it) }
        return failure
    }

    private inline fun <reified T> SSLException.cause(): T? =
        generateSequence<Throwable>(this) { it.cause }.filterIsInstance<T>().firstOrNull()

    private fun saying(answer: Answer): X509Certificate =
        leaf(issuing, responder.extension).also { responder.answers[it.serialNumber] = answer }

    /** The server's certificate for each row of the guide's table. */
    private val rows: Map<String, X509Certificate> =
        mapOf(
            "the certificate is good" to server,
            "the certificate is revoked" to saying(Answer.REVOKED),
            "nothing: it is down, or somebody blocks it" to leaf(issuing, silent.extension),
            "an HTTP error" to saying(Answer.HTTP_ERROR),
            "\"try later\"" to saying(Answer.TRY_LATER),
            "\"I do not know this certificate\" (`unknown`)" to saying(Answer.UNKNOWN),
            "\"I do not answer you\" (`unauthorized`)" to saying(Answer.UNAUTHORIZED),
            "an answer with a wrong signature" to saying(Answer.FORGED),
            "nobody to ask: the certificate has no address" to leaf(issuing),
        )

    @Test
    fun `every block of the guide is tested Kotlin`() {
        assertEquals(setOf("delegate"), PrivateCaGuide.snippets.keys)
        assertEquals(listOf("kotlin"), PrivateCaGuide.blocks.map { it.language })
        for ((name, both) in PrivateCaGuide.snippets) assertEquals(both.second, both.first, name)
    }

    @Test
    fun `each row of the guide's table is what the JDK does, and revokt's policy decides on what it let through`() {
        val table =
            PrivateCaGuide.lines
                .filter { it.startsWith("| ") }
                .map { row -> row.trim('|').split("|").map { it.trim() } }
        assertEquals(listOf("What the responder says", "As above", "With `SOFT_FAIL`"), table.first())
        assertEquals(rows.keys.toList(), table.drop(1).map { it[0] })
        val exempt =
            RevoktPolicy.STRICT
                .newBuilder()
                .exempt(Rule.NO_SCTS, Exemption.anchorCertIn(listOf(sha256(privateRoot.certificate.encoded))))
                .build()
        for (policy in listOf(RevoktPolicy.DEFAULT, RevoktPolicy.STRICT, exempt)) {
            // An instance for each cell: the number of delegates is limited.
            for ((row, hard, softly) in table.drop(1)) {
                answering(Rule.NO_SCTS, policy).use { it.decides(row, emptySet(), hard, policy) }
                answering(Rule.NO_SCTS, policy).use { it.decides(row, soft, softly, policy) }
            }
        }
    }

    private fun Revokt.decides(
        row: String,
        options: Set<Option>,
        says: String,
        policy: RevoktPolicy,
    ) {
        val name = "$row, $options"
        val failure = handshake(asking(options), listOf(rows.getValue(row), issuing.certificate))
        val refused = failure?.cause<RevoktCertificateException>()?.verdict?.rejectingRule
        if (says == "works") {
            assertEquals(Rule.NO_SCTS.takeIf { policy === RevoktPolicy.STRICT }, refused, name)
            assertEquals(refused == null, failure == null, "$name: $failure")
            assertEquals(1, counters().evaluations, name)
        } else {
            assertEquals("refused", says, name)
            assertNotNull(failure, name)
            assertNull(refused, name)
            assertEquals(0, counters().evaluations, name)
        }
    }

    @Test
    fun `a revoked certificate is refused whatever revokt is told, and revokt counts nothing`() {
        responder.answers[server.serialNumber] = Answer.REVOKED
        starting().use { revokt ->
            for (enforcement in Enforcement.entries) {
                revokt.enforcement = enforcement
                val failure = assertNotNull(handshake(revokt.asking(soft)), "$enforcement")
                assertNotNull(failure.cause<CertificateRevokedException>(), "$enforcement: $failure")
            }
            val counters = revokt.counters()
            assertEquals(0, counters.evaluations)
            assertTrue(counters.unevaluated.values.all { it == 0L }, "${counters.unevaluated}")
        }
    }

    @Test
    fun `the delegate trusts nothing but the private root`() {
        starting().use { revokt ->
            val failure = assertNotNull(handshake(revokt.asking(soft), clean))
            assertNull(failure.cause<RevoktCertificateException>())
            assertTrue(responder.asked.isEmpty())
        }
    }

    @Test
    fun `each full handshake names both certificates to the responder, and a resumed one asks nobody`() {
        val both = listOf(issuing.certificate.serialNumber, server.serialNumber)
        starting().use { revokt ->
            val context = revokt.asking()
            serving(listOf(server, issuing.certificate)) { port ->
                assertNull(connect(context, port))
                assertEquals(both, responder.asked.toList())
                responder.answers[server.serialNumber] = Answer.REVOKED
                assertNull(connect(context, port), "the session is resumed")
                assertEquals(both, responder.asked.toList())
                assertNotNull(connect(revokt.asking(), port))
                assertEquals(both + both, responder.asked.toList())
            }
        }
    }

    @Test
    fun `an issuing CA without a responder is refused, unless only the server's certificate is asked about`() {
        val unnamed = ca("Company CA 2", privateRoot)
        responder.issuers += unnamed
        val chain = listOf(leaf(unnamed, responder.extension), unnamed.certificate)
        starting().use { revokt ->
            for (options in listOf(emptySet(), soft)) {
                assertNotNull(handshake(revokt.asking(options), chain), "$options")
            }
            assertNull(handshake(revokt.asking(setOf(Option.ONLY_END_ENTITY)), chain))
            responder.answers[issuing.certificate.serialNumber] = Answer.REVOKED
            assertNotNull(handshake(revokt.asking()))
            assertNull(handshake(revokt.asking(setOf(Option.ONLY_END_ENTITY))))
        }
    }

    @Test
    fun `a stapled answer takes the place of the lookup for the server's certificate`() {
        // Asked directly, the responder would say good; the leaf of the first case has nobody to ask.
        val alone = leaf(issuing, silent.extension)
        for ((leaf, answer, works) in listOf(
            Triple(alone, Answer.GOOD, true),
            Triple(server, Answer.REVOKED, false),
            Triple(server, Answer.FORGED, false),
        )) {
            responder.asked.clear()
            val chain = listOf(leaf, issuing.certificate)
            starting().use { revokt ->
                val context = revokt.asking(if (works) emptySet() else soft)
                servingWithConscrypt(chain, "setOCSPResponse", responder.staple(leaf, answer)) { port ->
                    val failure = connect(context, port)
                    assertEquals(works, failure == null, "$answer: $failure")
                    if (answer ==
                        Answer.REVOKED
                    ) {
                        assertNotNull(failure?.cause<CertificateRevokedException>())
                    }
                }
            }
            assertEquals(listOf(issuing.certificate.serialNumber), responder.asked.toList(), "$answer")
        }
    }
}

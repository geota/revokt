// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.CrliteChannel
import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.HttpFetcher
import dev.revokt.KotlinRevocationEngine
import dev.revokt.RevoktCertificateException
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.engine.generation.DatasetGeneration
import java.io.IOException
import java.net.Socket
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLException
import javax.net.ssl.SSLSocket
import kotlin.test.assertEquals
import kotlin.test.assertSame

/** A company's private root, a root that nobody exempts, and a revokt in which one rule fires. */
open class ExemptionFixtures : GuideFixtures() {
    internal val otherRoot = ca("Other Private Root", null, keys = rsaLeafKeys)

    internal val trusted = platform(privateRoot, otherRoot)
    internal val company = ca("Company CA", privateRoot).let { listOf(leaf(it), it.certificate) }
    internal val other = ca("Other CA", otherRoot).let { listOf(leaf(it), it.certificate) }

    /** An issuer of [otherRoot]'s that the company's root once cross-signed too; that certificate has expired. */
    private val public = ca("Public Issuing CA", otherRoot)
    private val crossed = ca(public.name, privateRoot, keys = public.keys, days = EXPIRED).certificate
    private val server = leaf(public)
    internal val honest = listOf(server, public.certificate)

    /** What the platform takes for [honest], and revokt's first path for a chain to the company's root. */
    internal val attack = listOf(server, crossed, public.certificate)

    internal fun hash(root: Ca): String = hex(sha256(root.certificate.encoded))

    /**
     * revokt under exactly [policy], with a CRLite generation, or none, that makes [rule] fire for every key. With [feed] it has
     * Mozilla's feed as a source, though nothing of it but CRLite is loaded: the fetcher is offline and the seed holds no OneCRL.
     * So the source of the CT log list alone starts the search for a path in date.
     */
    internal fun answering(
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
            val made = if (rule == Rule.STALE) now - TimeUnit.DAYS.toMillis(40) else now
            val held = DatasetGeneration("crlite-1", Freshness.RECORD_LAST_MODIFIED, false, made, null, false, true)
            val answer =
                when (rule) {
                    Rule.NO_SCTS -> CrliteQueryResult.NO_SCTS
                    Rule.STALE -> CrliteQueryResult.NOT_REVOKED
                    else -> CrliteQueryResult.NOT_ENROLLED
                }
            it.publishGeneration(Dataset.CRLITE, held.copy(crlite = answeringHandle("crlite-1") { answer }))
            if (rule == Rule.ISSUER_UNKNOWN_TO_MOZILLA) it.installPreload("$now", listOf(publicP256Ca[1]))
            it.policy = policy
            assertSame(policy, it.policy)
            // Taken away last: a policy that rejects on NO_DATA is not taken without data.
            if (rule == Rule.NO_DATA) it.publishGeneration(Dataset.CRLITE, null)
        }

    /** The rule a handshake with a server of [chain] ends with, for a client that asks for [host]; null when it completes. */
    internal fun handshake(
        revokt: Revokt,
        chain: List<X509Certificate>,
        host: String,
    ): Rule? = refusal(revokt, chain, host)?.rejectingRule

    /** The verdict that refuses that handshake; null when it completes. */
    internal fun refusal(
        revokt: Revokt,
        chain: List<X509Certificate>,
        host: String,
    ): Verdict? {
        var refused: Verdict? = null
        serving(chain) { port ->
            val socket = Socket("127.0.0.1", port).apply { soTimeout = 30_000 }
            (revokt.sslContext(trusted).socketFactory.createSocket(socket, host, port, true) as SSLSocket).use {
                try {
                    it.startHandshake()
                    assertEquals(1, it.inputStream.read())
                } catch (e: SSLException) {
                    val causes = generateSequence<Throwable>(e) { t -> t.cause }
                    refused = checkNotNull(causes.filterIsInstance<RevoktCertificateException>().first().verdict)
                }
            }
        }
        return refused
    }
}

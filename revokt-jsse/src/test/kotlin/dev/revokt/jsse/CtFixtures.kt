// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.HttpFetcher
import dev.revokt.PlatformTrust
import dev.revokt.RevoktCertificateException
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.SystemAnchors
import dev.revokt.Verdict
import dev.revokt.engine.ct.CtLogRecords
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.json.Json
import dev.revokt.engine.json.JsonObject
import java.io.ByteArrayInputStream
import java.io.IOException
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.net.ssl.X509TrustManager
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.assertIs
import kotlin.test.assertTrue

/** Two invented CT logs of two operators, the list that names them, and SCTs they signed for real (spec §5.6, §5.7). */
open class CtFixtures : EvidenceFixtures() {
    private class Log(
        val operator: String,
    ) {
        val keys = keys()
        val id = sha256(keys.public.encoded)
    }

    private val logs = listOf(Log("Operator A"), Log("Operator B"))

    private val opened = ArrayList<Revokt>()

    @AfterTest
    fun closeAll() = opened.forEach { it.close() }

    /** An instance over [platform], of whose roots the JDK ships [shipped] alone, with a source of the list. */
    private fun building(
        platform: X509TrustManager,
        shipped: Ca,
        policy: RevoktPolicy,
        configure: Revokt.Builder.() -> Unit,
    ): Revokt =
        bare()
            .seed(ScriptedSeed({ TestSeed.bytes }).source)
            .remoteSettings(TestSeed.remoteSettings)
            .http(HttpFetcher { throw IOException("offline") })
            .policy(policy)
            .also {
                it.platformTrust =
                    object : PlatformTrust by JvmPlatformTrust() {
                        override fun defaultDelegate() = platform

                        override fun systemAnchors() = SystemAnchors.of(listOf(shipped.certificate), complete = true)
                    }
                it.pollTimer = PollTimer { _, _, _ -> null }
            }.apply(configure)
            .build()
            .also { opened += it }

    /** What [ask] gets from an instance whose first sync has not ended, so that the first list is awaited. */
    internal fun <T> awaitingTheList(
        platform: X509TrustManager,
        policy: RevoktPolicy,
        ask: (Revokt) -> T,
    ): T {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val held =
            HttpFetcher {
                entered.countDown()
                release.await(30, TimeUnit.SECONDS)
                throw IOException("offline")
            }
        val revokt = building(platform, root, policy) { http(held) }
        val starter = thread(isDaemon = true) { revokt.start() }
        try {
            assertTrue(entered.await(30, TimeUnit.SECONDS), "the first sync did not start")
            return ask(revokt)
        } finally {
            release.countDown()
            starter.join(30_000)
        }
    }

    /** The verdict that ended a connection with [failure]. */
    internal fun verdictOf(failure: Throwable?): Verdict? =
        generateSequence(failure) { it.cause }.filterIsInstance<RevoktCertificateException>().first().verdict

    /**
     * A started instance over [platform], of whose roots the JDK ships [shipped] alone. It has a source of the list, its
     * first sync has failed, and the list is there when [listed].
     */
    internal fun running(
        platform: X509TrustManager,
        shipped: Ca = root,
        listed: Boolean = true,
        policy: RevoktPolicy = RevoktPolicy.DEFAULT,
        configure: Revokt.Builder.() -> Unit = {},
    ): Revokt =
        building(platform, shipped, policy, configure).also {
            it.start()
            it.syncBlocking()
            if (listed) it.publishLogs()
        }

    /** The list of the two logs, as a sync that ended [ageMillis] ago left it. */
    internal fun Revokt.publishLogs(ageMillis: Long = 0) {
        val records =
            logs.mapIndexed { i, log ->
                val json =
                    """{"id":"log-$i","key":"${b64(log.keys.public.encoded)}","logID":"${b64(log.id)}",""" +
                        """"operator":"${log.operator}","admissible":true,"crlite_enrolled":true,"tiled":false}"""
                Json.parse(json.encodeToByteArray()) as JsonObject
            }
        val polled = System.currentTimeMillis() - ageMillis
        publishGeneration(
            Dataset.CT_LOGS,
            DatasetGeneration(
                "1",
                Freshness.LAST_VERIFIED_POLL,
                false,
                polled,
                null,
                false,
                true,
                signedTimestampMillis = polled,
                ctLogs = assertIs<CtLogRecords.Read.Logs>(CtLogRecords.read(records)).list,
            ),
        )
    }

    /** What the TLS extension carries for [leaf]: one SCT of each log, over the leaf itself. */
    internal fun tlsList(leaf: X509Certificate): ByteArray = list(TLS_ENTRY, prefixed(leaf.encoded, 3))

    /** [leaf], an [issuer]'s, issued again with one SCT of each log in it. */
    internal fun withScts(
        leaf: X509Certificate,
        issuer: Ca,
    ): X509Certificate {
        val entry = sha256(issuer.certificate.publicKey.encoded) + prefixed(leaf.tbsCertificate, 3)
        val scts = Der.extension(SCT_LIST, Der.tlv(0x04, list(PRECERT_ENTRY, entry)))
        val fields = elements(content(leaf.tbsCertificate))
        val extensions = content(content(fields.last()))
        val tbs = Der.seq(*fields.dropLast(1).toTypedArray(), Der.tlv(0xa3, Der.seq(extensions, scts)))
        val signature = Der.tlv(0x03, byteArrayOf(0) + Signing.ECDSA.sign(issuer.keys.private, tbs))
        val der = Der.seq(tbs, Signing.ECDSA.algorithm, signature)
        return CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(der)) as X509Certificate
    }

    private fun list(
        type: Int,
        entry: ByteArray,
    ): ByteArray {
        val time = number(System.currentTimeMillis() - 1_000, 8)
        val signed = byteArrayOf(0, 0) + time + byteArrayOf(0, type.toByte()) + entry + byteArrayOf(0, 0)
        val scts =
            logs.map { log ->
                val signature =
                    Signature.getInstance("SHA256withECDSA").run {
                        initSign(log.keys.private)
                        update(signed)
                        sign()
                    }
                byteArrayOf(0) + log.id + time + byteArrayOf(0, 0, 4, 3) + prefixed(signature, 2)
            }
        return prefixed(scts.fold(ByteArray(0)) { all, sct -> all + prefixed(sct, 2) }, 2)
    }

    private companion object {
        const val SCT_LIST = "1.3.6.1.4.1.11129.2.4.2"
        const val TLS_ENTRY = 0
        const val PRECERT_ENTRY = 1

        fun number(
            value: Long,
            size: Int,
        ): ByteArray = ByteArray(size) { (value ushr 8 * (size - 1 - it)).toByte() }

        fun prefixed(
            bytes: ByteArray,
            size: Int,
        ): ByteArray = number(bytes.size.toLong(), size) + bytes

        /** The first element's header and content lengths. */
        fun header(der: ByteArray): Pair<Int, Int> {
            val first = der[1].toInt() and 0xff
            if (first < 0x80) return 2 to first
            val octets = first and 0x7f
            return 2 + octets to (2 until 2 + octets).fold(0) { n, i -> (n shl 8) or (der[i].toInt() and 0xff) }
        }

        fun content(der: ByteArray): ByteArray = header(der).let { (head, size) -> der.copyOfRange(head, head + size) }

        fun elements(content: ByteArray): List<ByteArray> {
            val out = ArrayList<ByteArray>()
            var rest = content
            while (rest.isNotEmpty()) {
                val size = header(rest).let { (head, size) -> head + size }
                out += rest.copyOf(size)
                rest = rest.copyOfRange(size, rest.size)
            }
            return out
        }
    }
}

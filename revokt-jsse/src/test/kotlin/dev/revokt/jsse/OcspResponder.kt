// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.jsse

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import dev.revokt.jsse.EvidenceFixtures.Ca
import dev.revokt.jsse.EvidenceFixtures.Der
import dev.revokt.jsse.EvidenceFixtures.Signing
import java.math.BigInteger
import java.net.InetAddress
import java.net.InetSocketAddress
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Base64
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList

/** An OCSP responder (RFC 6960) on loopback for the certificates of [issuers], whose own keys sign its answers. */
internal class OcspResponder : AutoCloseable {
    /** What the responder says of a certificate. */
    enum class Answer { GOOD, REVOKED, UNKNOWN, TRY_LATER, UNAUTHORIZED, FORGED, HTTP_ERROR }

    private val server = HttpServer.create(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0)
    val issuers = CopyOnWriteArrayList<Ca>()

    /** The answer by certificate; [Answer.GOOD] for any other. */
    val answers = ConcurrentHashMap<BigInteger, Answer>()

    /** The serial number of each certificate asked about, in order. */
    val asked = CopyOnWriteArrayList<BigInteger>()

    init {
        server.createContext("/", ::handle)
        server.start()
    }

    /** The authorityInfoAccess extension that names this responder. */
    val extension: ByteArray =
        Der.extension(
            "1.3.6.1.5.5.7.1.1",
            Der.seq(
                Der.seq(
                    Der.oid("1.3.6.1.5.5.7.48.1"),
                    Der.tlv(0x86, "http://127.0.0.1:${server.address.port}/".encodeToByteArray()),
                ),
            ),
        )

    override fun close() = server.stop(0)

    private fun handle(exchange: HttpExchange) =
        exchange.use {
            // A small request comes in the path of a GET, a larger one in a POST (RFC 6960 A.1).
            val request =
                if (it.requestMethod == "GET") {
                    Base64.getDecoder().decode(it.requestURI.path.trimStart('/'))
                } else {
                    it.requestBody.readBytes()
                }
            // OCSPRequest, TBSRequest, requestList, Request, CertID
            val requests = children(children(request).first()).first { e -> e[0] == 0x30.toByte() }
            val certId = children(children(requests).first()).first()
            val serial = BigInteger(content(children(certId).last()))
            asked += serial
            val answer = answers[serial] ?: Answer.GOOD
            if (answer == Answer.HTTP_ERROR) return@use it.sendResponseHeaders(500, -1)
            val response = response(certId, answer)
            it.responseHeaders.add("Content-Type", "application/ocsp-response")
            it.sendResponseHeaders(200, response.size.toLong())
            it.responseBody.write(response)
        }

    /** The answer to a client that asks about [certificate], for a server to staple. */
    fun staple(
        certificate: X509Certificate,
        answer: Answer,
    ): ByteArray {
        val issuer = issuers.single { it.certificate.subjectX500Principal == certificate.issuerX500Principal }
        val sha1 = Der.seq(Der.oid("1.3.14.3.2.26"), Der.NULL)
        val certId =
            Der.seq(
                sha1,
                Der.tlv(0x04, sha1(Der.name(issuer.name))),
                Der.tlv(0x04, keyHash(issuer)),
                Der.tlv(0x02, certificate.serialNumber.toByteArray()),
            )
        return response(certId, answer)
    }

    private fun response(
        certId: ByteArray,
        answer: Answer,
    ): ByteArray {
        val status =
            when (answer) {
                Answer.TRY_LATER -> 3
                Answer.UNAUTHORIZED -> 6
                else -> 0
            }
        if (status != 0) return Der.seq(Der.tlv(0x0a, byteArrayOf(status.toByte())))
        val now = System.currentTimeMillis()
        val single =
            when (answer) {
                Answer.REVOKED -> Der.tlv(0xa1, time(now - HOUR))
                Answer.UNKNOWN -> Der.tlv(0x82)
                else -> Der.tlv(0x80)
            }
        val keyHash = content(children(certId)[2])
        val issuer = issuers.single { keyHash(it).contentEquals(keyHash) }
        val answers = Der.seq(Der.seq(certId, single, time(now - HOUR), Der.tlv(0xa0, time(now + HOUR))))
        val data = Der.seq(Der.tlv(0xa1, Der.name(issuer.name)), time(now), answers)
        val signed = if (answer == Answer.FORGED) data + 0 else data
        val signing = if (issuer.keys.public.algorithm == "EC") Signing.ECDSA else Signing.RSA
        val signature = Der.tlv(0x03, byteArrayOf(0) + signing.sign(issuer.keys.private, signed))
        val basic = Der.seq(data, signing.algorithm, signature)
        val bytes = Der.seq(Der.oid("1.3.6.1.5.5.7.48.1.1"), Der.tlv(0x04, basic))
        return Der.seq(Der.tlv(0x0a, byteArrayOf(0)), Der.tlv(0xa0, bytes))
    }

    private companion object {
        const val HOUR = 3_600_000L

        fun sha1(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-1").digest(bytes)

        /** The hash of [ca]'s key as a CertID has it: of the key's bits, without the algorithm. */
        fun keyHash(ca: Ca): ByteArray {
            val bits = content(children(ca.keys.public.encoded)[1])
            return sha1(bits.copyOfRange(1, bits.size))
        }

        fun time(millis: Long): ByteArray {
            val format = SimpleDateFormat("yyyyMMddHHmmss'Z'", Locale.ROOT)
            format.timeZone = TimeZone.getTimeZone("UTC")
            return Der.tlv(0x18, format.format(Date(millis)).encodeToByteArray())
        }

        /** Where the content of the element at [at] begins, and where it ends. */
        private fun bounds(
            der: ByteArray,
            at: Int,
        ): IntRange {
            val first = der[at + 1].toInt() and 0xff
            if (first < 0x80) return at + 2 until at + 2 + first
            val octets = first - 0x80
            val length = (1..octets).fold(0) { n, i -> (n shl 8) or (der[at + 1 + i].toInt() and 0xff) }
            val start = at + 2 + octets
            return start until start + length
        }

        fun content(element: ByteArray): ByteArray = element.sliceArray(bounds(element, 0))

        /** The elements inside a constructed [element]. */
        fun children(element: ByteArray): List<ByteArray> =
            buildList {
                val all = content(element)
                var at = 0
                while (at < all.size) {
                    val end = bounds(all, at).last + 1
                    add(all.copyOfRange(at, end))
                    at = end
                }
            }
    }
}

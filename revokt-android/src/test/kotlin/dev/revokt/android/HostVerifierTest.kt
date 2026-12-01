// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import dev.revokt.android.fetch.HostVerifier
import dev.revokt.android.fetch.canParseAsIpAddress
import dev.revokt.android.fetch.toCanonicalIp
import okhttp3.internal.tls.OkHostnameVerifier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.rules.Timeout
import java.math.BigInteger
import java.net.InetAddress
import java.security.Principal
import java.security.Signature
import java.security.cert.Certificate
import java.security.cert.X509Certificate
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.SSLSession
import javax.net.ssl.SSLSessionContext
import kotlin.random.Random
import org.junit.Rule as JUnitRule

/**
 * `AndroidHttpFetcher`'s hostname verifier, the port of OkHttp 5.5.1's `OkHostnameVerifier` (spec `android.md` "The
 * fetcher", DECISIONS), against OkHttp's own: 5.5.1 (the port's source, from the `revokt.okhttp5Jar` jar) on every case,
 * and 4.12 (the test dependency) on the certificate-level cases. Wildcards, IDN and punycode, IP SANs, the CN fallback
 * OkHttp does not have, case, and seeded random hosts and patterns.
 */
class HostVerifierTest {
    @get:JUnitRule
    val timeout: Timeout = Timeout.seconds(60)

    /** The port, OkHttp 5.5.1 and OkHttp 4.12 agree on [host] against [certificate]; returns the shared answer. */
    private fun agreed(
        host: String,
        certificate: X509Certificate,
    ): Boolean {
        val port = HostVerifier.verify(host, certificate)
        assertEquals("OkHttp 5.5.1 on $host", OkHttp5.verify(host, certificate), port)
        assertEquals("OkHttp 4.12 on $host", OkHostnameVerifier.verify(host, certificate), port)
        val session = Session(certificate)
        assertEquals(
            "session, OkHttp 5.5.1 on $host",
            OkHttp5.verify(host, session),
            HostVerifier.verify(host, session),
        )
        return port
    }

    @Test
    fun `host verifier DNS names exact, absolute and in any case`() {
        val cert = cert(cn = "ignored.example", dns = listOf("www.example.com", "API.Example.ORG"))
        assertTrue(agreed("www.example.com", cert))
        assertTrue(agreed("WWW.EXAMPLE.COM", cert))
        assertTrue(agreed("www.example.com.", cert))
        assertTrue(agreed("api.example.org", cert))
        assertFalse(agreed("example.com", cert))
        assertFalse(agreed("www.example.com..", cert))
        assertFalse(agreed(".www.example.com", cert))
        assertFalse(agreed("", cert))
        assertFalse(agreed("ignored.example", cert))
    }

    @Test
    fun `host verifier wildcards match one left-most label only`() {
        val cert = cert(dns = listOf("*.example.com", "*.co", "a.*.example.net"))
        assertTrue(agreed("a.example.com", cert))
        assertTrue(agreed("A.EXAMPLE.COM", cert))
        assertFalse(agreed("example.com", cert))
        assertFalse(agreed("a.b.example.com", cert))
        assertFalse(agreed(".example.com", cert))
        assertTrue(agreed("x.co", cert))
        assertFalse(agreed("a.b.example.net", cert))
    }

    @Test
    fun `host verifier IDN hosts match only in punycode, never as Unicode`() {
        val cert = cert(dns = listOf("xn--n3h.net", "*.xn--n3h.net"))
        assertTrue(agreed("xn--n3h.net", cert))
        assertTrue(agreed("a.xn--n3h.net", cert))
        assertFalse(agreed("☃.net", cert))
        assertFalse(agreed("a.☃.net", cert))
        // U+212A KELVIN SIGN lowercases to an ASCII k: never folded.
        assertFalse(agreed("Key.xn--n3h.net", cert(dns = listOf("key.xn--n3h.net"))))
    }

    @Test
    fun `host verifier IP literals match iPAddress SANs only, canonicalised`() {
        val cert =
            cert(
                dns = listOf("127.0.0.2", "::2"),
                ips = listOf("127.0.0.1", "::1", "2001:db8::1", "::ffff:10.0.0.1"),
            )
        assertTrue(agreed("127.0.0.1", cert))
        assertTrue(agreed("::1", cert))
        // A bracketed literal is not read as an IP (canParseAsIpAddress), so it is a DNS name that matches nothing.
        assertFalse(agreed("[::1]", cert))
        assertTrue(agreed("0:0:0:0:0:0:0:1", cert))
        assertTrue(agreed("2001:DB8:0:0:0:0:0:1", cert))
        assertTrue(agreed("10.0.0.1", cert))
        assertTrue(agreed("::ffff:10.0.0.1", cert))
        assertFalse(agreed("127.0.0.2", cert))
        assertFalse(agreed("::2", cert))
        assertFalse(agreed("127.0.0.01", cert))
        assertFalse(agreed("127.0.0.1.", cert))
        assertFalse(agreed("127.0.1", cert))
        assertFalse(agreed("1::2::3", cert))
        assertFalse(agreed("54", cert))
        assertFalse(agreed("a:.23", cert))
    }

    @Test
    fun `host verifier has no CN fallback`() {
        assertFalse(agreed("www.example.com", cert(cn = "www.example.com")))
        assertFalse(agreed("127.0.0.1", cert(cn = "127.0.0.1")))
        assertFalse(agreed("www.example.com", cert(cn = "www.example.com", ips = listOf("127.0.0.1"))))
    }

    @Test
    fun `host verifier a session without a peer certificate is false`() {
        val session = Session(null)
        assertFalse(HostVerifier.verify("www.example.com", session))
        assertEquals(OkHttp5.verify("www.example.com", session), HostVerifier.verify("www.example.com", session))
    }

    @Test
    fun `host verifier differential seeded random patterns, hosts and IP literals against OkHttp 5_5_1`() {
        val seed = System.nanoTime()
        val random = Random(seed)
        val alphabet = "ab.*-A1:éK\uD800"
        val ipAlphabet = "0129af:.[]"
        repeat(20_000) {
            val host = random.text(alphabet, 9)
            val pattern = random.text(alphabet, 9)
            assertEquals(
                "seed $seed: verifyHostname($host, $pattern)",
                OkHttp5.verifyHostname(host, pattern),
                HostVerifier.verifyHostname(host, pattern),
            )
            val ip = random.text(ipAlphabet, 12)
            assertEquals(
                "seed $seed: canParseAsIpAddress($ip)",
                OkHttp5.canParseAsIpAddress(ip),
                ip.canParseAsIpAddress(),
            )
            // The IP branch reads only what canParseAsIpAddress accepts, where the port's canonical form is OkHttp's.
            if (ip.canParseAsIpAddress()) {
                assertEquals("seed $seed: toCanonical($ip)", OkHttp5.toCanonicalHost(ip), ip.toCanonicalIp())
            }
            assertEquals(
                "seed $seed: isAscii($host)",
                OkHttp5.verify(host, Session(ASCII_CERT)),
                HostVerifier.verify(host, Session(ASCII_CERT)),
            )
        }
        for (ip in listOf(
            "1.2.3.4",
            "255.255.255.255",
            "0.0.0.0",
            "1..2",
            ".1",
            "1.2.3.4.",
            "01.2.3.4",
            "9".repeat(300),
        )) {
            assertEquals(ip, OkHttp5.toCanonicalHost(ip), ip.toCanonicalIp())
        }
    }

    @Test
    fun `host verifier differential edge patterns and IP literals against OkHttp 5_5_1`() {
        val pairs =
            listOf(
                "a.*.b" to "*.*.b",
                "a.b.c" to "*.*.c",
                "x.y" to "x*.y",
                "ab.c" to "a*.c",
                "a.b" to "*a.b",
                "a.b.." to "a.b.",
                "a.b." to "*.b..",
                "b.a" to "*.a.",
                "a" to "*.",
                "a." to "*",
                "*.a" to "*.a",
                "a.b" to ".b",
                "a.b" to "",
            )
        for ((host, pattern) in pairs) {
            assertEquals(
                "$host ~ $pattern",
                OkHttp5.verifyHostname(host, pattern),
                HostVerifier.verifyHostname(host, pattern),
            )
        }
        val ips =
            listOf(
                "::ffff:01.2.3.4",
                "1::01.2.3.4",
                "1::1.2.3.04",
                "1:0:1:1:1:1:1:1",
                "1:0:0:1:0:0:1:1",
                "0:0:1:0:0:1:0:0",
                "1:0:0:0:1:0:0:0",
                "1::2:3:4:5:6:7",
                "::ffff:1.2.3.4",
                "::1.2.3.4.5",
                "::1.2.3",
                "::256.1.1.1",
                "1:2:3:4:5:6:7:8:9",
                "12345::1",
                "[1::2]",
                ":",
                "::",
                "1.2.3.4",
            )
        for (ip in ips) {
            assertEquals(ip, OkHttp5.canParseAsIpAddress(ip), ip.canParseAsIpAddress())
            if (ip.canParseAsIpAddress()) assertEquals(ip, OkHttp5.toCanonicalHost(ip), ip.toCanonicalIp())
        }
    }

    @Test
    fun `host verifier the OkHttp 5 leg runs OkHttp 5`() {
        assertEquals(System.getProperty("revokt.okhttp5Version"), OkHttp5.version())
    }

    private fun Random.text(
        alphabet: String,
        max: Int,
    ): String = String(CharArray(nextInt(max + 1)) { alphabet[nextInt(alphabet.length)] })

    /** A session whose only peer certificate is [certificate]; none throws `SSLPeerUnverifiedException`. */
    private class Session(
        private val certificate: X509Certificate?,
    ) : SSLSession {
        override fun getPeerCertificates(): Array<Certificate> =
            arrayOf(certificate ?: throw SSLPeerUnverifiedException("no peer certificate"))

        override fun getId(): ByteArray = ByteArray(0)

        override fun getSessionContext(): SSLSessionContext? = null

        override fun getCreationTime(): Long = 0

        override fun getLastAccessedTime(): Long = 0

        override fun invalidate() = Unit

        override fun isValid(): Boolean = true

        override fun putValue(
            name: String?,
            value: Any?,
        ) = Unit

        override fun getValue(name: String?): Any? = null

        override fun removeValue(name: String?) = Unit

        override fun getValueNames(): Array<String> = emptyArray()

        override fun getLocalCertificates(): Array<Certificate>? = null

        @Deprecated("SSLSession's own")
        override fun getPeerCertificateChain(): Array<javax.security.cert.X509Certificate> =
            throw UnsupportedOperationException()

        override fun getPeerPrincipal(): Principal? = certificate?.subjectX500Principal

        override fun getLocalPrincipal(): Principal? = null

        override fun getCipherSuite(): String = "TLS_AES_128_GCM_SHA256"

        override fun getProtocol(): String = "TLSv1.3"

        override fun getPeerHost(): String? = null

        override fun getPeerPort(): Int = -1

        override fun getPacketBufferSize(): Int = 0

        override fun getApplicationBufferSize(): Int = 0
    }

    private companion object {
        val ASCII_CERT: X509Certificate by lazy { cert(dns = listOf("ab", "*.ab", "a.ab"), ips = listOf("1.2.3.4")) }

        /** A self-signed certificate `CN=[cn]` with the given `dNSName` and `iPAddress` subject alternative names. */
        fun cert(
            cn: String = "test",
            dns: List<String> = emptyList(),
            ips: List<String> = emptyList(),
        ): X509Certificate {
            val keys = RealPki.newKeys()
            val names =
                dns.map { RealPki.tlv(0x82, it.encodeToByteArray()) } +
                    ips.map { RealPki.tlv(0x87, InetAddress.getByName(it).address) }
            val extensions =
                if (names.isEmpty()) {
                    ByteArray(0)
                } else {
                    RealPki.tlv(
                        0xa3,
                        RealPki.seq(
                            RealPki.seq(
                                RealPki.oid("2.5.29.17"),
                                RealPki.tlv(0x04, RealPki.seq(*names.toTypedArray())),
                            ),
                        ),
                    )
                }
            val ecdsa = RealPki.seq(RealPki.oid("1.2.840.10045.4.3.2"))
            val name = RealPki.name(cn)
            val tbs =
                RealPki.seq(
                    RealPki.tlv(0xa0, RealPki.tlv(0x02, byteArrayOf(2))),
                    RealPki.tlv(0x02, BigInteger.valueOf(7).toByteArray()),
                    ecdsa,
                    name,
                    RealPki.seq(
                        RealPki.tlv(0x17, "260101000000Z".encodeToByteArray()),
                        RealPki.tlv(0x17, "360101000000Z".encodeToByteArray()),
                    ),
                    name,
                    keys.public.encoded,
                    extensions,
                )
            val signature =
                Signature.getInstance("SHA256withECDSA").run {
                    initSign(keys.private)
                    update(tbs)
                    sign()
                }
            return RealPki.x509(RealPki.seq(tbs, ecdsa, RealPki.tlv(0x03, byteArrayOf(0) + signature)))
        }
    }
}

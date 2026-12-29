// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-FileCopyrightText: 2016 Google LLC
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.parse

import dev.revokt.VerifyResult
import dev.revokt.engine.parse.producer.ProducerCorpus
import dev.revokt.verify.JcaSignatureVerifier
import okio.ByteString
import okio.ByteString.Companion.decodeBase64
import okio.ByteString.Companion.decodeHex
import okio.ByteString.Companion.toByteString
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull

/**
 * Spec §5.6, the signed bytes, against real signatures: the embedded SCTs of two committed leaves, and the vector for an SCT
 * from the TLS extension of certificate-transparency-go v1.3.2 (`testdata/certs.go`, `testdata/keys.go`, Apache-2.0).
 */
class SctSignedDataTest {
    private val verifier = JcaSignatureVerifier()

    private fun certificate(name: String) = TestSct.parsed(ProducerCorpus.resource("certs/$name.der"))

    private fun verifies(
        key: ByteString,
        signed: ByteArray,
        sct: SignedSct,
    ): Boolean {
        assertEquals(4 to 3, sct.hashAlgorithm to sct.signatureAlgorithm)
        val ecdsaSha256 = TestDer.seq(TestDer.oid("1.2.840.10045.4.3.2"))
        return verifier.verify(ecdsaSha256, key.toByteArray(), signed, sct.signature.toByteArray()) ==
            VerifyResult.VERIFIED
    }

    private fun SignedSct.with(
        timestamp: Long = this.timestamp,
        extensions: ByteString = this.extensions,
    ) = SignedSct(logId, timestamp, extensions, hashAlgorithm, signatureAlgorithm, signature)

    /** Holds the SCTs of `<site>-1` to [logs], each a key and whether the log is tiled, in list order. */
    private fun embedded(
        site: String,
        logs: List<Pair<String, Boolean>>,
    ) {
        val scts = assertNotNull(SctReader.embedded(certificate("$site-1")))
        val issuer = certificate("$site-2").rawSpki().toByteString().sha256()
        val other = certificate("$site-3").rawSpki().toByteString().sha256()
        assertEquals(logs.size, scts.items.size)
        for ((item, log) in scts.items zip logs) {
            val sct = assertNotNull(item.sct)
            val key = assertNotNull(log.first.decodeBase64())
            assertEquals(key.sha256(), sct.logId)
            assertEquals(log.second, sct.hasLeafIndex())

            fun check(
                expected: Boolean,
                what: String,
                s: SignedSct = sct,
                hash: ByteString = issuer,
                tbs: ByteArray = scts.precertTbs,
            ) = assertEquals(expected, verifies(key, SctSignedData.embedded(s, hash, tbs), s), "$site: $what")
            check(true, "as logged")
            check(false, "another issuer", hash = other)
            check(false, "another time", s = sct.with(timestamp = sct.timestamp + 1))
            check(false, "other extensions", s = sct.with(extensions = "00".decodeHex()))
            check(false, "another TBS", tbs = scts.precertTbs.copyOf().also { it[it.lastIndex]++ })
            check(false, "the certificate's own TBS", tbs = certificate("$site-1").tbsBytes)
            val tls = SctSignedData.tls(sct, certificate("$site-1"))
            assertEquals(false, verifies(key, tls, sct), "$site: as if it came by TLS")
        }
    }

    @Test
    fun `embedded scts of an RFC 6962 log and of a tiled log verify`() {
        embedded("letsencrypt.org", listOf(XENON_2026H2 to false, TUSCOLO_2026H2 to true))
        embedded("www.mozilla.org", listOf(WYVERN_2027H1 to false, GOUDA_2027H1 to true))
    }

    @Test
    fun `a TLS sct verifies over the leaf's DER`() {
        val leaf = TestSct.parsed(assertNotNull(CT_GO_CERTIFICATE.decodeBase64()).toByteArray())
        val sct =
            assertNotNull(assertNotNull(SctReader.read(TestSct.list(CT_GO_SCT.decodeHex().toByteArray()))).single().sct)
        val key = assertNotNull(CT_GO_LOG_KEY.decodeBase64())
        assertEquals(key.sha256(), sct.logId)
        assertEquals(true, verifies(key, SctSignedData.tls(sct, leaf), sct))
        val later = sct.with(timestamp = sct.timestamp + 1)
        assertEquals(false, verifies(key, SctSignedData.tls(later, leaf), later))
        val extended = sct.with(extensions = "00".decodeHex())
        assertEquals(false, verifies(key, SctSignedData.tls(extended, leaf), extended))
        assertEquals(false, verifies(key, SctSignedData.tls(sct, certificate("letsencrypt.org-1")), sct))
    }

    @Test
    fun `the signed bytes are RFC 6962's, length by length`() {
        val leaf = TestSct.leaf(TestDer.extension("2.5.29.99", ByteArray(70_000)))
        val sct = SignedSct(ByteString.EMPTY, -2, "0a0b".decodeHex(), 4, 3, ByteString.EMPTY)
        val n = leaf.der.size
        val head = TestDer.bytes(0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe)
        val tail = TestDer.bytes(0, 2, 0x0a, 0x0b)
        val u24 = TestDer.bytes(n shr 16, (n shr 8) and 0xff, n and 0xff)
        assertContentEquals(head + TestDer.bytes(0, 0) + u24 + leaf.der + tail, SctSignedData.tls(sct, leaf))
        val hash = ByteArray(32) { it.toByte() }.toByteString()
        assertContentEquals(
            head + TestDer.bytes(0, 1) + hash.toByteArray() + u24 + leaf.der + tail,
            SctSignedData.embedded(sct, hash, leaf.der),
        )
        assertFailsWith<IllegalArgumentException> { SctSignedData.embedded(sct, "00".decodeHex(), leaf.der) }
    }

    private companion object {
        // The logs' keys in Mozilla's ct-logs collection (revokt-corpus ct-seed/ct-logs.json).
        const val P256 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE"
        const val XENON_2026H2 =
            P256 + "5Xd4lXEos5XJpcx6TOgyA5Z7/C4duaTbQ6C9aXL5Rbqaw+mW1XDnDX7JlRUninIwZYZDU9wRRBhJmCVopzwFvw=="
        const val TUSCOLO_2026H2 =
            P256 + "aA6P0i7JTsd9XfzF1/76avRWA3XXI4NStsFO/aFtBp6SY7olDEMiPSFSxGzFQjKA1r9vgG/oFQwurlWMy9FQNw=="
        const val WYVERN_2027H1 =
            P256 + "astxYj1mntGuyv74k4f+yaIx+ZEzlSJ+iVTYWlw8SpSKJ4TfxYWuBhnETlhpyG/5seJn0mOSnVgXsZ1JRflI7g=="
        const val GOUDA_2027H1 =
            P256 + "Oh11B2aRT9BiTqo+6kvQ7cSGf819Ait+jGc6AuHlGUXxWCX1YCQ9OFNnr6MUKStyw4sVin5FCvtbke1mctl3gQ=="

        // certificate-transparency-go's LogPublicKeyB64, TestCertProof and TestCertPEM.
        const val CT_GO_LOG_KEY =
            P256 + "mXg8sUUzwBYaWrRb+V0IopzQ6o3UyEJ04r5ZrRXGdpYM8K+hB0pXrGRLI0eeWz+3skXrS0IO83AhA3GpRL6s6w=="
        const val CT_GO_SCT =
            "00df1c2ec11500945247a96168325ddc5c7959e8f7c6d388fc002e0bbd3f74d7" +
                "640000013ddb27ded900000403004730450220606e10ae5c2d5a1b0aed49dc49" +
                "37f48de71a4e9784e9c208dfbfe9ef536cf7f2022100beb29c72d7d06d61d06b" +
                "db38a069469aa86fe12e18bb7cc45689a2c0187ef5a5"
        const val CT_GO_CERTIFICATE =
            "MIICyjCCAjOgAwIBAgIBBjANBgkqhkiG9w0BAQUFADBVMQswCQYDVQQGEwJHQjEkMCIGA1UEChMbQ2VydGlmaWNhdGUg" +
                "VHJhbnNwYXJlbmN5IENBMQ4wDAYDVQQIEwVXYWxlczEQMA4GA1UEBxMHRXJ3IFdlbjAeFw0xMjA2MDEwMDAwMDBaFw0y" +
                "MjA2MDEwMDAwMDBaMFIxCzAJBgNVBAYTAkdCMSEwHwYDVQQKExhDZXJ0aWZpY2F0ZSBUcmFuc3BhcmVuY3kxDjAMBgNV" +
                "BAgTBVdhbGVzMRAwDgYDVQQHEwdFcncgV2VuMIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCx+jeTYRH4eS2iCBw/" +
                "5BklAIUx3H8sZXvZ4d5HBBYLTJ8Z1UraRHBATBxRNBuPH3U43d0o2aykg2n8VkbdzHYX+BaKrltB1DMx/KLa38gE1XII" +
                "lJBh+e75AspHzojGROAA8G7uzKvcndL2iiLMsJ3Hbg28c1J3ZbGjeoxnYlPcwQIDAQABo4GsMIGpMB0GA1UdDgQWBBRq" +
                "DZgqO2LES20u9Om7egGqnLeY4jB9BgNVHSMEdjB0gBRfnYgNyHPmVNT4DdjmsMEktEfDVaFZpFcwVTELMAkGA1UEBhMC" +
                "R0IxJDAiBgNVBAoTG0NlcnRpZmljYXRlIFRyYW5zcGFyZW5jeSBDQTEOMAwGA1UECBMFV2FsZXMxEDAOBgNVBAcTB0Vy" +
                "dyBXZW6CAQAwCQYDVR0TBAIwADANBgkqhkiG9w0BAQUFAAOBgQAXHNhKrEFKmgMPIqrI9oiwgbJwm4SLTlURQGzXB/7Q" +
                "KFl6n678Lu4peNYzqqwU7TI1GX2ofg9xuIdfGsnniygXSd3t0Afj7PUGRfjL9mclbNahZHteEyA7uFgt59Zpb2VtHGC5" +
                "X0Vrf88zhXGQjxxpcn0kxPzNJJKVeVgU0drA5g=="
    }
}

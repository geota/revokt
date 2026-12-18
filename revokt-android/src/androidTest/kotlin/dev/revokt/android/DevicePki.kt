// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import androidx.test.platform.app.InstrumentationRegistry
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509ExtendedTrustManager
import javax.net.ssl.X509TrustManager
import dev.revokt.android.test.R as TestR

/**
 * The emulator suite's certificates (#385). Two CAs come from the build (revokt-android's `deviceTestPki` task) because
 * the test APK's network security config names them: [baseCa], trusted by its base config, and [ownCa], the
 * `<trust-anchors>` of [OWN]'s `<domain-config>`. Every other certificate is minted here on the device, EC P-256 with
 * ECDSA-SHA256, as revokt-android's unit-test `TestPki` mints its own. Nothing here is committed bytes.
 */
internal object DevicePki {
    /** A host under the base config, [baseCa]'s. */
    const val BASE: String = "base.revokt.test"

    /** A second host under the base config: the CT-gap rows' host. */
    const val CT: String = "ct.revokt.test"

    /** The host whose `<domain-config>` declares its own `<trust-anchors>`, [ownCa] alone. */
    const val OWN: String = "own.revokt.test"

    /** The IPv4 loopback address, which every loopback server binds. */
    val LOOPBACK: ByteArray = byteArrayOf(127, 0, 0, 1)

    private const val DAY_MILLIS = 86_400_000L
    private val serials = AtomicLong(1)

    /** A CA: its certificate and its private key. */
    class Ca(
        val certificate: X509Certificate,
        val key: PrivateKey,
    )

    /** A leaf, its key pair, and the chain a server presents for it: the leaf, then its issuers up to a root. */
    class Leaf(
        val keys: KeyPair,
        val certificate: X509Certificate,
        val chain: List<X509Certificate>,
    ) {
        val array: Array<X509Certificate> get() = chain.toTypedArray()
    }

    /** The build's CA under the base config. */
    val baseCa: Ca by lazy { generated(TestR.raw.revokt_device_ca, TestR.raw.revokt_device_ca_key) }

    /** The build's CA that only [OWN]'s `<domain-config>` trusts. */
    val ownCa: Ca by lazy { generated(TestR.raw.revokt_device_own_ca, TestR.raw.revokt_device_own_ca_key) }

    /** A leaf for [BASE], [CT] and the loopback address, under [baseCa]. */
    val baseLeaf: Leaf by lazy { leaf(baseCa, dns = listOf(BASE, CT), ips = listOf(LOOPBACK)) }

    /** A leaf for [OWN], under [ownCa]. */
    val ownLeaf: Leaf by lazy { leaf(ownCa, dns = listOf(OWN)) }

    private fun generated(
        certificate: Int,
        key: Int,
    ): Ca {
        val resources = InstrumentationRegistry.getInstrumentation().context.resources
        val cert = resources.openRawResource(certificate).use { x509(it.readBytes()) }
        val der = resources.openRawResource(key).use { it.readBytes() }
        return Ca(cert, KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(der)))
    }

    /** A self-signed root minted on the device, which nothing on the device trusts. */
    fun root(cn: String): Ca {
        val keys = ecKeys()
        val name = Der.name(cn)
        return Ca(certificate(keys, name, keys.private, name, ca = true, san = emptyList()), keys.private)
    }

    /** An intermediate CA under [issuer]. */
    fun intermediate(
        cn: String,
        issuer: Ca,
    ): Ca {
        val keys = ecKeys()
        val cert = certificate(keys, Der.name(cn), issuer.key, issuer.subject, ca = true, san = emptyList())
        return Ca(cert, keys.private)
    }

    /**
     * A cross-certificate of [subject] under [issuer]: [subject]'s name and key, signed by [issuer], as a root that
     * retires is cross-signed by its successor.
     */
    fun cross(
        subject: Ca,
        issuer: Ca,
    ): X509Certificate =
        certificate(
            KeyPair(subject.certificate.publicKey, subject.key),
            subject.subject,
            issuer.key,
            issuer.subject,
            ca = true,
            san = emptyList(),
        )

    /**
     * A leaf under [issuer] whose subject CN is [cn], with a subjectAltName of the [dns] names and [ips] addresses, or
     * none when both are empty; its chain is the leaf, [issuer] and [above] (the issuer's own issuers, root last).
     */
    fun leaf(
        issuer: Ca,
        dns: List<String> = emptyList(),
        ips: List<ByteArray> = emptyList(),
        cn: String = "revokt device leaf",
        above: List<X509Certificate> = emptyList(),
    ): Leaf {
        val keys = ecKeys()
        val san = dns.map { Der.tlv(0x82, it.encodeToByteArray()) } + ips.map { Der.tlv(0x87, it) }
        val cert = certificate(keys, Der.name(cn), issuer.key, issuer.subject, ca = false, san = san)
        return Leaf(keys, cert, listOf(cert, issuer.certificate) + above)
    }

    /**
     * The platform's default `TrustManagerFactory` over a key store of [anchors] alone: on Android the network security
     * config's `RootTrustManager` over that key store, with no `<domain-config>` (`RootTrustManagerFactorySpi`).
     */
    fun trustManagerOver(vararg anchors: X509Certificate): X509ExtendedTrustManager {
        val store = KeyStore.getInstance(KeyStore.getDefaultType())
        store.load(null, null)
        anchors.forEachIndexed { i, anchor -> store.setCertificateEntry("anchor$i", anchor) }
        val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        factory.init(store)
        return factory.trustManagers.single() as X509ExtendedTrustManager
    }

    /** The app's default trust manager: the network security config's `RootTrustManager`, with [OWN]'s domain config. */
    fun appTrustManager(): X509TrustManager {
        val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        factory.init(null as KeyStore?)
        return factory.trustManagers.filterIsInstance<X509TrustManager>().single()
    }

    fun x509(der: ByteArray): X509Certificate =
        CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream()) as X509Certificate

    private val Ca.subject: ByteArray get() = certificate.subjectX500Principal.encoded

    private fun ecKeys(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    private fun certificate(
        subjectKeys: KeyPair,
        subject: ByteArray,
        issuerKey: PrivateKey,
        issuer: ByteArray,
        ca: Boolean,
        san: List<ByteArray>,
    ): X509Certificate {
        val ecdsaSha256 = Der.seq(Der.oid("1.2.840.10045.4.3.2"))
        val now = System.currentTimeMillis()
        val extensions =
            buildList {
                if (ca) {
                    add(Der.extension("2.5.29.19", critical = true, Der.seq(Der.tlv(0x01, byteArrayOf(-1)))))
                    // keyCertSign and cRLSign
                    add(Der.extension("2.5.29.15", critical = true, Der.tlv(0x03, byteArrayOf(1, 0x06))))
                } else {
                    // digitalSignature
                    add(Der.extension("2.5.29.15", critical = true, Der.tlv(0x03, byteArrayOf(7, 0x80.toByte()))))
                    add(Der.extension("2.5.29.37", critical = false, Der.seq(Der.oid("1.3.6.1.5.5.7.3.1"))))
                    if (san.isNotEmpty()) {
                        add(
                            Der.extension("2.5.29.17", critical = false, Der.seq(*san.toTypedArray())),
                        )
                    }
                }
            }
        val tbs =
            Der.seq(
                Der.tlv(0xA0, Der.integer(BigInteger.valueOf(2))),
                Der.integer(BigInteger.valueOf(now).add(BigInteger.valueOf(serials.getAndIncrement()))),
                ecdsaSha256,
                issuer,
                Der.seq(Der.utcTime(Date(now - DAY_MILLIS)), Der.utcTime(Date(now + DAY_MILLIS))),
                subject,
                namedCurveSpki(subjectKeys.public),
                Der.tlv(0xA3, Der.seq(*extensions.toTypedArray())),
            )
        val signature = Signature.getInstance("SHA256withECDSA").apply { initSign(issuerKey) }
        signature.update(tbs)
        return x509(Der.seq(tbs, ecdsaSha256, Der.tlv(0x03, byteArrayOf(0) + signature.sign())))
    }

    /**
     * [key] as a P-256 SubjectPublicKeyInfo naming its curve, with the point uncompressed, as every public certificate
     * carries it, whatever the image's provider writes for a key it generated: on the API 28 image revokt's verifier
     * verified no link under a key minted there with its own encoding (#533's first emulator run).
     */
    private fun namedCurveSpki(key: PublicKey): ByteArray {
        val w = (key as ECPublicKey).w
        val point = byteArrayOf(4) + coordinate(w.affineX) + coordinate(w.affineY)
        return Der.seq(
            Der.seq(Der.oid("1.2.840.10045.2.1"), Der.oid("1.2.840.10045.3.1.7")),
            Der.tlv(0x03, byteArrayOf(0) + point),
        )
    }

    /** [v] as P-256's 32-byte big-endian field element. */
    private fun coordinate(v: BigInteger): ByteArray {
        val bytes = v.toByteArray().takeLast(P256_BYTES).toByteArray()
        return ByteArray(P256_BYTES - bytes.size) + bytes
    }

    private const val P256_BYTES = 32

    /** Just enough DER for the certificates above. */
    private object Der {
        fun tlv(
            tag: Int,
            vararg content: ByteArray,
        ): ByteArray {
            val body = ByteArrayOutputStream().apply { content.forEach { write(it) } }.toByteArray()
            return byteArrayOf(tag.toByte()) + length(body.size) + body
        }

        fun seq(vararg parts: ByteArray): ByteArray = tlv(0x30, *parts)

        fun integer(value: BigInteger): ByteArray = tlv(0x02, value.toByteArray())

        fun oid(dotted: String): ByteArray {
            val arcs = dotted.split('.').map { it.toLong() }
            val out = ByteArrayOutputStream()
            out.write((arcs[0] * 40 + arcs[1]).toInt())
            for (arc in arcs.drop(2)) {
                val groups = ArrayList<Int>()
                var v = arc
                do {
                    groups.add((v and 0x7F).toInt())
                    v = v shr 7
                } while (v > 0)
                for (i in groups.indices.reversed()) out.write(if (i > 0) groups[i] or 0x80 else groups[i])
            }
            return tlv(0x06, out.toByteArray())
        }

        fun name(cn: String): ByteArray = seq(tlv(0x31, seq(oid("2.5.4.3"), tlv(0x0C, cn.encodeToByteArray()))))

        fun utcTime(date: Date): ByteArray {
            val format = SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US).apply { timeZone = TimeZone.getTimeZone("UTC") }
            return tlv(0x17, format.format(date).encodeToByteArray())
        }

        fun extension(
            oid: String,
            critical: Boolean,
            value: ByteArray,
        ): ByteArray =
            if (critical) {
                seq(oid(oid), tlv(0x01, byteArrayOf(-1)), tlv(0x04, value))
            } else {
                seq(oid(oid), tlv(0x04, value))
            }

        private fun length(n: Int): ByteArray =
            when {
                n < 0x80 -> byteArrayOf(n.toByte())
                n < 0x100 -> byteArrayOf(0x81.toByte(), n.toByte())
                else -> byteArrayOf(0x82.toByte(), (n shr 8).toByte(), n.toByte())
            }
    }
}

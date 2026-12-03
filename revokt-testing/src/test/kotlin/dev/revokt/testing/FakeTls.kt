// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktTestingApi::class)

package dev.revokt.testing

import dev.revokt.RevoktCertificateException
import dev.revokt.RevoktEvent
import dev.revokt.RevoktListener
import dev.revokt.RevoktTestingApi
import java.io.IOException
import java.math.BigInteger
import java.net.InetAddress
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.text.SimpleDateFormat
import java.time.Clock
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.Date
import java.util.TimeZone
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlin.concurrent.thread

/**
 * The test PKI of the FakeRevokt tests (test-plan.md's 0.3 test-kit rows): a CA and its leaves for `127.0.0.1`, minted
 * at test time with the JDK's providers (EC P-256, ECDSA with SHA-256), so `JcaSignatureVerifier` checks them, and a
 * loopback SunJSSE server. Nothing here is committed bytes.
 */
internal object FakePki {
    private const val DAY_MILLIS = 86_400_000L
    private const val VALID_DAYS = 30L
    private const val ECDSA_SHA256 = "1.2.840.10045.4.3.2"
    private const val SCT_LIST = "1.3.6.1.4.1.11129.2.4.2"
    private val serials = AtomicLong(System.currentTimeMillis())
    private val password = "test".toCharArray()

    class Authority(
        val keys: KeyPair,
        val certificate: X509Certificate,
    )

    class Leaf(
        val keys: KeyPair,
        val certificate: X509Certificate,
        val issuer: X509Certificate,
    ) {
        val chain: List<X509Certificate> get() = listOf(certificate, issuer)

        /** The leaf's pair as revokt's engine is queried with it. */
        val revoked: RevokedSerial get() = RevokedSerial.of(certificate, issuer)
    }

    val ca: Authority = authority("revokt fake CA")

    /** A CA the test delegate does not trust: its leaves are the delegate's rejection. */
    val stranger: Authority = authority("revokt stranger CA")

    /** A fresh serial's content bytes, positive and minimal. */
    fun nextSerial(): ByteArray = BigInteger.valueOf(serials.incrementAndGet()).toByteArray()

    /**
     * A leaf for `127.0.0.1` under [by], with [serial] as its INTEGER content, and an SCT list that parses under spec
     * §9.2 when [sct].
     */
    fun leaf(
        serial: ByteArray = nextSerial(),
        sct: Boolean = false,
        by: Authority = ca,
    ): Leaf {
        val keys = ecKeys()
        val extensions =
            buildList {
                add(DerWriter.extension("2.5.29.15", DerWriter.tlv(Der.BIT_STRING, DerWriter.bytes(7, 0x80)), true))
                add(DerWriter.extension("2.5.29.37", DerWriter.seq(DerWriter.oid("1.3.6.1.5.5.7.3.1"))))
                add(DerWriter.extension("2.5.29.17", DerWriter.seq(DerWriter.tlv(0x87, DerWriter.bytes(127, 0, 0, 1)))))
                if (sct) add(DerWriter.extension(SCT_LIST, DerWriter.tlv(Der.OCTET_STRING, sctList())))
            }
        val der = certificate(serial, "revokt fake leaf", keys.public, by.certificate, by.keys.private, extensions)
        return Leaf(keys, parse(der), by.certificate)
    }

    /** A server context presenting [leaf] and its issuer. */
    fun serverContext(leaf: Leaf): SSLContext {
        val store = KeyStore.getInstance("PKCS12")
        store.load(null, null)
        store.setKeyEntry("leaf", leaf.keys.private, password, leaf.chain.toTypedArray())
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(store, password)
        return SSLContext.getInstance("TLS").apply { init(kmf.keyManagers, null, null) }
    }

    /** A PKIX trust manager over [ca] alone: the delegate the tests hand revokt. */
    fun delegate(): X509TrustManager {
        val store = KeyStore.getInstance("PKCS12")
        store.load(null, null)
        store.setCertificateEntry("ca", ca.certificate)
        val tmf = TrustManagerFactory.getInstance("PKIX")
        tmf.init(store)
        return tmf.trustManagers.single() as X509TrustManager
    }

    /** One SCT: version 0, a 32-byte log id, a timestamp, no extensions, ECDSA with SHA-256, a two-byte signature. */
    private fun sctList(): ByteArray {
        val sct =
            DerWriter.concat(DerWriter.bytes(0), ByteArray(32) { 7 }, ByteArray(8) { 1 }, u16(0)) +
                DerWriter.bytes(4, 3) + u16(2) + DerWriter.bytes(1, 2)
        val item = u16(sct.size) + sct
        return u16(item.size) + item
    }

    private fun u16(n: Int): ByteArray = DerWriter.bytes(n shr 8 and 0xff, n and 0xff)

    private fun authority(name: String): Authority {
        val keys = ecKeys()
        val extensions =
            listOf(
                DerWriter.basicConstraints(ca = true),
                DerWriter.extension("2.5.29.15", DerWriter.tlv(Der.BIT_STRING, DerWriter.bytes(1, 0x06)), true),
            )
        val der = certificate(nextSerial(), name, keys.public, null, keys.private, extensions, issuerName = name)
        return Authority(keys, parse(der))
    }

    @Suppress("LongParameterList") // A certificate's fields.
    private fun certificate(
        serial: ByteArray,
        subject: String,
        subjectKey: PublicKey,
        issuer: X509Certificate?,
        issuerKey: PrivateKey,
        extensions: List<ByteArray>,
        issuerName: String? = null,
    ): ByteArray {
        val sigAlg = DerWriter.seq(DerWriter.oid(ECDSA_SHA256))
        val now = System.currentTimeMillis()
        val tbs =
            DerWriter.seq(
                DerWriter.tlv(0xa0, DerWriter.tlv(Der.INTEGER, DerWriter.bytes(2))),
                DerWriter.tlv(Der.INTEGER, serial),
                sigAlg,
                issuer?.subjectX500Principal?.encoded ?: name(checkNotNull(issuerName)),
                DerWriter.seq(utcTime(now - VALID_DAYS * DAY_MILLIS), utcTime(now + VALID_DAYS * DAY_MILLIS)),
                name(subject),
                subjectKey.encoded,
                DerWriter.tlv(0xa3, DerWriter.seq(extensions)),
            )
        val signature = Signature.getInstance("SHA256withECDSA").apply { initSign(issuerKey) }
        signature.update(tbs)
        return DerWriter.seq(tbs, sigAlg, DerWriter.tlv(Der.BIT_STRING, DerWriter.bytes(0) + signature.sign()))
    }

    private fun name(cn: String): ByteArray =
        DerWriter.seq(
            DerWriter.tlv(Der.SET, DerWriter.seq(DerWriter.oid("2.5.4.3"), DerWriter.tlv(0x0c, DerWriter.ascii(cn)))),
        )

    private fun utcTime(millis: Long): ByteArray {
        val format = SimpleDateFormat("yyMMddHHmmss'Z'").apply { timeZone = TimeZone.getTimeZone("UTC") }
        return DerWriter.tlv(0x17, DerWriter.ascii(format.format(Date(millis))))
    }

    private fun ecKeys(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    fun parse(der: ByteArray): X509Certificate =
        CertificateFactory.getInstance("X.509").generateCertificate(der.inputStream()) as X509Certificate
}

/**
 * A loopback SunJSSE server presenting one leaf: each accepted connection handshakes and writes one byte. Closed by the
 * test.
 */
internal class LoopbackServer(
    leaf: FakePki.Leaf,
) : AutoCloseable {
    private val socket =
        FakePki
            .serverContext(leaf)
            .serverSocketFactory
            .createServerSocket(0, 50, InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))) as SSLServerSocket

    private val worker =
        thread(isDaemon = true, name = "revokt-fake-test-server") {
            while (!socket.isClosed) {
                try {
                    (socket.accept() as SSLSocket).use {
                        it.soTimeout = 10_000
                        it.startHandshake()
                        it.outputStream.write(1)
                        it.outputStream.flush()
                    }
                } catch (
                    @Suppress("SwallowedException") e: IOException,
                ) {
                    // A client that refused the chain, or the server closing.
                }
            }
        }

    val port: Int get() = socket.localPort

    /**
     * One TLS handshake with [manager] as the client's only trust manager, in a fresh context so no session resumes:
     * null, or what it threw.
     */
    fun handshake(manager: X509TrustManager): IOException? {
        val context = SSLContext.getInstance("TLS").apply { init(null, arrayOf(manager), null) }
        return try {
            (context.socketFactory.createSocket("127.0.0.1", port) as SSLSocket).use {
                it.soTimeout = 10_000
                it.startHandshake()
                check(it.inputStream.read() == 1) { "the server wrote nothing" }
            }
            null
        } catch (e: IOException) {
            e
        }
    }

    override fun close() {
        socket.close()
        worker.join(5_000)
    }
}

/** The [RevoktCertificateException] in [t]'s cause chain, or null. */
internal fun revoktCause(t: Throwable?): RevoktCertificateException? =
    generateSequence(t) { it.cause }.filterIsInstance<RevoktCertificateException>().firstOrNull()

/** Every event a `Revokt` emits, delivered on the emitting thread. */
internal class Events : RevoktListener {
    val all: MutableList<RevoktEvent> = CopyOnWriteArrayList()

    override fun onVerdict(event: RevoktEvent) {
        all += event
    }
}

/** A wall clock a test moves by hand. */
internal class MovableClock(
    @Volatile var millis: Long = System.currentTimeMillis(),
) : Clock() {
    override fun getZone(): ZoneId = ZoneOffset.UTC

    override fun withZone(zone: ZoneId): Clock = this

    override fun instant(): Instant = Instant.ofEpochMilli(millis)
}

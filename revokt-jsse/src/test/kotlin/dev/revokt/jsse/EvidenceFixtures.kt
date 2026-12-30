// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.jsse

import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.engine.crlset.CrlSetFile
import dev.revokt.engine.crlset.CrlSetGeneration
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.json.Json
import dev.revokt.engine.json.JsonObject
import dev.revokt.engine.onecrl.OneCrlRecords
import dev.revokt.testing.FakeRevokt
import org.conscrypt.Conscrypt
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.math.BigInteger
import java.net.InetAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.AlgorithmParameters
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Principal
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec
import java.text.SimpleDateFormat
import java.time.Clock
import java.util.Base64
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import javax.net.ServerSocketFactory
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509ExtendedKeyManager
import javax.net.ssl.X509ExtendedTrustManager
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The certificates, datasets, trust managers and loopback TLS of the evidence tests ([NoPathEvidenceTest],
 * [InDateEvidenceTest]): everything is signed for real, under placeholder names.
 */
open class EvidenceFixtures {
    internal class Ca(
        val name: String,
        val keys: KeyPair,
        val certificate: X509Certificate,
    )

    internal class Case(
        val name: String,
        val chain: List<X509Certificate>,
        val status: PathStatus,
    )

    internal val leafKeys = keys()
    internal val root = ca("Test Root", null)

    internal fun assertRefused(
        guarded: List<SSLContext>,
        c: Case,
        platform: X509ExtendedTrustManager,
    ) {
        val plain = SSLContext.getInstance("TLS").apply { init(null, arrayOf(platform), null) }
        serving(c.chain) { port ->
            assertNull(connect(plain, port), "${c.name}: the platform accepts")
            for (context in guarded) {
                val refused = assertNotNull(connect(context, port), c.name)
                val causes = generateSequence<Throwable>(refused) { it.cause }
                assertTrue(causes.any { it is CertificateException }, "${c.name}: $refused")
            }
        }
    }

    internal fun accepts(
        trust: X509ExtendedTrustManager,
        chain: List<X509Certificate>,
    ): Boolean =
        try {
            trust.checkServerTrusted(chain.toTypedArray(), "UNKNOWN")
            true
        } catch (_: CertificateException) {
            false
        }

    // The library under test, with one dataset listing the given intermediates.

    internal fun started(
        rule: Rule?,
        vararg certificates: X509Certificate,
        clock: Clock = Clock.systemUTC(),
    ): Revokt {
        val start = {
            FakeRevokt
                .builder()
                .clock(clock)
                .build()
                .also { it.start() }
        }
        val spkis = certificates.map { sha256(it.publicKey.encoded) }
        return when (rule) {
            Rule.DENYLIST -> {
                withBundledDenylist(denylist(spkis), start)
            }

            Rule.ONECRL -> {
                start().also { it.publishGeneration(Dataset.ONECRL, generation(oneCrl(certificates.toList()))) }
            }

            Rule.CRLSET -> {
                start().also {
                    // An anchor is listed by its key, any other certificate by its serial under the root's.
                    val (anchors, issued) =
                        certificates.partition { c -> c.subjectX500Principal == c.issuerX500Principal }
                    val serials = issued.map { c -> c.serialNumber.toByteArray() }
                    val blocked = anchors.map { c -> sha256(c.publicKey.encoded) }
                    val evidence = crlSet(sha256(root.keys.public.encoded), serials, blocked)
                    it.publishGeneration(Dataset.CRLSET, generation(evidence))
                }
            }

            else -> {
                start()
            }
        }
    }

    internal fun generation(evidence: PathEvidence): DatasetGeneration {
        val now = System.currentTimeMillis()
        return DatasetGeneration(
            "1",
            Freshness.LAST_VERIFIED_POLL,
            false,
            now,
            null,
            false,
            true,
            signedTimestampMillis = now,
            pathEvidence = evidence,
        )
    }

    internal fun denylist(spkis: List<ByteArray>): ByteArray {
        val entries = spkis.map { hex(it) }.sorted().joinToString(",") { "\"$it\"" }
        val inputs =
            """{"name":"chromium","commit":"${"a".repeat(40)}","sha256":"${"b".repeat(64)}"},""" +
                """{"name":"rustls-webpki","version":"0.103.17","cksum":"${"c".repeat(64)}"}"""
        return """{"denylistFormat":1,"date":"2026.12.20","inputs":[$inputs],"spkiSha256":[$entries]}"""
            .encodeToByteArray()
    }

    internal fun oneCrl(certificates: List<X509Certificate>): PathEvidence {
        val records =
            certificates.mapIndexed { i, c ->
                val issuer = b64(c.issuerX500Principal.encoded)
                val serial = b64(c.serialNumber.toByteArray())
                Json.parse(
                    """{"id":"record-$i","issuerName":"$issuer","serialNumber":"$serial"}""".encodeToByteArray(),
                ) as JsonObject
            }
        return assertIs<OneCrlRecords.Read.Entries>(OneCrlRecords.read(records)).set
    }

    /** A CRLSet that blocks [blocked] and whose one record lists [serials] under [parent], an anchor's key. */
    internal fun crlSet(
        parent: ByteArray,
        serials: List<ByteArray>,
        blocked: List<ByteArray>,
    ): PathEvidence {
        val spkis = blocked.joinToString(",") { "\"${b64(it)}\"" }
        val header =
            (
                """{"Version":0,"ContentType":"CRLSet","Sequence":1,"DeltaFrom":0,"NumParents":1,""" +
                    """"BlockedSPKIs":[$spkis],""" +
                    """"KnownInterceptionSPKIs":[],"BlockedInterceptionSPKIs":[],"NotAfter":4000000000}"""
            ).encodeToByteArray()
        val out = ByteArrayOutputStream()

        fun little(
            size: Int,
            put: ByteBuffer.() -> Unit,
        ) = out.write(
            ByteBuffer
                .allocate(size)
                .order(ByteOrder.LITTLE_ENDIAN)
                .apply(put)
                .array(),
        )
        little(2) { putShort(header.size.toShort()) }
        out.write(header)
        out.write(parent)
        little(4) { putInt(serials.size) }
        for (s in serials) {
            out.write(s.size)
            out.write(s)
        }
        return CrlSetGeneration("0".repeat(64), "1", CrlSetFile.parse(out.toByteArray()))
    }

    // TLS over loopback.

    internal fun serving(
        chain: List<X509Certificate>,
        keys: KeyPair = leafKeys,
        block: (Int) -> Unit,
    ) {
        val context = SSLContext.getInstance("TLS").apply { init(arrayOf(Presenting(chain, keys)), null, null) }
        serving(context.serverSocketFactory, block)
    }

    /**
     * A Conscrypt server of [chain], for what the JDK's cannot send: [setter] is that of Conscrypt's own settings, which
     * no app can reach, and takes [value].
     */
    internal fun servingWithConscrypt(
        chain: List<X509Certificate>,
        setter: String,
        value: ByteArray?,
        block: (Int) -> Unit,
    ) {
        val store = KeyStore.getInstance("PKCS12").apply { load(null) }
        store.setKeyEntry("leaf", leafKeys.private, CharArray(0), chain.toTypedArray())
        val keys =
            KeyManagerFactory
                .getInstance(
                    KeyManagerFactory.getDefaultAlgorithm(),
                ).apply { init(store, CharArray(0)) }
        val context =
            SSLContext
                .getInstance(
                    "TLS",
                    Conscrypt.newProvider(),
                ).apply { init(keys.keyManagers, null, null) }
        val factory = context.serverSocketFactory
        if (value != null) {
            val settings =
                factory.javaClass
                    .getDeclaredField(
                        "sslParameters",
                    ).apply { isAccessible = true }
                    .get(factory)
            settings.javaClass
                .getDeclaredMethod(setter, ByteArray::class.java)
                .apply { isAccessible = true }
                .invoke(settings, value)
        }
        serving(factory, block)
    }

    private fun serving(
        factory: ServerSocketFactory,
        block: (Int) -> Unit,
    ) {
        val loopback = InetAddress.getByName("127.0.0.1")
        (factory.createServerSocket(0, 50, loopback) as SSLServerSocket).use { server ->
            val accepting =
                thread(isDaemon = true) {
                    while (!server.isClosed) {
                        try {
                            (server.accept() as SSLSocket).use {
                                it.soTimeout = TIMEOUT_MILLIS
                                it.startHandshake()
                                it.outputStream.write(1)
                                it.outputStream.flush()
                                it.inputStream.read()
                            }
                        } catch (_: IOException) {
                            // A refused handshake, or the closed server.
                        }
                    }
                }
            block(server.localPort)
            server.close()
            accepting.join(TIMEOUT_MILLIS.toLong())
        }
    }

    /** Presents [chain] as it is, in any order: a key store refuses one whose certificates do not chain. */
    private class Presenting(
        private val chain: List<X509Certificate>,
        private val keys: KeyPair,
    ) : X509ExtendedKeyManager() {
        override fun getCertificateChain(alias: String?): Array<X509Certificate> = chain.toTypedArray()

        override fun getPrivateKey(alias: String?): PrivateKey = keys.private

        override fun getServerAliases(
            keyType: String?,
            issuers: Array<Principal>?,
        ): Array<String> = arrayOf("leaf")

        override fun chooseServerAlias(
            keyType: String?,
            issuers: Array<Principal>?,
            socket: Socket?,
        ): String? = "leaf".takeIf { keyType == keys.public.algorithm }

        override fun getClientAliases(
            keyType: String?,
            issuers: Array<Principal>?,
        ): Array<String>? = null

        override fun chooseClientAlias(
            keyType: Array<String>?,
            issuers: Array<Principal>?,
            socket: Socket?,
        ): String? = null
    }

    /** Null when the handshake, host name check included, completes and the server's byte arrives; else its failure. */
    internal fun connect(
        context: SSLContext,
        port: Int,
    ): SSLException? =
        try {
            (context.socketFactory.createSocket("127.0.0.1", port) as SSLSocket).use {
                it.soTimeout = TIMEOUT_MILLIS
                it.sslParameters = it.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
                it.startHandshake()
                assertEquals(1, it.inputStream.read())
            }
            null
        } catch (e: SSLException) {
            e
        }

    /** The JDK's trust manager over [roots], beside the JDK's own when [bundled]. */
    internal fun platform(
        vararg roots: Ca,
        bundled: Boolean = false,
    ): X509ExtendedTrustManager {
        val store =
            if (bundled) {
                KeyStore.getInstance(File(System.getProperty("java.home"), "lib/security/cacerts"), null as CharArray?)
            } else {
                KeyStore.getInstance("PKCS12").apply { load(null) }
            }
        for (root in roots) store.setCertificateEntry(root.name, root.certificate)
        val factory = TrustManagerFactory.getInstance("PKIX").apply { init(store) }
        return factory.trustManagers.single() as X509ExtendedTrustManager
    }

    // Certificates.

    @Suppress("LongParameterList") // One parameter per part of a certificate the tests vary, each defaulted.
    internal fun ca(
        name: String,
        issuer: Ca?,
        pathLen: Int? = null,
        extra: List<ByteArray> = emptyList(),
        keys: KeyPair = keys(),
        signing: Signing? = null,
        issuedBy: ByteArray = Der.name(issuer?.name ?: name),
        days: LongRange = CURRENT,
    ): Ca {
        val isCa = Der.tlv(0x01, byteArrayOf(-1))
        val constraint = pathLen?.let { Der.tlv(0x02, byteArrayOf(it.toByte())) } ?: ByteArray(0)
        val extensions =
            listOf(
                Der.extension("2.5.29.19", Der.seq(isCa, constraint), critical = true),
                // keyCertSign and cRLSign
                Der.extension("2.5.29.15", Der.tlv(0x03, byteArrayOf(1, 6)), critical = true),
            ) + extra
        return Ca(
            name,
            keys,
            certificate(name, keys, issuedBy, issuer?.keys ?: keys, extensions, signing, validity(days)),
        )
    }

    internal fun leaf(
        issuer: Ca,
        vararg extra: ByteArray,
        keys: KeyPair = leafKeys,
        days: LongRange = CURRENT,
        endsEarlier: Long = 0,
    ): X509Certificate {
        val names = Der.seq(Der.tlv(0x82, "localhost".encodeToByteArray()), Der.tlv(0x87, byteArrayOf(127, 0, 0, 1)))
        val extensions =
            listOf(
                Der.extension("2.5.29.15", Der.tlv(0x03, byteArrayOf(7, 0x80.toByte())), critical = true),
                Der.extension("2.5.29.37", Der.seq(Der.oid("1.3.6.1.5.5.7.3.1"))),
                Der.extension("2.5.29.17", names),
            ) + extra
        return certificate(
            "localhost",
            keys,
            Der.name(issuer.name),
            issuer.keys,
            extensions,
            validity = validity(days, endsEarlier),
        )
    }

    /** Valid for [days] from now, but for [endsEarlier] seconds at the end. */
    private fun validity(
        days: LongRange,
        endsEarlier: Long = 0,
    ): ByteArray {
        val now = System.currentTimeMillis()
        val end = now + days.last * DAY_MILLIS - endsEarlier * 1_000
        return Der.seq(Der.time(now + days.first * DAY_MILLIS), Der.time(end))
    }

    internal fun certificate(
        subject: String,
        keys: KeyPair,
        issuer: ByteArray,
        signer: KeyPair,
        extensions: List<ByteArray>,
        signing: Signing? = null,
        validity: ByteArray = validity(CURRENT),
    ): X509Certificate {
        val with = signing ?: if (signer.public.algorithm == "EC") Signing.ECDSA else Signing.RSA
        val algorithm = with.algorithm
        val tbs =
            Der.seq(
                Der.tlv(0xa0, Der.tlv(0x02, byteArrayOf(2))),
                Der.tlv(0x02, BigInteger.valueOf(serial++).toByteArray()),
                algorithm,
                issuer,
                validity,
                Der.name(subject),
                keys.public.encoded,
                Der.tlv(0xa3, Der.seq(*extensions.toTypedArray())),
            )
        val der = Der.seq(tbs, algorithm, Der.tlv(0x03, byteArrayOf(0) + with.sign(signer.private, tbs)))
        return CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(der)) as X509Certificate
    }

    /** How a CA signs: the [algorithm] it names and the JCA [service] that makes the signature. */
    internal class Signing(
        val name: String,
        val algorithm: ByteArray,
        private val service: String,
        private val pss: PSSParameterSpec? = null,
        private val encode: (ByteArray) -> ByteArray? = { it },
    ) {
        /** Signs until [encode] can write the signature as it wants it. */
        fun sign(
            key: PrivateKey,
            tbs: ByteArray,
        ): ByteArray =
            generateSequence {
                Signature.getInstance(service).run {
                    pss?.let { setParameter(it) }
                    initSign(key)
                    update(tbs)
                    sign()
                }
            }.firstNotNullOf(encode)

        companion object {
            private const val PKCS1 = "1.2.840.113549.1.1"
            val ECDSA = Signing("ECDSA with SHA-256", Der.seq(Der.oid("1.2.840.10045.4.3.2")), "SHA256withECDSA")
            val RSA = pkcs1("RSA with SHA-256", "$PKCS1.11", "SHA256withRSA")

            private fun pkcs1(
                name: String,
                oid: String,
                service: String,
                parameters: ByteArray = Der.NULL,
            ) = Signing(name, Der.seq(Der.oid(oid), parameters), service)

            /** `id-RSASSA-PSS` over [hash], its parameters as the JDK writes them. */
            private fun pss(
                hash: String,
                mgf: String,
                salt: Int,
            ): Signing {
                val spec = PSSParameterSpec(hash, "MGF1", MGF1ParameterSpec(mgf), salt, 1)
                val encoded = AlgorithmParameters.getInstance("RSASSA-PSS").apply { init(spec) }.encoded
                val algorithm = Der.seq(Der.oid("$PKCS1.10"), encoded)
                return Signing("PSS $hash, MGF1 $mgf, salt $salt", algorithm, "RSASSA-PSS", spec)
            }

            /** Signatures under an RSA key: revokt verifies the first two and refuses the others. */
            val UNDER_RSA =
                listOf(
                    pkcs1("RSA with SHA-256, absent parameters", "$PKCS1.11", "SHA256withRSA", ByteArray(0)),
                    pkcs1("RSA with SHA-224", "$PKCS1.14", "SHA224withRSA"),
                    pkcs1("RSA with SHA-1", "$PKCS1.5", "SHA1withRSA"),
                    pkcs1("RSA with SHA3-256", "2.16.840.1.101.3.4.3.14", "SHA3-256withRSA"),
                )
            val PSS =
                listOf(
                    pss("SHA-256", "SHA-256", 32),
                    pss("SHA-256", "SHA-256", 20),
                    pss("SHA-256", "SHA-384", 32),
                    pss("SHA-256", "SHA-1", 32),
                    pss("SHA-1", "SHA-1", 20),
                )
            val UNDER_EC =
                listOf(
                    Signing("ECDSA with SHA-224", Der.seq(Der.oid("1.2.840.10045.4.3.1")), "SHA224withECDSA"),
                    Signing("ECDSA with SHA-1", Der.seq(Der.oid("1.2.840.10045.4.1")), "SHA1withECDSA"),
                    // r without the leading 00 its high bit needs: a valid signature revokt's profile refuses.
                    Signing("ECDSA, r as a negative INTEGER", ECDSA.algorithm, "SHA256withECDSA") { der ->
                        if (der[3].toInt() != 33) {
                            null
                        } else {
                            der.copyOfRange(0, 1) + (der[1] - 1).toByte() + der[2] + 32 + der.copyOfRange(5, der.size)
                        }
                    },
                )
        }
    }

    internal object Der {
        val NULL = byteArrayOf(5, 0)

        fun tlv(
            tag: Int,
            vararg parts: ByteArray,
        ): ByteArray {
            val body = parts.fold(ByteArray(0)) { all, p -> all + p }
            val n = body.size
            val length =
                when {
                    n < 0x80 -> byteArrayOf(n.toByte())
                    n < 0x100 -> byteArrayOf(0x81.toByte(), n.toByte())
                    else -> byteArrayOf(0x82.toByte(), (n shr 8).toByte(), n.toByte())
                }
            return byteArrayOf(tag.toByte()) + length + body
        }

        fun seq(vararg parts: ByteArray): ByteArray = tlv(0x30, *parts)

        fun oid(dotted: String): ByteArray {
            val arcs = dotted.split('.').map { it.toInt() }
            val content = ByteArrayOutputStream()
            content.write(arcs[0] * 40 + arcs[1])
            for (arc in arcs.drop(2)) {
                val groups = generateSequence(arc) { it shr 7 }.takeWhile { it > 0 }.map { it and 0x7f }.toList()
                groups.ifEmpty { listOf(0) }.withIndex().reversed().forEach { (i, g) ->
                    content.write(if (i > 0) g or 0x80 else g)
                }
            }
            return tlv(0x06, content.toByteArray())
        }

        fun name(
            cn: String,
            tag: Int = 0x0c,
        ): ByteArray = seq(tlv(0x31, seq(oid("2.5.4.3"), tlv(tag, cn.encodeToByteArray()))))

        fun time(millis: Long): ByteArray {
            val format = SimpleDateFormat("yyMMddHHmmss'Z'", Locale.ROOT)
            format.timeZone = TimeZone.getTimeZone("UTC")
            return tlv(0x17, format.format(Date(millis)).encodeToByteArray())
        }

        fun extension(
            oid: String,
            value: ByteArray,
            critical: Boolean = false,
        ): ByteArray = seq(oid(oid), if (critical) tlv(0x01, byteArrayOf(-1)) else ByteArray(0), tlv(0x04, value))
    }

    internal companion object {
        const val DAY_MILLIS = 86_400_000L

        /** A certificate's validity in days from now: one in date, one expired and one not yet valid. */
        val CURRENT = -10L..30L
        val EXPIRED = -40L..-1L
        val FUTURE = 1L..30L
        const val TIMEOUT_MILLIS = 5_000

        /** A private extension no reader knows. */
        const val UNKNOWN = "1.2.3.4"

        val CODE_SIGNING = Der.extension("2.5.29.37", Der.seq(Der.oid("1.3.6.1.5.5.7.3.3")))

        /** excludedSubtrees with a directoryName nothing here has. */
        val EXCLUDED_DIRECTORY =
            Der.extension(
                "2.5.29.30",
                Der.seq(Der.tlv(0xa1, Der.seq(Der.tlv(0xa4, Der.name("Nobody"))))),
                critical = true,
            )

        var serial = 0x5EED_0000L

        fun rsaKeys(
            algorithm: String = "RSA",
            bits: Int = 2_048,
        ): KeyPair = KeyPairGenerator.getInstance(algorithm).apply { initialize(bits) }.generateKeyPair()

        fun keys(): KeyPair =
            KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

        fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

        fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

        fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)
    }
}

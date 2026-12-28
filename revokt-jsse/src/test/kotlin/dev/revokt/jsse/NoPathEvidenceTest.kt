// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.jsse

import dev.revokt.Dataset
import dev.revokt.Finding
import dev.revokt.Freshness
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktTestingApi
import dev.revokt.Rule
import dev.revokt.Verdict
import dev.revokt.engine.crlset.CrlSetFile
import dev.revokt.engine.crlset.CrlSetGeneration
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.json.Json
import dev.revokt.engine.json.JsonObject
import dev.revokt.engine.onecrl.OneCrlRecords
import dev.revokt.testing.FakeRevokt
import org.junit.jupiter.api.Timeout
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.math.BigInteger
import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.AlgorithmParameters
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec
import java.text.SimpleDateFormat
import java.util.Base64
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509ExtendedTrustManager
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * onecrl.md §4 "With no path" over the JDK's own `PKIX` trust manager and real SunJSSE handshakes: the holder of a
 * listed intermediate's key presents chains the platform accepts and revokt finds no path for, and each of the three
 * L1/L2 datasets still rejects them. Every certificate is signed for real, under placeholder names.
 */
@Timeout(value = 300, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class NoPathEvidenceTest {
    private class Ca(
        val name: String,
        val keys: KeyPair,
        val certificate: X509Certificate,
    )

    private class Case(
        val name: String,
        val chain: List<X509Certificate>,
        val status: PathStatus,
    )

    private val leafKeys = keys()
    private val root = ca("Test Root", null)
    private val listed = ca("Listed Intermediate", root)
    private val listedNoSubCa = ca("Listed Intermediate Zero", root, pathLen = 0)
    private val stranger = ca("Test Stranger", null)
    private val platform = platform(root, stranger)

    /** An Extension tagged SET, and one whose extnValue carries a tag of another class: the JDK reads both. */
    private val setExtension = Der.tlv(0x31, Der.oid(UNKNOWN), Der.tlv(0x04, Der.NULL))
    private val valueTags =
        listOf(0x64, 0xa4, 0xe4).map { Der.seq(Der.oid(UNKNOWN), Der.tlv(it, Der.tlv(0x04, Der.NULL))) }

    /** The chains under [i]; the last ones need no sub-CA, so a pathLenConstraint of 0 does not stop them. */
    private fun cases(i: Ca): List<Case> =
        buildList {
            fun under(
                name: String,
                sub: Ca,
                vararg between: Ca,
            ) = add(
                Case(
                    name,
                    listOf(leaf(sub), sub.certificate) + between.map { it.certificate } + i.certificate,
                    PathStatus.NO_ISSUER,
                ),
            )
            if (i !== listedNoSubCa) {
                under("a sub-CA for codeSigning only", ca("Sub", i, extra = listOf(CODE_SIGNING)))
                under("a sub-CA with a name constraint", ca("Sub", i, extra = listOf(EXCLUDED_DIRECTORY)))
                under("a sub-CA with a SET-tagged Extension", ca("Sub", i, extra = listOf(setExtension)))
                val mids = generateSequence(ca("Mid", i)) { ca("Mid of ${it.name}", it) }.take(4).toList().reversed()
                under("four levels down", ca("Sub", mids.first(), extra = listOf(CODE_SIGNING)), *mids.toTypedArray())
            }
            under("a self-issued sub-CA past the pathLenConstraint", ca(i.name, i, extra = listOf(CODE_SIGNING)))
            for (extension in listOf(setExtension) + valueTags) {
                val name = "a leaf with the extension ${hex(extension)}"
                add(Case(name, listOf(leaf(i, extension), i.certificate), PathStatus.NOT_DER))
            }
        }

    @Test
    fun `each dataset rejects every chain through a listed intermediate the platform accepts`() {
        for (rule in listOf(Rule.DENYLIST, Rule.ONECRL, Rule.CRLSET)) {
            started(rule, listed.certificate, listedNoSubCa.certificate).use { revokt ->
                listOf(listed, listedNoSubCa).forEach { assertRejected(revokt, rule, it) }
            }
        }
    }

    private fun assertRejected(
        revokt: Revokt,
        rule: Rule,
        i: Ca,
    ) {
        val honest = revokt.evaluate(listOf(leaf(i), i.certificate), null, platform)
        assertEquals(setOf(rule), honest.rules, "the control: a found path")
        cases(i).forEach { assertRejected(revokt, rule, i, it) }
    }

    private fun assertRejected(
        revokt: Revokt,
        rule: Rule,
        i: Ca,
        c: Case,
    ) {
        val at = "$rule, ${i.name}, ${c.name}"
        platform.checkServerTrusted(c.chain.toTypedArray(), "UNKNOWN")
        val v = assertIs<Verdict.Rejected>(revokt.evaluate(c.chain, null, platform), at)
        assertEquals(c.status, v.path.status, at)
        val hits = v.findings.filterIsInstance<Finding.PathHit>()
        if (c.status == PathStatus.NOT_DER) {
            assertEquals(setOf(Rule.NOT_DER), v.rules, at)
            assertEquals(emptyList(), hits, at)
            return
        }
        assertEquals(setOf(rule, Rule.NO_ISSUER), v.rules, at)
        assertEquals(hex(sha256(i.certificate.encoded)), hex(hits.single().certSha256), at)
        assertEquals(false, hits.single().onReportedPath, at)
    }

    @Test
    fun `with nothing listed the same chains keep NO_ISSUER's verdict`() {
        started(null, listed.certificate).use { revokt ->
            for (c in cases(listed).filter { it.status == PathStatus.NO_ISSUER }) {
                val v = assertIs<Verdict.Accepted>(revokt.evaluate(c.chain, null, platform), c.name)
                assertEquals(setOf(Rule.NO_ISSUER), v.rules, c.name)
            }
        }
    }

    @Test
    fun `a TLS handshake over every chain is refused, and the platform alone completes it`() {
        val instances =
            listOf(Rule.DENYLIST, Rule.ONECRL, Rule.CRLSET).map {
                started(it, listed.certificate, listedNoSubCa.certificate)
            }
        try {
            val guarded = instances.map { it.sslContext(platform) }
            for (i in listOf(listed, listedNoSubCa)) cases(i).forEach { assertRefused(guarded, it) }
        } finally {
            instances.forEach { it.close() }
        }
    }

    @Test
    fun `a TLS handshake under a listed anchor the server leaves out is refused, and one under another completes`() {
        val rules = listOf(Rule.DENYLIST, Rule.ONECRL, Rule.CRLSET)
        val instances = rules.map { started(it, root.certificate) }
        val unrelated = rules.map { started(it, stranger.certificate) }
        try {
            val guarded = instances.map { it.sslContext(platform) }
            val others = unrelated.map { it.sslContext(platform) }
            for (c in cases(root).map { Case(it.name, it.chain.dropLast(1), it.status) }) {
                assertRefused(guarded, c)
                if (c.status == PathStatus.NOT_DER) continue
                serving(c.chain) { port -> others.forEach { assertNull(connect(it, port), "${c.name}: unrelated") } }
            }
        } finally {
            (instances + unrelated).forEach { it.close() }
        }
    }

    @Test
    fun `each dataset rejects every chain under a listed anchor that is not presented`() {
        for (rule in listOf(Rule.DENYLIST, Rule.ONECRL, Rule.CRLSET)) {
            started(rule, root.certificate).use { revokt ->
                assertEquals(setOf(rule), revokt.evaluate(listOf(leaf(root)), null, platform).rules, "the control")
                for (c in cases(root)) {
                    assertRejected(revokt, rule, root, Case(c.name, c.chain.dropLast(1), c.status))
                }
            }
            // An anchor that is listed and issued nothing here rejects nothing.
            started(rule, stranger.certificate).use { revokt ->
                for (c in cases(root).filter { it.status == PathStatus.NO_ISSUER }) {
                    val v = assertIs<Verdict.Accepted>(revokt.evaluate(c.chain.dropLast(1), null, platform), c.name)
                    assertEquals(setOf(Rule.NO_ISSUER), v.rules, c.name)
                }
            }
        }
    }

    @Test
    fun `an honest private CA with small serials is not a CRLSet hit when revokt builds no path`() {
        started(null).use { revokt ->
            revokt.publishGeneration(Dataset.CRLSET, generation(Emudhra.crlSet))
            val rsa = rsaKeys()
            // A signature the verifier refuses does not say which key made it, so there the issuer's name must.
            val table =
                listOf(1L to null, 0x10_0000L to null) +
                    (Signing.UNDER_RSA + Signing.PSS).map { 1L to it }
            for ((first, signing) in table) {
                serial = first
                val top = ca("Private Root", null, keys = if (signing == null) keys() else rsa)
                val constrained =
                    ca("Private Issuing CA", top, extra = listOf(EXCLUDED_DIRECTORY), signing = signing)
                val below = leaf(constrained)
                val plain = ca("Private Plain CA", top)
                val trust = platform(top, bundled = true)
                val none = revokt.evaluate(listOf(below, constrained.certificate), null, trust)
                assertIs<Verdict.Accepted>(none, "serials from $first, ${signing?.name}: ${none.rules}")
                assertEquals(setOf(Rule.NO_ISSUER), none.rules)
                assertEquals(emptySet(), revokt.evaluate(listOf(leaf(plain), plain.certificate), null, trust).rules)
            }
        }
    }

    private fun assertRefused(
        guarded: List<SSLContext>,
        c: Case,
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

    /**
     * A listed CA's key holder also chooses how to sign. The verifier refuses many signatures the platform verifies, so
     * its `INVALID` alone does not say another key made one. The accepted ones are printed, since they vary by JDK.
     */
    @Test
    fun `no signature algorithm hides a listed anchor or a listed serial from a chain the platform accepts`() {
        val anchors =
            listOf(
                ca("RSA Root", null, keys = rsaKeys()) to Signing.UNDER_RSA + Signing.PSS,
                ca("PSS Root", null, keys = rsaKeys("RSASSA-PSS"), signing = Signing.PSS[0]) to Signing.PSS,
                ca("EC Root", null) to Signing.UNDER_EC,
            )
        val accepted = ArrayList<String>()
        val missed = ArrayList<String>()
        for ((anchor, signings) in anchors) {
            val trust = platform(anchor, stranger)
            val plain = SSLContext.getInstance("TLS").apply { init(null, arrayOf(trust), null) }
            for (signing in signings) {
                // The PKIX fallback finds a path through any signature the platform verifies, so the sub-CA is refused too.
                val sub = ca("Issuing CA", anchor, extra = listOf(CODE_SIGNING), signing = signing)
                val chain = listOf(leaf(sub), sub.certificate)
                if (!accepts(trust, chain)) continue
                val at = "${anchor.name}, ${signing.name}"
                serving(chain) { port -> accepted += at + if (connect(plain, port) == null) "" else " (not over TLS)" }
                missed += missed(anchor, sub, chain, trust).map { "$it, $at" }
            }
        }
        println("${System.getProperty("java.version")} accepts:\n${accepted.joinToString("\n")}")
        assertTrue(accepted.any { it.endsWith("SHA-256, MGF1 SHA-256, salt 20") }, "the platform accepts none of them")
        assertEquals(emptyList(), missed)
    }

    /** The undecided issuer is known by its name, which the platform compares in X500Principal's canonical form. */
    @Test
    fun `a sub-CA that spells the listed anchor's name another way is still that anchor's`() {
        val anchor = ca("Listed Root", null, keys = rsaKeys())
        val trust = platform(anchor, stranger)
        val spellings =
            mapOf(
                "PrintableString" to Der.name("Listed Root", tag = 0x13),
                "case" to Der.name("LISTED root"),
                "repeated spaces" to Der.name(" Listed   Root "),
                "all three" to Der.name("  LISTED   root", tag = 0x13),
            )
        for ((spelling, name) in spellings) {
            val sub =
                ca("Issuing CA", anchor, extra = listOf(CODE_SIGNING), signing = Signing.PSS[1], issuedBy = name)
            val chain = listOf(leaf(sub), sub.certificate)
            assertTrue(accepts(trust, chain), "$spelling: the platform accepts")
            assertEquals(emptyList(), missed(anchor, sub, chain, trust), spelling)
        }
    }

    private fun accepts(
        trust: X509ExtendedTrustManager,
        chain: List<X509Certificate>,
    ): Boolean =
        try {
            trust.checkServerTrusted(chain.toTypedArray(), "UNKNOWN")
            true
        } catch (_: CertificateException) {
            false
        }

    /** The datasets that list [anchor], or [sub]'s serial under it, and do not reject [chain]. */
    private fun missed(
        anchor: Ca,
        sub: Ca,
        chain: List<X509Certificate>,
        trust: X509ExtendedTrustManager,
    ): List<String> {
        val missed = ArrayList<String>()
        for (rule in listOf(Rule.DENYLIST, Rule.ONECRL, Rule.CRLSET)) {
            started(rule, anchor.certificate).use {
                if (it.evaluate(chain, null, trust) !is Verdict.Rejected) missed += "$rule, anchor"
            }
            // The unrelated anchor in the same store.
            started(rule, stranger.certificate).use {
                assertIs<Verdict.Accepted>(it.evaluate(chain, null, trust), "$rule, unrelated")
            }
        }
        val serials = listOf(sub.certificate.serialNumber.toByteArray())
        val serial = crlSet(sha256(anchor.keys.public.encoded), serials, emptyList())
        started(null).use {
            it.publishGeneration(Dataset.CRLSET, generation(serial))
            if (it.evaluate(chain, null, trust) !is Verdict.Rejected) missed += "CRLSET, serial"
        }
        return missed
    }

    // The library under test, with one dataset listing the given intermediates.

    private fun started(
        rule: Rule?,
        vararg certificates: X509Certificate,
    ): Revokt {
        val start = { FakeRevokt.builder().build().also { it.start() } }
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

    private fun generation(evidence: PathEvidence): DatasetGeneration {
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

    private fun denylist(spkis: List<ByteArray>): ByteArray {
        val entries = spkis.map { hex(it) }.sorted().joinToString(",") { "\"$it\"" }
        val inputs =
            """{"name":"chromium","commit":"${"a".repeat(40)}","sha256":"${"b".repeat(64)}"},""" +
                """{"name":"rustls-webpki","version":"0.103.17","cksum":"${"c".repeat(64)}"}"""
        return """{"denylistFormat":1,"date":"2026.12.20","inputs":[$inputs],"spkiSha256":[$entries]}"""
            .encodeToByteArray()
    }

    private fun oneCrl(certificates: List<X509Certificate>): PathEvidence {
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
    private fun crlSet(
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

    private fun serving(
        chain: List<X509Certificate>,
        block: (Int) -> Unit,
    ) {
        val store =
            KeyStore.getInstance("PKCS12").apply {
                load(null)
                setKeyEntry("leaf", leafKeys.private, CharArray(0), chain.toTypedArray())
            }
        val managers = KeyManagerFactory.getInstance("PKIX").apply { init(store, CharArray(0)) }.keyManagers
        val context = SSLContext.getInstance("TLS").apply { init(managers, null, null) }
        val loopback = InetAddress.getByName("127.0.0.1")
        (context.serverSocketFactory.createServerSocket(0, 50, loopback) as SSLServerSocket).use { server ->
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

    /** Null when the handshake, host name check included, completes and the server's byte arrives; else its failure. */
    private fun connect(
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
    private fun platform(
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

    private fun ca(
        name: String,
        issuer: Ca?,
        pathLen: Int? = null,
        extra: List<ByteArray> = emptyList(),
        keys: KeyPair = keys(),
        signing: Signing? = null,
        issuedBy: ByteArray = Der.name(issuer?.name ?: name),
    ): Ca {
        val isCa = Der.tlv(0x01, byteArrayOf(-1))
        val constraint = pathLen?.let { Der.tlv(0x02, byteArrayOf(it.toByte())) } ?: ByteArray(0)
        val extensions =
            listOf(
                Der.extension("2.5.29.19", Der.seq(isCa, constraint), critical = true),
                // keyCertSign and cRLSign
                Der.extension("2.5.29.15", Der.tlv(0x03, byteArrayOf(1, 6)), critical = true),
            ) + extra
        return Ca(name, keys, certificate(name, keys, issuedBy, issuer?.keys ?: keys, extensions, signing))
    }

    private fun leaf(
        issuer: Ca,
        vararg extra: ByteArray,
    ): X509Certificate {
        val names = Der.seq(Der.tlv(0x82, "localhost".encodeToByteArray()), Der.tlv(0x87, byteArrayOf(127, 0, 0, 1)))
        val extensions =
            listOf(
                Der.extension("2.5.29.15", Der.tlv(0x03, byteArrayOf(7, 0x80.toByte())), critical = true),
                Der.extension("2.5.29.37", Der.seq(Der.oid("1.3.6.1.5.5.7.3.1"))),
                Der.extension("2.5.29.17", names),
            ) + extra
        return certificate("localhost", leafKeys, Der.name(issuer.name), issuer.keys, extensions)
    }

    private fun certificate(
        subject: String,
        keys: KeyPair,
        issuer: ByteArray,
        signer: KeyPair,
        extensions: List<ByteArray>,
        signing: Signing? = null,
    ): X509Certificate {
        val with = signing ?: if (signer.public.algorithm == "EC") Signing.ECDSA else Signing.RSA
        val algorithm = with.algorithm
        val now = System.currentTimeMillis()
        val tbs =
            Der.seq(
                Der.tlv(0xa0, Der.tlv(0x02, byteArrayOf(2))),
                Der.tlv(0x02, BigInteger.valueOf(serial++).toByteArray()),
                algorithm,
                issuer,
                Der.seq(Der.time(now - 10 * DAY_MILLIS), Der.time(now + 30 * DAY_MILLIS)),
                Der.name(subject),
                keys.public.encoded,
                Der.tlv(0xa3, Der.seq(*extensions.toTypedArray())),
            )
        val der = Der.seq(tbs, algorithm, Der.tlv(0x03, byteArrayOf(0) + with.sign(signer.private, tbs)))
        return CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(der)) as X509Certificate
    }

    /** How a CA signs: the [algorithm] it names and the JCA [service] that makes the signature. */
    private class Signing(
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

    private object Der {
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

    private companion object {
        const val DAY_MILLIS = 86_400_000L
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

        fun rsaKeys(algorithm: String = "RSA"): KeyPair =
            KeyPairGenerator.getInstance(algorithm).apply { initialize(2048) }.generateKeyPair()

        fun keys(): KeyPair =
            KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

        fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

        fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

        fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)
    }
}

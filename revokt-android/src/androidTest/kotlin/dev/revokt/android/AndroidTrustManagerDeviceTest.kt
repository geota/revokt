// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.android

import android.net.http.X509TrustManagerExtensions
import android.os.Build
import android.util.Log
import dev.revokt.AnchorSnapshot
import dev.revokt.ChainSource
import dev.revokt.LogLevel
import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLogger
import dev.revokt.Verdict
import dev.revokt.android.DevicePki.BASE
import dev.revokt.android.DevicePki.CT
import dev.revokt.android.DevicePki.OWN
import dev.revokt.android.DevicePki.baseCa
import dev.revokt.android.DevicePki.baseLeaf
import dev.revokt.android.DevicePki.ownCa
import dev.revokt.android.DevicePki.ownLeaf
import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser
import dev.revokt.jsse.Revokt
import dev.revokt.okhttp.revokt
import okhttp3.CertificatePinner
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.Timeout
import java.io.IOException
import java.net.InetAddress
import java.security.MessageDigest
import java.security.cert.CertPathBuilder
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.Collections
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager

/**
 * `AndroidTrustManagerDeviceTest` of test-plan.md "0.3 Android, OkHttp and Ktor rows" [emulator] (§5.2, android.md
 * "Platform trust" and "`RevoktTrustManager` on Android"), on every image of the matrix: revokt over the platform's own
 * `RootTrustManager`, `X509TrustManagerExtensions`, Conscrypt and OkHttp. The test APK's network security config trusts
 * [baseCa] in its base config and gives [OWN] a `<domain-config>` with its own `<trust-anchors>` ([DevicePki]); "without
 * a `<domain-config>`" is the platform's `RootTrustManager` over a key store of [baseCa] alone
 * ([DevicePki.trustManagerOver]).
 *
 * The CT gap cannot be produced with real SCTs (no test chain carries SCTs a CT log signed), so [CtGapDelegate]
 * simulates Conscrypt's half of it over the real `RootTrustManager`: the handshake's call passes and the hostname-only
 * call throws. Every instance runs under `OBSERVE`, so a verdict is read from its event.
 */
class AndroidTrustManagerDeviceTest {
    @get:Rule
    val timeout: Timeout = Timeout.seconds(120)

    private val opened = ArrayList<Revokt>()
    private val closing = ArrayList<AutoCloseable>()

    @After
    fun closeAll() {
        closing.forEach { it.close() }
        opened.forEach { it.close() }
    }

    private fun started(): Revokt = deviceBuilder().build().also { opened += it }.apply { start() }

    private fun events(revokt: Revokt): Events = Events(revokt).also { closing += it }

    private fun <T : AutoCloseable> T.closed(): T = also { closing += it }

    /** The app's default delegate, with [OWN]'s `<domain-config>`. */
    private val app: X509TrustManager = DevicePki.appTrustManager()

    /** The platform's `RootTrustManager` over [baseCa] alone: no `<domain-config>`. */
    private val noDomain: X509TrustManager = DevicePki.trustManagerOver(baseCa.certificate)

    private fun hex(certificates: List<ByteArray>?): List<String>? =
        certificates?.map { der ->
            der.joinToString("") {
                "%02x".format(it)
            }
        }

    /** The verdict of one SSLEngine-overload handshake at [host] on a fresh instance's trust manager over [delegate]. */
    private fun verdict(
        delegate: X509TrustManager,
        chain: Array<X509Certificate>,
        host: String,
    ): Verdict {
        val revokt = started()
        val events = events(revokt)
        val engine = SSLContext.getDefault().createSSLEngine(host, PORT).apply { useClientMode = true }
        revokt.trustManager(delegate).checkServerTrusted(chain, AUTH_TYPE, engine)
        return events.next().verdict
    }

    /** OkHttp over [revokt] and [delegate], every host resolving to the loopback address, pinning [pins] for [host]. */
    private fun client(
        revokt: Revokt,
        delegate: X509TrustManager,
        host: String,
        vararg pins: X509Certificate,
    ): OkHttpClient =
        OkHttpClient
            .Builder()
            .revokt(revokt, delegate)
            .dns(LoopbackDns)
            .certificatePinner(
                CertificatePinner.Builder().apply { pins.forEach { add(host, CertificatePinner.pin(it)) } }.build(),
            ).build()

    private fun OkHttpClient.get(
        host: String,
        port: Int,
    ): Int = newCall(Request.Builder().url("https://$host:$port/").build()).execute().use { it.code }

    @Test
    fun pkixFallbackThroughOjluniBuildsThePathToTheSnapshotAnchor() {
        val root = DevicePki.root("revokt device fallback root")
        val intermediate = DevicePki.intermediate("revokt device fallback intermediate", root)
        val leaf = DevicePki.leaf(intermediate, dns = listOf("fallback.revokt.test"))

        fun snapshot(anchor: X509Certificate) =
            AnchorSnapshot
                .Builder()
                .id(System.nanoTime())
                .sha256(ByteArray(SHA256_BYTES))
                .anchors(listOf(anchor.encoded))
                .createdMillis(0)
                .build()
        val fallback = AndroidPlatformTrust().pathBuilder()
        val presented = listOf(leaf.certificate.encoded, intermediate.certificate.encoded)
        val now = System.currentTimeMillis()
        assertEquals(
            hex(presented + root.certificate.encoded),
            hex(fallback.build(presented, snapshot(root.certificate), now)),
        )
        assertNull(
            "an unrelated anchor",
            fallback.build(presented, snapshot(DevicePki.root("unrelated").certificate), now),
        )
        assertNull("no intermediate", fallback.build(presented.take(1), snapshot(root.certificate), now))
        Log.i(
            DEVICE_TAG,
            "API ${Build.VERSION.SDK_INT}: PKIX CertPathBuilder from ${CertPathBuilder.getInstance("PKIX").provider}",
        )
    }

    @Test
    fun nullHostExtensionCallThrowsWithADomainConfigAndValidatesWithoutOne() {
        val chain = baseLeaf.array
        val withDomain = X509TrustManagerExtensions(app)
        assertEquals(baseCa.certificate, withDomain.checkServerTrusted(chain, AUTH_TYPE, BASE).last())
        val refused =
            assertThrows(CertificateException::class.java) { withDomain.checkServerTrusted(chain, AUTH_TYPE, null) }
        assertTrue(refused.message, refused.message.orEmpty().contains("hostname"))
        assertEquals(
            baseCa.certificate,
            X509TrustManagerExtensions(noDomain).checkServerTrusted(chain, AUTH_TYPE, null).last(),
        )
        // AndroidPlatformTrust.verifiedChain is that extension call, decision step 4's.
        val trust = AndroidPlatformTrust()
        assertThrows(CertificateException::class.java) { trust.verifiedChain(app, chain, null) }
        assertEquals(baseCa.certificate, trust.verifiedChain(noDomain, chain, null)?.last())
        assertEquals(baseCa.certificate, trust.verifiedChain(app, chain, CT)?.last())
    }

    @Test
    fun withoutCtGapStepFourTakesThePlatformChain() {
        val path = verdict(CtGapDelegate(app, emptySet()), baseLeaf.array, BASE).path
        assertEquals(PathStatus.FOUND, path.status)
        assertEquals(ChainSource.PLATFORM, path.source)
    }

    @Test
    fun ctGapPathWithoutADomainConfigTakesTheNullHostRetry() {
        val delegate = CtGapDelegate(noDomain, setOf(CT))
        val path = verdict(delegate, baseLeaf.array, CT).path
        assertEquals(PathStatus.FOUND, path.status)
        assertEquals("the null-host retry's chain", ChainSource.PLATFORM, path.source)
        assertEquals(listOf(CT, null), delegate.threeArgHosts.toList())
    }

    @Test
    fun ctGapPathWithADomainConfigEndsInReconstruct() {
        val delegate = CtGapDelegate(app, setOf(CT))
        val path = verdict(delegate, baseLeaf.array, CT).path
        assertEquals(PathStatus.FOUND, path.status)
        assertEquals("the null-host retry throws with a <domain-config>", ChainSource.RECONSTRUCTED, path.source)
        assertEquals(listOf(CT, null), delegate.threeArgHosts.toList())
    }

    @Test
    fun ctGapPathForAHostWithItsOwnTrustAnchorsIsNoIssuerPlatformOnly() {
        val path = verdict(CtGapDelegate(app, setOf(OWN)), ownLeaf.array, OWN).path
        assertEquals(PathStatus.NO_ISSUER, path.status)
        assertEquals("reconstruct against the base config's anchors only", PathReason.PLATFORM_ONLY, path.reason)
    }

    @Test
    fun threeArgMemoLegOnOkHttpEvaluatesEachCall() {
        val server = TlsServer(baseLeaf.chain, baseLeaf.keys.private).closed()
        val revokt = started()
        val events = events(revokt)
        val delegate = CtGapDelegate(noDomain, setOf(CT))
        // The pin makes OkHttp's Android chain cleaner call the 3-arg overload on every new connection. The second
        // request goes to a second server, whose port the client has no TLS session for, so it is a full handshake.
        val second = TlsServer(baseLeaf.chain, baseLeaf.keys.private).closed()
        val client = client(revokt, delegate, CT, baseCa.certificate)
        assertEquals(200, client.get(CT, server.port))
        assertEquals("the first connection: two evaluations", 2, events.drain())
        // The delegate's 3-arg method answers both the handshake's decision step 4 (host', then the null-host retry)
        // and then OkHttp's 3-arg call, whose extension call at host' threw and whose memo hit took the retry.
        val hosts = delegate.threeArgHosts.toList()
        assertTrue("step 4 and the 3-arg call both reached the delegate: $hosts", hosts.size >= 4)
        assertEquals(
            "the 3-arg call threw at host' and retried at no host: $hosts",
            listOf(CT, null),
            hosts.takeLast(2),
        )
        assertEquals("one full handshake", 1, delegate.handshakeChecks.get())
        val before = delegate.threeArgHosts.toList()
        assertEquals(200, client.get(CT, second.port))
        assertEquals("the second connection was a full handshake, not a resumption", 2, delegate.handshakeChecks.get())
        assertEquals("the second server's one handshake", 1, second.handshakes.get())
        // Both the socket and 3-arg evaluations run again on the second connection.
        assertEquals(
            "its 3-arg call took the memo's retry too",
            before + listOf(CT, null, CT, null),
            delegate.threeArgHosts.toList(),
        )
        assertEquals("the second connection: two evaluations", 2, events.drain())
        assertEquals(listOf(1, 1), listOf(server.requests.size, second.requests.size))
    }

    @Test
    fun threeArgMemoRetryOverADomainConfigThrowsAndFailsTheCall() {
        val server = TlsServer(baseLeaf.chain, baseLeaf.keys.private).closed()
        val revokt = started()
        val delegate = CtGapDelegate(app, setOf(CT))
        val client = client(revokt, delegate, CT, baseCa.certificate)
        assertThrows(IOException::class.java) { client.get(CT, server.port) }
        val hosts = delegate.threeArgHosts.toList()
        assertTrue("step 4 and the 3-arg call both reached the delegate: $hosts", hosts.size >= 4)
        assertEquals(
            "the retry ran and threw, so the host' throw propagated: $hosts",
            listOf(CT, null),
            hosts.takeLast(2),
        )
        assertEquals(0, server.requests.size)
    }

    @Test
    fun certificatePinnerOverAPlainDelegatePinsAgainstTheBuiltPath() {
        val extra = DevicePki.root("revokt device extra certificate")
        val server = TlsServer(baseLeaf.chain + extra.certificate, baseLeaf.keys.private).closed()
        val revokt = started()
        val plain = PlainDelegate(noDomain)
        assertThrows(
            "a pin matching only an extra presented certificate",
            IOException::class.java,
        ) { client(revokt, plain, BASE, extra.certificate).get(BASE, server.port) }
        assertEquals("a pin on the path", 200, client(revokt, plain, BASE, baseCa.certificate).get(BASE, server.port))
    }

    @Test
    fun isSameTrustConfigurationThroughExtensionsAndFalseOverAPlainDelegate() {
        val revokt = started()
        val platform = X509TrustManagerExtensions(app)
        val wired = X509TrustManagerExtensions(revokt.trustManager)
        assertTrue(platform.isSameTrustConfiguration(BASE, CT))
        assertFalse(platform.isSameTrustConfiguration(BASE, OWN))
        assertTrue(wired.isSameTrustConfiguration(BASE, CT))
        assertFalse(wired.isSameTrustConfiguration(BASE, OWN))
        val plain = X509TrustManagerExtensions(revokt.trustManager(PlainDelegate(noDomain)))
        assertFalse("a configuration revokt cannot read is never shared", plain.isSameTrustConfiguration(BASE, CT))
    }

    @Test
    fun twoArgOverloadThrowsItsFlowStepOneWithADomainConfig() {
        val revokt = started()
        val refused =
            assertThrows(
                CertificateException::class.java,
            ) { revokt.trustManager.checkServerTrusted(baseLeaf.array, AUTH_TYPE) }
        assertTrue(refused.message, refused.message.orEmpty().contains("Domain specific configurations"))
        revokt.trustManager(noDomain).checkServerTrusted(baseLeaf.array, AUTH_TYPE)
    }

    @Test
    fun fiveArgCheckServerTrustedIsRecordedPerImageAndNeverCalled() {
        val record =
            "API ${Build.VERSION.SDK_INT}: 5-arg checkServerTrusted on X509TrustManagerExtensions " +
                "${fiveArg(X509TrustManagerExtensions::class.java)}, on ${app.javaClass.name} ${fiveArg(app.javaClass)}"
        Log.i(DEVICE_TAG, record)
        val delegate = ScriptedDelegate(noDomain)
        val revokt = started()
        val events = events(revokt)
        val manager = revokt.trustManager(delegate)
        val engine = SSLContext.getDefault().createSSLEngine(BASE, PORT).apply { useClientMode = true }
        manager.checkServerTrusted(baseLeaf.array, AUTH_TYPE, engine)
        assertNotNull(events.next())
        assertEquals(
            baseCa.certificate,
            X509TrustManagerExtensions(manager).checkServerTrusted(baseLeaf.array, AUTH_TYPE, BASE).last(),
        )
        assertEquals("revokt never calls the 5-arg overload ($record)", 0, delegate.fiveArgCalls.get())
    }

    // M2: the served preload set on Android (test-plan "M2: intermediate preloading", intermediates.md "Android").

    /** The evaluations' `DEBUG` lines, where the walk's terminal kind is. */
    private val debug: MutableList<String> = Collections.synchronizedList(ArrayList())

    /** A started instance that logs its `DEBUG` lines into [debug], the preload set of [preload] installed if any. */
    private fun preloaded(vararg preload: X509Certificate): Revokt {
        val revokt =
            deviceBuilder()
                .logger(RevoktLogger { level, message, _ -> if (level == LogLevel.DEBUG) debug += message })
                .build()
                .also { opened += it }
        revokt.start()
        if (preload.isNotEmpty()) revokt.installPreload(PRELOAD_ID, preload.toList())
        return revokt
    }

    /** The verdict of one SSLEngine-overload handshake at [host] on [revokt]'s trust manager over [delegate], and its `DEBUG` line. */
    private fun handshake(
        revokt: Revokt,
        delegate: X509TrustManager,
        chain: Array<X509Certificate>,
        host: String,
    ): Pair<Verdict, String> {
        val events = events(revokt)
        debug.clear()
        val engine = SSLContext.getDefault().createSSLEngine(host, PORT).apply { useClientMode = true }
        revokt.trustManager(delegate).checkServerTrusted(chain, AUTH_TYPE, engine)
        val verdict = events.next().verdict
        val line = synchronized(debug) { debug.lastOrNull { "terminalKind=" in it } }
        assertNotNull("the evaluation's DEBUG line: $debug", line)
        return verdict to line!!
    }

    private fun sha256(c: X509Certificate): ByteArray = MessageDigest.getInstance("SHA-256").digest(c.encoded)

    /** What each layer of revokt's verifier answers for [leaf] under [issuer] on this image (a #533 diagnostic). */
    private fun verifierLayers(
        leaf: X509Certificate,
        issuer: X509Certificate,
    ): String {
        val raw = (CertificateParser.parse(issuer.encoded) as CertificateParse.Parsed).certificate.rawSpki()
        val sigAlg =
            byteArrayOf(0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86.toByte(), 0x48, 0xce.toByte(), 0x3d, 0x04, 0x03, 0x02)

        fun jca(key: java.security.PublicKey) =
            runCatching {
                java.security.Signature.getInstance("SHA256withECDSA").run {
                    initVerify(key)
                    update(leaf.tbsCertificate)
                    verify(leaf.signature)
                }
            }.toString()
        val parsed =
            runCatching {
                java.security.KeyFactory
                    .getInstance(
                        "EC",
                    ).generatePublic(java.security.spec.X509EncodedKeySpec(raw))
            }
        val order = (parsed.getOrNull() as? java.security.interfaces.ECPublicKey)?.params?.order
        return "API ${Build.VERSION.SDK_INT}: cert key ${issuer.publicKey.javaClass.name} ${jca(issuer.publicKey)}; " +
            "raw SPKI ${hex(listOf(raw))}; KeyFactory ${parsed.map { it.javaClass.name }} " +
            "${parsed.getOrNull()?.let(
                ::jca,
            )}; inRange ${order?.let {
                dev.revokt.verify.JcaAlgorithms
                    .ecdsaInRange(leaf.signature, it)
            }}; " +
            "verifier ${dev.revokt.verify.JcaSignatureVerifier().verify(
                sigAlg,
                raw,
                leaf.tbsCertificate,
                leaf.signature,
            )}; " +
            "signature ${hex(listOf(leaf.signature))}"
    }

    @Test
    fun verifierLayersOnThisImage() {
        val root = DevicePki.root("revokt device diagnostic root")
        val intermediate = DevicePki.intermediate("revokt device diagnostic intermediate", root)
        val leaf = DevicePki.leaf(intermediate, dns = listOf(BASE))
        val minted = verifierLayers(leaf.certificate, intermediate.certificate)
        val control = verifierLayers(baseLeaf.certificate, baseCa.certificate)
        Log.i(DEVICE_TAG, "minted: $minted")
        Log.i(DEVICE_TAG, "control: $control")
        assertTrue("minted: $minted\ncontrol: $control", "verifier VERIFIED" in minted)
    }

    @Test
    fun plainDelegateOmittedIntermediateHeldByThePreloadIsFoundAtAnAnchor() {
        val root = DevicePki.root("revokt device preload root")
        val intermediate = DevicePki.intermediate("revokt device preloaded intermediate", root)
        val leaf = DevicePki.leaf(intermediate, dns = listOf(BASE))
        val delegate = AcceptingPlainDelegate(listOf(root.certificate))
        val (verdict, line) = handshake(preloaded(intermediate.certificate), delegate, arrayOf(leaf.certificate), BASE)
        assertEquals(line, PathStatus.FOUND, verdict.path.status)
        assertTrue(line, "terminalKind=ANCHOR" in line)
        assertArrayEquals(sha256(root.certificate), verdict.path.anchorSha256)
        // Before any install the same chain is the named residual.
        val (before, beforeLine) = handshake(preloaded(), delegate, arrayOf(leaf.certificate), BASE)
        assertEquals(beforeLine, PathStatus.NO_ISSUER, before.path.status)
        assertEquals(beforeLine, PathReason.PLATFORM_ONLY, before.path.reason)
    }

    @Test
    fun plainDelegateRetiredRootChainWhoseCrossCertificateThePreloadHoldsIsFound() {
        val retired = DevicePki.root("revokt device retired root")
        val current = DevicePki.root("revokt device current root")
        val intermediate = DevicePki.intermediate("revokt device intermediate under the retired root", retired)
        val leaf = DevicePki.leaf(intermediate, dns = listOf(BASE))
        val cross = DevicePki.cross(retired, current)
        val delegate = AcceptingPlainDelegate(listOf(current.certificate))
        val chain = arrayOf(leaf.certificate, intermediate.certificate)
        val (verdict, line) = handshake(preloaded(cross), delegate, chain, BASE)
        assertEquals(line, PathStatus.FOUND, verdict.path.status)
        assertTrue(line, "terminalKind=ANCHOR" in line)
        assertArrayEquals(sha256(current.certificate), verdict.path.anchorSha256)
        val (before, beforeLine) = handshake(preloaded(), delegate, chain, BASE)
        assertEquals(beforeLine, PathReason.PLATFORM_ONLY, before.path.reason)
    }

    @Test
    fun plainDelegateOmittedPrivateIntermediateIsNoIssuerPlatformOnly() {
        val root = DevicePki.root("revokt device private root")
        val private = DevicePki.intermediate("revokt device private intermediate", root)
        val leaf = DevicePki.leaf(private, dns = listOf(BASE))
        val unrelated =
            DevicePki.intermediate(
                "revokt device public intermediate",
                DevicePki.root("revokt device other"),
            )
        val delegate = AcceptingPlainDelegate(listOf(root.certificate))
        val (verdict, line) = handshake(preloaded(unrelated.certificate), delegate, arrayOf(leaf.certificate), BASE)
        assertEquals(line, PathStatus.NO_ISSUER, verdict.path.status)
        assertEquals(line, PathReason.PLATFORM_ONLY, verdict.path.reason)
        assertNull(verdict.path.anchorSha256)
    }

    @Test
    fun domainConfigWithItsOwnTrustAnchorsAndAPublicIntermediateIsFoundAtAPreloadTerminal() {
        val public = DevicePki.intermediate("revokt device public intermediate under the own CA", ownCa)
        val leaf = DevicePki.leaf(public, dns = listOf(OWN))
        // The CT-gap path at OWN ends in reconstruct against the base config's anchors, which do not hold ownCa.
        val (verdict, line) = handshake(preloaded(public.certificate), CtGapDelegate(app, setOf(OWN)), leaf.array, OWN)
        assertEquals(line, PathStatus.FOUND, verdict.path.status)
        assertTrue(line, "terminalKind=PRELOAD" in line)
        assertNull("a PRELOAD path has no anchor", verdict.path.anchorSha256)
    }

    /** Whether [type] declares the 5-arg `checkServerTrusted` publicly, non-publicly, or not at all (as reflection sees it). */
    private fun fiveArg(type: Class<*>): String {
        val parameters =
            arrayOf(
                Array<X509Certificate>::class.java,
                ByteArray::class.java,
                ByteArray::class.java,
                String::class.java,
                String::class.java,
            )
        val public = runCatching { type.getMethod("checkServerTrusted", *parameters) }.isSuccess
        val declared = runCatching { type.getDeclaredMethod("checkServerTrusted", *parameters) }.isSuccess
        return when {
            public -> "present and public"
            declared -> "present, not public"
            else -> "absent (or hidden)"
        }
    }

    /** Every host at the loopback address, under its own name. */
    private object LoopbackDns : Dns {
        override fun lookup(hostname: String): List<InetAddress> =
            listOf(InetAddress.getByAddress(hostname, DevicePki.LOOPBACK))
    }

    private companion object {
        const val AUTH_TYPE = "ECDHE_ECDSA"
        const val PORT = 443
        const val SHA256_BYTES = 32

        /** The preload generation the M2 rows install. */
        const val PRELOAD_ID = "1796688000000"
    }
}

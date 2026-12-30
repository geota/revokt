// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.android

import dev.revokt.ChainSource
import dev.revokt.Enforcement
import dev.revokt.RevoktEvent
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktListener
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktStorage
import dev.revokt.RevoktTestingApi
import dev.revokt.SeedSource
import dev.revokt.UnevaluatedReason
import dev.revokt.jsse.Revokt
import dev.revokt.testing.ChainGenerator
import dev.revokt.testing.Mutation
import dev.revokt.testing.SplitMix64
import okhttp3.CertificatePinner
import okhttp3.internal.tls.BasicCertificateChainCleaner
import okhttp3.internal.tls.BasicTrustRootIndex
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.Timeout
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.lang.reflect.InvocationTargetException
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.Collections
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.X509TrustManager

/**
 * The 3-arg overload's return (spec §3 `PlatformTrust`, §5.1 overload table, `android.md` "`RevoktTrustManager` on
 * Android", DECISIONS B45), the `PlainDelegateChainTest` row of test-plan.md "0.3 Android, OkHttp and Ktor rows"
 * [Robolectric; the test depends on OkHttp 4.12]: over a plain delegate it is the path OkHttp's
 * `BasicCertificateChainCleaner` builds, differentially against OkHttp's own classes, never the presented list unless
 * that is the path; over an extended delegate it is the platform's verified chain. The append-the-pin row runs OkHttp's
 * `AndroidCertificateChainCleaner` and `CertificatePinner` over `RevoktTrustManager`, as an Android OkHttp client does
 * (#431). Pure path building, which CONTRIBUTING §6 lets run on Robolectric; the platform's own trust manager is the
 * emulator's (`AndroidTrustManagerDeviceTest`).
 */
@RunWith(RobolectricTestRunner::class)
class PlainDelegateChainTest {
    @get:Rule
    val timeout: Timeout = Timeout.seconds(60)

    private val pki = RealPki()
    private val root = pki.root("Root")
    private val intermediate = pki.issue("Intermediate", root, ca = true)
    private val leaf = pki.issue("leaf.example", intermediate, ca = false)
    private val unrelated = pki.root("Unrelated")
    private val trust = AndroidPlatformTrust()

    private val opened = ArrayList<Revokt>()

    @After
    fun closeAll() {
        opened.forEach { it.close() }
    }

    private fun plain(vararg anchors: RealPki.Issued): PlainDelegate {
        val certificates = anchors.map { it.x509 }.toTypedArray()
        return PlainDelegate { certificates }
    }

    private fun chain(vararg certificates: RealPki.Issued): Array<X509Certificate> =
        certificates.map { it.x509 }.toTypedArray()

    /** `AndroidPlatformTrust.cleanedChain` over a plain delegate whose anchors are [anchors]. */
    private fun cleaned(
        anchors: List<X509Certificate>,
        presented: List<X509Certificate>,
    ): List<X509Certificate> =
        trust.cleanedChain(PlainDelegate { anchors.toTypedArray() }, presented.toTypedArray(), HOST)

    /** OkHttp 4.12's `BasicCertificateChainCleaner(BasicTrustRootIndex(anchors)).clean(chain, host)`. */
    private fun okhttp(
        anchors: List<X509Certificate>,
        presented: List<X509Certificate>,
    ): List<X509Certificate> =
        BasicCertificateChainCleaner(BasicTrustRootIndex(*anchors.toTypedArray()))
            .clean(presented, HOST)
            .map { it as X509Certificate }

    /**
     * The differential: revokt's return equals OkHttp 5.5.1's (the cleaner B45 follows), and OkHttp 4.12's unless
     * [okhttp4] is false, or both throw (a `CertificateException` here, `SSLPeerUnverifiedException` there, with the same
     * message). By default 4.12 takes part exactly when every certificate that could sign is a CA. Its only difference is
     * OkHttp 5's basic-constraints check, which a CA fails too when its limit is below the path; no chain of CAs given here has one.
     */
    private fun assertSameAsOkHttp(
        anchors: List<X509Certificate>,
        presented: List<X509Certificate>,
        label: String,
        okhttp4: Boolean = (presented.drop(1) + anchors).all { it.basicConstraints >= 0 },
    ): List<X509Certificate>? {
        val actual = runCatching { cleaned(anchors, presented) }
        assertSameOutcome("$label [5.5.1]", runCatching { OkHttp5.clean(anchors, presented, HOST) }, actual)
        if (okhttp4) assertSameOutcome("$label [4.12]", runCatching { okhttp(anchors, presented) }, actual)
        return actual.getOrNull()
    }

    private fun assertSameOutcome(
        label: String,
        expected: Result<List<X509Certificate>>,
        actual: Result<List<X509Certificate>>,
    ) {
        expected.exceptionOrNull()?.let { e ->
            assertTrue("$label: OkHttp threw $e", e is SSLPeerUnverifiedException)
            val thrown = actual.exceptionOrNull()
            assertTrue(
                "$label: OkHttp threw, revokt returned ${actual.getOrNull()?.map { it.subjectX500Principal }}",
                thrown is CertificateException,
            )
            assertEquals("$label: the same message", e.message, thrown!!.message)
            return
        }
        assertEquals(
            label,
            expected.getOrThrow().map { it.encoded.toList() },
            actual.getOrThrow().map { it.encoded.toList() },
        )
    }

    private fun builder(enforcement: Enforcement = Enforcement.ENFORCE): Revokt.Builder =
        Revokt
            .builder()
            .seed(SeedSource.none())
            .storage(RevoktStorage.inMemory())
            .policy(
                RevoktPolicy.DEFAULT
                    .newBuilder()
                    .requiredDatasets(emptySet())
                    .build(),
            ).enforcement(enforcement)

    private fun Revokt.Builder.open(): Revokt = build().also { opened += it }

    // --- The cleaner's rows -------------------------------------------------------------------------------------------

    @Test
    fun `a presented leaf and intermediate under an accepted root return leaf, intermediate, root`() {
        val path = cleaned(listOf(root.x509), chain(leaf, intermediate).toList())
        assertEquals(listOf(leaf.x509, intermediate.x509, root.x509), path)
        assertSameAsOkHttp(listOf(root.x509), chain(leaf, intermediate).toList(), "honest")
    }

    @Test
    fun `presented out of order, or with an unrelated certificate, give the same path, the unrelated left out`() {
        val expected = listOf(leaf.x509, intermediate.x509, root.x509)
        for (presented in listOf(chain(leaf, unrelated, intermediate), chain(leaf, root, unrelated, intermediate))) {
            assertEquals(expected, cleaned(listOf(root.x509), presented.toList()))
            assertNotEquals(
                "never the presented list",
                presented.toList(),
                cleaned(listOf(root.x509), presented.toList()),
            )
            assertSameAsOkHttp(listOf(root.x509), presented.toList(), "reordered")
        }
    }

    @Test
    fun `a presented self-signed certificate holding another key under the root's name never ends the path`() {
        val impostor = pki.root("Root")
        val presented = chain(leaf, intermediate, impostor).toList()
        assertEquals(listOf(leaf.x509, intermediate.x509, root.x509), cleaned(listOf(root.x509), presented))
        assertSameAsOkHttp(listOf(root.x509), presented, "impostor")
    }

    @Test
    fun `an accepted anchor that is not self-signed ends the path`() {
        val presented = chain(leaf, intermediate).toList()
        assertEquals(listOf(leaf.x509, intermediate.x509), cleaned(listOf(intermediate.x509), presented))
        assertSameAsOkHttp(listOf(intermediate.x509), presented, "intermediate anchor")
    }

    @Test
    fun `an accepted self-signed leaf is that leaf alone`() {
        val self = pki.root("self.example")
        assertEquals(listOf(self.x509), cleaned(listOf(self.x509), listOf(self.x509)))
        assertSameAsOkHttp(listOf(self.x509), listOf(self.x509), "self-signed leaf")
    }

    @Test
    fun `a leaf whose issuers reach no accepted issuer is a CertificateException`() {
        assertThrows(
            CertificateException::class.java,
        ) { cleaned(listOf(unrelated.x509), chain(leaf, intermediate).toList()) }
        assertSameAsOkHttp(listOf(unrelated.x509), chain(leaf, intermediate).toList(), "no anchor")
    }

    @Test
    fun `ten signers with no anchor, and ten under an anchor, are a CertificateException`() {
        var top = root
        val signers = ArrayList<RealPki.Issued>()
        repeat(10) { top = pki.issue("Signer $it", top, ca = true).also { signers.add(0, it) } }
        val tall = pki.issue("tall.example", top, ca = false)
        val presented = listOf(tall.x509) + signers.map { it.x509 }
        for (anchors in listOf(listOf(unrelated.x509), listOf(root.x509))) {
            assertThrows(CertificateException::class.java) { cleaned(anchors, presented) }
            assertSameAsOkHttp(anchors, presented, "ten signers")
        }
    }

    @Test
    fun `an empty chain is a CertificateException`() {
        assertThrows(CertificateException::class.java) { cleaned(listOf(root.x509), emptyList()) }
    }

    @Test
    fun `a getAcceptedIssuers that throws is a CertificateException`() {
        val throwing = PlainDelegate { throw IllegalStateException("the trust store is gone") }
        val e =
            assertThrows(
                CertificateException::class.java,
            ) { trust.cleanedChain(throwing, chain(leaf, intermediate), HOST) }
        assertTrue(e.cause is IllegalStateException)
    }

    @Test
    fun `the result is the presented list only when that is the path`() {
        val presented = chain(leaf, intermediate, root).toList()
        val path = cleaned(listOf(root.x509), presented)
        assertEquals(presented, path)
        assertNotEquals(
            chain(leaf, intermediate, unrelated).toList(),
            cleaned(listOf(root.x509), chain(leaf, intermediate, unrelated).toList()),
        )
    }

    @Test
    fun `differential - generated chains, reordered, duplicated or unrelated certificates, intermediates as anchors`() {
        var compared = 0
        var paths = 0
        for (seed in 0L until 120L) {
            val rng = SplitMix64(seed * 7919 + 1)
            val mutations =
                List(rng.nextInt(0, 4)) { Mutation.random(rng) }.filterNot {
                    it is dev.revokt.testing.Stuff &&
                        it.n > 8
                }
            val world = ChainGenerator.generate(seed, mutations, anchors = 1 + rng.nextInt(4))
            val real = pki.render(world)
            val presented = world.presented.map { real.getValue(it.toList()) }
            val anchors = world.anchors.map { real.getValue(it.toList()) }
            if (assertSameAsOkHttp(anchors, presented, "seed $seed $mutations") != null) paths++
            // The same world with a presented intermediate also an anchor.
            presented.drop(1).firstOrNull()?.let { extra ->
                assertSameAsOkHttp(anchors + extra, presented, "seed $seed with an intermediate anchor")
            }
            compared++
        }
        assertEquals(120, compared)
        assertTrue("most generated worlds have a path: $paths", paths > 40)
    }

    @Test
    fun `differential - two anchors that sign each other`() {
        val a = pki.root("A")
        val b = pki.root("B")
        val aByB = pki.issue(a, b)
        val bByA = pki.issue(b, a)
        val leafOfA = pki.issue("a.example", a, ca = false)
        val anchors = listOf(aByB.x509, bByA.x509)
        assertSameAsOkHttp(anchors, listOf(leafOfA.x509), "anchors signing each other")
        assertSameAsOkHttp(anchors + a.x509, listOf(leafOfA.x509, a.x509), "and the self-signed A presented")
        assertSameAsOkHttp(
            listOf(a.x509, aByB.x509, bByA.x509),
            listOf(leafOfA.x509, bByA.x509),
            "with A self-signed too",
        )
    }

    @Test
    fun `differential - a presented end-entity certificate that signs the leaf is refused, as OkHttp 5 refuses it`() {
        val endEntity = pki.issue("Intermediate", root, ca = false)
        assertEquals(-1, endEntity.x509.basicConstraints)
        val leafOfEndEntity = pki.issue("leaf.example", endEntity, ca = false)
        val presented = listOf(leafOfEndEntity.x509, endEntity.x509)
        assertThrows(CertificateException::class.java) { cleaned(listOf(root.x509), presented) }
        assertSameAsOkHttp(listOf(root.x509), presented, "end-entity signer")
        // OkHttp 4.12, which has no basic-constraints check, follows it. The two OkHttp lines differ here and under a limited root.
        assertEquals(listOf(leafOfEndEntity.x509, endEntity.x509, root.x509), okhttp(listOf(root.x509), presented))
    }

    /**
     * OkHttp 5 holds the root to its own `basicConstraints` when it tests its self-signature, and appends it again and
     * again when that fails. revokt stops at the root, as OkHttp 4.12 does.
     */
    @Test
    fun `differential - a root whose basicConstraints are below the path ends it once, as OkHttp 4 ends it`() {
        val limited = pki.root("Limited Root", pathLen = 0)
        // The root's new key, certified by its old one under the same name.
        val rollover = pki.issue("Limited Root", limited, ca = true)
        val sub = pki.issue("Intermediate", limited, ca = true)
        val plain = pki.root("Root Without Constraints", ca = false)
        val rows =
            listOf(
                "a key rollover" to listOf(pki.issue("leaf.example", rollover, ca = false), rollover, limited),
                "an intermediate" to listOf(pki.issue("leaf.example", sub, ca = false), sub, limited),
                "no basicConstraints" to listOf(pki.issue("leaf.example", plain, ca = false), plain),
            )
        for ((label, path) in rows) {
            val expected = path.map { it.x509 }
            val anchors = expected.takeLast(1)
            for (presented in listOf(expected.dropLast(1), expected)) {
                assertEquals(label, expected, okhttp(anchors, presented))
                val refused =
                    assertThrows(SSLPeerUnverifiedException::class.java) { OkHttp5.clean(anchors, presented, HOST) }
                assertTrue(label, refused.message.orEmpty().startsWith("Certificate chain too long"))
                assertEquals(label, expected, cleaned(anchors, presented))
            }
        }
    }

    @Test
    fun `a presented certificate past its own basicConstraints is still not followed, whatever the root says`() {
        val limited = pki.root("Limited Root", pathLen = 0)
        val endEntity = pki.issue("Intermediate", limited, ca = false)
        val presented = listOf(pki.issue("leaf.example", endEntity, ca = false).x509, endEntity.x509)
        assertThrows(CertificateException::class.java) { cleaned(listOf(limited.x509), presented) }
        assertSameAsOkHttp(listOf(limited.x509), presented, "end-entity signer under a limited root")
    }

    @Test
    fun `the OkHttp 5 leg runs OkHttp 5's own cleaner`() {
        assertEquals(System.getProperty("revokt.okhttp5Version"), OkHttp5.version())
    }

    // --- The platform trust's rows ------------------------------------------------------------------------------------

    @Test
    fun `verifiedChain is null over a plain delegate, and the extension call's list over an extended one`() {
        assertNull(trust.verifiedChain(plain(root), chain(leaf, intermediate), HOST))
        val verified = listOf(leaf.x509, intermediate.x509, root.x509)
        val extended = ExtendedDelegate({ verified }, chain(root))
        assertSame(verified, trust.verifiedChain(extended, chain(leaf, intermediate), HOST))
        assertEquals(listOf("three:UNKNOWN:$HOST"), extended.calls)
    }

    @Test
    fun `isSameTrustConfiguration fails closed over a plain delegate, the extension's answer over an extended one`() {
        // A plain delegate's configuration cannot be read through the extensions: never the same, even for one host.
        assertEquals(false, trust.isSameTrustConfiguration(plain(root), "a.example", "b.example"))
        assertEquals(false, trust.isSameTrustConfiguration(plain(root), "a.example", "a.example"))
        val extended = ExtendedDelegate({ emptyList() }, chain(root))
        assertEquals(false, trust.isSameTrustConfiguration(extended, "a.example", "b.example"))
        assertEquals(true, trust.isSameTrustConfiguration(extended, "a.example", "a.example"))
    }

    // --- Through RevoktTrustManager -----------------------------------------------------------------------------------

    @Test
    fun `the 3-arg call over a plain delegate returns the cleaned path before start(), in STARTED and under OFF`() {
        val expected = listOf(leaf.x509, intermediate.x509, root.x509)
        val presented = chain(leaf, unrelated, intermediate)
        // Before start(): flow step 1 only, and the path still built.
        val created = builder().open()
        val delegate = plain(root)
        val early = created.trustManager(delegate)
        assertEquals(expected, early.checkServerTrusted(presented, "x", HOST))
        assertEquals(listOf<String?>("x"), delegate.calls)
        assertEquals(1, created.counters().unevaluated.getValue(UnevaluatedReason.NOT_STARTED))
        created.start()
        assertEquals(expected, early.checkServerTrusted(presented, "x", HOST))
        assertEquals(1L, created.counters().evaluations)
        // Under OFF.
        val off = builder(Enforcement.OFF).open().also { it.start() }
        assertEquals(expected, off.trustManager(plain(root)).checkServerTrusted(presented, "RSA", HOST))
        assertEquals(1, off.counters().unevaluated.getValue(UnevaluatedReason.OFF))
    }

    @Test
    fun `the 3-arg call propagates the plain delegate's refusal, and a cleaner failure is a CertificateException`() {
        val revokt = builder().open().also { it.start() }
        val delegate = plain(root)
        val manager = revokt.trustManager(delegate)
        delegate.refuse = true
        val refused =
            assertThrows(
                CertificateException::class.java,
            ) { manager.checkServerTrusted(chain(leaf, intermediate), "RSA", HOST) }
        assertEquals("refused by the plain delegate", refused.message)
        delegate.refuse = false
        val other = pki.root("Other")
        val stray = pki.issue("stray.example", other, ca = false)
        assertThrows(CertificateException::class.java) { manager.checkServerTrusted(chain(stray), "RSA", HOST) }
    }

    @Test
    fun `once the trust manager has a snapshot, the path is cleaned against the snapshot's anchors`() {
        val revokt = builder().open().also { it.start() }
        val delegate = plain(root)
        val manager = revokt.trustManager(delegate)
        val expected = listOf(leaf.x509, intermediate.x509, root.x509)
        // The delegate's trust store changes after the snapshot: the snapshot's root still ends the path.
        delegate.anchors = { arrayOf(unrelated.x509) }
        assertEquals(expected, manager.checkServerTrusted(chain(leaf, intermediate), "RSA", HOST))
        // A getAcceptedIssuers that throws once a snapshot exists is not read.
        delegate.anchors = { throw IllegalStateException("the trust store is gone") }
        assertEquals(expected, manager.checkServerTrusted(chain(leaf, intermediate), "RSA", HOST))
    }

    @Test
    fun `before the snapshot the delegate's anchors are read at the call`() {
        val revokt = builder().open()
        val delegate = plain(unrelated)
        val manager = revokt.trustManager(delegate)
        assertThrows(
            CertificateException::class.java,
        ) { manager.checkServerTrusted(chain(leaf, intermediate), "RSA", HOST) }
        delegate.anchors = { arrayOf(root.x509) }
        assertEquals(
            listOf(leaf.x509, intermediate.x509, root.x509),
            manager.checkServerTrusted(chain(leaf, intermediate), "RSA", HOST),
        )
    }

    @Test
    fun `a getAcceptedIssuers that throws at a call before the snapshot is a CertificateException`() {
        val revokt = builder().open()
        val manager = revokt.trustManager(PlainDelegate { throw IllegalStateException("the trust store is gone") })
        assertThrows(
            CertificateException::class.java,
        ) { manager.checkServerTrusted(chain(leaf, intermediate), "RSA", HOST) }
    }

    @Test
    fun `append-the-pin - a trusted chain plus an appended pinned certificate is refused by OkHttp's pinner`() {
        val pinned = pki.root("Pinned")
        val presented: List<X509Certificate> = chain(leaf, intermediate, pinned).toList()
        val pinner = CertificatePinner.Builder().add(HOST, CertificatePinner.pin(pinned.x509)).build()
        // The bypass #431 closes: a pinner that reads the presented list accepts.
        pinner.check(HOST, presented)
        val revokt = builder().open().also { it.start() }
        val manager = revokt.trustManager(plain(root))
        // An Android OkHttp client pins against what its AndroidCertificateChainCleaner returns: the 3-arg call that
        // X509TrustManagerExtensions duck-types on revokt's trust manager.
        val cleaned = androidCleaner(manager, presented)
        assertEquals(listOf(leaf.x509, intermediate.x509, root.x509), cleaned)
        assertThrows(SSLPeerUnverifiedException::class.java) { pinner.check(HOST, cleaned) }
        // A pin on the path itself still passes.
        CertificatePinner
            .Builder()
            .add(HOST, CertificatePinner.pin(root.x509))
            .build()
            .check(HOST, cleaned)
        // Without revokt the same plain delegate gets OkHttp's Basic cleaner, which leaves the pin out too.
        val basic = BasicCertificateChainCleaner(BasicTrustRootIndex(root.x509)).clean(presented, HOST)
        assertThrows(SSLPeerUnverifiedException::class.java) { pinner.check(HOST, basic) }
    }

    /**
     * OkHttp 4.12's `AndroidCertificateChainCleaner.buildIfSupported(manager)!!.clean(presented, HOST)`, by reflection:
     * the class is Kotlin-internal to OkHttp.
     */
    private fun androidCleaner(
        manager: X509TrustManager,
        presented: List<X509Certificate>,
    ): List<X509Certificate> {
        val type = Class.forName("okhttp3.internal.platform.android.AndroidCertificateChainCleaner")
        val companion = type.getField("Companion").get(null)
        val cleaner =
            checkNotNull(
                companion.javaClass
                    .getMethod(
                        "buildIfSupported",
                        X509TrustManager::class.java,
                    ).invoke(companion, manager),
            ) {
                "X509TrustManagerExtensions refused RevoktTrustManager: no public 3-arg checkServerTrusted"
            }
        val cleaned =
            try {
                type.getMethod("clean", List::class.java, String::class.java).invoke(cleaner, presented, HOST)
            } catch (e: InvocationTargetException) {
                throw e.cause ?: e
            }
        return (cleaned as List<*>).map { it as X509Certificate }
    }

    @Test
    fun `over an extended delegate the 3-arg call returns the platform-verified chain, asked at host'`() {
        val verified = listOf(leaf.x509, intermediate.x509, root.x509)
        val delegate = ExtendedDelegate({ verified }, chain(root))
        val revokt = builder().open().also { it.start() }
        val returned =
            revokt
                .trustManager(
                    delegate,
                ).checkServerTrusted(chain(leaf, intermediate, pki.root("Pinned")), "RSA", "Leaf.Example.")
        assertSame(verified, returned)
        assertEquals(listOf("three:UNKNOWN:leaf.example"), delegate.calls)
        assertEquals(1L, revokt.counters().evaluations)
        // The platform's refusal propagates as flow step 1's.
        delegate.verified = { throw CertificateException("no path") }
        val e =
            assertThrows(CertificateException::class.java) {
                revokt.trustManager(delegate).checkServerTrusted(chain(leaf), "RSA", HOST)
            }
        assertEquals("no path", e.message)
    }

    @Test
    fun `decision step 4 - the engine overload takes the platform's verified chain at host', PLATFORM`() {
        val verified = listOf(leaf.x509, intermediate.x509, root.x509)
        val delegate = ExtendedDelegate({ verified }, chain(root))
        val events = Collections.synchronizedList(ArrayList<RevoktEvent>())
        val revokt = builder().open().also { it.start() }
        revokt.addListener(
            object : RevoktListener {
                override fun onVerdict(event: RevoktEvent) {
                    events += event
                }
            },
        ) { it.run() }
        val engine =
            SSLContext
                .getInstance(
                    "TLS",
                ).apply { init(null, null, null) }
                .createSSLEngine("Leaf.Example.", 443)
        revokt.trustManager(delegate).checkServerTrusted(chain(leaf, intermediate), "RSA", engine)
        assertEquals(listOf("two", "three:UNKNOWN:leaf.example"), delegate.calls)
        assertEquals(
            ChainSource.PLATFORM,
            events
                .single()
                .verdict.path.source,
        )
        // A plain delegate has no verified chain: step 5 walks, RECONSTRUCTED.
        revokt.trustManager(plain(root)).checkServerTrusted(chain(leaf, intermediate), "RSA", engine)
        assertEquals(
            ChainSource.RECONSTRUCTED,
            events
                .last()
                .verdict.path.source,
        )
    }

    @Test
    fun `an X509ExtendedTrustManager's engine overload lets the 3-arg call retry at no host, two calls`() {
        // The §5.2 CT gap: the extension call refuses at a host and accepts at none (AcceptanceMemoTest's Android leg).
        val verified = listOf(leaf.x509, intermediate.x509, root.x509)
        val delegate =
            ExtendedX509Delegate({ host ->
                if (host !=
                    null
                ) {
                    throw CertificateException("CT")
                } else {
                    verified
                }
            }, chain(root))
        val events = Collections.synchronizedList(ArrayList<RevoktEvent>())
        val revokt = builder().open().also { it.start() }
        revokt.addListener(
            object : RevoktListener {
                override fun onVerdict(event: RevoktEvent) {
                    events += event
                }
            },
        ) { it.run() }
        val manager = revokt.trustManager(delegate)
        val presented = chain(leaf, intermediate)
        // A direct 3-arg call before any acceptance: one extension call, and its throw.
        assertThrows(CertificateException::class.java) { manager.checkServerTrusted(presented, "RSA", HOST) }
        assertEquals(listOf("three:UNKNOWN:leaf.example"), delegate.calls)
        delegate.calls.clear()
        manager.checkServerTrusted(presented, "RSA", engine())
        // Flow step 1 (the delegate's own engine overload), then decision step 4 and its own null-host retry.
        assertEquals(listOf("engine:RSA", "three:UNKNOWN:leaf.example", "three:UNKNOWN:null"), delegate.calls)
        delegate.calls.clear()
        assertSame(verified, manager.checkServerTrusted(presented, "RSA", HOST))
        // Two platform validations, the second the null-host retry; decision step 4 asks nothing more.
        assertEquals(listOf("three:UNKNOWN:leaf.example", "three:UNKNOWN:null"), delegate.calls)
        // The engine-overload call and the 3-arg call are two eligible evaluations, each emitting its own event (B164).
        assertEquals(2, events.size)
        assertEquals(listOf(ChainSource.PLATFORM, ChainSource.PLATFORM), events.map { it.verdict.path.source })
    }

    @Test
    fun `a delegate whose engine overload is its hostless 2-arg call writes no memo - the 3-arg call makes one call`() {
        // ExtendedDelegate declares the 3-arg method but is no X509ExtendedTrustManager (android.md).
        val verified = listOf(leaf.x509, intermediate.x509, root.x509)
        val delegate =
            ExtendedDelegate({ host -> if (host != null) throw CertificateException("CT") else verified }, chain(root))
        val revokt = builder().open().also { it.start() }
        val manager = revokt.trustManager(delegate)
        val presented = chain(leaf, intermediate)
        manager.checkServerTrusted(presented, "RSA", engine())
        assertEquals(listOf("two", "three:UNKNOWN:leaf.example", "three:UNKNOWN:null"), delegate.calls)
        delegate.calls.clear()
        val e = assertThrows(CertificateException::class.java) { manager.checkServerTrusted(presented, "RSA", HOST) }
        assertEquals("CT", e.message)
        assertEquals(listOf("three:UNKNOWN:leaf.example"), delegate.calls)
    }

    /** A client engine whose peer host is `Leaf.Example.`, with no handshake session. */
    private fun engine() =
        SSLContext
            .getInstance("TLS")
            .apply { init(null, null, null) }
            .createSSLEngine("Leaf.Example.", 443)

    @Test
    fun `isSameTrustConfiguration through RevoktTrustManager answers through the platform trust`() {
        val revokt = builder().open().also { it.start() }
        assertEquals(false, revokt.trustManager(plain(root)).isSameTrustConfiguration("a.example", "b.example"))
        val extended = revokt.trustManager(ExtendedDelegate({ emptyList() }, chain(root)))
        assertEquals(false, extended.isSameTrustConfiguration("a.example", "b.example"))
    }

    private companion object {
        const val HOST = "leaf.example"
    }
}

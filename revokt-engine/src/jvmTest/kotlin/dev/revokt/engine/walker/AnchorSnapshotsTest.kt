// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

import dev.revokt.FakeX509Certificate
import dev.revokt.Freshness
import dev.revokt.PathBuilderFallback
import dev.revokt.PathStatus
import dev.revokt.PkixPathBuilderFallback
import dev.revokt.PkixPki
import dev.revokt.PlatformTrust
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLimits
import dev.revokt.canonicalSubject
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.preload.PreloadIndex
import dev.revokt.engine.preload.PreloadSet
import dev.revokt.verify.JcaSignatureVerifier
import okio.ByteString.Companion.toByteString
import java.security.KeyStore
import java.security.cert.CertificateEncodingException
import java.security.cert.X509Certificate
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * Spec §5.1 "Anchor snapshot" and §4 `AnchorSnapshot` on the JVM: [AnchorSnapshots.build] over a delegate's
 * `getAcceptedIssuers()`, each anchor read as its `getEncoded()`; and the PKIX fallback over the result, which a walk
 * the canonicaliser misleads falls back to (§10 residual 1).
 */
@OptIn(RevoktInternalApi::class)
class AnchorSnapshotsTest {
    /** A [PlatformTrust] whose anchors are [anchors]; [canonical] replaces the canonicaliser when set. */
    private class FakeTrust(
        private val anchors: () -> List<X509Certificate>,
        private val canonical: ((ByteArray) -> String?)? = null,
    ) : PlatformTrust {
        override fun defaultDelegate(): X509TrustManager = error("unused")

        override fun requiresExtendedDelegate(): Boolean = true

        override fun verifiedChain(
            delegate: X509TrustManager,
            chain: Array<X509Certificate>,
            host: String?,
        ): List<X509Certificate>? = null

        override fun cleanedChain(
            delegate: X509TrustManager,
            chain: Array<X509Certificate>,
            host: String?,
        ): List<X509Certificate> = chain.toList()

        override fun isSameTrustConfiguration(
            delegate: X509TrustManager,
            hostname1: String?,
            hostname2: String?,
        ): Boolean = true

        override fun pathBuilder(): PathBuilderFallback = PkixPathBuilderFallback()

        override fun anchors(delegate: X509TrustManager): List<X509Certificate> = anchors()

        override fun canonicalSubject(nameDer: ByteArray): String? =
            canonical?.invoke(nameDer) ?: super.canonicalSubject(nameDer)
    }

    private val delegate = jdkDelegate()

    private fun build(
        vararg certificates: X509Certificate,
        now: Long = 7,
    ): IndexedSnapshot = AnchorSnapshots.build(FakeTrust({ certificates.toList() }), delegate, now)

    @Test
    fun `anchors the JDK's default trust store gives a snapshot of every anchor and an index of every parsable one`() {
        val issuers = delegate.acceptedIssuers
        val built = AnchorSnapshots.build(FakeTrust({ delegate.acceptedIssuers.toList() }), delegate, 42)
        val reads = issuers.map { checkNotNull(it.encoded) }
        assertEquals(issuers.size, built.snapshot.anchors.size)
        assertEquals(reads.map { it.toByteString() }, built.snapshot.anchors.map { it.toByteString() })
        val parsable = reads.filter { CertificateParser.parse(it) is CertificateParse.Parsed }
        assertTrue(parsable.isNotEmpty(), "the JDK ships anchors revokt parses")
        assertEquals(
            parsable.map { it.toByteString().sha256() }.toSet(),
            built.index.store
                .map { it.bytesHash }
                .toSet(),
        )
        assertEquals(42, built.snapshot.createdMillis)
    }

    @Test
    fun `anchors sha256 is over the sorted distinct bytes read, whatever the order and duplicates`() {
        val a = PkixPki.root("Snapshot Root A").x509
        val b = PkixPki.root("Snapshot Root B").x509
        val one = build(a, b).snapshot
        val two = build(b, a, b).snapshot
        assertContentEquals(one.sha256, two.sha256)
        assertEquals(3, two.anchors.size, "anchors keep the platform's list")
        val sorted = listOf(a.encoded, b.encoded).map { it.toByteString() }.sorted()
        assertEquals(
            okio
                .Buffer()
                .write(sorted[0])
                .write(sorted[1])
                .sha256(),
            one.sha256.toByteString(),
        )
        assertNotEquals(one.sha256.toByteString(), build(a).snapshot.sha256.toByteString())
    }

    /** A published intermediates generation [id] whose preload set is [certificates]. */
    private fun preload(
        id: String,
        vararg certificates: X509Certificate,
    ): PreloadIndex {
        val pem = java.util.Base64.getMimeEncoder(64, "\n".toByteArray())
        val bodies =
            certificates.map {
                ("-----BEGIN CERTIFICATE-----\n" + pem.encodeToString(it.encoded) + "\n-----END CERTIFICATE-----\n")
                    .encodeToByteArray()
            }
        val set = PreloadSet.build(id, bodies, 1L shl 20)
        val generation =
            DatasetGeneration(id, Freshness.LAST_VERIFIED_POLL, false, 1, null, false, true, preload = set)
        return PreloadIndex.of(generation, ::canonicalSubject)
    }

    @Test
    fun `anchors M2 a build holds the preload set it is given, and withPreload swaps it under a new id`() {
        val a = PkixPki.root("Snapshot Root Preload").x509
        val i = PkixPki.root("Snapshot Preloaded CA").x509
        val held = preload("1800000000000", i, a)
        val built = AnchorSnapshots.build(FakeTrust({ listOf(a) }), delegate, 7, held)
        assertEquals("1800000000000", built.snapshot.preloadGenerationId)
        assertSame(held, built.preload)
        assertSame(held.candidates, built.index.preloadPart)
        // The anchor's own bytes in the set are no preload certificate of this index.
        assertEquals(listOf(i.encoded.toByteString()), built.index.preload.map { it.der.toByteString() })
        assertEquals(
            listOf(false, true),
            built.index.preloadPart
                ?.certs
                ?.map { built.index.isPreloadBytes(it) }
                ?.reversed(),
        )
        assertSame(built, AnchorSnapshots.withPreload(built, held), "the set it holds: the same snapshot")
        val none = AnchorSnapshots.withPreload(built, null)
        assertNull(none.snapshot.preloadGenerationId)
        assertTrue(none.snapshot.id > built.snapshot.id)
        assertEquals(emptyList(), none.index.preload)
        assertSame(built.index.store, none.index.store, "the anchors are not parsed again")
        assertContentEquals(built.snapshot.sha256, none.snapshot.sha256)
        assertEquals(built.snapshot.createdMillis, none.snapshot.createdMillis)
        // An indexed snapshot pairs the snapshot, the index and the set it names, or it does not build.
        assertFailsWith<IllegalArgumentException> { IndexedSnapshot(built.snapshot, none.index, held) }
        assertFailsWith<IllegalArgumentException> { IndexedSnapshot(none.snapshot, built.index, null) }
        assertFailsWith<IllegalArgumentException> { IndexedSnapshot(built.snapshot, built.index, null) }
    }

    @Test
    fun `anchors ids advance on every build`() {
        val a = PkixPki.root("Snapshot Root Ids").x509
        val first = build(a).snapshot.id
        val second = build(a).snapshot.id
        assertTrue(second > first, "$second after $first")
    }

    @Test
    fun `anchors an empty, null or throwing anchor set throws IllegalStateException from the builder`() {
        val empty = assertFailsWith<IllegalStateException> { build() }
        assertNull(empty.cause, "empty")
        assertTrue(empty.message!!.contains("no trust anchors"), empty.message)
        val none =
            assertFailsWith<IllegalStateException> { AnchorSnapshots.build(FakeTrust({ nullList() }), delegate, 0) }
        assertNull(none.cause, "a null list is the empty set, not a throw")
        val cause = IllegalArgumentException("store unreadable")
        val thrown =
            assertFailsWith<IllegalStateException> { AnchorSnapshots.build(FakeTrust({ throw cause }), delegate, 0) }
        assertSame(cause, thrown.cause)
        val withNull = listOf(PkixPki.root("Null Neighbour").x509, nullCertificate())
        val held =
            assertFailsWith<IllegalStateException> { AnchorSnapshots.build(FakeTrust({ withNull }), delegate, 0) }
        assertNull(held.cause, "a null anchor")
        assertTrue(held.message!!.contains("null"), held.message)
    }

    @Test
    fun `anchors an interrupt from getAcceptedIssuers keeps the flag, a fatal error escapes as it is`() {
        try {
            assertFailsWith<IllegalStateException> {
                AnchorSnapshots.build(FakeTrust({ throw InterruptedException() }), delegate, 0)
            }
            assertTrue(Thread.interrupted(), "the interrupt flag is restored")
        } finally {
            Thread.interrupted()
        }
        assertFailsWith<OutOfMemoryError> {
            AnchorSnapshots.build(
                FakeTrust({ throw OutOfMemoryError() }),
                delegate,
                0,
            )
        }
    }

    @Test
    fun `anchors a set none of which parses throws, one whose getEncoded throws is left out`() {
        val unparsable = FakeX509Certificate(encoded = { byteArrayOf(0x30, 0x00) })
        assertFailsWith<IllegalStateException> { build(unparsable) }
        val noBytes = FakeX509Certificate(encoded = { throw CertificateEncodingException("gone") })
        val root = PkixPki.root("Snapshot Root Kept").x509
        val built = build(noBytes, root, unparsable)
        assertEquals(
            listOf(root.encoded, byteArrayOf(0x30, 0x00)).map {
                it.toByteString()
            },
            built.snapshot.anchors.map { it.toByteString() },
        )
        assertEquals(1, built.index.store.size)
    }

    @Test
    fun `anchors an anchor whose getEncoded() is strict DER but not a Certificate is kept as it is and not indexed`() {
        // Nested in another SEQUENCE, with the real TBS and signature behind the getters: it is never rebuilt from them.
        val real = PkixPki.root("Snapshot Root Nested Bad").x509
        val badEncoded = TestDer.seq(checkNotNull(real.encoded))
        var getters = 0
        val bad =
            FakeX509Certificate(
                encoded = { badEncoded },
                tbs = { real.tbsCertificate.also { getters++ } },
                sig = { real.signature.also { getters++ } },
            )
        val root = PkixPki.root("Snapshot Root Nested").x509
        val built = build(bad, root)
        assertEquals(
            listOf(badEncoded, root.encoded).map { it.toByteString() },
            built.snapshot.anchors.map { it.toByteString() },
        )
        assertEquals(listOf(root.encoded.toByteString().sha256()), built.index.store.map { it.bytesHash })
        assertEquals(0, getters, "getTBSCertificate() and getSignature() are never read")
    }

    @Test
    fun `anchors the index relates by the platform trust's canonicaliser`() {
        val root = PkixPki.root("Snapshot Canonical").x509
        val built = AnchorSnapshots.build(FakeTrust({ listOf(root) }, canonical = { "same" }), delegate, 0)
        assertEquals(
            "same",
            built.index.store
                .single()
                .canonicalSubject,
        )
    }

    @Test
    fun `anchors a misled canonicaliser leaves the link to the PKIX fallback`() {
        val root = PkixPki.root("Residual Root")
        val intermediate = PkixPki.issue("Residual Intermediate", root, ca = true)
        val leaf =
            PkixPki.issue(
                "leaf.residual.example",
                intermediate,
                ca = false,
                issuerName = PkixPki.name("Residual Intermediate", printable = true),
            )
        val chain = listOf(leaf.der, intermediate.der)

        fun decision(canonical: ((ByteArray) -> String?)?): PathDecisionView {
            val built = AnchorSnapshots.build(FakeTrust({ listOf(root.x509) }, canonical = canonical), delegate, 0)
            val verifier = JcaSignatureVerifier()
            val context =
                DecideContext(
                    verifier,
                    verifier.unsupportedOids(),
                    lruMap(RevoktLimits.CROSS_CALL_MEMO_ENTRIES),
                    PkixPathBuilderFallback(),
                    PkixPki.NOW,
                    platformOnly = true,
                )
            val d = decide(chain, built.index, built.snapshot, context)
            return PathDecisionView(d.path.status, d.detail.usedFallback, d.issuerKeys)
        }
        val intermediateKey =
            intermediate.keys.public.encoded
                .toByteString()
                .sha256()
        val canonical = decision(canonical = null)
        assertEquals(
            PathDecisionView(PathStatus.FOUND, false, listOf(intermediateKey)),
            canonical,
            "related canonically",
        )
        // A canonicaliser that never matches: the respelled issuer is unrelated, and the walk ends NotFound.
        val misled = decision(canonical = { "unrelated-" + it.toByteString().hex() })
        assertEquals(PathDecisionView(PathStatus.FOUND, true, listOf(intermediateKey)), misled, "the fallback's path")
    }

    private data class PathDecisionView(
        val status: PathStatus,
        val usedFallback: Boolean,
        val keys: List<okio.ByteString>,
    )

    private companion object {
        fun jdkDelegate(): X509TrustManager {
            val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            factory.init(null as KeyStore?)
            return factory.trustManagers.filterIsInstance<X509TrustManager>().first()
        }

        /** A null where Kotlin's types allow none, as a Java delegate or platform trust may return one. */
        @Suppress("UNCHECKED_CAST")
        fun <T> javaNull(): T = null as T

        fun nullList(): List<X509Certificate> = javaNull()

        fun nullCertificate(): X509Certificate = javaNull()
    }
}

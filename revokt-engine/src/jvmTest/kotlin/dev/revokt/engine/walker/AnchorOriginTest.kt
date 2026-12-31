// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.engine.walker

import dev.revokt.FakeX509Certificate
import dev.revokt.PathBuilderFallback
import dev.revokt.PkixPathBuilderFallback
import dev.revokt.PkixPki
import dev.revokt.PlatformTrust
import dev.revokt.RevoktInternalApi
import dev.revokt.SystemAnchors
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.KeyStoreSpi
import java.security.cert.Certificate
import java.security.cert.X509Certificate
import java.util.Collections
import java.util.Date
import java.util.Enumeration
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import javax.net.ssl.X509TrustManager
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Spec §4.1 "Where a root comes from": what [AnchorSnapshots.build] keeps of `systemAnchors()`, and how a root is matched. */
class AnchorOriginTest {
    private val shipped = PkixPki.root("Shipped Root")
    private val added = PkixPki.root("Added Root")
    private val other = PkixPki.root("Other Shipped Root")

    /** Trusts [anchors]; [system] answers `systemAnchors()`. */
    private class Trust(
        private val anchors: List<X509Certificate>,
        private val system: () -> SystemAnchors?,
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

        override fun anchors(delegate: X509TrustManager): List<X509Certificate> = anchors

        override fun systemAnchors(): SystemAnchors? = system()
    }

    private fun built(system: () -> SystemAnchors?): IndexedSnapshot {
        val trust = Trust(listOf(shipped.x509, added.x509), system)
        return AnchorSnapshots.build(trust, NoDelegate, 0, shippedRoots = ShippedRoots(trust))
    }

    private fun keys(der: ByteArray): MatchKeys = MatchKeys.of(WalkerCerts.parse(der))

    private fun IndexedSnapshot.origin(der: ByteArray): AnchorOrigin = origins.of(keys(der))

    @Test
    fun `a shipped root is SYSTEM, another anchor of the snapshot ADDED, and one in neither UNKNOWN`() {
        val built = built { SystemAnchors.of(listOf(shipped.x509), complete = true) }
        assertEquals(AnchorOrigin.SYSTEM, built.origin(shipped.der))
        assertEquals(AnchorOrigin.ADDED, built.origin(added.der))
        assertEquals(AnchorOrigin.UNKNOWN, built.origin(PkixPki.root("Not in the snapshot").der))
        assertEquals(AnchorOrigin.UNKNOWN, built.origins.of(null), "an anchor that cannot be read")
    }

    @Test
    fun `an anchor with a shipped root's name and another key is ADDED`() {
        val namesake = PkixPki.root("Shipped Root")
        val trust =
            Trust(listOf(shipped.x509, namesake.x509)) { SystemAnchors.of(listOf(shipped.x509), complete = true) }
        val built = AnchorSnapshots.build(trust, NoDelegate, 0, shippedRoots = ShippedRoots(trust))
        assertEquals(AnchorOrigin.ADDED, built.origin(namesake.der))
    }

    @Test
    fun `another preload set keeps the answer`() {
        val built = built { SystemAnchors.of(listOf(shipped.x509), complete = true) }
        val with = AnchorSnapshots.withPreload(built, preload("1", added.x509))
        val without = AnchorSnapshots.withPreload(with, null)
        for (republished in listOf(with, without)) {
            assertNotEquals(built.snapshot.id, republished.snapshot.id, "a new snapshot")
            assertEquals(AnchorOrigin.SYSTEM, republished.origin(shipped.der))
            assertEquals(AnchorOrigin.ADDED, republished.origin(added.der))
        }
        assertEquals("1", with.snapshot.preloadGenerationId)
    }

    @Test
    fun `the shipped roots are read once by each build, and not again when asked or given another preload set`() {
        var reads = 0
        val built =
            built {
                reads++
                SystemAnchors.of(listOf(shipped.x509), complete = true)
            }
        assertEquals(1, reads)
        val republished = AnchorSnapshots.withPreload(built, preload("1", added.x509))
        assertTrue(built.sameOrigins(republished))
        assertEquals(AnchorOrigin.SYSTEM, built.origin(shipped.der))
        assertEquals(AnchorOrigin.ADDED, republished.origin(added.der))
        assertEquals(1, reads)
    }

    @Test
    fun `a root one read names and the next does not is UNKNOWN`() {
        var ships = listOf(shipped.x509, other.x509)
        val trust = Trust(listOf(shipped.x509, added.x509)) { SystemAnchors.of(ships, complete = true) }
        val roots = ShippedRoots(trust)

        fun build() = AnchorSnapshots.build(trust, NoDelegate, 0, shippedRoots = roots)
        val before = build()
        ships = listOf(other.x509)
        val after = build()
        assertFalse(before.sameOrigins(after))
        assertEquals(AnchorOrigin.UNKNOWN, after.origin(shipped.der), "dropped")
        assertEquals(AnchorOrigin.ADDED, after.origin(added.der))
        assertTrue(after.sameOrigins(build()))
        val fresh = AnchorSnapshots.build(trust, NoDelegate, 0, shippedRoots = ShippedRoots(trust))
        assertFalse(after.sameOrigins(fresh), "it has not seen the dropped root")
    }

    @Test
    fun `a build that reads while another does finds what that one named`() {
        lateinit var roots: ShippedRoots
        lateinit var trust: Trust
        var second: CompletableFuture<IndexedSnapshot>? = null

        fun build() = AnchorSnapshots.build(trust, NoDelegate, 0, shippedRoots = roots)
        trust =
            Trust(listOf(shipped.x509, added.x509)) {
                if (second != null) return@Trust SystemAnchors.of(listOf(other.x509), complete = true)
                // The first read names the root. It is dropped, and another build starts, before the first one ends.
                second = CompletableFuture.supplyAsync { build() }
                runCatching { second?.get(200, TimeUnit.MILLISECONDS) }
                SystemAnchors.of(listOf(shipped.x509, other.x509), complete = true)
            }
        roots = ShippedRoots(trust)
        assertEquals(AnchorOrigin.SYSTEM, build().origin(shipped.der))
        val later = checkNotNull(second).get(10, TimeUnit.SECONDS)
        assertEquals(AnchorOrigin.UNKNOWN, later.origin(shipped.der))
        assertEquals(AnchorOrigin.ADDED, later.origin(added.der))
    }

    @Test
    fun `after one read that failed or was not complete no root is ADDED, a root dropped since among them`() {
        val unparsable = FakeX509Certificate({ byteArrayOf(0x30, 0x00) })
        for ((name, first) in mapOf<String, () -> SystemAnchors?>(
            "null" to { null },
            "throws" to { error("no store") },
            "names no root" to { SystemAnchors.of(emptyList(), complete = true) },
            "incomplete" to { SystemAnchors.of(listOf(other.x509), complete = false) },
            "one unparsable" to { SystemAnchors.of(listOf(other.x509, unparsable), complete = true) },
        )) {
            var system = first
            val trust = Trust(listOf(shipped.x509, other.x509)) { system() }
            val roots = ShippedRoots(trust)

            fun build() = AnchorSnapshots.build(trust, NoDelegate, 0, shippedRoots = roots)
            assertEquals(AnchorOrigin.UNKNOWN, build().origin(shipped.der), name)
            system = { SystemAnchors.of(listOf(other.x509), complete = true) }
            repeat(2) {
                val later = build()
                assertEquals(AnchorOrigin.UNKNOWN, later.origin(shipped.der), "$name, then dropped")
                assertEquals(AnchorOrigin.SYSTEM, later.origin(other.der), name)
            }
        }
    }

    @Test
    fun `a root is matched by its canonical subject and exact key, not by its bytes`() {
        val built = built { SystemAnchors.of(listOf(shipped.x509), complete = true) }
        val reissued = PkixPki.reissued(shipped)
        assertFalse(reissued.contentEquals(shipped.der))
        assertEquals(AnchorOrigin.SYSTEM, built.origin(reissued), "another certificate of the same root")
        assertEquals(AnchorOrigin.UNKNOWN, built.origin(PkixPki.root("Shipped Root").der), "its name, another key")
        val renamed = PkixPki.reissued(shipped, PkixPki.name("Another Root"))
        assertEquals(AnchorOrigin.UNKNOWN, built.origin(renamed), "its key, another name")
        assertEquals(AnchorOrigin.ADDED, built.origin(PkixPki.reissued(added)), "another certificate of an added root")
        val printable = PkixPki.reissued(shipped, PkixPki.name("shipped  root", printable = true))
        assertEquals(AnchorOrigin.SYSTEM, built.origin(printable), "the same canonical name")
    }

    @Test
    fun `without a canonical form a root is matched by its subject's bytes`() {
        val roots = setOf(RootIdentity.of(keys(shipped.der)) { null })
        val origins = AnchorOrigins.over(roots, listOf(keys(added.der)), complete = true) { null }
        assertEquals(AnchorOrigin.SYSTEM, origins.of(keys(shipped.der)))
        assertEquals(AnchorOrigin.ADDED, origins.of(keys(added.der)))
        val printable = PkixPki.reissued(shipped, PkixPki.name("Shipped Root", printable = true))
        assertEquals(AnchorOrigin.UNKNOWN, origins.of(keys(printable)))
    }

    @Test
    fun `an incomplete answer never calls a root ADDED`() {
        val unencodable = FakeX509Certificate({ error("getEncoded") })
        val unparsable = FakeX509Certificate({ byteArrayOf(0x30, 0x00) })
        for (system in listOf(
            SystemAnchors.of(listOf(shipped.x509), complete = false),
            SystemAnchors.of(listOf(shipped.x509, unencodable), complete = true),
            SystemAnchors.of(listOf(shipped.x509, unparsable), complete = true),
        )) {
            val built = built { system }
            assertEquals(AnchorOrigin.SYSTEM, built.origin(shipped.der))
            assertEquals(AnchorOrigin.UNKNOWN, built.origin(added.der))
        }
    }

    @Test
    fun `a platform that does not say, throws or names no root is UNKNOWN for every root, and the snapshot is built`() {
        for (system in listOf<() -> SystemAnchors?>(
            { null },
            { error("no store") },
            { SystemAnchors.of(emptyList(), complete = true) },
        )) {
            val built = built(system)
            assertEquals(AnchorOrigin.UNKNOWN, built.origin(shipped.der))
            assertEquals(AnchorOrigin.UNKNOWN, built.origin(added.der))
            assertEquals(2, built.index.store.size)
        }
    }

    @Test
    fun `two snapshots say the same when the roots shipped and their completeness are the same`() {
        val one = built { SystemAnchors.of(listOf(shipped.x509), complete = true) }
        assertTrue(one.sameOrigins(built { SystemAnchors.of(listOf(shipped.x509), complete = true) }))
        assertFalse(one.sameOrigins(built { SystemAnchors.of(listOf(shipped.x509), complete = false) }))
        assertFalse(one.sameOrigins(built { SystemAnchors.of(listOf(added.x509), complete = true) }))
        assertFalse(one.sameOrigins(built { null }))
    }

    @Test
    fun `SystemAnchors is a value over its own unmodifiable copy`() {
        val given = mutableListOf(shipped.x509, added.x509)
        val anchors = SystemAnchors.of(given, complete = true)
        val same = SystemAnchors.of(listOf(shipped.x509, added.x509), complete = true)
        assertEquals(same, anchors)
        assertEquals(same.hashCode(), anchors.hashCode())
        assertNotEquals(SystemAnchors.of(given, complete = false), anchors)
        assertNotEquals(SystemAnchors.of(listOf(shipped.x509), complete = true), anchors)
        assertNotEquals<Any>("other", anchors)
        given.clear()
        assertEquals(2, anchors.certificates.size)
        @Suppress("UNCHECKED_CAST") // As a Java caller sees the list.
        val exposed = anchors.certificates as MutableList<Any>
        assertFailsWith<UnsupportedOperationException> { exposed.clear() }
    }

    @Test
    fun `SystemAnchors read keeps the marked entries, incomplete when one cannot be read`() {
        val entries = mapOf("a [jdk" to shipped.x509, "b" to added.x509)
        val read = assertNotNull(SystemAnchors.read(store(entries)) { " [jdk" in it })
        assertEquals(listOf(shipped.x509), read.certificates)
        assertTrue(read.complete)
        val broken = store(entries + ("c [jdk" to null) + ("d [jdk" to THROWS))
        val partial = assertNotNull(SystemAnchors.read(broken) { " [jdk" in it })
        assertEquals(listOf(shipped.x509), partial.certificates)
        assertFalse(partial.complete)
        assertNull(SystemAnchors.read(store(mapOf("b" to added.x509))) { " [jdk" in it }, "no mark")
    }

    private fun store(entries: Map<String, X509Certificate?>): KeyStore =
        object : KeyStore(EntriesSpi(entries), null, "test") {}.apply { load(null) }

    /** A read-only key store of trusted certificates; [THROWS] is an entry whose read throws. */
    private class EntriesSpi(
        private val entries: Map<String, X509Certificate?>,
    ) : KeyStoreSpi() {
        override fun engineAliases(): Enumeration<String> = Collections.enumeration(entries.keys)

        override fun engineGetCertificate(alias: String): Certificate? =
            entries[alias].also { check(it !== THROWS) { "unreadable" } }

        override fun engineLoad(
            stream: java.io.InputStream?,
            password: CharArray?,
        ) = Unit

        override fun engineContainsAlias(alias: String): Boolean = alias in entries

        override fun engineSize(): Int = entries.size

        override fun engineIsKeyEntry(alias: String): Boolean = false

        override fun engineIsCertificateEntry(alias: String): Boolean = true

        override fun engineGetKey(
            alias: String,
            password: CharArray?,
        ) = null

        override fun engineGetCertificateChain(alias: String) = null

        override fun engineGetCreationDate(alias: String): Date? = null

        override fun engineGetCertificateAlias(cert: Certificate): String? = null

        override fun engineSetKeyEntry(
            alias: String,
            key: java.security.Key,
            password: CharArray?,
            chain: Array<out Certificate>?,
        ): Unit = throw KeyStoreException("read-only")

        override fun engineSetKeyEntry(
            alias: String,
            key: ByteArray,
            chain: Array<out Certificate>?,
        ): Unit = throw KeyStoreException("read-only")

        override fun engineSetCertificateEntry(
            alias: String,
            cert: Certificate,
        ): Unit = throw KeyStoreException("read-only")

        override fun engineDeleteEntry(alias: String): Unit = throw KeyStoreException("read-only")

        override fun engineStore(
            stream: java.io.OutputStream?,
            password: CharArray?,
        ): Unit = throw KeyStoreException("read-only")
    }

    private object NoDelegate : X509TrustManager {
        override fun checkClientTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
        ) = Unit

        override fun checkServerTrusted(
            chain: Array<out X509Certificate>?,
            authType: String?,
        ) = Unit

        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }

    private companion object {
        val THROWS: X509Certificate = FakeX509Certificate({ error("unused") })
    }
}

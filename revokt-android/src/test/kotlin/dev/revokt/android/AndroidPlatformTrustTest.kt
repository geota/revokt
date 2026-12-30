// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.android

import android.os.StrictMode
import dev.revokt.DiagnosticCode
import dev.revokt.DistrustCondition
import dev.revokt.Enforcement
import dev.revokt.Exemption
import dev.revokt.LogLevel
import dev.revokt.PkixPathBuilderFallback
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktStorage
import dev.revokt.Rule
import dev.revokt.SeedSource
import dev.revokt.Severity
import dev.revokt.jsse.JvmPlatformTrust
import dev.revokt.jsse.Revokt
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.rules.Timeout
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.io.IOException
import java.security.NoSuchAlgorithmException
import java.security.Provider
import java.security.Security
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.security.auth.x500.X500Principal
import org.junit.Rule as JUnitRule

/**
 * `AndroidPlatformTrust` and its detection (spec §4 `platformTrust`, R `PLATFORM_TRUST_MISMATCH` and `STORAGE_UNSET`, V
 * `STRICT_ON_ANDROID_WITHOUT_NO_ISSUER_EXEMPTION`, §5.2), the `AndroidPlatformTrustTest` row of test-plan.md "0.3
 * Android, OkHttp and Ktor rows" [Robolectric]: Robolectric passes the Android runtime probe (`android.os.Build`
 * resolving with `SDK_INT > 0`), so this is detection logic, which CONTRIBUTING §6 lets run here. Every assertion over
 * platform trust itself is the emulator's (`AndroidTrustManagerDeviceTest`).
 */
@RunWith(RobolectricTestRunner::class)
class AndroidPlatformTrustTest {
    @get:JUnitRule
    val timeout: Timeout = Timeout.seconds(60)

    private val opened = ArrayList<Revokt>()

    @After
    fun closeAll() {
        opened.forEach { it.close() }
    }

    /** No seed and no fetching source, so no channel; the given storage unless null. */
    private fun builder(storage: RevoktStorage? = RevoktStorage.inMemory()): Revokt.Builder =
        Revokt.builder().seed(SeedSource.none()).also { b -> storage?.let { b.storage(it) } }

    private fun Revokt.Builder.open(): Revokt = build().also { opened += it }

    @Test
    fun `platformTrust is auto-detected as AndroidPlatformTrust on an Android runtime`() {
        val builder = builder()
        val detected = builder.platformTrust
        assertTrue("$detected", detected is AndroidPlatformTrust)
        assertSame("detected once, at the first read", detected, builder.platformTrust)
        builder.open()
    }

    @Test
    fun `no extended delegate, the PKIX fallback, and the default canonicalSubject`() {
        val trust = AndroidPlatformTrust()
        assertFalse(trust.requiresExtendedDelegate())
        assertTrue(trust.pathBuilder() is PkixPathBuilderFallback)
        assertSame(trust.pathBuilder(), trust.pathBuilder())
        val name = X500Principal("CN=Root, O=Example")
        assertEquals(name.getName(X500Principal.CANONICAL), trust.canonicalSubject(name.encoded))
        assertEquals(null, trust.canonicalSubject(byteArrayOf(1, 2, 3)))
    }

    @Test
    fun `the default delegate is the default TrustManagerFactory's, the same each time, its anchors read`() {
        val trust = AndroidPlatformTrust()
        val delegate = trust.defaultDelegate()
        assertSame(delegate, trust.defaultDelegate())
        assertEquals(delegate.acceptedIssuers.toList(), trust.anchors(delegate))
    }

    @Test
    fun `a platform with no trust manager factory is an IllegalStateException with the cause`() {
        val property = "ssl.TrustManagerFactory.algorithm"
        val before = Security.getProperty(property)
        Security.setProperty(property, "absent")
        try {
            val thrown =
                assertThrows(IllegalStateException::class.java) { AndroidPlatformTrust().defaultDelegate() }
            assertTrue("${thrown.cause}", thrown.cause is NoSuchAlgorithmException)
        } finally {
            Security.setProperty(property, before)
        }
    }

    /** The checked exceptions and the constructors that a Java caller of revokt-android sees (spec §4 "Public type rule"). */
    @Test
    fun `the Android types declare what their interfaces do, and show Java no constructor of revokt's`() {
        fun checked(
            type: Class<*>,
            method: String,
        ) = type.declaredMethods
            .single { it.name == method && !it.isSynthetic }
            .exceptionTypes
            .toList()

        assertEquals(listOf(IOException::class.java), checked(AndroidHttpFetcher::class.java, "fetch"))
        for (method in listOf("verifiedChain", "cleanedChain")) {
            val declared = checked(AndroidPlatformTrust::class.java, method)
            assertEquals(method, listOf(CertificateException::class.java), declared)
        }
        val constructors = AndroidHttpFetcher::class.java.constructors.filterNot { it.isSynthetic }
        assertEquals(listOf(0), constructors.map { it.parameterCount })
    }

    /** Runs [block] with an `AndroidCAStore` that holds [entries] (alias to certificate, null for an unreadable one). */
    private fun withCaStore(
        entries: Map<String, X509Certificate?>,
        block: () -> Unit,
    ) {
        CaStoreSpi.entries = entries
        val provider =
            object : Provider("TestCaStore", 1.0, "test") {
                init {
                    put("KeyStore.AndroidCAStore", CaStoreSpi::class.java.name)
                }
            }
        Security.addProvider(provider)
        try {
            block()
        } finally {
            Security.removeProvider(provider.name)
        }
    }

    @Test
    fun `the shipped roots are AndroidCAStore's system entries, not the user's`() {
        val (system, user) = AndroidPlatformTrust().defaultDelegate().acceptedIssuers
        val policy = StrictMode.getThreadPolicy()
        withCaStore(mapOf("system:1.0" to system, "user:2.0" to user)) {
            val shipped = checkNotNull(AndroidPlatformTrust().systemAnchors())
            assertEquals(listOf(system), shipped.certificates)
            assertTrue(shipped.complete)
        }
        withCaStore(mapOf("system:1.0" to system, "system:3.0" to null)) {
            val shipped = checkNotNull(AndroidPlatformTrust().systemAnchors())
            assertEquals(listOf(system), shipped.certificates)
            assertFalse(shipped.complete)
        }
        withCaStore(mapOf("user:2.0" to user)) { assertNull(AndroidPlatformTrust().systemAnchors()) }
        assertNull("no such store", AndroidPlatformTrust().systemAnchors())
        assertEquals("the thread's policy is restored", policy.toString(), StrictMode.getThreadPolicy().toString())
    }

    @Test
    fun `a JvmPlatformTrust on an Android runtime is R PLATFORM_TRUST_MISMATCH`() {
        val builder = builder().platformTrust(JvmPlatformTrust())
        val e = assertThrows(IllegalArgumentException::class.java) { builder.build() }
        assertTrue(e.message, e.message!!.startsWith("PLATFORM_TRUST_MISMATCH:"))
    }

    @Test
    fun `AndroidPlatformTrust with no storage is R STORAGE_UNSET, and an explicit inMemory() builds`() {
        val e = assertThrows(IllegalArgumentException::class.java) { builder(storage = null).build() }
        assertTrue(e.message, e.message!!.startsWith("STORAGE_UNSET:"))
        val explicit =
            assertThrows(IllegalArgumentException::class.java) {
                builder(storage = null).platformTrust(AndroidPlatformTrust()).build()
            }
        assertTrue(explicit.message, explicit.message!!.startsWith("STORAGE_UNSET:"))
        builder(storage = RevoktStorage.inMemory()).open()
    }

    @Test
    fun `STRICT with no NO_ISSUER exemption warns under every enforcement`() {
        val revokt = builder().policy(strict()).enforcement(Enforcement.OBSERVE).open()
        for (enforcement in Enforcement.entries) {
            val found = revokt.validate(enforcement).filter { it.code == CODE }
            assertEquals("$enforcement: $found", 1, found.size)
            assertEquals(Severity.WARNING, found.single().severity)
            assertTrue(found.single().message, "§5.2" in found.single().message)
        }
    }

    @Test
    fun `STRICT with a NO_ISSUER exemption, and DEFAULT, do not warn`() {
        val exempted =
            strict()
                .newBuilder()
                .exempt(Rule.NO_ISSUER, Exemption.platformOnly())
                .build()
        val revokt = builder().policy(exempted).enforcement(Enforcement.OBSERVE).open()
        assertTrue(revokt.validate(Enforcement.ENFORCE).none { it.code == CODE })
        val default =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .requiredDatasets(emptySet())
                .build()
        assertTrue(revokt.validate(Enforcement.ENFORCE).none { it.code == CODE })
        revokt.policy = default
        assertTrue(revokt.validate(Enforcement.ENFORCE).none { it.code == CODE })
    }

    @Test
    fun `a condition over a plain delegate warns, whichever policy has it, and over the platform's does not`() {
        val condition =
            DistrustCondition.parse(
                """{"conditionFormat":1,"facts":1,"expression":"p",""" +
                    """"axes":{"cert.key":[["EC_P256"]],"cert.isIssuer":[false,true],"root.isSystem":[false,true]},"distrusts":"10"}""",
            )
        val base =
            RevoktPolicy.DEFAULT
                .newBuilder()
                .requiredDatasets(emptySet())
        val logged = ArrayList<String>()
        val revokt =
            builder()
                .policy(base.build())
                .enforcement(Enforcement.OBSERVE)
                .logger { level, message, _ ->
                    if (level == LogLevel.WARN) synchronized(logged) { logged += message }
                }.open()
        val code = DiagnosticCode.CONDITION_ON_PLAIN_DELEGATE

        fun found() = revokt.validate(Enforcement.ENFORCE).filter { it.code == code }
        val anchors = AndroidPlatformTrust().defaultDelegate().acceptedIssuers
        // Held, since the instance holds its trust managers weakly.
        val held = arrayListOf(revokt.trustManager(ExtendedDelegate({ emptyList() }, anchors)))
        val withCondition =
            base
                .build()
                .newBuilder()
                .distrustWhen(condition)
                .build()
        revokt.policy = withCondition
        assertTrue("the platform's kind of delegate", found().isEmpty())
        revokt.policy = base.build()
        held += revokt.trustManager(PlainDelegate { anchors })
        assertTrue("no condition", found().isEmpty())
        revokt.shadowPolicy = withCondition
        assertTrue("$logged", synchronized(logged) { logged.any { "shadowPolicy: WARNING $code" in it } })
        assertTrue("the shadow's, not the policy's", found().isEmpty())
        revokt.policy = withCondition
        assertEquals(Severity.WARNING, found().single().severity)
        assertTrue(found().single().message, PlainDelegate::class.java.name in found().single().message)
        assertEquals(2, held.size)
    }

    @Test
    fun `a STRICT shadow policy is warned about too`() {
        val logged = ArrayList<String>()
        val revokt =
            builder()
                .policy(
                    RevoktPolicy.DEFAULT
                        .newBuilder()
                        .requiredDatasets(emptySet())
                        .build(),
                ).logger { level, message, _ ->
                    if (level == LogLevel.WARN) synchronized(logged) { logged += message }
                }.open()
        revokt.shadowPolicy = strict()
        assertTrue("$logged", synchronized(logged) { logged.any { "$CODE" in it } })
    }

    /** `STRICT` without data, so `validate()` adds no data code. */
    private fun strict(): RevoktPolicy =
        RevoktPolicy.STRICT
            .newBuilder()
            .requiredDatasets(emptySet())
            .build()

    private companion object {
        val CODE = DiagnosticCode.STRICT_ON_ANDROID_WITHOUT_NO_ISSUER_EXEMPTION
    }
}

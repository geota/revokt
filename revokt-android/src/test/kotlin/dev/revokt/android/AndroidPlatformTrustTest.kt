// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.android

import dev.revokt.DiagnosticCode
import dev.revokt.Enforcement
import dev.revokt.Exemption
import dev.revokt.LogLevel
import dev.revokt.PkixPathBuilderFallback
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
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.rules.Timeout
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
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
        assertTrue(trust.anchors(delegate).isNotEmpty())
        assertEquals(delegate.acceptedIssuers.toList(), trust.anchors(delegate))
    }

    @Test
    fun `a JvmPlatformTrust on an Android runtime is R PLATFORM_TRUST_MISMATCH`() {
        val builder = builder().platformTrust(JvmPlatformTrust())
        val e = assertThrows(IllegalArgumentException::class.java) { builder.build() }
        assertTrue(e.message, e.message!!.startsWith("${DiagnosticCode.PLATFORM_TRUST_MISMATCH}:"))
    }

    @Test
    fun `AndroidPlatformTrust with no storage is R STORAGE_UNSET, and an explicit inMemory() builds`() {
        val e = assertThrows(IllegalArgumentException::class.java) { builder(storage = null).build() }
        assertTrue(e.message, e.message!!.startsWith("${DiagnosticCode.STORAGE_UNSET}:"))
        val explicit =
            assertThrows(IllegalArgumentException::class.java) {
                builder(storage = null).platformTrust(AndroidPlatformTrust()).build()
            }
        assertTrue(explicit.message, explicit.message!!.startsWith("${DiagnosticCode.STORAGE_UNSET}:"))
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

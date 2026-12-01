// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.android

import dev.revokt.DiagnosticCode
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktStorage
import dev.revokt.SeedSource
import dev.revokt.jsse.Revokt
import dev.revokt.ktor.KtorHttpFetcher
import dev.revokt.ktor.cio.revokt
import io.ktor.client.HttpClient
import io.ktor.client.engine.cio.CIO
import io.ktor.client.engine.cio.CIOEngineConfig
import io.ktor.client.engine.okhttp.OkHttp
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.rules.Timeout
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.junit.Rule as JUnitRule

/**
 * Ktor's CIO engine refused on Android (spec §4 R `CIO_ON_ANDROID`, §5.4 "CIO on Android"), the `KtorCioRefusalTest`
 * row of test-plan.md "0.3 Android, OkHttp and Ktor rows" [Robolectric]: Robolectric passes the Android runtime probe
 * (`android.os.Build` resolving with `SDK_INT > 0`), so this is detection logic, which CONTRIBUTING §6 lets run here. It
 * lives in revokt-android's unit tests, the only Robolectric tier. The JVM half (the adapter wires and the fetcher over
 * CIO builds) is `RevoktKtorCioTest`'s, with `KtorHttpFetcherBuildTest`'s.
 */
@RunWith(RobolectricTestRunner::class)
class KtorCioRefusalTest {
    @get:JUnitRule
    val timeout: Timeout = Timeout.seconds(60)

    private val opened = ArrayList<AutoCloseable>()

    @After
    fun closeAll() {
        opened.asReversed().forEach { it.close() }
    }

    private fun <T : AutoCloseable> track(value: T): T = value.also { opened += it }

    /** No seed and no fetching source, so no channel; in-memory storage, which `AndroidPlatformTrust` needs. */
    private fun builder(): Revokt.Builder = Revokt.builder().seed(SeedSource.none()).storage(RevoktStorage.inMemory())

    @Test
    fun `the CIO adapter throws IllegalStateException and leaves the engine config unchanged`() {
        val revokt = track(builder().build())
        val before = revokt.status().trustManagerCount
        lateinit var thrown: Throwable
        val client =
            track(
                HttpClient(CIO) {
                    thrown = assertThrows(IllegalStateException::class.java) { revokt(revokt) }
                },
            )
        assertTrue("${thrown.message}", "${DiagnosticCode.CIO_ON_ANDROID}" in thrown.message.orEmpty())
        assertNull((client.engine.config as CIOEngineConfig).https.trustManager)
        assertEquals(before, revokt.status().trustManagerCount)
    }

    @Test
    fun `build() with the fetcher over a CIO client throws naming CIO_ON_ANDROID`() {
        val fetcher = KtorHttpFetcher(track(HttpClient(CIO)))
        val e = assertThrows(IllegalArgumentException::class.java) { builder().http(fetcher).build() }
        assertTrue("${e.message}", e.message.orEmpty().startsWith("${DiagnosticCode.CIO_ON_ANDROID}:"))
    }

    @Test
    fun `build() with the fetcher over an OkHttp-engine client builds`() {
        track(builder().http(KtorHttpFetcher(track(HttpClient(OkHttp)))).build())
    }
}

// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.android

import dev.revokt.FetchResponse
import dev.revokt.HttpFetcher
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktLogger
import dev.revokt.RevoktStorage
import dev.revokt.SeedSource
import dev.revokt.jsse.JdkHttpFetcher
import dev.revokt.jsse.JvmPlatformTrust
import dev.revokt.jsse.Revokt
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Test
import org.junit.rules.Timeout
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.junit.Rule as JUnitRule

/**
 * The Android defaults of `http` and `logger` (spec §3 `RevoktLogger`, §4 `http`), the `AndroidHttpDefaultTest` row of
 * test-plan.md "0.3 Android, OkHttp and Ktor rows" [Robolectric]: detection logic, which CONTRIBUTING §6 lets run here.
 * It runs twice: `testDebugUnitTest` without revokt-okhttp, and `testDebugUnitTestOkHttp` with its jar on the class
 * path and `revokt.okhttpBinding=true`.
 */
@RunWith(RobolectricTestRunner::class)
class AndroidHttpDefaultTest {
    @get:JUnitRule
    val timeout: Timeout = Timeout.seconds(60)

    private val okHttpLeg = System.getProperty("revokt.okhttpBinding") == "true"

    private fun builder(): Revokt.Builder = Revokt.builder().seed(SeedSource.none()).storage(RevoktStorage.inMemory())

    @Test
    fun `default http the leg's class path holds revokt-okhttp exactly on the OkHttp leg`() {
        assertEquals(okHttpLeg, runCatching { Class.forName(OKHTTP_FETCHER) }.isSuccess)
    }

    @Test
    fun `default http is OkHttpFetcher with revokt-okhttp on the class path and AndroidHttpFetcher without it`() {
        val builder = builder()
        val http = builder.http
        assertEquals(if (okHttpLeg) OKHTTP_FETCHER else AndroidHttpFetcher::class.java.name, http.javaClass.name)
        assertSame("chosen once, at the first read", http, builder.http)
        // build() accepts it: OkHttpFetcher's fresh client passes its own R checks.
        builder.build().close()
    }

    @Test
    fun `default http is chosen at build() when never read, and is the platform trust's`() {
        builder().build().close()
        val jvm = builder().platformTrust(JvmPlatformTrust())
        assertEquals(JdkHttpFetcher::class.java, jvm.http.javaClass)
    }

    @Test
    fun `default http a platformTrust change after a read chooses the default again, an explicit fetcher stays`() {
        val builder = builder()
        val android = builder.http
        assertEquals(if (okHttpLeg) OKHTTP_FETCHER else AndroidHttpFetcher::class.java.name, android.javaClass.name)
        builder.platformTrust(JvmPlatformTrust())
        assertEquals(JdkHttpFetcher::class.java, builder.http.javaClass)
        builder.platformTrust(AndroidPlatformTrust())
        assertEquals(android.javaClass, builder.http.javaClass)
        val mine = HttpFetcher { FetchResponse.of(304, emptyMap(), ByteArray(0)) }
        builder.http(mine).platformTrust(JvmPlatformTrust())
        assertSame(mine, builder.http)
    }

    @Test
    fun `default http an explicit fetcher is kept`() {
        val mine = HttpFetcher { FetchResponse.of(304, emptyMap(), ByteArray(0)) }
        val builder = builder().http(mine)
        assertSame(mine, builder.http)
        builder.build().close()
    }

    @Test
    fun `default logger is RevoktAndroid logger(), and an explicit one is kept`() {
        assertSame(RevoktAndroid.logger(), builder().logger)
        val mine = RevoktLogger { _, _, _ -> }
        assertSame(mine, builder().logger(mine).logger)
    }

    private companion object {
        const val OKHTTP_FETCHER = "dev.revokt.okhttp.OkHttpFetcher"
    }
}

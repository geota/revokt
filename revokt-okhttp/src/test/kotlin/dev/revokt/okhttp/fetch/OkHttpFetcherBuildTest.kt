// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.okhttp.fetch

import dev.revokt.RevoktInternalApi
import dev.revokt.SeedSource
import dev.revokt.jsse.Revokt
import dev.revokt.okhttp.OkHttpFetcher
import okhttp3.OkHttpClient
import javax.net.ssl.HostnameVerifier
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** Spec §4 `http` R: `Revokt.Builder.build()` refuses an `OkHttpFetcher` whose base client replaced the verifier. */
class OkHttpFetcherBuildTest {
    private fun builder(fetcher: OkHttpFetcher): Revokt.Builder = Revokt.builder().seed(SeedSource.none()).http(fetcher)

    @Test
    fun `a base client with a custom hostnameVerifier fails build()`() {
        val lax = OkHttpClient.Builder().hostnameVerifier(HostnameVerifier { _, _ -> true }).build()
        val e = assertFailsWith<IllegalArgumentException> { builder(OkHttpFetcher(lax)).build() }
        assertTrue("hostnameVerifier" in e.message.orEmpty(), "the message names the rule: ${e.message}")
        // Even a verifier that delegates to OkHttp's is not OkHttp's default.
        val default = OkHttpClient().hostnameVerifier
        val wrapped = OkHttpClient.Builder().hostnameVerifier(HostnameVerifier { h, s -> default.verify(h, s) }).build()
        assertFailsWith<IllegalArgumentException> { builder(OkHttpFetcher(wrapped)).build() }
    }

    @Test
    fun `a base client with OkHttp's default hostnameVerifier builds`() {
        for (base in listOf(OkHttpClient(), OkHttpClient().newBuilder().followRedirects(true).build())) {
            builder(OkHttpFetcher(base)).build().close()
            OkHttpFetcher(base).requireBuildable()
        }
    }

    @Test
    fun `the check runs at build(), not when the fetcher is made`() {
        val lax = OkHttpClient.Builder().hostnameVerifier(HostnameVerifier { _, _ -> true }).build()
        val fetcher = OkHttpFetcher(lax)
        assertEquals(
            "http: OkHttpFetcher's base client replaces OkHttp's default hostnameVerifier; the fetcher keeps " +
                "the base client's verifier, so it must be the default (spec §4)",
            assertFailsWith<IllegalArgumentException> { fetcher.requireBuildable() }.message,
        )
    }
}

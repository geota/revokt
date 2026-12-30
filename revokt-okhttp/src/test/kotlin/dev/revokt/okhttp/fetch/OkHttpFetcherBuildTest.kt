// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.okhttp.fetch

import dev.revokt.RevoktInternalApi
import dev.revokt.SeedSource
import dev.revokt.jsse.Revokt
import dev.revokt.okhttp.OkHttpFetcher
import dev.revokt.okhttp.revokt
import dev.revokt.okhttp.withRevokt
import okhttp3.OkHttpClient
import org.junit.jupiter.api.Timeout
import java.io.IOException
import javax.net.ssl.HostnameVerifier
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * Spec §4 `http` R: `Revokt.Builder.build()` refuses an `OkHttpFetcher` whose base client replaced the verifier, or
 * whose trust manager is revokt's (§10 "No self-lockout"; test-plan.md (g)).
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class OkHttpFetcherBuildTest {
    private fun builder(fetcher: OkHttpFetcher): Revokt.Builder = Revokt.builder().seed(SeedSource.none()).http(fetcher)

    /** What a Java caller sees (spec §4 "Public type rule"): the checked exception, and only the constructor over a client. */
    @Test
    fun `Java sees fetch's IOException, and one constructor`() {
        val type = OkHttpFetcher::class.java
        val visible = type.methods.filterNot { it.isSynthetic }
        assertEquals(
            listOf<Class<*>>(IOException::class.java),
            visible.single { it.name == "fetch" }.exceptionTypes.toList(),
        )
        val constructors = type.constructors.filterNot { it.isSynthetic }.map { it.parameterTypes.toList() }
        assertEquals(listOf(listOf<Class<*>>(OkHttpClient::class.java)), constructors)
    }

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

    @Test
    fun `data-path (g) an OkHttp base client whose trust manager is revokt's fails build()`() {
        val revokt = Revokt.builder().seed(SeedSource.none()).build()
        try {
            val delegate = TestPki.recordingTrustManager()
            val wired =
                listOf(
                    // Wired with .revokt(...), over the default delegate and over an explicit one.
                    OkHttpClient.Builder().revokt(revokt).build(),
                    OkHttpClient.Builder().revokt(revokt, delegate).build(),
                    OkHttpClient().withRevokt(revokt),
                    // revokt's socket factory, taken from a wired client, paired with a plain trust manager.
                    OkHttpClient
                        .Builder()
                        .sslSocketFactory(
                            OkHttpClient
                                .Builder()
                                .revokt(revokt, delegate)
                                .build()
                                .sslSocketFactory,
                            delegate,
                        ).build(),
                    // A bare socket factory from revokt's sslContext(), with or without a delegate, paired with a plain
                    // trust manager (#480: the factory record of #479).
                    OkHttpClient
                        .Builder()
                        .sslSocketFactory(revokt.sslContext().socketFactory, delegate)
                        .build(),
                    OkHttpClient
                        .Builder()
                        .sslSocketFactory(revokt.sslContext(delegate).socketFactory, delegate)
                        .build(),
                    // Any RevoktTrustManager as the base client's trust manager, set by hand.
                    OkHttpClient
                        .Builder()
                        .sslSocketFactory(revokt.sslContext(delegate).socketFactory, revokt.trustManager(delegate))
                        .build(),
                )
            for (base in wired) {
                val e = assertFailsWith<IllegalArgumentException> { builder(OkHttpFetcher(base)).build() }
                assertEquals(
                    "http: OkHttpFetcher's base client is wired with revokt (its x509TrustManager is a " +
                        "RevoktTrustManager, or its sslSocketFactory is revokt's); revokt's own fetches must not run " +
                        "behind a revokt trust manager (spec §4, §10 \"No self-lockout\")",
                    e.message,
                )
            }
            // A later sslSocketFactory(...) replaced revokt: the fetch runs over that trust manager, and builds.
            val replaced =
                OkHttpClient
                    .Builder()
                    .revokt(revokt, delegate)
                    .sslSocketFactory(TestPki.clientContext(delegate).socketFactory, delegate)
                    .build()
            builder(OkHttpFetcher(replaced)).build().close()
        } finally {
            revokt.close()
        }
    }
}

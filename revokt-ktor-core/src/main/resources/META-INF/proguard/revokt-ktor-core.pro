# SPDX-FileCopyrightText: 2026 revokt contributors
# SPDX-License-Identifier: Apache-2.0
#
# Consumer rules for R8 and ProGuard (read from the jar's META-INF/proguard/). KtorHttpFetcher's R checks (spec §4
# `http`, §5.4 in ktor.md) name classes and members by string, so a minified app must keep those names, or R
# CIO_ON_ANDROID would silently not fire and the reflective self-lockout reads would throw.

# R CIO_ON_ANDROID matches the engine by class name.
-keepnames class io.ktor.client.engine.cio.CIOEngine

# The self-lockout R reads a CIO engine's https.trustManager.
-keepnames class io.ktor.client.engine.cio.CIOEngineConfig
-keepclassmembernames class io.ktor.client.engine.cio.CIOEngineConfig { *** getHttps(); }
-keepclassmembernames class io.ktor.network.tls.TLSConfigBuilder { *** getTrustManager(); }

# The self-lockout and hostname-verifier R read an OkHttp engine's preconfigured client.
-keepnames class io.ktor.client.engine.okhttp.OkHttpConfig
-keepclassmembernames class io.ktor.client.engine.okhttp.OkHttpConfig { *** getPreconfigured(); }
-keepclassmembernames class okhttp3.OkHttpClient {
    *** x509TrustManager();
    *** sslSocketFactory();
    *** hostnameVerifier();
}
-keepnames class okhttp3.internal.tls.OkHostnameVerifier
-keepclassmembernames class okhttp3.internal.tls.OkHostnameVerifier { *** INSTANCE; }
-keepnames class dev.revokt.okhttp.ContextSocketFactory

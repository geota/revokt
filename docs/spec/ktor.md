<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Ktor engines (§5.4)

Normative: §5.4, the Ktor adapters and engine caveats, verified against the Ktor 3.6.0 source, which §5.4 points to,
so a citation of §5.4 means this file. Section numbers here are the core's.

**The adapters.** Each adapter artifact holds one top-level extension on its engine's config. There is no Ktor plugin:
a plugin cannot reach the engine's TLS configuration.

```kotlin
fun HttpClientConfig<OkHttpConfig>.revokt(revokt: Revokt, delegate: X509TrustManager? = null)        // revokt-ktor-okhttp
fun HttpClientConfig<JavaHttpConfig>.revokt(revokt: Revokt, delegate: X509TrustManager? = null)      // revokt-ktor-java
fun HttpClientConfig<CIOEngineConfig>.revokt(revokt: Revokt, delegate: X509TrustManager? = null)     // revokt-ktor-cio
fun HttpClientConfig<AndroidEngineConfig>.revokt(revokt: Revokt, delegate: X509TrustManager? = null) // revokt-ktor-android
```

- A null delegate resolves to `revokt.trustManager`, and an explicit one to `revokt.trustManager(delegate)`, a further
  instance that `maxTrustManagers` counts (§4) (`RevoktKtorOkHttpTest`, `RevoktKtorJavaTest`, `RevoktKtorCioTest`,
  `RevoktKtorAndroidTest`).
- Each adds an `engine { }` block that sets the engine's TLS from that trust manager: OkHttp, the client builder's
  socket factory and trust manager, as §4's `OkHttpClient.Builder.revokt` sets them; Java,
  `sslContext(revokt.sslContext(delegate))`; Android, each connection's socket factory from
  `revokt.sslContext(delegate)`, through `sslManager`; CIO, `https { trustManager }`. It replaces what an earlier block
  set, and a later block replaces it, so the adapter is called last, as §4's OkHttp form is (the same four test
  classes).

**What each engine calls** (§5.1 overload table). The OkHttp and Android engines handshake on a socket and wait at
flow step 0; the Java engine uses an `SSLEngine` and CIO calls the 2-arg `checkServerTrusted`, and neither waits (the
same four test classes, each asserting the overload its engine reaches and whether it waits). The OkHttp engine
coalesces HTTP/2 connections as §5.1 "HTTP/2 coalescing" states (`RevoktKtorOkHttpTest`).

**The fetcher.** `revokt-ktor-core`'s fetcher over a client wired by any adapter above fails `Revokt.Builder.build()`
under §4's self-lockout R, since its trust manager is a `RevoktTrustManager` (the adapter's test class, above).

```kotlin
class KtorHttpFetcher(client: HttpClient) : HttpFetcher   // revokt-ktor-core
```

- **Engine:** the client's engine is kept, with its TLS, hostname verification, proxy, pool and timeouts. The fetcher
  sends through a client of its own over that engine, `HttpClient(client.engine)` with `followRedirects = false` and
  `expectSuccess = false`, so none of the consumer client's plugins (cookies, cache, auth, default request, retry,
  logging) sees a revokt request, and the consumer's client is left as it was (`KtorHttpFetcherMockTest`).
- **Responses:** https only. A 3xx is returned unfollowed, and a 401 or 407 unanswered with its status and headers and
  no body. The fetcher sends `Accept-Encoding: gzip` whatever the request's headers say, inflates a gzip or `x-gzip`
  body under `maxBodyBytes` and drops `Content-Encoding` and `Content-Length`; a longer body throws before more than the
  cap is buffered, and any other `Content-Encoding` throws, as `JdkHttpFetcher` does (§4) (`KtorHttpFetcherTest`).
- **Time and interruption:** `timeoutMillis` bounds the whole fetch, the body read included. An interrupt before the
  request or while it runs cancels it and throws `InterruptedIOException`, the interrupt flag left set
  (`KtorHttpFetcherTest`, `KtorHttpFetcherMockTest`).
- **The self-lockout R, detected:** each adapter's `engine { }` block marks the engine configuration it receives, the
  one the client's engine is built from, and the fetcher refuses a client whose engine configuration is marked; a
  later block that replaces revokt's TLS leaves the mark, so that client stays refused. A CIO engine's
  `https.trustManager` that is a `RevoktTrustManager` is refused without the mark (`KtorHttpFetcherBuildTest`).
- **At each fetch:** a client either R check refuses (the self-lockout R, `CIO_ON_ANDROID` below) fails the fetch with
  `IOException` before any request, for a fetcher that reached `build()` wrapped in another
  (`KtorHttpFetcherBuildTest`).
- **Residuals, consumer-owned** as OkHttp's interceptors are (§4): what the engine's own configuration sets applies to
  revokt's requests, since ktor-client-core cannot see into it: a redirect policy (OkHttp's `config { }` or
  `preconfigured`, Java's `config { }`), an authenticator or proxy authenticator, a cookie store or a response cache
  (those two also the JVM defaults that Android's `HttpURLConnection` reads), and a replaced hostname verifier
  (OkHttp's `config { }`, Android's `sslManager`). A revokt trust manager the consumer wires by hand into an OkHttp,
  Java or Android engine, without the adapter, is not detected: the engine holds it inside its own client.

**CIO on Android.** On an Android runtime, detected as R `PLATFORM_TRUST_MISMATCH` detects it (§4), CIO is refused at
wiring, since `RootTrustManager`'s 2-arg overload throws with any `<domain-config>` (§5.2):
- the CIO adapter throws `IllegalStateException` before it changes the config (`KtorCioRefusalTest`);
- `revokt-ktor-core`'s fetcher over a client whose engine is Ktor's CIO engine (`io.ktor.client.engine.cio.CIOEngine`,
  matched by class name) fails `Revokt.Builder.build()` with R `CIO_ON_ANDROID` (§4; `KtorCioRefusalTest`). The
  fetcher's half also runs on the JVM with the probe answering Android (`KtorHttpFetcherBuildTest`), and the probe
  over stand-in `android.os.Build` classes (`AndroidRuntimeTest`).

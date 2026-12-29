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
- Each resolves its trust manager before it adds the block, so a delegate that `trustManager(delegate)` refuses
  throws there and leaves the config unchanged (the same four test classes). The OkHttp, Java and Android adapters take
  `revokt.sslContext(delegate)`, and the block holds that context until the engine's client holds it: the client keeps
  its `SSLContext` for as long as it lives, as §4's OkHttp form does (trust-managers.md; `RevoktKtorOkHttpTest`,
  `RevoktKtorJavaTest`, `RevoktKtorAndroidTest`). CIO's TLS is ktor-network-tls, with no `SSLContext`: its adapter
  takes `trustManager(delegate)`. The OkHttp adapter's block calls §4's `OkHttpClient.Builder.revokt(revokt, delegate)`
  in the engine's `config { }`, so `revokt-ktor-okhttp` also depends on `revokt-okhttp` (`implementation`, without its
  OkHttp, since the engine brings its own; §3's row names it) and the engine's client is a
  `.revokt(...)` client, whose pins clean over revokt's trust manager (`RevoktKtorOkHttpTest`). Its published POM and
  module metadata carry the engine's OkHttp only (`verifyPublishedOkHttp`), and its tests run on that OkHttp
  (`OkHttpVersionTest`). Each engine-built client has a socket factory of its own, so a wired client never shares a
  pooled connection with a plain one or one wired to another `Revokt`, though Ktor's OkHttp engines share one
  `ConnectionPool` (`RevoktKtorOkHttpTest`).
- **Maven, both OkHttp bindings.** An app that also depends on `revokt-okhttp` directly gets its OkHttp 4.12
  (`okhttp`) beside the engine's OkHttp 5 (`okhttp-jvm`): different artifact ids with the same classes, so Maven puts
  both jars on the classpath. Such an app excludes `com.squareup.okhttp3:okhttp` from its `revokt-okhttp` dependency,
  or declares `com.squareup.okhttp3:okhttp` at the engine's 5.x version, whose POM names `okhttp-jvm`. Gradle resolves
  one OkHttp through the engine's module metadata.
- The Android adapter gives every connection of a client the same socket factory and leaves the connection's
  hostname verifier as it is; `HttpURLConnection`'s pool keys on the factory, so it reuses the client's connections and
  never a plain client's, and a certificate for another host still fails (`RevoktKtorAndroidTest`). The engine runs
  `requestConfig` after `sslManager` on every connection, so a `requestConfig` that sets the socket factory or hostname
  verifier replaces revokt's TLS whatever the block order; the mark stays, so the fetcher still refuses that client.

**What each engine calls** (§5.1 overload table). The OkHttp and Android engines handshake on a socket and wait at
flow step 0; the Java engine uses an `SSLEngine` and CIO calls the 2-arg `checkServerTrusted`, and neither waits (the
same four test classes, each asserting the overload its engine reaches and whether it waits). The first three name the host. CIO names none,
so an exemption by host never matches there and a condition on `host.dns` takes the host for any (core §4.1 "The host"; the same four test classes). The OkHttp
engine would send a request over another host's connection without the adapter. CIO does with both an HTTP proxy and `pipelining`, which is off by default: the
verdict is then the first host's. The other two engines never do (§5.1 "Shared connections").

**The fetcher.** `revokt-ktor-core`'s fetcher over a client wired by any adapter above fails `Revokt.Builder.build()`
under §4's self-lockout R, since its trust manager is a `RevoktTrustManager` (the adapter's test class, above).

```kotlin
class KtorHttpFetcher(client: HttpClient) : HttpFetcher   // revokt-ktor-core
```

- **Engine:** the client's engine is kept, with its TLS, hostname verification, proxy, pool and timeouts. The fetcher
  sends through a client of its own over that engine, `HttpClient(client.engine)` with `followRedirects = false` and
  `expectSuccess = false`, so none of the consumer client's plugins (cookies, cache, auth, default request, retry,
  logging) sees a revokt request, and the consumer's client is left as it was (`KtorHttpFetcherMockTest`). The
  fetcher does not own the engine: the consumer keeps the client open for the `Revokt`'s lifetime, since closing it
  closes the engine and fails every later fetch.
- **Responses:** https only. A 3xx is returned unfollowed, and a 401 or 407 unanswered with its status and headers and
  no body. The fetcher sends `Accept-Encoding: gzip` whatever the request's headers say, inflates a gzip or `x-gzip`
  body under `maxBodyBytes` and drops `Content-Encoding` and `Content-Length`; a longer body throws before more than the
  cap is buffered, and any other `Content-Encoding` throws, as `JdkHttpFetcher` does (§4) (`KtorHttpFetcherTest`).
- **Time and interruption:** `timeoutMillis` bounds the whole fetch, the handshake and the body read included. An interrupt before the
  request or while it runs cancels it and throws `InterruptedIOException`, the interrupt flag left set
  (`KtorHttpFetcherTest`, `KtorHttpFetcherMockTest`). The body is read on the fetch's own thread, also when Ktor
  runs `HttpStatement.execute`'s block on the engine's dispatcher (`io.ktor.client.statement.useEngineDispatcher`;
  `EngineDispatcherTest`, which `testEngineDispatcher` runs with it set).
- **The self-lockout R, detected:** each adapter's `engine { }` block marks the engine configuration it receives, the
  one the client's engine is built from, and the fetcher refuses a client whose engine configuration is marked; a
  later block that replaces revokt's TLS leaves the mark, so that client stays refused. Without the mark the fetcher
  refuses a CIO engine whose `https.trustManager` is a `RevoktTrustManager`, and an OkHttp engine whose
  `preconfigured` client is wired with revokt, as `OkHttpFetcher`'s R reads a base client: its `x509TrustManager` is
  a `RevoktTrustManager`, or its socket factory is one revokt made (revokt-okhttp's, or a bare `sslContext()` one;
  trust-managers.md) whatever trust manager it is paired with; the engine builds its own client from
  `preconfigured`, so a later `config { }` that replaces the TLS leaves that client refused too
  (`KtorHttpFetcherBuildTest`).
- **The hostname verifier R:** an OkHttp engine whose `preconfigured` client replaces OkHttp's default
  `hostnameVerifier` fails `build()`, as `OkHttpFetcher`'s base client does (§4 `http`). The verifier that `.revokt(…)` sets counts as the
  default: a client whose TLS was replaced afterwards still has it. It is known by identity, through a record in revokt-jsse, not by its class name
  (`KtorHttpFetcherBuildTest`, `OkHttpFetcherBuildTest`, `RevoktHostnameVerifiersTest`).
- **At each fetch:** a client any of these R checks refuses (the self-lockout R, the hostname verifier R,
  `CIO_ON_ANDROID` below) fails the fetch with `IOException` before any request, for a fetcher that reached `build()`
  wrapped in another (`KtorHttpFetcherBuildTest`).
- **Minified apps:** the jar ships R8 and ProGuard consumer rules (`META-INF/proguard/revokt-ktor-core.pro`) that keep
  the class and member names these checks read by reflection or match by name.
- **Residuals, consumer-owned** as OkHttp's interceptors are (§4): what the engine's own configuration lambdas set
  applies to revokt's requests, since ktor-client-core cannot see into them:
  - OkHttp's `config { }` (a redirect policy, an authenticator or proxy authenticator, a cookie jar, a cache, a
    hostname verifier, TLS) and the `preconfigured` client's authenticators, cookie jar and cache; the engine turns the
    `preconfigured` client's redirects off after `newBuilder()`, so only `config { }` turns them back on;
  - Java's `config { }` (a redirect policy, an authenticator, a cookie handler, TLS);
  - Android's `requestConfig`, which runs after the engine sets `instanceFollowRedirects = false` and
    `useCaches = false` and can undo either or add headers, and its `sslManager` (a hostname verifier, TLS); the JVM's
    default `CookieHandler` and `Authenticator`, which `HttpURLConnection` reads; the default `ResponseCache` only
    where `requestConfig` turns caching back on.

  A revokt trust manager or socket factory the consumer wires by hand into one of these lambdas, without the adapter,
  is not detected.

**CIO on Android.** On an Android runtime, detected as R `PLATFORM_TRUST_MISMATCH` detects it (§4), CIO is refused at
wiring, since `RootTrustManager`'s 2-arg overload throws with any `<domain-config>` (§5.2):
- the CIO adapter throws `IllegalStateException`, its message naming `CIO_ON_ANDROID`, before it resolves a trust
  manager or changes the config; it reads the fetcher's probe, so the two halves detect Android alike
  (`KtorCioRefusalTest`; on the JVM with the probe answering Android, `RevoktKtorCioTest`);
- `revokt-ktor-core`'s fetcher over a client whose engine is Ktor's CIO engine (`io.ktor.client.engine.cio.CIOEngine`,
  matched by class name) fails `Revokt.Builder.build()` with R `CIO_ON_ANDROID` (§4; `KtorCioRefusalTest`). The
  fetcher's half also runs on the JVM with the probe answering Android (`KtorHttpFetcherBuildTest`), and the probe
  over stand-in `android.os.Build` classes (`AndroidRuntimeTest`).

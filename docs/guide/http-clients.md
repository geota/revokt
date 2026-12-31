<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Using revokt with your HTTP client

revokt has ready-made wiring for OkHttp and Ktor ([the README](../../README.md#quickstart)). It works with many other clients too: with every
library that uses OkHttp, and with most clients that accept an `SSLContext`. This page shows how, and names the ones that cannot work.

revokt is not released yet, and the API on this page can change before 1.0. The Kotlin here is run by a test. **The rows marked "not run" are
from the library's own source or documentation**: try yours with [the check below](#check-that-it-works).

## Libraries that use OkHttp

Wire the client with `.revokt(...)` as in the README, and give that client to the library. None of these was run.

| Library | Where the client goes |
|---|---|
| Retrofit | `Retrofit.Builder().client(client)` |
| Coil 3 | `OkHttpNetworkFetcherFactory(callFactory = { client })` in the image loader's `components` |
| Glide | `OkHttpUrlLoader.Factory(client)`, registered for `GlideUrl` in your `AppGlideModule` |
| Media3 (ExoPlayer) | `OkHttpDataSource.Factory(client)` |

## The JDK's own clients

`java.net.http.HttpClient`:

<!-- snippet: revokt-jsse/src/test/kotlin/dev/revokt/jsse/fetch/HttpClientsGuideExamples.kt#jdk -->
```kotlin
fun jdkClient(revokt: Revokt): HttpClient = HttpClient.newBuilder().sslContext(revokt.sslContext()).build()
```

`HttpsURLConnection`, for each connection you open:

<!-- snippet: revokt-jsse/src/test/kotlin/dev/revokt/jsse/fetch/HttpClientsGuideExamples.kt#url -->
```kotlin
fun open(
    url: URI,
    revokt: Revokt,
): HttpsURLConnection {
    val connection = url.toURL().openConnection() as HttpsURLConnection
    connection.sslSocketFactory = revokt.sslContext().socketFactory // before it connects
    return connection
}
```

**Never make revokt the default of the whole process**, with `HttpsURLConnection.setDefaultSSLSocketFactory` or `SSLContext.setDefault`. revokt's
own downloads would then depend on revokt ([why](../../README.md#what-to-know-before-you-ship)).

## Clients that accept an SSLContext

None of these was run.

| Client | Where `revokt.sslContext()` goes |
|---|---|
| Spring `RestClient`, `RestTemplate` | `JdkClientHttpRequestFactory(jdkClient(revokt))` |
| Spring `WebClient` | `JdkClientHttpConnector(jdkClient(revokt))` |
| Apache HttpClient 5 | `DefaultClientTlsStrategy(revokt.sslContext())`, through `setTlsSocketStrategy` on the connection manager's builder |
| Jetty 12 | `SslContextFactory.Client().apply { sslContext = revokt.sslContext() }` |
| gRPC over OkHttp | `OkHttpChannelBuilder.sslSocketFactory(revokt.sslContext().socketFactory)` |
| Netty, gRPC over Netty | see below |

**Netty** usually builds an `SSLContext` of its own from a trust manager. Don't give revokt's to `SslContextBuilder.trustManager(...)`: a
connection that resumes an old TLS session skips every trust manager, and revokt cannot end the sessions of a context it did not make. Wrap
revokt's context instead, with `JdkSslContext(revokt.sslContext(), true, …)`. Then turn the host check on yourself: create the handler with the
host and port, and set `endpointIdentificationAlgorithm` to `"HTTPS"` on its engine's `SSLParameters`.

## Clients that cannot work

- **Cronet**, and Android's `HttpEngine`, which is built on it.
- **Android's `WebView`.**

They have a TLS stack of their own and take neither an `SSLContext` nor a trust manager. revokt cannot see their connections. For a single certificate you
hold already, you can ask `revokt.evaluate(...)`, but that does not protect their connections.

## What to know for every client

- **The host check is the client's.** revokt does not check that the certificate is for the host you asked for. The clients on this page do that by
  default, except Netty (above). Do not turn it off.
- **Resumed sessions.** `revokt.sslContext()` ends its old sessions when the data, the policy or the enforcement changes. A context you build around
  `revokt.trustManager` does not. Always take revokt's.
- **Open connections stay open** when their certificate is revoked. Only a new connection is checked. If that matters, limit how long your client
  keeps one.
- **The first seconds.** OkHttp and `HttpsURLConnection` wait a short time for revokt's first data. A client that uses an `SSLEngine`
  does not wait: `java.net.http`, Netty and Jetty, for example. Until the first data is there, revokt does not refuse a server for missing data,
  so its first connections can go unchecked. To avoid that, wait for `revokt.awaitReady()` (Java: `readyFuture()`) before your first request.

## Check that it works

Connect once, and look at `revokt.counters().evaluations`. It goes up by one for each new connection that revokt judged. If it stays at 0, your
client does not use revokt.

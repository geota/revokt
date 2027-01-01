<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/brand/wordmark-dark.svg">
    <img alt="revokt" src="docs/assets/brand/wordmark.svg" width="320">
  </picture>
</h1>

revokt, a Kotlin TLS revocation library, is not affiliated with Revokt (revokt.com).

**Browser-grade TLS revocation checking for the JVM and Android, in pure Kotlin.**

[![CI](https://github.com/geota/revokt/actions/workflows/ci.yml/badge.svg)](https://github.com/geota/revokt/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/geota/revokt/badge)](https://securityscorecards.dev/viewer/?uri=github.com/geota/revokt)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Kotlin 2.4](https://img.shields.io/badge/kotlin-2.4-7F52FF.svg?logo=kotlin&logoColor=white)](https://kotlinlang.org)
[![JVM 17+](https://img.shields.io/badge/JVM-17%2B-orange.svg)](#platform-support)
[![REUSE compliant](https://img.shields.io/badge/REUSE-compliant-green.svg)](https://reuse.software)
![Status: pre-alpha](https://img.shields.io/badge/status-pre--alpha-red.svg)

revokt reads Mozilla's signed
[CRLite](https://blog.mozilla.org/security/2020/01/09/crlite-part-1-all-web-pki-revocations-compressed/) filters and
checks each server certificate in a full TLS handshake against them. It runs after the platform verifier, looks
revocation up in local data, and installs into OkHttp or Ktor (OkHttp, Java, Android, and CIO on the JVM) with one line each. It also applies OneCRL,
Chrome's CRLSets, Mozilla's distrust dates and your own rules about which keys to trust, and it checks Certificate
Transparency.

> [!WARNING]
> **revokt is not production ready.** Nothing is published to Maven Central, and the API below may change in any 0.x
> release; binary compatibility is promised from 1.0. The [features](#features) below marked ✅ are built, and none of them
> is released. See the [roadmap](ROADMAP.md) for progress.

## Why

As of October 2026, we know of no maintained way for a JVM or Android client to consume browser-grade PKI policy data:

- **We found no Kotlin or Java library that reads CRLite**, OneCRL, Mozilla's intermediate preload set or Chrome's CRLSets.
- **OkHttp has no revocation check of its own.** The JDK's is off by default, and a client that asks an OCSP server itself
  tells the certificate authority which sites you visit.
- **The closest tool is [rustls/upki](https://github.com/rustls/upki)**: Rust, with a three-function C FFI and no
  Android targets.

The eMudhra compromise of October 2026, where 8 intermediate keys were recoverable from public certificates, showed
why the gap matters. revokt fills it natively, with no JNI, no `.so` and no second TLS stack.

## How it works

The [spec](docs/spec/revokt-spec.md) has the exact rules.

```mermaid
flowchart LR
    H[TLS handshake] --> P[Platform verifier]
    P -- accepted --> W[revokt: find and verify the issuer path]
    W --> Q[Query the CRLite filter:<br/>issuer key, serial, SCTs]
    Q --> D{Policy}
    D -- allow --> OK[Connection proceeds]
    D -- reject --> X[RevoktCertificateException]
    U[Mozilla Remote Settings:<br/>signed CRLite filters] -. background sync .-> Q
```

1. **The platform decides acceptance first, and revokt only adds rejections.** In the default policy revokt never
   rejects because of its own failures, with these stated exceptions: a chain that takes more work to check than a fixed limit,
   missing data you configured revokt to have, and a certificate that is not strict DER (`NOT_DER`), which webpki and
   Firefox reject too; an operator can set that rule to allow. If you add a condition on keys, a chain it could not be
   asked about in full is rejected as well.
2. **Revocation data is local.** Mozilla publishes compact filters of the revocations by CRLite-enrolled CAs, in two
   channels:
   - `DEFAULT`, about 6 MB, holds every revocation reason;
   - `COMPAT`, about 1.6 MB and the one Firefox for Android uses, holds only key compromise, cessation of operation
     and privilege withdrawn.

   revokt verifies their content signatures, keeps them on disk and updates them in the background. A check costs no
   network round trip and tells no one which site you visit. (On the JVM, the JDK can fetch a missing issuer certificate if you
   have turned its AIA fetching on.)
3. **Every outcome is a named rule**, such as `REVOKED`, `NO_DATA` or `NOT_ENROLLED`, and a policy maps each rule to
   allow or reject. Two presets ship:
   - `DEFAULT` rejects what the data proves revoked, and little else.
   - `STRICT` also rejects most of what revokt cannot check. That a certificate is newer than the filter's coverage is no
     reason to reject in either, since no preset can check it.

   An `OBSERVE` mode runs a policy without enforcing it, so you can measure what `STRICT` would reject before turning
   it on.

### More than CRLite

| Check | What it stops | How an app gets it |
|---|---|---|
| **OneCRL** | certificates on Mozilla's revocation list, mostly CAs' | with Mozilla's feed, or a seed that holds it |
| **Mozilla's intermediates** | nothing by itself: they help revokt find the path when a server leaves one out | with Mozilla's feed |
| **Certificate Transparency** | public certificates without enough signed promises to publish them (SCTs) inside: refused in `STRICT`, reported in `DEFAULT` | with Mozilla's feed: [the guide](docs/guide/certificate-transparency.md) |
| **Denylist** | keys that Chromium and rustls refuse outright | the `revokt-denylist` jar |
| **Distrust dates** | certificates issued after the date Mozilla set for their root, such as Entrust's | the same jar |
| **Chrome's CRLSets** | certificates and keys that Chrome blocks | opt-in: `crlSet(…)` |
| **Your own conditions** | a kind of key you no longer trust, P-256 for example, or one CA's key | opt-in: [the guide](docs/guide/distrusting-keys.md) |

Your company's own servers can be let through a strict policy with an exemption:
[the guide](docs/guide/exemptions.md). None of these lists knows what a private CA has revoked. On the JVM, the JDK can ask the CA in
front of revokt: [the guide](docs/guide/private-ca.md).

A Merkle Tree Certificate directly under its CA is recognised on a path the platform verified, but nobody publishes revocation data
for those that revokt could use yet. That alone (`MTC_UNCHECKED`) is allowed in `DEFAULT` and rejected in `STRICT`.

Certificate Transparency does not judge a chain in date to a root that revokt knows the app or the user added. That can be a
public root that the platform does not ship. The list of logs comes with the first sync. Without one that was confirmed in the last 70 days, `STRICT`
refuses every public certificate until a sync brings it. A server that sends its SCTs only in the TLS handshake is refused in `STRICT`
too: revokt's trust managers do not get those. An app with a TLS stack that shows them can pass them to `revokt.evaluator`.

## Quickstart

> [!NOTE]
> Nothing is on Maven Central yet: these are the coordinates 0.3 will publish. The code below is compiled by the
> consumer builds in [`consumers/`](consumers/README.md), and `.github/scripts/test_readme_snippets.py` fails when this
> page and that code differ; in the Gradle blocks it checks each artifact name.

An app needs a binding, the seed jar of its channel and one started `Revokt` per store:

- **The channel.** `DEFAULT` holds every revocation reason (about 6 MB) and suits backends; `COMPAT` holds three
  (about 1.6 MB) and suits Android apps.
- **The seed jar.** `revokt-seed-<channel>` holds a Mozilla-signed filter, so the first start has data before the
  first sync. Seeds are GitHub release assets, not on Maven Central: download the jar of your channel from the newest
  [`seed-*` release](https://github.com/geota/revokt/releases), verify it as [`data/seed`](data/seed/README.md) shows,
  and add it beside the binding. `SeedSource.bundled()`, the default seed, finds it on the class path. Without it,
  `start()` throws under the default policy (`NO_DATA_REJECTS_WITHOUT_LOCAL_DATA`), since every handshake would be
  rejected until the first sync.
- **The feed.** revokt opens no connection unasked: `remoteSettings(MozillaRemoteSettings.DEFAULT)` turns on Mozilla's
  feed, from `firefox.settings.services.mozilla.com` and hosts under `cdn.mozilla.net`.

### OkHttp on the JVM

```kotlin
dependencies {
    implementation(platform("dev.revokt:revokt-bom:<version>"))
    implementation("dev.revokt:revokt-okhttp")
    implementation(files("libs/revokt-seed-default-<date>.jar"))   // from the newest seed-* release
}
```

<!-- snippet: consumers/kotlin-consumer/src/main/kotlin/dev/revokt/consumer/quickstart/OkHttpQuickstart.kt#okhttp-jvm -->
```kotlin
import dev.revokt.CrliteChannel
import dev.revokt.JvmStorage
import dev.revokt.MozillaRemoteSettings
import dev.revokt.SeedSource
import dev.revokt.jsse.Revokt
import dev.revokt.okhttp.revokt
import dev.revokt.okhttp.revoktTrustManager
import okhttp3.OkHttpClient
import okhttp3.Request
import java.nio.file.Path

fun main() {
    // One instance per store directory, for the life of the process.
    val revokt =
        Revokt {
            channel = CrliteChannel.DEFAULT // every revocation reason; COMPAT is the smaller channel
            storage = JvmStorage.directory(Path.of("/var/lib/myapp/revokt-default"))
            sources {
                remoteSettings(MozillaRemoteSettings.DEFAULT) // Mozilla's signed feed
                seed(SeedSource.bundled()) // the default: the seed jar, for the first start
            }
        }
    revokt.start()

    val client =
        OkHttpClient
            .Builder()
            // ... your own settings first ...
            .revokt(revokt) // last: a later sslSocketFactory(...) would replace revokt
            .build()
    checkNotNull(client.revoktTrustManager()) { "something replaced revokt's TLS" }

    client.newCall(Request.Builder().url("https://example.com/").build()).execute().use { println(it.code) }

    revokt.close() // at shutdown, after the clients are done
}
```

A revoked certificate fails the handshake with a `RevoktCertificateException` carrying the `Verdict`: which rule fired,
the path revokt verified and the findings behind it. From Java, build with `Revokt.builder()` and wire with
`RevoktOkHttp.install(builder, revokt)`. [Storage](#storage) covers the directory.

### Android

```kotlin
dependencies {
    implementation(platform("dev.revokt:revokt-bom:<version>"))
    implementation("dev.revokt:revokt-okhttp")
    implementation("dev.revokt:revokt-android")
    implementation("androidx.lifecycle:lifecycle-process:2.11.0")   // for syncOnForeground
    implementation(files("libs/revokt-seed-compat-<date>.jar"))     // from the newest seed-* release
}
```

The app needs API 28 or later and AGP 8.10.0 or later. On Android revokt verifies after the platform's own trust
manager, the network security config's. revokt finds it by itself, so there is nothing to wire, and its
`<domain-config>` and `<trust-anchors>` apply as they do without revokt. With `revokt-okhttp` on the class path,
revokt's own fetches go through a fresh `OkHttpClient`. Register the class as `android:name` of the `<application>`.

<!-- snippet: consumers/android-minified/src/main/kotlin/dev/revokt/consumer/quickstart/MyApp.kt#android -->
```kotlin
import android.app.Application
import dev.revokt.CrliteChannel
import dev.revokt.MozillaRemoteSettings
import dev.revokt.SeedSource
import dev.revokt.android.AndroidStorage
import dev.revokt.android.RevoktAndroid
import dev.revokt.jsse.Revokt
import dev.revokt.okhttp.revokt
import okhttp3.OkHttpClient

class MyApp :
    Application(),
    Revokt.Provider {
    private lateinit var revokt: Revokt
    lateinit var client: OkHttpClient
        private set

    override fun onCreate() {
        super.onCreate()
        // Building and wiring touch no disk, so both are fine on the main thread.
        revokt =
            Revokt {
                channel = CrliteChannel.COMPAT // the smaller channel, the one Firefox for Android uses
                storage = AndroidStorage.noBackup(this@MyApp, "revokt-compat")
                sources {
                    remoteSettings(MozillaRemoteSettings.DEFAULT) // Mozilla's signed feed
                    seed(SeedSource.bundled()) // the default: the seed jar, for the first launch
                }
            }
        client = OkHttpClient.Builder().revokt(revokt).build() // .revokt(...) last on the builder
        // start() reads the disk, so it never runs here: at each foreground the observer starts the instance on its
        // own thread, then syncs when one is due. It needs androidx.lifecycle:lifecycle-process. To start it before the
        // first foreground, call revokt.startAsync(), which runs start() on a thread of its own and returns at once.
        RevoktAndroid.syncOnForeground(this)
    }

    // The app's one instance, for the observer and the WorkManager worker.
    override fun revokt(): Revokt = revokt
}
```

Until the observer or `revokt.startAsync()` has started the instance, a handshake gets the platform's verdict
alone. Never close the instance on the main thread; an app normally keeps it for the life of the process.

**WorkManager (optional).** Add `dev.revokt:revokt-android-work` for a sync every 6 hours while the device is
connected, even when the app is not in the foreground:

<!-- snippet: consumers/android-minified/src/main/kotlin/dev/revokt/consumer/quickstart/MyWorkApp.kt#android-work -->
```kotlin
// In onCreate, instead of RevoktAndroid.syncOnForeground(this): the same observer, and a sync every 6 h.
RevoktWork.install(this, this)
```

WorkManager keeps the work, and the worker's class name, across app updates. A release that drops the worker, or the
last release before you remove `revokt-android-work`, calls `uninstall` once:

<!-- snippet: consumers/android-minified/src/main/kotlin/dev/revokt/consumer/quickstart/MyWorkApp.kt#android-work-uninstall -->
```kotlin
RevoktWork.uninstall(this) // cancels dev.revokt.sync.default and removes the observer
```

Once the library is gone, cancel the work by its name, which is fixed from 0.3; otherwise WorkManager tries to
instantiate the missing class every period ([android.md](docs/spec/android.md), "The WorkManager worker"):

<!-- snippet: consumers/android-minified/src/main/kotlin/dev/revokt/consumer/quickstart/MyWorkApp.kt#android-work-cancel -->
```kotlin
WorkManager.getInstance(this).cancelUniqueWork("dev.revokt.sync.default")
```

### Ktor

`revokt-ktor-okhttp`, `revokt-ktor-java`, `revokt-ktor-cio` and `revokt-ktor-android` each add one `revokt(…)` to their
engine's configuration, with no Ktor plugin; CIO is refused on Android ([ktor.md](docs/spec/ktor.md)).

<!-- snippet: consumers/kotlin-consumer/src/main/kotlin/dev/revokt/consumer/quickstart/KtorQuickstart.kt#ktor -->
```kotlin
val client =
    HttpClient(OkHttp) {
        // ... your own engine { } blocks first ...
        revokt(revokt) // last, as with OkHttp
    }
```

### What to know before you ship

- **Established connections stay open.** A rejection applies to new connections. Connections already in OkHttp's pool
  are not torn down when new data revokes their certificate; they are used until they close
  ([§8](docs/spec/revokt-spec.md#8-policy), "Established connections").
- **Take revokt's `SSLContext`.** A resumed TLS session skips every trust manager. Clients wired with `.revokt(...)` or
  `revokt.sslContext()` resume none made before the last data, policy or enforcement change. An `SSLContext` you build
  around `revokt.trustManager` can resume an older one, for up to a day by the JDK's default: if you must build it, shorten that with
  `clientSessionContext.sessionTimeout`, in seconds (0 means no limit)
  ([§8](docs/spec/revokt-spec.md#8-policy), "Resumed sessions").
- **Every host gets its own connection.** By itself OkHttp can send a request for host B over the HTTP/2 connection of host A, if both have the same address and
  the certificate names both. revokt would not be asked about B. So `.revokt(...)` turns that off, at the cost of one more connection for each such host. If your
  policy and, on Android, your `<domain-config>` treat all hosts alike and you want the sharing back, call `hostnameVerifier(OkHttpClient().hostnameVerifier)` after
  `.revokt(...)`. On OkHttp 5 an interceptor that sets that verifier with `Chain.withHostnameVerifier` turns it back on for its calls. A client you wire by hand with
  `revokt.sslContext()` still shares ([§5.1](docs/spec/revokt-spec.md#51-common-flow), "Shared connections").
- **Your client as revokt's fetcher.** `http = OkHttpFetcher(baseClient)` sends revokt's requests through your client,
  and its application and network interceptors see every one, so attach no interceptor that adds credentials to it. On
  OkHttp 5 an application interceptor's per-call overrides (`withCookieJar`, `withSslSocketFactory` and the rest) apply
  to revokt's requests too; revokt rechecks only the hostname and never answers a 401 or 407. Keep revokt out of that
  client: `build()` refuses one wired with `.revokt(...)` or over a bare `sslContext()` factory, but cannot see a
  per-call override or a socket factory you built yourself over a revokt trust manager ([§4](docs/spec/revokt-spec.md#4-public-api-sketch-m1-surface), `http`).
- **Not the JVM's default TLS.** On the JVM revokt fetches its data with `JdkHttpFetcher` unless you set `http`, over
  `HttpsURLConnection`'s default socket factory. Never make revokt's context that default, through
  `HttpsURLConnection.setDefaultSSLSocketFactory(revokt.sslContext().socketFactory)` or
  `SSLContext.setDefault(revokt.sslContext())`: revokt's own fetches would then run behind revokt, and a revocation of
  Mozilla's feed host would stop them. `build()` refuses such a default, and a fetch refuses one set later, but neither
  can see a factory that wraps revokt's or your own `SSLContext` over a revokt trust manager. Wire revokt into each
  client instead ([trust-managers.md](docs/spec/trust-managers.md), "The fetcher over a wired client").
- **Counting refused connections.** `revokt.evaluate(...)` sends the same events as a connection and raises the same counters. If you call it, count the events
  whose `verdict` is `Rejected`, whose `enforcement` is `ENFORCE` and whose `origin` is `TRUST_MANAGER`. That is close, not exact: on Android, OkHttp can ask
  again about a connection that is already open. `evaluate` does not check that the certificate is for the host.
- **Events name your users' servers.** `RevoktEvent.toString()` prints the host and the certificate's serial number. That helps when you debug; think before
  you send it to a log service.
- **Call `.revokt(...)` last.** A later `sslSocketFactory(...)` on the same builder, from a debug proxy or pinning
  module, replaces revokt silently. `client.revoktTrustManager()` answers null then, for a startup check, and
  `client.withRevokt(revokt)` wires a client another module built
  ([§4](docs/spec/revokt-spec.md#4-public-api-sketch-m1-surface)).

### Storage

revokt keeps its filters in a store. On the JVM, give it a directory of its own, as the
[quickstart](#okhttp-on-the-jvm) does with `JvmStorage.directory(path)` (Java: `.storage(JvmStorage.directory(path))`);
on Android, `AndroidStorage.noBackup(context, name)` picks one in the app's no-backup directory.

Without `storage`, the store is in memory: every restart downloads the filters again, and `validate()` warns once a
fetching source is configured. `start()` creates the directory (rwx------); building the instance touches no file.

- **One directory per process, and per channel.** A second process on the same directory gets `STORE_LOCKED` and
  runs in memory for its whole life, with no retry: it downloads the filters in full, and each start begins again
  from its seed. A second instance on the same directory in one process makes `start()` throw.
- **A dedicated subdirectory, never a mount point.** A directory that already holds files and no `store.version` is
  not a revokt store: revokt writes nothing there but its own `.lock` file, deletes nothing of yours, and runs in
  memory (`STORE_UNREADABLE`). A volume's root is never empty: a fresh ext4 volume has `lost+found`, and Finder adds `.DS_Store`. On a Kubernetes volume, point
  `directory(…)` at a subdirectory of the mount.
- **Ownership.** On Linux and macOS the directory and every directory under it must belong to the process's user and
  be writable by no one else (`OwnershipCheck.STRICT`, the default), or the instance runs in memory.
  `OwnershipCheck.OWNER_OR_GROUP` also accepts a group-writable directory, the Kubernetes `fsGroup` case: every member
  of that group is then inside the store's trust boundary, so use a group that holds nothing else
  ([store.md](docs/spec/store.md)).
- **The directories above it.** revokt checks the directory and everything under it, not the path leading to it.
  Whoever can write a parent can swap the directory after revokt has resolved it, so every ancestor must be writable
  only by the owner (or root).
- **What the checks cannot close.** revokt opens each file by its path, so between its check of a path (no
  symbolic links, no other store nested inside) and its use there is a window.
  Only someone the ownership check already trusts can race it: the owner, or the group under `OWNER_OR_GROUP`.
- **Never share a directory across hosts.** The lock is an advisory `fcntl` lock, which a network file system may keep
  to one host.

## Features

| | Feature | Milestone |
|---|---|---|
| ✅ | Strict DER/TBS certificate parser, tested differentially against independent oracles | 0.1 |
| ✅ | Port of Mozilla's `clubcard` CRLite filter decoder, v3 and v4 encodings | 0.1 |
| ✅ | Rule model, the two presets' tables and the growability contract (the public policy builder is 0.2) | 0.1 |
| ✅ | The C2SP `index.bin` reader and writer, and `GenerationFiles` | 0.1 |
| ✅ | `RevocationEngine` and the Kotlin engine, JSON and canonical JSON, the walker's test infrastructure | 0.1 |
| ✅ | Path walker, Mozilla Remote Settings with content-signature verification, in-memory updater, seeds (not released yet) | 0.2 |
| ✅ | Durable store: crash-safe, locked between processes, content-addressed | 0.3 |
| ✅ | OkHttp and Ktor bindings, Android support, WorkManager sync, `state` and `counters()` | 0.3 |
| ✅ | Benchmarks, the cross-engine suite against upki | 0.3 |
| ✅ | Baseline Profile, for a faster start on Android | 0.3 |
| ✅ | Intermediate preloading, OneCRL, the bundled denylist, Chrome CRLSets (opt-in) | M2 (0.4 → 1.0) |
| ✅ | Certificate Transparency policy | M3 |
| ✅ | Distrusting a kind of key, such as P-256, or one CA by the hash of its key, with a CEL condition; the app needs no CEL library | CEL |
| ✅ | Conditions on the root's key, the RSA length, the start and lifetime of the server's certificate, and the host | more CEL |
| ✅ | Exemptions in CEL, which an app loads as text | more CEL |
| ✅ | Per-anchor distrust dates | M4 |
| 🚧 | Merkle Tree Certificates: recognised (step A); their revocation is not checked yet | M5 |

✅ done · 🚧 in progress · ⏳ not started. The [roadmap](ROADMAP.md) has the detail.

### Netty and gRPC

`revokt-netty` makes the `SslContext` that a Netty client or gRPC's `NettyChannelBuilder` takes:

```kotlin
val channel =
    NettyChannelBuilder
        .forTarget("dns:///api.example.com")
        .sslContext(revokt.nettySslContext(applicationProtocols = listOf("h2")))
        .build()
```

Wait for `revokt.awaitReady()` before the first call
([Using revokt with your HTTP client](docs/guide/http-clients.md#netty-and-grpc)).

## Modules

| Artifact | Platform | Contents | From |
|---|---|---|---|
| `revokt-engine` | Kotlin Multiplatform; JVM only in 1.0 | Parser, path walker, CRLite evaluation, policy, updater | 0.1 |
| `revokt-clubcard` | Kotlin Multiplatform | The CRLite filter decoder: an MPL-2.0 port, internal to revokt | 0.1 |
| `revokt-bom` | | A BOM aligning the code artifacts | 0.1 |
| `revokt-jsse` | JVM | The `Revokt` facade and its `X509TrustManager` | 0.2 |
| `revokt-okhttp` | JVM | The OkHttp 4.12+ and 5.x binding | 0.3 |
| `revokt-netty` | JVM | The Netty 4.1 and 4.2 binding, for gRPC over Netty too | 0.4 |
| `revokt-ktor-*` | JVM | One binding each for Ktor's OkHttp, Java, CIO and Android engines | 0.3 |
| `revokt-android`, `revokt-android-work` | Android | Platform trust, storage, lifecycle and WorkManager sync | 0.3 |
| `revokt-testing` | JVM | `FakeRevokt`, fixtures and the chain generator | 0.3 |
| `revokt-bc` | JVM | Optional: a BouncyCastle `SignatureVerifier` for ML-DSA, SLH-DSA, the composite OIDs and the brainpool curves | 0.3 |
| `revokt-cel` | JVM | Optional, for an app's tests: compiles a CEL expression to a `DistrustCondition` or a `CompiledExemption` | 0.4 |

## Platform support

- **JVM:** 17 or later. The library targets JDK 17 bytecode, and Gradle builds it on JDK 21.
- **Android** (from 0.3): API 28 or later. Consumers need AGP 8.10.0 or later, the first that builds every Android artifact
  (WorkManager 2.12 and OkHttp 5.5 set it; `consumers/android-consumer` measures it).
- **Kotlin:** the spec targets consumers on 2.3 or later; the consumer builds currently test 2.4.
- **Java:** a first-class consumer. Every member has a Java-friendly form: `java.time`, `CompletableFuture`,
  builders.

## Progress

Everything marked ✅ above is built; nothing is released yet. The parser's bar is a
**differential oracle** (spec §9.2): every certificate is parsed by revokt and by independent implementations, and a
disagreement that could change a revocation answer fails the build unless it is recorded with a written
justification.

- **Oracles:**
  - the JDK on 17, 21, 25 and 27;
  - Conscrypt 2.9.0 and 2.10.0;
  - Rust's `x509-parser`;
  - a byte-level TLV locator;
  - the certificate parsing of Mozilla's CRLite producer, in Go.
- **Corpora:**
  - every certificate in [x509-limbo](https://github.com/C2SP/x509-limbo);
  - 10 347 CA certificates from CCADB, Mozilla, the JDK and Android;
  - 132 041 real certificates from CT logs and crt.sh, issued by 975 of the 1 035 CA keys in the test filters;
  - a hand-built leniency corpus.

  They are pinned in [revokt-corpus](https://github.com/geota/revokt-corpus).
- **Result:**
  - zero D1, D2, D3 and D8 violations, the 0.1 gate, on every corpus, with every recorded divergence justified in
    writing;
  - no unexpired certificate of a covered CA that Mozilla's producer can index but revokt cannot (0 of 117 603).

[`docs/dev/status.md`](docs/dev/status.md), generated by `./gradlew specStatus`, counts the §9 fixtures implemented and
reports the measured D8 gap.

## Building

```sh
./gradlew check                        # the full local gate: JDK-only and offline
./gradlew check -Prevokt.purityGate    # plus a native compile proving commonMain is pure Kotlin
./gradlew check -Prevokt.ci            # plus the consumer builds and the purity compile, as CI runs it
./gradlew check -Prevokt.corpus=<dir>  # plus the large corpus, a revokt-corpus checkout
```

Gradle runs on JDK 21. The native test oracles in `native/` need Rust and Go only to re-record goldens; the replay
reads committed results. [`docs/dev/local.md`](docs/dev/local.md) covers the local setup.

## Documentation

- [`docs/spec/`](docs/spec): the normative spec, split into the core
  ([`revokt-spec.md`](docs/spec/revokt-spec.md)), the [test plan](docs/spec/test-plan.md), the
  [references](docs/spec/references.md) (the verification log) and the [changelog](docs/spec/CHANGELOG.md).
  [`docs/design/`](docs/design) holds non-normative notes for later milestones, and
  [`docs/decisions/`](docs/decisions) the decision log and the divergences from the reference implementations.
- [Distrusting a kind of key, or one CA](docs/guide/distrusting-keys.md): a guide for app developers, with examples to paste.
- [Letting your company's servers through](docs/guide/exemptions.md): exemptions from a strict policy, written as text.
- [Asking a private CA whether a certificate is revoked](docs/guide/private-ca.md): OCSP with the JDK's own checker, in front of revokt.
- [Using revokt with your HTTP client](docs/guide/http-clients.md): the JDK's clients, Retrofit, Spring, Apache, Netty and others, and which cannot work.
- [Requiring Certificate Transparency](docs/guide/certificate-transparency.md): what is checked, and how to turn it on step by step.
- [`ROADMAP.md`](ROADMAP.md): the milestones in plain language, with progress.
- [`docs/adr/`](docs/adr): the architecture decisions behind the spec and the process.
- [`docs/dev/`](docs/dev): the corpora, fixtures, dependencies and the keyability audit.

## Contributing

Contributions are welcome. [`CONTRIBUTING.md`](CONTRIBUTING.md) explains how work is picked from the roadmap, how it
is sized and reviewed, and which checks gate it; [`AGENTS.md`](AGENTS.md) covers AI-assisted work. Every change
starts from an issue, and the [Code of Conduct](CODE_OF_CONDUCT.md) applies.

## Security

Report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/geota/revokt/security/advisories/new), never in a public issue.
[`SECURITY.md`](SECURITY.md) has the disclosure policy, and the spec's §10 lists the known residual risks.

## Licence

Apache-2.0, except `revokt-clubcard`'s port package, a translation of Mozilla's `clubcard` crates under MPL-2.0 (see
[`NOTICE`](NOTICE) and [`LICENSES/`](LICENSES)). The project follows the [REUSE](https://reuse.software)
specification.

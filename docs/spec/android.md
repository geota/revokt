<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Android (§5.2)

Normative: §5.2, the Android binding (`AndroidPlatformTrust` and the Android side of `revokt-android`), which §5.2
points to, so a citation of §5.2 means this file. Section numbers here are the core's, and flow and decision steps are
§5.1's. Pure path-building and detection logic may run on Robolectric, and every assertion over platform trust
runs on the emulator. Every Conscrypt and StrictMode assertion also runs on the emulator matrix (test-plan.md, "0.3
Android, OkHttp and Ktor rows").

**Platform trust.**
- The default delegate is the network security config's `RootTrustManager`; `requiresExtendedDelegate()` is false;
  `pathBuilder` is the platform PKIX `CertPathBuilder`, through `PkixPathBuilderFallback`;
  `PlatformTrust.canonicalSubject` defaults to `X500Principal.getName(CANONICAL)` (`AndroidPlatformTrustTest`; the
  fallback on the device, `AndroidTrustManagerDeviceTest`).
- **Shipped roots.** `systemAnchors()` ([spec](revokt-spec.md) §4.1 "Where a root comes from") holds the `system:` entries of the
  `AndroidCAStore` key store, read under `StrictMode.allowThreadDiskReads()`: the store lists no root the user disabled. It is
  null when the store cannot be read or has none (`AndroidPlatformTrustTest`; on the device, `AndroidTrustManagerDeviceTest`).
  The delegate's `getAcceptedIssuers()` is the base configuration's, so a private CA that only a `<domain-config>` trusts is in
  neither list and its origin is unknown: a condition on shipped roots can reject its hosts, and `Exemption.anchorCertIn` with its
  digest for `DISTRUST_CONDITION` lets them pass (`ConditionAttackRouteTest`). An intermediate that a `<domain-config>` trusts is not known to be a
  root: a condition on issuers gives `DISTRUST_CONDITION_UNCHECKED` there, and nothing exempts it, and one on the root's key takes it for any root's (`ConditionValuesTest`).
- **Verified chain.** `verifiedChain(delegate, chain, host')` is
  `X509TrustManagerExtensions(delegate).checkServerTrusted(chain, "UNKNOWN", host')`, called at decision step 4; its last
  element is the anchor (`AndroidTrustManagerDeviceTest`). The authType is `UNKNOWN`, as `Revokt.evaluate` passes: the
  overload's own authType already reached the delegate at flow step 1, and Conscrypt only refuses an empty one. A list
  that is empty, holds a null or does not start with the presented leaf's bytes is a failed step 4, as a throw is (the
  null-host retry, then step 5); otherwise the path is read as `Evaluator.evaluate` reads a verified path, its
  leaf-issuer key the second certificate's, or the leaf's own for one certificate (`StepFourTest`). A delegate of the app's own must
  return the path it verified ([trust-managers.md](trust-managers.md) "What a delegate returns").
- **Another path.** Under a policy with a distrust condition, or with the distrust dates loaded (core §4.2), revokt also passes `verifiedChain` the certificates of a path the platform did not name,
  leaf first and root last, at host' (core §4.1 "On Android"). `X509TrustManagerExtensions` answers with that same path when the
  host's anchors hold its root, whichever paths it verified before; for a host whose `<trust-anchors>` do not, it throws or answers
  with another (`AlternativePathDeviceTest`, on API 31 and API 37). In the CT gap below the question throws too, so with a
  `<domain-config>`, where the call at no host fails, a condition rejects the chain. A delegate whose class is not public has a 3-arg method the extensions cannot call, which is a throw.
- **The CT gap** (Conscrypt): `checkCT` runs only when `host != null && isCTVerificationRequired(host)`, and the
  hostname-only call passes no TLS SCT data. Under Android 16's CT enforcement, a chain that passed flow step 1 on SCTs
  from the TLS extension can therefore throw at decision step 4; the flow then takes the null-host retry and, if that
  throws too, `reconstruct` (`AndroidTrustManagerDeviceTest` "the CT-gap path").
- **The named residual** (§10 residual 6). A plain delegate, which `X509TrustManagerExtensions` cannot wrap, has no
  decision step 4. There, and on any path where the null-host call is unavailable, the walker cannot complete a chain
  whose intermediate is omitted (Conscrypt's intermediate index accepts such chains, and a revoked leaf without
  embedded SCTs that delivers SCTs in the TLS extension reaches the CT gap on demand), nor one whose presented
  intermediate is signed by a retired root while Conscrypt completes it through a cached cross-certificate. Both yield
  `NO_ISSUER(PLATFORM_ONLY)` (`AndroidTrustManagerDeviceTest`), except that from M2 a missing certificate held by the
  served Mozilla preload completes the walk ([intermediates.md](intermediates.md) "Android"). The null-host retry closes the
  CT-gap and host-null cases only for an app whose network security config has no `<domain-config>` (decision step 4).
  With a `<domain-config>`, the CT-gap path ends in `reconstruct` against the default configuration's anchors, the only
  ones `RootTrustManager.getAcceptedIssuers()` returns, and a host whose `<domain-config>` declares its own
  `<trust-anchors>` yields `NO_ISSUER(PLATFORM_ONLY)` (`AndroidTrustManagerDeviceTest`, with and without a
  `<domain-config>`), or from M2 a `PRELOAD` path when its issuer is in the served preload.
- `RootTrustManager`'s 2-arg `checkServerTrusted` throws when the config has any `<domain-config>`, so the 2-arg
  overload's flow step 1 fails there; this is why Ktor's CIO engine is refused on Android (§5.4;
  `AndroidTrustManagerDeviceTest`).

**`RevoktTrustManager` on Android.** The final class in `revokt-jsse` declares, on every platform,
`checkServerTrusted(X509Certificate[], String, String): List<X509Certificate>` and
`isSameTrustConfiguration(String, String)`, which `X509TrustManagerExtensions` finds by reflection; it does not
validate `authType` (`AcceptanceMemoTest`). It tells an extended delegate from a plain one through `PlatformTrust`
(§3): `AndroidPlatformTrust.verifiedChain` returns null for a delegate that `X509TrustManagerExtensions(delegate)`
refuses with `IllegalArgumentException`, a plain one, and the class then takes the 3-arg return from
`platformTrust.cleanedChain` and every `isSameTrustConfiguration` answer from `platformTrust.isSameTrustConfiguration`
(`PlainDelegateChainTest`).
- The 3-arg overload is flow step 1's (§5.1 overload table): the extension call with host', and on a memo hit its
  null-host retry, is both its return value and its step-4 result (`AcceptanceMemoTest`; the device leg in
  `AndroidTrustManagerDeviceTest`). With no host' (a null or empty `host` argument) there is no retry, even on a memo
  entry a Socket or SSLEngine overload wrote with no peer host: the one extension call runs and its throw propagates.
  When the retry throws too, or returns null, the throw of the call with host' propagates, the retry's throw added to
  it as suppressed (`AcceptanceMemoTest`).
- Over a delegate that is not an `X509ExtendedTrustManager`, the Socket and SSLEngine overloads' flow step 1 is its
  2-arg call, which binds no host, so they write no acceptance-memo entry; over one that is, the SSLEngine overload
  keys its entry by the handshake session's peer host, as the platform validates at it, else the engine's when there
  is no session (`AcceptanceMemoTest`, `PlainDelegateChainTest`).
- **Over a plain delegate**, flow step 1 is the delegate's 2-arg call, and `cleanedChain` then returns the list
  OkHttp's `BasicCertificateChainCleaner(BasicTrustRootIndex(anchors)).clean(chain, host)` returns as of OkHttp 5, with
  its basic-constraints check (`okhttp3/internal/tls/BasicCertificateChainCleaner.kt`, `BasicTrustRootIndex.kt`, 5.5.1),
  its `SSLPeerUnverifiedException` thrown as a `CertificateException`; it never returns the presented list unless that
  is the path the cleaner builds (`PlainDelegateChainTest`, its differential rows against OkHttp 5.5.1, and against 4.12
  for every chain whose signers are CAs with no `pathLenConstraint`). One difference: a self-signed anchor ends the path whatever its basic constraints
  are, as in 4.12, where OkHttp 5 refuses the chain as too long if they are below the path (`PlainDelegateChainTest`, a root of
  `pathLenConstraint` 0 over its own key rollover certificate or an intermediate, and a root without basicConstraints). As in OkHttp the path is the cleaner's own, and may not be the one the delegate accepted the chain by. `anchors` are those of the trust manager's anchor
  snapshot (§5.1 "Anchor snapshot"), or `getAcceptedIssuers()` read at the call before the trust manager has one, and
  a throw from that read is a `CertificateException` (`PlainDelegateChainTest`). The path is built in every lifecycle
  state and under every `Enforcement`, since the return value is flow step 1's (`PlainDelegateChainTest`).
- `AndroidPlatformTrust.isSameTrustConfiguration(delegate, h1, h2)` answers
  `X509TrustManagerExtensions(delegate).isSameTrustConfiguration(h1, h2)`, never a reflective lookup on the delegate,
  and `false` where `X509TrustManagerExtensions` refuses the delegate (a plain delegate), so nothing is shared across
  hosts on a configuration revokt cannot read (`AndroidTrustManagerDeviceTest`; `PlainDelegateChainTest` for the plain
  delegate).
- AOSP's `RootTrustManager` and `X509TrustManagerExtensions` carry a 5-arg
  `checkServerTrusted(chain, ocspData, tlsSctData, authType, host)`, public in the SDK from API 36. It would close the CT gap only with the TLS SCT
  bytes, which app code cannot read from a platform Conscrypt session, so revokt does not call it (§5.7, row 9); an app with a TLS stack
  of its own can call it and then `Evaluator.evaluate` (trust-managers.md "The SCTs of the TLS extension"). The
  emulator matrix records, per API level, whether it is public (`AndroidTrustManagerDeviceTest` "the 5-arg probe").

**Certificate Transparency** [M3] (§5.7). The three rules run on the path the platform names (`CtDeviceTest`).
- Android can check CT itself, in flow step 1: on Android 16 (API 36) where the app's network security config asks for it, and from Android 17 (API 37) by default for an app that targets it, unless
  that config turns it off. Its own rules and exceptions for roots apply, and a chain that fails there never reaches revokt.
  Android's check can read the SCTs of the TLS extension. revokt's trust managers get none, on any API level, and answer `CT_UNVERIFIED` for a server that sends its SCTs only so (§5.7, row 9).
- `AndroidPlatformTrust` marks a root as added when it is an anchor of the default configuration that the system store does not ship. A CA that only a
  host's `<domain-config>` trusts is not among those anchors, so its origin is unknown and CT judges it (§5.7, row 3): under `STRICT` its hosts need
  `exempt(CT_UNVERIFIED, …)` and `exempt(CT_LIST_UNUSABLE, …)`, by host or with `anchorCertIn(privateCa)` (`CtDeviceTest`).

**Starting off the main thread.** `start()` reads the disk and takes the store lock (§5.1 "Lifecycle"), so an app
starts the instance off the main thread by one of three routes: the lifecycle observer (`syncOnForeground`, below),
the WorkManager worker (`RevoktWork.install`, below), or `startAsync()` (§4), which returns at once on the main thread,
runs `start()` on revokt's own start thread `revokt-start-<build sequence>`, and reads nothing on the main thread under
`StrictMode.detectDiskReads()` (`RevoktStartAsyncMainThreadTest`, `AndroidWiringStrictModeTest`). Until the instance
is `STARTED`, a handshake gets the platform's verdict alone.

**The lifecycle observer.** It is its own class, guarded on `androidx.lifecycle.ProcessLifecycleOwner` (AndroidX
Lifecycle is `compileOnly`, §3), installed by `RevoktWork.install` when that class resolves, or by
`RevoktAndroid.syncOnForeground(provider)` for consumers without WorkManager (`RevoktLifecycleObserverTest`).
- On the process's `onStart` it takes the instance from the provider, starts a `CREATED` one under the worker's rule
  (§3), and calls `syncIfDue()` without waiting for it (§5.1 "The due-time gate"), so a foreground within
  `POLL_INTERVAL` − 1 h of a successful sync fetches nothing, and a later one queues behind the start task and honours
  `backoffUntilMillis` (`RevoktLifecycleObserverTest`). Its `start()` racing the app's own during the sole-seed decode
  waits on `STARTING` and ends as the app's did, with one decode (§5.1 "Lifecycle"; `RevoktLifecycleObserverTest`).
- `onStart` hands that work to one daemon thread per process, `revokt-observer`, created at the first `onStart`, and
  returns at once: the provider, `start()` and `syncIfDue()` never run on the main thread, and a foreground while the
  thread is busy queues behind the work before it (`RevoktLifecycleObserverTest`).
- A provider, `start()` or `syncIfDue()` that throws, a `CLOSED` instance's included, is logged through
  `RevoktAndroid.logger()` and that foreground skipped; the observer stays registered, and the next `onStart` asks the
  provider again. A provider's throw is a `WARN` each time; an instance's is a `WARN` the first time and a `DEBUG` while
  that instance keeps failing, until a foreground succeeds (`RevoktLifecycleObserverTest`). Without AndroidX Lifecycle on the classpath nothing is registered,
  nothing is logged and nothing throws (`RevoktLifecycleAbsentTest`, run without Lifecycle's jars).
- `RevoktAndroid.syncOnForeground(provider)` returns `Unit`. It registers at once on the main thread and otherwise
  posts the registration to the main looper, since `LifecycleRegistry.addObserver` refuses other threads; each call
  adds an observer, so an app calls it once, in `Application.onCreate` (`RevoktLifecycleObserverTest`).

**The WorkManager worker** (§3 `revokt-android-work`). WorkManager periodic sync: worker class `dev.revokt.android.work.RevoktSyncWorker` and unique work name `dev.revokt.sync.<name>` (one per instance, `name` carried in the worker's input data) are fixed from 0.3 (WorkManager persists both across upgrades); `object RevoktWork { @JvmStatic @JvmOverloads fun install(context: Context, provider: Revokt.Provider, name: String = "default"); @JvmStatic @JvmOverloads fun uninstall(context: Context, name: String = "default") }` (`uninstall` also removes the §5.2 lifecycle observer `install` registered), called in `Application.onCreate`, registers the provider by name in a static map; the worker takes the instance from it (`Provider.revokt()` runs on the worker thread, off the main thread), calls `start()` itself when the instance is `CREATED` (idempotent, under the factory lock; a `start()` throw is `Result.retry()` with the exception logged at `WARN`, except `SEED_CHANNEL_MISMATCH` and a validate() `ERROR`, which cannot change between periods and are `Result.failure()` that cancels the unique work, logged at `ERROR`), then the gated sync `syncIfDue()` (§5.1 "The due-time gate"), which queues behind the start task; a worker with no registered provider returns `Result.failure()` and cancels its own unique work; `RevoktWork.uninstall(context, name)` cancels the unique work and removes the provider; WorkManager keeps instantiating a missing worker class every period, so an app that drops the library calls `uninstall` once in the last release that still has it, or else, in a release without it, `WorkManager.cancelUniqueWork("dev.revokt.sync.<name>")` (`"dev.revokt.sync.default"` for the default name), which the stable name allows (`RevoktSyncWorkerTest`); **stop semantics**: on `onStopped` or interruption the worker returns (WorkManager ignores its result), the in-flight sync completes on the loader, the next period re-runs; a sync that fetches many intermediates one by one can outlast WorkManager's 10-minute limit, and then ends this way; outcome mapping: `INSTALLED`/`UNCHANGED`/`SKIPPED` and a sync the gate skipped → success, `FAILED` → retry (`RevoktSyncWorkerTest`)..
`RevoktWork.install` enqueues `PeriodicWorkRequest(6 h, flex 1 h)` with `NetworkType.CONNECTED`, exponential backoff and `ExistingPeriodicWorkPolicy.UPDATE` (so a library upgrade can change them); consumer rules in this artifact keep `RevoktSyncWorker` and its `(Context, WorkerParameters)` constructor (WorkManager instantiates it by name, an obfuscated class fails silently); a provider that throws is `Result.retry()` with the exception logged at `WARN`; a `CLOSED` instance is `Result.failure()` and cancels the unique work (it can never become `STARTED`); an instance running on the in-memory fallback (`RevoktState.storageFallback`, §6.5) **syncs as any other** (the 6 h poll interval bounds the cost; it syncs from its seed's `<ts>` each start (§7.1) and never retries its configured storage, §3), so a direct-boot or rolled-back process still receives data; the worker, the §5.2 observer, the start task and the schedule share §5.1's due-time gate and honour `backoffUntilMillis` (`SyncGateTest`).
`RevoktSyncWorker` logs through `RevoktAndroid.logger()`, as
the observer does; a worker with no provider registered under its name and a `CLOSED` instance are logged at `ERROR`,
as the other runs that cancel the unique work are (`RevoktSyncWorkerTest`).
A run that would cancel the unique work for its instance's sake, after another `install` under its name has replaced the
one it took the instance from, cancels nothing: that work is the new `install`'s. It is a retry, logged at `WARN`
(`RevoktSyncWorkerTest`).
- The name travels in the input data under the key `dev.revokt.sync.name`, fixed from 0.3 with the work name, and the
  request's exponential backoff starts at WorkManager's default delay, 30 s (`RevoktSyncWorkerTest`).
- `RevoktWork.install` registers at most one observer per name: a second `install` under a name removes the observer
  the first registered and registers one over the new provider, and `uninstall` removes it, each on the main thread or
  posted to the main looper behind the registration, as `syncOnForeground` registers; a removal on the main thread that
  runs before a posted registration makes that registration add nothing (`RevoktSyncWorkerTest`,
  `RevoktLifecycleObserverTest`).
- On `onStopped` or an interrupt the worker returns at once from its wait on the sync, keeping its thread's interrupt,
  and the sync it joined completes on the loader; the provider and `start()` it is in run to their end first
  (`RevoktSyncWorkerTest`).

**Storage.** `AndroidStorage.deviceProtected(context, name)` is `noBackup` over
`context.createDeviceProtectedStorageContext()`, with the same `STRICT` ownership and `REBUILD` (`AndroidStorageTest`).
Both factories throw `IllegalArgumentException` for a `name` that is not one non-empty path segment (empty, holding a
`/`, `.` or `..`), so the store is always a child of its base directory (`AndroidStorageTest`).
Neither factory touches the disk: each keeps the application `Context`, and the directory lookup (`noBackupFilesDir`,
which stats and on first use creates the directory) runs in `start()`'s store step, so wiring on the main thread reads
nothing; a lookup that throws there is `STORE_UNREADABLE`, and the instance runs on `inMemory()` until its process
restarts (`AndroidStorageTest`; the deferred directory in `StoreOpenTest`).

**The fetcher.** `AndroidHttpFetcher()` takes no client. It shares `JdkHttpFetcher`'s guards (§4 `http`): every
handshake over `HttpsURLConnection.getDefaultSSLSocketFactory()`, read at each fetch, a socket that is not an
`SSLSocket` or comes with an endpoint identification algorithm set refused, https only, no redirect followed, no
response cache, `Accept-Encoding: gzip` and the body inflated under `maxBodyBytes`, any other `Content-Encoding`
refused, `timeoutMillis` as the connect and read timeout and as the deadline of the whole fetch, at which its
connection is closed whatever the peer still sends (`AndroidFetcherDeviceTest`; a host name lookup, which nothing can
cut short, is the resolver's to bound), the interrupt checks, and
`Connection: close` with a disconnect after each fetch (`AndroidHttpFetcherTest`). It sets no authenticator, which Android's libcore lacks. A
fetch over a socket factory revokt's `sslContext()` made throws `IOException` before any request, as on the JDK
(trust-managers.md; `AndroidHttpFetcherTest` "android fetcher a socket factory from revokt's sslContext fails every
fetch before any request").
- **The host check.** Android's `HttpsURLConnection` asks the connection's `HostnameVerifier` on every new connection,
  resumed ones included, with no match of its own (AOSP `external/okhttp` `RealConnection.connectTls`). The fetcher
  sets, per connection, a port of OkHttp 5.5.1's `OkHostnameVerifier` (`okhttp3/internal/tls/OkHostnameVerifier.kt` and
  the IP helpers of `-HostnamesCommon.kt`, tag `parent-5.5.1`): subject alternative names only, a DNS name against
  `dNSName` entries with at most a whole left-most `*` label, an IP literal canonicalised against `iPAddress` entries,
  and a host that is not ASCII never matching, so `HttpsURLConnection.setDefaultHostnameVerifier` never applies
  (`HostVerifierTest`, a differential against OkHttp 5.5.1 and 4.12; the device leg in `AndroidFetcherDeviceTest`).
- **Challenges** (§10 residual 12, which also covers this 401). Android's `HttpsURLConnection` answers a Basic
  challenge, a server's 401 (`RequestorType.SERVER`) as well as a proxy's 407, from `Authenticator.getDefault()`, with
  no per-connection switch (AOSP `external/okhttp` `AuthenticatorAdapter`), so in an app that sets a default
  authenticator a trusted intercepting proxy can elicit those credentials once; with none set, a 401 is returned with
  its status, `FAILED` with `httpStatus` set (`AndroidHttpFetcherTest`; `AndroidFetcherDeviceTest`).
- **407s** (AOSP `external/okhttp`: `HttpEngine.followUpRequest`, `RealConnection.createTunnel`, `RouteSelector`).
  With no default authenticator a 407 never ends in a success; only the direct route a refused `CONNECT` falls back to
  can, and that fetch never meets the proxy.
  - The fetcher's `Connection: close` makes the platform release the connection once a response with an empty body is
    read, after which `followUpRequest` reads the client's own proxy, which is null (the fetcher passes none to
    `openConnection`), and throws `NullPointerException`: an empty 407 is `FAILED` with no `httpStatus` wherever it
    comes from.
  - With no HTTP proxy on the route, a 407 from the origin is `FAILED` with no `httpStatus`: the
    `NullPointerException` when its body is empty, a `ProtocolException` ("while not using proxy") when it has one
    (`AndroidFetcherDeviceTest` `a407WithNoProxyConfiguredIsFailedWithNoStatus`,
    `a407WithABodyAndNoProxyConfiguredIsFailedWithNoStatus`).
  - Through a proxy, a 407 to the `CONNECT` that the default authenticator does not answer throws `IOException`
    (`createTunnel`), and `HttpEngine.recover` then takes the next route: `RouteSelector` always appends
    `Proxy.NO_PROXY` after the `ProxySelector`'s proxies, so the fetch goes to the origin directly, bypassing the proxy.
    An origin reachable through the proxy alone leaves the sync `FAILED` with no `httpStatus`; one reachable directly
    answers that fetch, which can succeed (`AndroidFetcherDeviceTest` `a407ToTheConnectIsFailedWithNoStatus`,
    `a407ToTheConnectFallsBackToADirectRouteThatBypassesTheProxy`).
  - A 407 from inside the tunnel is returned, `FAILED` with `httpStatus` 407, when it has a body, and is the
    `NullPointerException`, `FAILED` with no `httpStatus`, when it has none (`AndroidFetcherDeviceTest`
    `a407FromInsideTheTunnelIsFailedWithStatus407`, `anEmpty407FromInsideTheTunnelIsFailedWithNoStatus`). On the JVM
    `AndroidHttpFetcherTest` shows a 407 never ends in a 2xx and never carries `Proxy-Authorization`.

**The logger.** The default logger is `RevoktAndroid.logger()` on an Android runtime (§4's `android.os.Build` probe)
where `revokt-android` resolves by class name, else `RevoktLoggers.jul()`, so a JVM with `revokt-android` over
`android.jar` stubs keeps JUL (`AndroidHttpDefaultTest`, `DefaultLoggerJvmTest`). `RevoktAndroid.logger()` logs each
level at its `android.util.Log` priority (`DEBUG`, `INFO`, `WARN`, `ERROR`) under tag `revokt`, only where
`Log.isLoggable("revokt", priority)`, so `DEBUG` is hidden at Android's default `INFO` level, Android's convention and
the counterpart of `RevoktLoggers.jul()` under JUL's default `INFO` level; `setprop log.tag.revokt DEBUG` shows it. A
cause's stack trace follows the message, or its `toString()` where `Log.getStackTraceString` returns nothing, as it does
for a chain holding an `UnknownHostException` (`RevoktAndroidLoggerTest`).

**Consumer R8 rules** (shipped in `revokt-android`): they keep `AndroidPlatformTrust` (`revokt-jsse` detects it by
name), `RevoktTrustManager`'s two methods above, `RevoktAndroid.logger()`, the constructors the default `http` is
created through (`AndroidHttpFetcher()`, and `OkHttpFetcher(OkHttpClient)` with `OkHttpClient()` where `revokt-okhttp`
is present) and the observer, and carry `-dontwarn androidx.lifecycle.**` (`MinifiedConsumerTest`).

<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Android (§5.2)

Normative: §5.2, the Android binding (`AndroidPlatformTrust` and the Android side of `revokt-android`), which §5.2
points to, so a citation of §5.2 means this file. Section numbers here are the core's, and flow and decision steps are
§5.1's. The Robolectric tests run on the JVM; every trust-manager, Conscrypt and StrictMode assertion runs on the
emulator matrix (test-plan.md, "0.3 Android, OkHttp and Ktor rows").

**Platform trust.**
- The default delegate is the network security config's `RootTrustManager`; `requiresExtendedDelegate()` is false;
  `pathBuilder` is the platform PKIX `CertPathBuilder`, through `PkixPathBuilderFallback`; `PlatformTrust.canonicalSubject`
  defaults to `X500Principal.getName(CANONICAL)` (`AndroidPlatformTrustTest`; the fallback on the device,
  `AndroidTrustManagerDeviceTest`).
- **Verified chain.** `verifiedChain(delegate, chain, host')` is
  `X509TrustManagerExtensions(delegate).checkServerTrusted(chain, authType, host')`, called at decision step 4; its last
  element is the anchor (`AndroidTrustManagerDeviceTest`).
- **The CT gap** (Conscrypt): `checkCT` runs only when `host != null && isCTVerificationRequired(host)`, and the
  hostname-only call passes no TLS SCT data. Under Android 16's CT enforcement, a chain that passed flow step 1 on SCTs
  from the TLS extension can therefore throw at decision step 4; the flow then takes the null-host retry and, if that
  throws too, `reconstruct` (`AndroidTrustManagerDeviceTest` "the CT-gap path").
- **The named residual** (§10 residual 6). A plain delegate, which `X509TrustManagerExtensions` cannot wrap, has no
  decision step 4. There, and on any path where the null-host call is unavailable, the walker cannot complete a chain
  whose intermediate is omitted (Conscrypt's intermediate index accepts such chains, and a revoked leaf without
  embedded SCTs that delivers SCTs in the TLS extension reaches the CT gap on demand), nor one whose presented
  intermediate is signed by a retired root while Conscrypt completes it through a cached cross-certificate. Both yield
  `NO_ISSUER(PLATFORM_ONLY)` until M2's preload (`AndroidTrustManagerDeviceTest`). The null-host retry closes the
  CT-gap and host-null cases only for an app whose network security config has no `<domain-config>` (decision step 4).
  With a `<domain-config>`, the CT-gap path ends in `reconstruct` against the default configuration's anchors, the only
  ones `RootTrustManager.getAcceptedIssuers()` returns, and a host whose `<domain-config>` declares its own
  `<trust-anchors>` yields `NO_ISSUER(PLATFORM_ONLY)` (`AndroidTrustManagerDeviceTest`, with and without a
  `<domain-config>`).
- `RootTrustManager`'s 2-arg `checkServerTrusted` throws when the config has any `<domain-config>`, so the 2-arg
  overload's flow step 1 fails there; this is why Ktor's CIO engine is refused on Android (§5.4;
  `AndroidTrustManagerDeviceTest`).

**`RevoktTrustManager` on Android.** The final class in `revokt-jsse` declares, on every platform,
`checkServerTrusted(X509Certificate[], String, String): List<X509Certificate>` and
`isSameTrustConfiguration(String, String)`, which `X509TrustManagerExtensions` finds by reflection; it does not
validate `authType` (`AcceptanceMemoTest`).
- The 3-arg overload is flow step 1's (§5.1 overload table): the extension call with host', and on a memo hit its
  null-host retry, is both its return value and its step-4 result (`AcceptanceMemoTest`; the device leg in
  `AndroidTrustManagerDeviceTest`).
- **Over a plain delegate**, which has no extension call, flow step 1 is the delegate's 2-arg call, and the 3-arg
  overload then returns the path OkHttp's `BasicCertificateChainCleaner.clean` would build, never the presented list
  (`PlainDelegateChainTest`). The anchors are those of the trust manager's anchor snapshot, the delegate's
  `getAcceptedIssuers()` (§5.1 "Anchor snapshot"), or `getAcceptedIssuers()` read at the call before the trust manager
  has a snapshot. From the leaf, the next certificate is an anchor whose subject is the current certificate's issuer
  and whose key verifies its signature, else a presented certificate that is so, each used once; names are compared as
  `X500Principal`s. The path ends at a self-signed anchor, or where no next certificate is found once an anchor is on
  it. The overload throws `CertificateException` when the path reaches no anchor, or when nine signers do not end it.
  The path is built in every lifecycle state and under every `Enforcement`, since the return value is flow step 1's
  (`PlainDelegateChainTest`).
- `isSameTrustConfiguration(h1, h2)` answers `X509TrustManagerExtensions(delegate).isSameTrustConfiguration(h1, h2)`,
  never a reflective lookup on the delegate, and `true` over a plain delegate, which has one trust configuration
  (`AndroidTrustManagerDeviceTest`).
- AOSP's `RootTrustManager` and `X509TrustManagerExtensions` carry a 5-arg
  `checkServerTrusted(chain, ocspData, tlsSctData, authType, host)`. It would close the CT gap only with the TLS SCT
  bytes, which app code cannot read from a platform Conscrypt session, so revokt does not call it before M3 (§11); the
  emulator matrix records, per API level, whether it is public (`AndroidTrustManagerDeviceTest` "the 5-arg probe").

**The lifecycle observer.** It is its own class, guarded on `androidx.lifecycle.ProcessLifecycleOwner` (AndroidX
Lifecycle is `compileOnly`, §3), installed by `RevoktWork.install` when that class resolves, or by
`RevoktAndroid.observeLifecycle(provider)` for consumers without WorkManager (`RevoktLifecycleObserverTest`).
- On the process's `onStart` it takes the instance from the provider, starts a `CREATED` one under the worker's rule
  (§3), and calls `syncIfDue()` without waiting for it (§5.1 "The due-time gate"), so a foreground within
  `POLL_INTERVAL` of a successful sync fetches nothing, and a later one queues behind the start task and honours
  `backoffUntilMillis` (`RevoktLifecycleObserverTest`).
- A provider or `start()` that throws is logged at `WARN` and the sync skipped; without AndroidX Lifecycle on the
  classpath nothing is registered and nothing throws (`RevoktLifecycleObserverTest`).

**Consumer R8 rules** (shipped in `revokt-android`): they keep `AndroidPlatformTrust` (`revokt-jsse` detects it by
name), `RevoktTrustManager`'s two methods above, `RevoktAndroid.logger()` and the observer, and carry
`-dontwarn androidx.lifecycle.**` (`MinifiedConsumerTest`).

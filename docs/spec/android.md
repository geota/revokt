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
- **Verified chain.** `verifiedChain(delegate, chain, host')` is
  `X509TrustManagerExtensions(delegate).checkServerTrusted(chain, "UNKNOWN", host')`, called at decision step 4; its last
  element is the anchor (`AndroidTrustManagerDeviceTest`). The authType is `UNKNOWN`, as `Revokt.evaluate` passes: the
  overload's own authType already reached the delegate at flow step 1, and Conscrypt only refuses an empty one. A list
  that is empty, holds a null or does not start with the presented leaf's bytes is a failed step 4, as a throw is (the
  null-host retry, then step 5); otherwise the path is read as `Evaluator.evaluate` reads a verified path, its
  leaf-issuer key the second certificate's, or the leaf's own for one certificate (`StepFourTest`).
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
validate `authType` (`AcceptanceMemoTest`). It tells an extended delegate from a plain one through `PlatformTrust`
(§3): `AndroidPlatformTrust.verifiedChain` returns null for a delegate that `X509TrustManagerExtensions(delegate)`
refuses with `IllegalArgumentException`, a plain one, and the class then takes the 3-arg return from
`platformTrust.cleanedChain` and every `isSameTrustConfiguration` answer from `platformTrust.isSameTrustConfiguration`
(`PlainDelegateChainTest`).
- The 3-arg overload is flow step 1's (§5.1 overload table): the extension call with host', and on a memo hit its
  null-host retry, is both its return value and its step-4 result (`AcceptanceMemoTest`; the device leg in
  `AndroidTrustManagerDeviceTest`).
- **Over a plain delegate**, flow step 1 is the delegate's 2-arg call, and `cleanedChain` then returns the list
  OkHttp's `BasicCertificateChainCleaner(BasicTrustRootIndex(anchors)).clean(chain, host)` returns as of OkHttp 5, with
  its basic-constraints check (`okhttp3/internal/tls/BasicCertificateChainCleaner.kt`, `BasicTrustRootIndex.kt`, 5.5.1),
  its `SSLPeerUnverifiedException` thrown as a `CertificateException`; it never returns the presented list unless that
  is the path the cleaner builds (`PlainDelegateChainTest`, its differential rows against OkHttp 5.5.1, and against 4.12
  for every chain whose signers are CAs). `anchors` are those of the trust manager's anchor
  snapshot (§5.1 "Anchor snapshot"), or `getAcceptedIssuers()` read at the call before the trust manager has one, and
  a throw from that read is a `CertificateException` (`PlainDelegateChainTest`). The path is built in every lifecycle
  state and under every `Enforcement`, since the return value is flow step 1's (`PlainDelegateChainTest`).
- `AndroidPlatformTrust.isSameTrustConfiguration(delegate, h1, h2)` answers
  `X509TrustManagerExtensions(delegate).isSameTrustConfiguration(h1, h2)`, never a reflective lookup on the delegate,
  and `false` where `X509TrustManagerExtensions` refuses the delegate (a plain delegate), so nothing is shared across
  hosts on a configuration revokt cannot read (`AndroidTrustManagerDeviceTest`; `PlainDelegateChainTest` for the plain
  delegate).
- AOSP's `RootTrustManager` and `X509TrustManagerExtensions` carry a 5-arg
  `checkServerTrusted(chain, ocspData, tlsSctData, authType, host)`. It would close the CT gap only with the TLS SCT
  bytes, which app code cannot read from a platform Conscrypt session, so revokt does not call it before M3 (§11); the
  emulator matrix records, per API level, whether it is public (`AndroidTrustManagerDeviceTest` "the 5-arg probe").

**The lifecycle observer.** It is its own class, guarded on `androidx.lifecycle.ProcessLifecycleOwner` (AndroidX
Lifecycle is `compileOnly`, §3), installed by `RevoktWork.install` when that class resolves, or by
`RevoktAndroid.observeLifecycle(provider)` for consumers without WorkManager (`RevoktLifecycleObserverTest`).
- On the process's `onStart` it takes the instance from the provider, starts a `CREATED` one under the worker's rule
  (§3), and calls `syncIfDue()` without waiting for it (§5.1 "The due-time gate"), so a foreground within
  `POLL_INTERVAL` − 1 h of a successful sync fetches nothing, and a later one queues behind the start task and honours
  `backoffUntilMillis` (`RevoktLifecycleObserverTest`).
- A provider or `start()` that throws is logged at `WARN` and the sync skipped; without AndroidX Lifecycle on the
  classpath nothing is registered and nothing throws (`RevoktLifecycleObserverTest`).

**Consumer R8 rules** (shipped in `revokt-android`): they keep `AndroidPlatformTrust` (`revokt-jsse` detects it by
name), `RevoktTrustManager`'s two methods above, `RevoktAndroid.logger()` and the observer, and carry
`-dontwarn androidx.lifecycle.**` (`MinifiedConsumerTest`).

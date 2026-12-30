<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

- **#ISSUE, the public API before 1.0 (§3; §4; testing.md; test-plan.md; B300 to B303):** `RevoktStatus.pendingAllows` is now `pendingEvaluations`, since it counts rejected verdicts too, and `RevoktEvent.enforced` is `rejectedUnderEnforce`,
  since `Revokt.evaluate` throws nothing. `Finding` is no longer sealed, so a `when` over it needs an `else` branch. `DiagnosticCode` loses `CHANNEL_UNSET`, `CIO_ON_ANDROID`, `PLATFORM_TRUST_MISMATCH` and `STORAGE_UNSET`, which no diagnostic
  carried; the messages of `build()` still name them. For Java, `HttpFetcher.fetch` and `SeedOpener.open` declare `IOException`, and `PlatformTrust.verifiedChain` and every check of `RevoktTrustManager` declare `CertificateException`.
  `SymVerifier`, `ReferenceWalker`, `RecordedFixture`, `RecordedFixtures`, `CertId` and `KeyId` need the `RevoktTestingApi` opt-in. A `MozillaRemoteSettings.Builder` comes from `DEFAULT.newBuilder()` only, and `AnchorSnapshot.createdMillis` and
  `preloadGenerationId` are internal. A variable that holds either an `OkHttpFetcher` or a `JdkHttpFetcher` needs no opt-in any more. No verdict changes.

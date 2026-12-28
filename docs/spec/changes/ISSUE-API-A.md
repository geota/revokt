<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

- **#ISSUE-API-A, defects behind the public API:**
  - **`sslContext()` (trust-managers.md "No second `init`"; B183):** `init` on the returned context throws
    `KeyManagementException`. Before, it replaced revokt's trust manager for every client sharing the context
    (`CurrentContextTest`). A `SecureRandom` can no longer be set on it either: `init` was the only way.
  - **`OkHttpClient.revoktTrustManager()` (§4):** null too when the wired socket factory is paired with another revokt
    trust manager. Before, it named a trust manager that no handshake ran (`RevoktOkHttpTest`).
  - **Durations (§4 `RevoktPolicy.Builder`, `Staleness`; B184):** a negative duration under a millisecond throws, where it
    became 0, and so does an infinite `kotlin.time.Duration`, which became `Long.MAX_VALUE` ms (`RevoktPolicyTest`).
  - **`MozillaRemoteSettings.Builder.build()` (§4; B185):** throws for a `collection` of a dataset no Remote Settings sync
    reads, for no pinned root and for a pin that is not 32 bytes (`MozillaRemoteSettingsTest`).
  - **`PresentedChain` on a `verifiedPath` (§4; B186):** every certificate the parser reads is shown to the exemptions as
    parsed, where only the leaf and its issuer were. As before, none is behind a leaf the parser rejects, and only the
    leaf is on a path that is `NOT_DER` (`EvaluatorTest`).
  - **V `NO_REVOCATION_SOURCE` (§4; B187):** a new `WARNING` when no source of revocation data is configured and `NO_DATA`
    cannot reject for it (`RevoktValidateTest`). `FakeRevokt`'s preset, which validated with no diagnostic, returns it
    (testing.md, `FakeRevoktTest`).

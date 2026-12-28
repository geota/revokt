<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

- **#ISSUE-COND, a policy can take a distrust condition (§3, §4, new §4.1, §5.1, §8, §10; onecrl.md §4; android.md; test-plan.md;
  B189, B191 to B198):** `DistrustCondition` says which keys on a certificate path are distrusted, as a table over the key's
  `KeyAlgorithm`, whether the certificate is an issuer, and whether the platform ships the root. `DistrustCondition.parse` and
  `toJson()` read and write its JSON.
  `RevoktPolicy.Builder.distrustWhen` puts a condition in a policy. `POLICY` fires when it distrusts a certificate on the reported
  path, and `POLICY_UNCHECKED` when that path was not tested in full or there is none; both reject in both presets and neither fires
  without a condition. `Finding.DistrustedCertificate` names each such certificate, and `validate()` warns
  `CONDITION_ON_PLAIN_DELEGATE`.
  `PlatformTrust.systemAnchors()` says which roots the platform ships, and the anchor snapshot carries them once a policy has a
  condition. `root.isSystem` is false only for an anchor of the snapshot, and not when the instance started without a condition or
  one read of the shipped roots failed; for a root in neither place both answers count, so a private CA that one Android
  `<domain-config>` trusts can need an exemption.
  When either policy has a condition, the shadow policy chooses its own path, so its verdict is the one it would give alone.
  On Android, under a policy with a condition, a path the platform did not name answers it only when the platform verifies that path
  for the host, by at most two more `verifiedChain` calls per policy.
  `PathHit.onReportedPath` says whether the hit was made on the reported path, not whether its certificate lies on it.

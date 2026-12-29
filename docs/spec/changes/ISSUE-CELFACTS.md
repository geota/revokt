<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

- **#ISSUE, one table for conditions, key hashes and unknown values (§4 `Finding`, §4.1, §4.2 "Which path counts"; android.md;
  test-plan.md; B230 to B234):** a condition can name one key with `cert.spkiSha256`, so an app can block a CA by the hash of its key. The
  guide shows how to get the hash. The JSON of a compiled condition has a new layout, `axes` and `distrusts`; JSON compiled before it is refused.
  Three answers change. A certificate whose key's algorithm cannot be read is a hit of `POLICY`, with `DistrustedCertificate.key`
  null, where it was `POLICY_UNCHECKED`. A path the platform names whose last certificate is not known to be the root is no longer tested in
  full by a condition on issuers: another path is looked for, and without one `POLICY_UNCHECKED` fires. When the distrust dates change the reported path,
  `POLICY_UNCHECKED` fires unless both paths were tested in full.
  `DistrustedCertificate.restedOnUnknown` says that a value revokt could not tell decided it.

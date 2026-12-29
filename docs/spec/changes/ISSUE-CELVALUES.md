<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

- **#ISSUE, the root's key, the leaf's dates and the RSA length in conditions (§4.1; android.md; test-plan.md; B260 to B263):** a condition can use
  `root.spkiSha256`, `leaf.notBefore`, `leaf.lifetimeSeconds` and `cert.rsaBits`, so an app can stop trusting a CA for certificates issued from a day on, refuse
  short RSA keys and limit how long a certificate is valid. The language gains `<`, `<=`, `>`, `>=`, whole numbers and `timestamp("…")`. In the JSON a number or time lists
  where its ranges start. A value revokt cannot tell is tried as every value. `cert.rsaBits` needs a `cert.key == "RSA"` guard.

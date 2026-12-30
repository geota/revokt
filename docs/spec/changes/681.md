<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

- **#ISSUE, CRLite with no path (§4 "Key aggregation", `Finding.Path`, `Verdict.crlite`; §5.1 step 7; §8 `NO_ISSUER`; §10 residual 15; test-plan.md (np8); B320):** on `NO_ISSUER` CRLite is asked about the leaf under each presented key,
  and a `REVOKED` under a key that signed the leaf fires `REVOKED`. No other answer counts, and a found path is unchanged.
- **#ISSUE, the name-constraint comparisons (§2 goal 3; §5.1 "Limits", "Flow"; §10 residual 4; test-plan.md; references.md; B321):** a name is charged only for the subtrees of its own form. So 500 dNSNames, each in one of 500 subtrees, no longer spend the 250,000 comparisons
  on the leaf's subject. The bound stays, and the spec now says that an honest chain can reach it.
- **#ISSUE, a trusted root's own limits on Android (android.md; test-plan.md; B322):** over a plain delegate the 3-arg call ends its path at a self-signed anchor whatever its basic constraints say, as OkHttp 4.12 does. Before, a root whose `pathLenConstraint` was below
  the path, over a key rollover certificate for example, or one without basicConstraints, was appended until the call threw "Certificate chain too long", as in OkHttp 5.

<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

- **#ISSUE-MTC, Merkle Tree Certificates recognised (M5 step A; B188):**
  - **`Rule.MTC_UNCHECKED` (§5.1 step 3 "MTC path", §8):** a new non-answer rule, exemptable, `ALLOW` in `DEFAULT` and
    `REJECT` in `STRICT`. It fires on a path the platform verified of exactly two certificates, a Merkle Tree
    Certificate under a Merkle Tree CA, which was `PARSE_FAILED(PRODUCER_UNKEYABLE)`. The path is `FOUND`, CRLite is not
    asked, and the denylist, OneCRL, the CRLSet and the data rules apply (`MtcPathTest`, `MtcRevocationTest`,
    `MtcRouteTest`).
  - **What to check in an application:** `STRICT` still rejects, and `exemptAnchors` now lifts it for a private CA
    (`MtcExemptionTest`). A policy built on `DEFAULT` that rejects `PARSE_FAILED` no longer rejects these certificates
    unless it also rejects `MTC_UNCHECKED`. A Kotlin `when` over `Rule` with no `else` has a new constant.
  - **`ExemptionContext.chain` (§4):** non-null. The plan for a credential other than X.509 is dropped (§3.2, §4, §11),
    with `EvaluationRequest.credentialType` and `PathStatus.NOT_APPLICABLE`, which never shipped.

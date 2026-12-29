<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

- **#ISSUE, the CT rules (§5.7 "The decision", "The shadow"; §4; §4.1; §8; ct-logs.md; testing.md; test-plan.md; B242 to B247):** the rules `CT`, `CT_UNVERIFIED` and
  `CT_LIST_UNUSABLE`, which `DEFAULT` allows and `STRICT` rejects; `Finding.Ct` with `CtStatus` and `CtUnjudged`; `VerifierError.where`; the diagnostic
  `CT_REJECTS_WITHOUT_LIST`. A path in date that ends at an added root, and one that belongs to an MTC, is not judged, and no handshake waits for the list. A source
  of the list makes each build read the platform's shipped roots, and starts the search for a path in date when the first one is not (onecrl.md §4 "The re-walk"). Verified SCT signatures are kept in the walk's memo, which grows to 4,096 entries.
  Where the platform does not mark the roots it ships, as with a Linux distribution's `cacerts`, `STRICT` rejects a private CA until its anchor is exempted (§8).

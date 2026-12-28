<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

- **#ISSUE-M4, a root is held to the date Mozilla stops trusting new certificates under it (§4, new §4.2, §5.1, §8, §10; onecrl.md
  §1, §3, §4; test-plan.md; references.md; B199 to B209):** the `revokt-denylist` jar has a second file,
  `/revokt/distrust.json`, with the dates of 33 roots from NSS's `certdata.txt` and from a reviewed history of the roots that left it. An app that
  bundles the jar gets them with the update, and nothing changes without the file.
  `DISTRUST` fires when the reported path ends at a root whose date the leaf was issued after, and rejects in both presets from the
  first release. `DISTRUST_UNCHECKED` fires when the root or the leaf could not be held against the dates; `DEFAULT` allows it and
  `STRICT` rejects it. Another path to a root with no date lifts the hit, on Android only when the platform verifies that path for the host.
  `DISTRUST` is exemptable per anchor by an explicit `exempt()`, never by `exemptAnchors`. `ExemptionContext` gets no distrust
  record: `path.anchorSha256` is enough.
  The jar's attestation is the denylist predicate version 2, which names both files. When a rule of the dates fails, the jar keeps the
  last release's dates and the run ends red.

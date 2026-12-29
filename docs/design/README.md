<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Design notes

Not normative. Each note holds spec text for a later milestone or a cut feature, as it stood when it left the spec
(revision 58, #216), a design for a later milestone that the spec does not hold yet, or (core-rationale.md only) the
rationale, measurements and worked examples behind the spec's own sections, which is never promoted. A note is promoted into [the spec](../spec/revokt-spec.md) when its milestone starts, and edited
there; until then a note may be stale, and the spec wins.

| Note | Milestone | From |
|---|---|---|
| [readiness-and-store-modes.md](readiness-and-store-modes.md) | deferred (#229) | §5.1: read-only mode, the storage fallback |
| [content-addressed-store.md](content-addressed-store.md) | 0.3 | #229: content-addressed blobs, one generation file and the pointer (a design, not moved spec text) |
| [evaluation.md](evaluation.md) | before the rest | choosing a path, incomplete tests, anchor origin, the shadow: shared by the notes below (a design) |
| [policy.md](policy.md) | CEL, after M5 step A | #84: distrusting keys with a CEL condition (a design) |
| [condition-facts.md](condition-facts.md) | More CEL, before 1.0 | #81, #84: key hashes, RSA length, dates and the host in conditions; exemptions in CEL (a design) |
| [distrust.md](distrust.md) | M4 | distrust dates per anchor, and telling a public anchor from a private one (a design) |
| [merkle-tree-certificates.md](merkle-tree-certificates.md) | M5 | Merkle Tree Certificates as X.509 (a design) |
| [certificate-transparency.md](certificate-transparency.md) | M3 | the CT policy over Mozilla's log list (a design) |
| [walker-pseudocode.md](walker-pseudocode.md) | 0.2, explanatory | §5.1: the `reconstruct` pseudocode; the code and the §9.1 properties are normative |
| [mirror-and-system-cache.md](mirror-and-system-cache.md) | cut by #218 | §7.3 |
| [fetcher-policy.md](fetcher-policy.md) | cut by #219 | §8 |
| [crema-approach.md](crema-approach.md) | background | §12 |
| [core-rationale.md](core-rationale.md) | background | #399: the rationale, measurements and worked examples behind §1, §3, §3.2, §4, §5.1, §5.2, §5.4, §6.3 to §6.5, §7.1, §7.2, §8, §10 and §13 |

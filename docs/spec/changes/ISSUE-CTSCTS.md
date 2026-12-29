<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

- **#ISSUE, SCTs and what a log signed (new §5.6; test-plan.md; references.md; B220 to B224):** the strict reading of an SCT list, from the
  leaf's extension or the TLS extension, the precertificate TBS, and the exact bytes a log signed for each kind of SCT. No rule uses
  them yet, so no verdict changes, and CRLite's own reading of SCTs stays as it is. Embedded SCTs are ignored when the leaf has two SCT-list
  extensions or the parse skipped bytes of its TBS. test-plan.md: four tests and two fuzz targets.

<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

- **#ISSUE, the Certificate Transparency log list (§7.6, ct-logs.md; §4, §7.1, §7.2, store.md; B210 to B214):** a new
  companion, ct-logs.md, and a new dataset, `CT_LOGS`: Mozilla's signed `ct-logs` collection, synced last in every sync of
  a Remote Settings source, stored under `ct-logs/all/` and aged from its last verified poll.
  - The records' rules: one bad record refuses the changeset, and a log counts when `admissible` and `crlite_enrolled`
    are both true.
  - The list is usable for less than 70 days after the last verified poll. No rule reads it yet.
  - `MozillaRemoteSettings.collection()` accepts `CT_LOGS`.
  - test-plan.md: fixtures (ct1) to (ct4), and the fuzz target of the records.

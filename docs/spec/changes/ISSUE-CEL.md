<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

- **#ISSUE-CEL, the compiler of distrust conditions (§3 module table and "Dependency scopes"; §4.1 "The language"; test-plan.md; B190,
  B192):** the new optional artifact `revokt-cel` compiles a `DistrustCondition` from a CEL expression with `RevoktCel.compile`. No CEL
  type is in its API, and an Android app needs it in its unit tests only.

<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

- **#ISSUE, the SCTs of the TLS extension (§4; §5.6; §5.7, row 9; trust-managers.md; android.md; references.md; test-plan.md; B250 to B254):** `EvaluationRequest.Builder.tlsScts` takes
  the extension's SCT list as received: bytes, an empty list for none sent, or null, the default, for not observed; more than 65,537 bytes make `build()` throw. trust-managers.md says which
  TLS stacks show the list: none that revokt wires. android.md says what CT does with the platform's path and with a CA of a `<domain-config>`.

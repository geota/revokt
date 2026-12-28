<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

- **#ISSUE-API-A, defects behind the public API:**
  - **`sslContext()` (trust-managers.md "No second `init`"; B183):** `init` on the returned context throws
    `KeyManagementException`. Before, it replaced revokt's trust manager for every client sharing the context
    (`CurrentContextTest`).

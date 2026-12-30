<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

- **#ISSUE, a trusted root's own limits on Android (android.md; test-plan.md; B322):** over a plain delegate the 3-arg call ends its path at a self-signed anchor whatever its basic constraints say, as OkHttp 4.12 does. Before, a root whose `pathLenConstraint` was below
  the path, over a key rollover certificate for example, or one without basicConstraints, was appended until the call threw "Certificate chain too long", as in OkHttp 5.

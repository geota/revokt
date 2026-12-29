<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

- **#ISSUE, exemptions in CEL (§4.3; §3; §4; §4.1; testing.md; test-plan.md; B280 to B285):** `CompiledExemption` is an `Exemption` that an app loads as text,
  compiled from CEL by `RevoktCel.compileExemption`. It can ask for the host (`host.dns`, `dnsWithin`), the root's certificate (`root.certSha256`) and
  whether only the platform could complete the path (`path.platformOnly`). It lifts a rule only when every value of what revokt cannot tell would, and
  takes the path's last certificate for the root only where it is known to be that. One that names no host and no root is refused. Which rules can be
  exempted does not change, nor do the shipped helpers.

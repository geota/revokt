<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

- **#ISSUE, the host in conditions (§4.1, §5.1, §10; ktor.md; test-plan.md; B270 to B273):** a condition can use `host.dns`, the DNS name the app connects to, and
  `dnsWithin(host.dns, "corp.example")`, so an app can hold one of its hosts to certain roots, or keep a private root inside its own domain. The host is the one
  the client named, never a certificate's, and the same that `Exemption.hostIn` sees. An IP address is no DNS name. A handshake that names no host, as every one of Ktor's
  CIO engine, is judged as if it could be any. In the JSON a suffix is written `*.corp.example`.

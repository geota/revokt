<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Name constraints on the walker's issuers (§5.1)

Normative: the nameConstraints rule of §5.1 "Why this is sound", which every path member and an anchor's
nameConstraints are held to (fixture (as)), under mozilla::pkix's rule (`pkixnames.cpp` at Firefox `cac25a6`,
Appendix A). Moved out of `revokt-spec.md` by the 0.2 deletion pass (#399), unchanged, so a citation of §5.1 "Why
this is sound" still covers it; section numbers here are the core's. The comparison bound is §5.1 Limits'.

- **The names a certificate presents:** each subjectAltName entry; its subject as a directoryName, always; when it has
  no subjectAltName extension at all, each subject `emailAddress` attribute as an rfc822Name, one that is not an
  IA5String failing; and, for the leaf of a `serverAuth` request whose subjectAltName holds no dNSName or iPAddress,
  its CN-ID. The CN-ID is the subject's last commonName: a dNSName when its value is a PrintableString, UTF8String or
  TeletexString that is a valid presented DNS name (a wildcard allowed), else an iPAddress when it is a dotted IPv4
  address (four decimal components of 0 to 255 without leading zeros); a last commonName of another string type, or
  that is neither, presents nothing. A subject read for these attributes must be a well-formed `Name` with no empty
  RDN.
- **The subtrees:** a permitted list binds a name only when it holds a subtree of the name's form, and one of those
  must then match; an excluded subtree that matches is a violation. By form:
  - **dNSName:** on label boundaries, ignoring ASCII case; `""` matches every name and a leading dot only subdomains;
    a wildcard name is inside a permitted subtree only when every expansion is, and inside an excluded one when any
    expansion could be.
  - **iPAddress:** address and mask of the same family; a mask that is not ones then zeros fails.
  - **directoryName:** a permitted subtree's RDNs must be a prefix of the name's, so the empty Name admits every name
    and a non-empty Name never admits an empty subject. RDNs at the same position hold as many AVAs, compared in
    encoded order, not as sets; two AVAs match when their type OIDs and value bytes are equal and their value tags
    are equal, a UTF8String and a PrintableString counting as one, with no case or whitespace folding. Any excluded
    directoryName subtree, the empty Name included, refuses every certificate below it.
  - **rfc822Name:** a presented mailbox must be valid: dot-separated atoms of RFC 2822 `atext`, no quoted string,
    `@`, and a valid DNS name without a wildcard. A subtree with an `@` is one mailbox, valid too, and matches the
    same mailbox ignoring ASCII case. One without is a host: `example.com` matches the mailboxes at that host only,
    not its subdomains, `.example.com` those at its subdomains only, and `""` every mailbox.
  - **URI and any other form** that a name and a subtree share: a violation.
- **Failing closed:** a value that does not read, a duplicated extension, a malformed name or subtree met in a
  comparison, and a subject that must be read and does not, all fail.

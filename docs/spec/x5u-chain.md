<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# The x5u chain (§7.1)

Normative: §7.1's rules for the content signature's x5u chain. Moved out of `revokt-spec.md` by the 0.2 deletion
pass (#399), unchanged, so a citation of §7.1 "x5u chain" or of the x5u URL grammar still points here; section
numbers here are the core's, and "below" means this file.

**x5u chain**: the body is
read as `rustls-pki-types` 1.15.1 reads it (upki v1.0.1's pin): text and blank lines outside a block are skipped; a block whose label `rustls-pki-types` knows (`CERTIFICATE`,
`PUBLIC KEY`, `RSA PRIVATE KEY`, `PRIVATE KEY`, `EC PRIVATE KEY`, `X509 CRL`, `CERTIFICATE REQUEST`, `ECHCONFIG`) is
decoded, only `CERTIFICATE` blocks are kept and the others dropped, and a decode error in any of them fails the body;
a block with an unknown label is skipped undecoded; the base64 decoder skips whitespace (HT, LF, VT, FF, CR, space)
and needs no padding; a body that ends inside a block, or has no `CERTIFICATE` block, fails; HTTPS from a host `allowedDomains` allows (today `content-signature-2.cdn.mozilla.net`; the parsed URI host after rejecting userinfo, a non-https scheme and a port other than 443; `_expected` is validated as an integer before it enters a query string). **The x5u URL grammar**, strict and never repaired: `https://` in lowercase, so `HTTPS://` is refused; an authority with no userinfo; a host that is a DNS host name (labels of ASCII letters, digits and `-` of 1 to 63 characters that start and end with a letter or digit, at most 253 in all, no trailing dot, a last label that starts with a letter, as `java.net.URI` reads a host), never an IP literal and never a percent-encoded or non-ASCII host; no port, or port 443; then a path and an optional query of RFC 3986 `pchar`s, `/` and `?`, every `%` followed by two hex digits; and any fragment, which must be one RFC 3986 allows and is dropped. Anything else is `FAILED` with `X5U_URL`, never repaired, `MAX_X5U_BYTES` (64 KiB) cap; **algorithm floor** for every link below the terminal (Firefox's `AppTrustDomain` set): a signature is RSA PKCS#1 v1.5 or ECDSA with SHA-256, SHA-384 or SHA-512 (an ECDSA AlgorithmIdentifier with NULL or absent parameters, as mozilla::pkix reads it), or `id-RSASSA-PSS` whose parameters are byte for byte one of mozilla::pkix's three encodings (SHA-256, SHA-384 or SHA-512 with NULL hash parameters, MGF1 with the same hash, a salt length equal to the hash length, `trailerField` omitted for its default 1); a link's key is `rsaEncryption` of at least 2048 bits or `id-ecPublicKey` on P-256, P-384 or P-521, so an `id-RSASSA-PSS` key fails; anything else `FAILED` (`ALGORITHM`; the JCA verifier is called directly, so `jdk.certpath.disabledAlgorithms` does not apply). This floor is the x5u chain's own: §3's `id-RSASSA-PSS` rule for the TLS verifier is unchanged; validity at verification time for the leaf
and every non-terminal link; for every non-leaf link below the terminal: basicConstraints `cA = TRUE`,
`pathLenConstraint` honoured, subject name equal to the child's issuer (raw or canonical), keyUsage
`keyCertSign` when present (`KEY_USAGE`);
links verified with the signed TBS algorithm; root SPKI hash in the pinned set (today one entry, the SPKI SHA-256 of
`CN=root-ca-production-amo`, `3317FA45154AC7DA55694D3782316056471FC147C04AED3E03FFE99565B1E2E7`, which
`MozillaRemoteSettings.DEFAULT` pins; certificate SHA-256 `C8A80E9A…A106DB`; both verified in Appendix A;
the set is additive while any seed references a root); **the terminal is a trust anchor**: the first certificate after the leaf whose SPKI is
pinned, anything after it ignored (a pinned SPKI on the leaf pins nothing, so a chain pinned only there is `FAILED`,
`NOT_PINNED`; mozilla::pkix fails a pinned root used as the end entity with
`ERROR_CA_CERT_USED_AS_END_ENTITY`, and rustls-webpki never takes the end entity as an anchor); only its SPKI is checked, never its validity, CA bits, key usage
or subject. **The path is the x5u order:** the leaf first, each certificate verified under the next one's key, with no
path search or reordering (why both rules, and how Firefox differs: [core-rationale.md §7.1](../design/core-rationale.md#71-mozilla-remote-settings-protocol-and-verification-m1)). **Order:** the pin lookup runs first, over each certificate after the leaf as read leniently (§9.2's parser);
the strict profile below then applies only to the links below the terminal, and the terminal is read for its SPKI
alone. Leaf EKU,
when present, codeSigning and never `id-kp-OCSPSigning` (`EKU`); an absent one passes, as mozilla::pkix's `requiredEKUIfPresent` reads it. Leaf SAN (`SAN`): present, of dNSNames only, each a plain DNS host name (no wildcard, no empty or malformed name), one of them `onecrl.content-signature.mozilla.org` with ASCII case ignored, as Firefox matches it; other dNSNames are allowed. Two narrowings from Firefox stay: a wildcard never matches, since the signer name is exact and a wildcard leaf would sign for every content-signature signer; and a name of another form fails, since nameConstraints are evaluated for dNSNames only and such a name could escape a CA's constraint. Any non-terminal certificate
on the path outside its window at a live fetch is `SyncOutcome.FAILED` with `CLOCK_SKEW`.

**The chain follows mozilla::pkix** (at Firefox
`cac25a6fa321b0051932359b84c4e2fe3caabdc5`, with rustls-webpki consulted: 0.104.0-alpha.7, the version upki builds paths
with (`upki/Cargo.toml:32` at 9821cce), its divergences listed in Appendix A and `docs/decisions/DIVERGENCES.md`). Every failure is
`SyncOutcome.FAILED` with `X5U_CHAIN`, and the parenthesis names the chain's failure reason. For every link below the terminal:
- **DER as mozilla::pkix reads it** (`PARSE` for the certificate's outer structure, `EXTENSION` inside an
  extension value): in the outer structure, minimal tag and length headers; no indefinite length, the
  TBS and the outer `signatureAlgorithm` included; no element the certificate grammar does not place (a TLV after the
  SPKI other than the optional unique IDs, which are primitive, and `[3]`, a second SEQUENCE inside `[3]`, bytes after
  an extension's `extnValue`); a minimally encoded serial; the `critical` BOOLEAN `00` or `FF`; zero unused bits in
  the signature BIT STRING. Each extension value revokt reads (basicConstraints, keyUsage, extKeyUsage, subjectAltName,
  nameConstraints, the leaf's embedded SCT list) is parsed first and to its end, and anything malformed is
  `EXTENSION`: bytes after the value, a BOOLEAN other than `00` or `FF`, a non-minimal length, an empty keyUsage BIT
  STRING (`03 00`) or one with no named-bit byte (`03 01 00`), an empty extKeyUsage SEQUENCE (`30 00`) or a non-OID
  element in it, an unknown GeneralName tag. Only a well-formed value reaches the `SAN`, `EKU` and `KEY_USAGE` checks,
  so a SAN with an unknown GeneralName tag is `EXTENSION`, not `SAN`. An empty `extnValue` is the understood-empty rule
  below. The TLS feature is compared byte for byte and never parsed. Times are read
  as mozilla::pkix reads them: `UTCTime` as `YYMMDDHHMMSSZ` and `GeneralizedTime` as `YYYYMMDDHHMMSSZ`, either type
  for any year (Mozilla's `Content Signing Intermediate` uses GeneralizedTime `20150317000000Z`), a year of 1970 or
  later, and notBefore ≤ notAfter. **What mozilla::pkix accepts and revokt accepts too, although DER or RFC 5280
  forbids it:** an explicitly encoded v1 version (bug 1031093), an explicit DEFAULT FALSE for `critical` and for
  `cA`, an empty Extensions SEQUENCE, a negative or zero serial, and a keyUsage BIT STRING without the minimal
  named-bit encoding. This is the x5u chain's profile only: §9.2's TLS parser stays as lenient as the platforms.
- **Version and names:** the version INTEGER is 0 to 3 (`PARSE` otherwise; 3 is v4), and `[3]` is read whatever the
  version, an implicit v1 included, as mozilla::pkix does; an issuer name with no RDN fails (`NAME`).
- **Outer algorithm** (`ALGORITHM`): the outer `signatureAlgorithm` equals the TBS `signature` as parsed algorithms,
  with a NULL and an absent parameter comparing equal. The link is still verified with the signed TBS algorithm.
- **SubjectPublicKeyInfo** (`ALGORITHM`), as mozilla::pkix's `CheckSubjectPublicKeyInfo`: zero unused bits in its
  BIT STRING; `id-ecPublicKey` with a namedCurve OID only and an uncompressed point, the bytes after `04` exactly twice the
  field length in bytes; `rsaEncryption` with NULL parameters (absent fails) and a minimally encoded positive modulus and
  exponent.
- **Extensions** (`EXTENSION`): an OID that occurs twice fails, whatever it is (RFC 5280's MUST NOT; stricter than
  mozilla::pkix, which rejects only a repeated extension it understands, Appendix A); an understood extension with
  an empty value fails, except `id-pkix-ocsp-nocheck`; a malformed basicConstraints or keyUsage on the leaf fails as
  on every link; a `pathLenConstraint` above 127 fails, as mozilla::pkix's integer reader does. **The leaf's
  embedded SCT list** (as Firefox): when the leaf carries the extension, its `extnValue` is exactly one
  OCTET STRING with nothing after it (`pkixbuild.cpp` lines 218 to 229 at `cac25a6fa321b0051932359b84c4e2fe3caabdc5`,
  `ExtractSignedCertificateTimestampListFromExtension`); anything else fails. The list's content is not read.
- **Critical extensions** (`EXTENSION`): a critical extension outside mozilla::pkix's understood set
  (`BackCert::RememberExtension`: keyUsage, subjectAltName, basicConstraints, nameConstraints, certificatePolicies,
  policyConstraints, extKeyUsage, inhibitAnyPolicy, authorityInfoAccess, the TLS feature extension, the embedded SCT
  list and qcStatements, and, when critical, `id-pkix-ocsp-nocheck` and the Netscape certificate type) fails on any
  link. A critical Netscape certificate type is accepted only when basicConstraints and extKeyUsage are both present,
  whose own checks then decide (mozilla::pkix does not read the type bits).
- **TLS feature** (`EXTENSION`), enforced between the links below the terminal, as mozilla::pkix's
  `CheckTLSFeatures`: when a non-leaf link below the terminal carries the TLS feature extension, its child carries one
  with the same value, its `extnValue` compared byte for byte. The terminal's TLS feature is never read: the root is pinned, and a TLS feature there could only
  add a constraint.
- **Leaf basicConstraints:** `cA = TRUE` on the leaf fails (`LEAF_CA`; Firefox `ERROR_CA_CERT_USED_AS_END_ENTITY`,
  webpki `CaUsedAsEndEntity`).
- **EKU below the leaf** (`EKU`): every non-leaf link below the terminal that has an extKeyUsage includes codeSigning
  (anyExtendedKeyUsage alone does not). The terminal's is never read.
- **nameConstraints**, critical or not, as mozilla::pkix enforces them (`pkixbuild.cpp`, `pkixnames.cpp`), on every
  non-leaf link below the terminal and checked against every one of the leaf's dNSNames:
  - a dNSName in no permitted dNSName subtree, when any permitted dNSName subtree is listed, or in an excluded one,
    fails (`NAME_CONSTRAINTS`). Permitted applies per name type, so permitted subtrees of other types alone do not
    restrict the dNSName;
  - a subtree matches on label boundaries, ignoring ASCII case: a base without a leading dot covers the name and its
    subdomains (`bigfoo.bar.com` is not under `foo.bar.com`), one with a leading dot only the subdomains, and the
    empty base `""` matches every name, so it permits all when permitted and rejects all when excluded;
  - a malformed or unsupported constraint fails (`EXTENSION`): an invalid dNSName base (an absolute `x.`, `.`, a
    wildcard), an encoded `minimum` or `maximum`, an empty NameConstraints, an empty GeneralSubtrees, and any
    directoryName subtree, which mozilla::pkix checks against the subject and revokt does not evaluate (fail closed).
    Each GeneralSubtree is still parsed: an unknown GeneralName tag is malformed (`EXTENSION`), and an encoded
    `minimum` or `maximum` fails whatever the form. Only the base of a form revokt does not evaluate is left
    unevaluated: such a subtree cannot affect a leaf whose only name is a dNSName. An rfc822Name subtree has no
    effect, as in mozilla::pkix: its fallback to the subject's emailAddress (`pkixnames.cpp` `SearchNames`) runs
    only for a certificate with no subjectAltName, and the leaf must carry one.
  - Only the leaf's name is checked; mozilla::pkix and webpki check every descendant (Appendix A).

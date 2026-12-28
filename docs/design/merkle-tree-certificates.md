<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Merkle Tree Certificates (M5)

## 1. Status

A design for a later milestone. Not normative: the spec wins until this note is promoted. Written on 2026-12-27
against `main` at `e319a479`. Section numbers with a file name are that file's; bare "draft §" means
`draft-ietf-plants-merkle-tree-certs-09`; "spec" is [revokt-spec.md](../spec/revokt-spec.md).

**The spec's current plan for M5 is wrong.** It treats a Merkle Tree Certificate (MTC) as a credential that is not
X.509: routed by `EvaluationRequest.credentialType`, evaluated by its own seam, with a null `ExemptionContext.chain`
and `PathStatus.NOT_APPLICABLE`. In the current draft an MTC *is* an X.509 certificate with a new signature algorithm.
It arrives in the same chain, through the same trust manager, and gets the same path. So all four of those are dropped
(§7), and M5 becomes four steps:

| Step | What | When |
|---|---|---|
| A | Recognise an MTC path, so that it gets an honest answer instead of `PARSE_FAILED` | built, not yet merged (B188); before February 2027 if possible, and before 1.0 |
| B | Verify the link from an MTC to its CA in the walker | held: an Android release that accepts MTCs, and the draft approved by the IESG |
| C | Ask CRLite about an MTC | held: Mozilla's query scheme merged and MTCs in its published filters (§3, §4) |
| D | Reject revoked serial ranges | held: a published list that third parties may use |

Landmark distribution is not planned at all (§2). Step A's spec text comes with its code. Where this note says "today", it means
before step A.

## 2. What it does and does not protect against

Terms. A **CA** appends every certificate to an **issuance log**, a Merkle tree. A **cosigner** signs a subtree of
that log. The CA is one cosigner; independent **mirrors** are others. A **standalone** certificate carries an
inclusion proof and the cosignatures. A **landmark-relative** one carries the proof and no signatures, and is accepted
only by a client that already holds the hash of that subtree.

Step A gives:
- the denylist, OneCRL and the CRLSet applied to an MTC and its CA, as today;
- a true reason when there is no revocation answer, and a way for a `STRICT` user to exempt it.

Step A does not give:
- **An answer to "is this MTC revoked?"** No data published today has one; CRLite is expected to (step C, §3, §4).
- **Transparency.** Android's verifier checks the CA's own signature and no mirror (§3). revokt cannot add that
  without a list of trusted mirrors.
- **Landmark-relative certificates.** A server should send one only to a client that has announced the landmark in the
  TLS handshake (draft §8.2). An `X509TrustManager` runs after the handshake has chosen a certificate and cannot
  announce anything.

## 3. What the references do

**The standard.** `draft-ietf-plants-merkle-tree-certs-09` is dated 2026-12-02, on the standards track, and has been
in [working group last call since
2026-12-11](https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/history/). It is not yet with the
IESG.
- *Stability.* The object identifiers were allocated in -07. The change log says -07 and -08 have the same wire
  format, and lists only ASN.1 module fixes, IANA feedback and moved text for -09. -06 was the last revision whose log
  lists structural changes. Every implementation below that names a revision names -07.
- *The certificate* (draft §6.2). An ordinary `Certificate` whose signature algorithm is `id-alg-mtcProof`,
  `1.3.6.1.5.5.7.6.67`. The signature bits hold an `MTCProof`: a subtree, an inclusion proof and cosignatures. The
  serial number is the log number shifted left 48 bits, plus the entry's index. The issuer is the CA's identifier as a
  one-attribute name.
- *The CA* (draft §5.5). An X.509 CA certificate with the critical extension `1.3.6.1.5.5.7.1.38`, which holds the
  cosigner's signature algorithm and the lowest and highest serial number allowed. It should be an unsigned
  certificate (RFC 9925).
- *Validation* (draft §7.2). The procedure "only replaces the signature verification portion of X.509 path
  validation".
- *Revocation* (draft §7.5, §12.7). Each relying party keeps revoked serial ranges per CA. CRLs and OCSP "apply
  unchanged".
- *Companion.* `draft-ietf-plants-mtc-ldp-00` (2026-11-27) lets a client fetch landmarks at validation time.

**Chrome.** Chromium at `7e7b34a1c788`:
- `kVerifyMTCs` is on by default (`net/base/features.cc:843`).
- A path is an MTC path when its trusted certificate is an MTC CA (`net/cert/cert_verify_proc_builtin.cc:621-625`).
  Certificate Transparency is not checked on it (`:628-629`, `:746-747`). The CRLSet still is.
- Mirrors are required only under a publicly trusted CA; a locally trusted CA needs its own signature only
  (`:584-587`).
- Revoked serial ranges come with the root store and are keyed by CA identifier and key, so they also reach a local
  copy of a public CA (`:754-762`, `:812`).

The [Quantum-resistant Root Program policy 1.0.0](https://googlechrome.github.io/chromerootprogram/cqrp/policy/)
(2026-12-04) asks for two signatures, the CA's and an unaffiliated mirror's (§2.4.5), ML-DSA-44 cosigner keys, no SCT
list in the certificate, and lifetimes of 7 days, or 47 for optional keys. Its list of cosigners "MUST NOT be used for
MTC validation in non-Chrome TLS clients". The [FAQ](https://googlechrome.github.io/chromerootprogram/cqrp/faq/) gives
the dates: the study with Cloudflare is under way, the first public MTCs are planned for Q1 2027, and the root store
opens to CAs in Q3 2027.

**Others who have announced plans.**

| Who | Position | Date said |
|---|---|---|
| [Mozilla](https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/Hz2eddjL68c) | "We aim to support Merkle Tree Certificates (MTCs) in Firefox in Q1 2027"; a root policy is still to be drafted | 2026-12-10 |
| [Let's Encrypt](https://letsencrypt.org/2026/12/03/crypto-algorithms.html) | "aiming to make MTCs generally available in early February 2027", with no firm timeline | 2026-12-03 |
| [Cloudflare](https://blog.cloudflare.com/pq-ca-with-mtcs/) | will run an MTC CA, aiming at Chrome's store in early 2027 | 2026-09-29 |
| [Apple](https://groups.google.com/a/chromium.org/g/ct-policy/c/QGZw2ADMXvk) | two cosignatures and 47 days at most; draft policy "in the new year"; CA applications from late summer 2027 | 2026-12-23 |
| [Android](https://blog.google/security/post-quantum-security-on-android/) | "Android is adding Merkle Tree Certificates"; no date | 2026-12-10 |

**Firefox and CRLite.** A GitHub code search of Firefox found no MTC verifier; the tree was not read in full.
`mozilla/crlite` at `eb3b48887546` has no MTC code, so **no filter published today answers for an MTC**.

It is planned. CRLite's maintainer opened [clubcard-crlite #38](https://github.com/mozilla/clubcard-crlite/issues/38) on
2026-12-14, with a proof of concept, and calls it "relatively straightforward". It is a proposal: not merged, no date.
- An MTC has no SCTs, so coverage is judged by its place in the issuance log, which its serial number gives, in place
  of SCT timestamps. The interval is exact, with no merge-delay margin.
- The block is `SHA256("crlite/mtc-ca/v1\0" || ca_id)` in place of the issuer key's hash. The coverage key is the first
  30 bytes of the block and the log number. The key is `SHA256(block || DER serial)`.
- The filter format stays V4. A client that does not know the scheme reads such a filter and sees unknown log IDs.
- The caller must have verified the MTC proof first: only that authenticates the log number and the index.

**webpki and upki.** webpki at `65b61256cecb` has none. A contributed implementation
([#547](https://github.com/rustls/webpki/pull/547)) was closed on 2026-12-03 because of its size and upkeep. upki
lists landmark distribution as a goal without a schedule (`FAQ.md:215` at `0e5a125e7105`, issue #304).

**BoringSSL** at `f24cd3cd5e22` implements draft §7.2 (`pki/verify_certificate_chain.cc:1312`). It chooses the
procedure by the issuer, not by the leaf's algorithm (`:1697`). The CA must be the trust anchor and the MTC the end of
the path (`:1649-1657`).

**What can hand an MTC to an `X509TrustManager`:**

| Stack | Today |
|---|---|
| Android's platform Conscrypt | Has the code, behind the flag `merkleTreeCertificates` (`platform/.../Platform.java:774-775` at `dbd45d1b1d69`). Its value in released images was not found |
| Conscrypt as a library (Android or JVM) | Off: the method returns `false` (`android/.../Platform.java:925`, `openjdk/.../Platform.java:829`) |
| JSSE | No. On JDK 25.0.5 and 27.0.1 the default trust manager parses an MTC, then fails with `1.3.6.1.5.5.7.6.67 Signature not available` (run for this note). No JDK plan was found |
| OkHttp | Has none of its own (code search); it uses the platform's |
| BouncyCastle | Has an MTC validator class (`pkix/.../cert/plants` at `6a46830082e2`). Whether its TLS provider uses it was not checked |

So Android is the only way in. Its code tests for an MTC CA before it builds a path, and returns `[leaf, CA]`
(`TrustManagerImpl.java:512-518`). It verifies the CA's signature and serial bounds. Three `TODO`s mark what it leaves
out: revoked ranges, landmarks and mirrors (`MtcVerifier.java:106, 149, 161`). Conscrypt is an [updatable system
module](https://source.android.com/docs/core/ota/modular-system/conscrypt), so this may reach phones already in use,
with no change in the app.

**Would a client that does not negotiate MTCs be sent one?** Normally not, but nothing guarantees it. Public servers may
have MTCs from February 2027, if Let's Encrypt keeps its aim.
- Servers should use the client's `trust_anchors` extension to choose. One "MAY" send a standalone MTC without that
  signal (draft §8.1), and a server that holds only an MTC has nothing else to send.
- No JVM or Android client was found that announces MTC CAs by itself. In Conscrypt at `dbd45d1b1d69` the native call
  exists (`NativeCrypto.java:2080`), and no Java code outside the tests calls it. JSSE's source was not searched for
  the extension.
- A JVM client that is sent one fails in JSSE, before revokt decides anything. An Android client with the flag off
  skips the MTC branch; that its ordinary path building then rejects the certificate was not tested.
- An Android client with the flag on and the CA in its trust store accepts it, and revokt then sees it.

So a server that also has an ordinary certificate and follows the draft's advice keeps working for today's clients.
revokt meets public MTCs only once Android both enables them and trusts their CAs. From February 2027 that could happen
without an app release, which is why step A should not wait.

## 4. Data and sync

**Steps A and B need no new data.** The CA certificate comes from the platform's trust store, through
`getAcceptedIssuers()` or the path the platform returns.

**Step C needs no new dataset.** The CRLite filters revokt already syncs would carry the MTC blocks. The CAs publish CRLs
to build them from: the draft says CRLs apply unchanged (§7.5, §12.7), and Chrome's policy has a CRL profile signed by
the CA's cosigner key (§2.4.3.3).

**Step D needs a list that does not exist for us.** Chrome's ranges ship inside its root store, for Chrome. Mozilla
has published none. If Mozilla publishes them in Remote Settings, the existing sync, signature check, rollback guard
and store apply unchanged, and it becomes one more dataset.

**What existing data does for an MTC:**

| Data | Effect on an MTC path |
|---|---|
| Denylist | Works: matches the CA's or the leaf's key |
| OneCRL | Works for the leaf by issuer and serial, and for the CA by subject and key. A record that names an *unsigned* CA certificate by issuer and serial would be ambiguous, since RFC 9925 allows a shared placeholder as the issuer name; Mozilla would have to use subject and key |
| CRLSet | Works: the CA's key, or the CA's key with the leaf's serial |
| CRLite | No answer today. Planned by Mozilla in the same filter format (§3) |
| CT log list (M3) | Does not apply. The CT rule skips an MTC path, as Chrome does |
| Distrust dates (M4) | Would work by anchor and `notBefore`. Chrome bounds the serial numbers instead, in the CA certificate |

The "M5 MTC tree heads" dataset of spec §3.2 is landmark distribution, and is dropped.

## 5. Rules, layers, presets, precedence

**Step A adds one rule**, `MTC_UNCHECKED` (§6), with no layer or dataset. It goes last among the non-answers that exist when
it ships.

| Leaf | Rule | `DEFAULT` | `STRICT` |
|---|---|---|---|
| MTC today | `PARSE_FAILED(PRODUCER_UNKEYABLE)` | allow | reject, **not** exemptable |
| MTC after step A | `MTC_UNCHECKED` | allow | reject, exemptable |

`exemptAnchors(...)`, which the spec recommends for an enterprise CA under `STRICT` (spec §8), covers it, so it works for a
private MTC CA with no change.

**This moves one existing rejection.** A custom policy built on `DEFAULT` that rejects `PARSE_FAILED` rejects MTCs today and
would accept them after step A, unless it also rejects `MTC_UNCHECKED`. The change comes from code, not from downloaded data,
and applies only to a path the platform (or the caller of `verifiedPath`) verified. Step A ships before 1.0, with a
release note.

## 6. Evaluation

**What revokt does today.** Traced in the code, then run on BoringSSL's test certificates (`crypto/x509/test/mtc`,
draft -07):
1. The parser reads an MTC and its CA, and strict DER accepts both.
2. Both fail the keyability profile with clause `NAME`: the identifier's value is a `RELATIVE-OID`, and
   `DirectoryStrings.valid` knows three string types (`KeyabilityValues.kt:13-23`).
3. The leaf is still walked, or takes Android's path at decision step 4, and L1/L2 test what is found.
4. The walker cannot verify the link. The algorithm is in no table of `JcaAlgorithms`, so the verifier says `INVALID`.
   With the CA as an anchor the walker's reason is `ALL_CANDIDATES_INVALID`; without it, `NO_CANDIDATE`.
5. `Decide.result` turns `FOUND` or `NO_ISSUER` into `PARSE_FAILED(PRODUCER_UNKEYABLE)` (`Decide.kt:797-802`). CRLite
   is not asked.

The run used classes compiled on 2026-12-24. The parser and keyability sources have not changed since; the walker has
had small fixes.

**Step A.** A path is an **MTC path** when all of these hold:
- the platform or the caller verified it: it is step 4's path or a `verifiedPath`;
- it has exactly two certificates, and ends at an anchor;
- the leaf's `signatureAlgorithm` and TBS `signature` are both `1.3.6.1.5.5.7.6.67`, with no parameters;
- the anchor has the extension `1.3.6.1.5.5.7.1.38` exactly once, marked critical.

Two certificates is the profile revokt supports, not a claim about the draft, whose §12.9 discusses subordinate CAs. Both ends are
tested because the leaf alone is chosen by the server: an algorithm identifier must not be enough to skip a check. The
content of the CA's extension is not judged, because the platform verified the link and revokt does not repeat it before
step B. An anchor whose extension is missing, repeated or not critical gives an ordinary path.

**A path from the walk, the re-walk or the fallback is never one**, whatever its certificates: revokt cannot verify the link. It is
decided as for any leaf, `PARSE_FAILED` when the leaf is outside the keyability profile.

One internal function, `mtcPath`, serves decision step 4 and `decideVerified`, and `PathDecision.mtc` keeps the answer for step 7,
the rule and M3's CT rule. The anchor often was not presented, so
the function cannot read it from the presented chain: `Cert` and `MatchKeys` both keep one new fact from their own parse,
whether the certificate is an MTC, an MTC CA or neither.

The question is asked of the reported path. When the re-walk reports another path in place of the platform's, it is no MTC path,
one with the same kind of certificates included.

**The decision needs a new state.** Today a `FOUND` decision without an issuer key is an internal error, and one with a key asks
CRLite. An MTC path keeps its issuer key and says that CRLite does not apply. Both decision routes and step 7 read that.

On an MTC path the keyability gate does not apply. The gate asks whether Mozilla's producer could have read the
certificate, and the producer reads no MTCs. The status is `FOUND`. A budget status is never an MTC path's, since only a fallback
path stands beside one, so it fires its own rule without `MTC_UNCHECKED`. **CRLite is not asked**, and the rule
**`MTC_UNCHECKED`** fires: no source revokt has can say whether this certificate is revoked. The data rules are computed
as for any leaf. The path rules of [evaluation.md](evaluation.md) apply as on any path.

| `Rule` | Class | Exemptable | `DEFAULT` | `STRICT` | `BasicReason` |
|---|---|---|---|---|---|
| `MTC_UNCHECKED` | `NON_ANSWER` | yes | allow | reject | `UNDETERMINED_REVOCATION_STATUS` |

It is not `NO_SCTS`. An app may have exempted `NO_SCTS` because it checks ordinary certificates another way, and that
exemption must not silently cover a different kind of certificate. The rule keeps its meaning after step C, for an MTC
the filters do not cover.

| Case | Result |
|---|---|
| The platform gave `[MTC, MTC CA]` for the handshake | `FOUND`, `MTC_UNCHECKED` |
| The same through `EvaluationRequest.verifiedPath` | the same |
| Any path rule's hit on either certificate | that rule, as today |
| CRLite data required, absent and no longer pending | `NO_DATA` beside `MTC_UNCHECKED` |
| No platform path: a plain Android delegate, a trust manager call without a host, a failed read of the path, or `presented` only; a walked, re-walked or fallback path | unchanged until step B: `PARSE_FAILED(PRODUCER_UNKEYABLE)`, or `NOT_DER` or a spent budget where today's flow ends there |
| The MTC algorithm under an ordinary anchor, or a longer path | not an MTC path; unchanged |
| An ordinary leaf under an MTC CA | not an MTC path, so M3's CT rule applies to it |
| The CA certificate does not parse | not an MTC path: `PARSE_FAILED`, no key asked; a path rule may add `ENGINE_ERROR` |
| The leaf is not strict DER, is oversize or does not parse | `NOT_DER` or `PARSE_FAILED`, as today |

**Step B, held.** The walk verifies the link itself, in place of the plain signature check, when the candidate is an MTC
CA. Its design waits for the approved draft. What is fixed now:
- The CA's key is never accepted for a directly signed certificate, and the MTC check never for an ordinary one. Both
  memos and the algorithm probe keep the two apart.
- A link's result depends on the CA certificate, not only on its key (its serial bounds can differ), so an MTC link is
  remembered under the candidate's certificate hash.
- Only the CA's cosignature is required (draft §7.3), as in Conscrypt. An algorithm the verifier does not know is
  `UNSUPPORTED`.
- The primitives exist: for this note, a short program over SHA-256 and `JcaSignatureVerifier` verified the ML-DSA-44
  cosignature of a BoringSSL test certificate on JDK 25 and 27.

**Step C, held.** On an MTC path the leaf is looked up by #38's scheme, once it is merged.
- Revoked fires the same rule as for any leaf. Not enrolled or not covered fires `MTC_UNCHECKED`. Good fires nothing.
- It is asked only where the link was verified: by the platform, as in step A, or by step B's walk.
- The log number and index come only from the leaf's serial, which must be at least 2^48 and minimal DER.
- It is not built on the proposal: block and key labels can still change, and a wrong label would read as "not covered" for
  every MTC with nothing to show it. A real published filter and a known revoked MTC are its acceptance test.

**Step D, held.** A list of revoked serial ranges per CA, when someone publishes one we may use. Its rule, dataset, number
range, freshness and behaviour without data are designed with its format.

**A distrust condition's view** ([policy.md](policy.md)). The CA's key is an issuer's key and the leaf's is the server's, as on
any path. Chrome's programme allows only ML-DSA-44 for cosigners, so a break of P-256 does not let anyone forge its public
MTCs. A private MTC CA may use P-256. `cert.isIssuer && cert.key == "EC_P256"` catches it; the guide's
`p256-issuers` example does not under an added root.

## 7. API additions

**One rule in step A**, `MTC_UNCHECKED`. What the milestone needs from the API review now is a removal:

```kotlin
public class ExemptionContext {
    public val chain: PresentedChain      // was PresentedChain?
}
```

- `chain` is nullable only for "a non-X.509 credential" (`ExemptionContext.kt:9-10, 19-20`). There will be none, and
  the constructor already refuses a null, so today every Kotlin exemption needs a pointless null check. The JVM
  signature does not change.
- `CredentialType`, `EvaluationRequest.credentialType`, `ExemptionContext.credentialType`,
  `RevoktEvent.credentialType` and `PathStatus.NOT_APPLICABLE` are not added. None exists in the code today.

**No reservation is needed for later.** `Rule`, `Layer`, `Dataset` and `PathReason` are growable, so step D adds
constants. If a credential that is not X.509 ever appears, `EvaluationRequest.Builder` can still grow a method.

## 8. Android

- Step A works through decision step 4, on any API level from 28 whose Conscrypt has the flag on, and only when the
  handshake gives revokt a host. Other devices reject an MTC or are never sent one.
- **The probe's first run (2026-12-27).** The arm64 emulator images of API 31 (Conscrypt module 310727000) and API 37 (module
  370399999) parse BoringSSL's test certificate and refuse it, "Trust anchor for certification path not found", with its CA in the
  delegate's key store. So no handshake there reaches the rule yet. Other images were not run.
- With a plain delegate there is no step 4, so the case waits for step B.
- `X509TrustManagerExtensions` returns the CA certificate as the path's last element, and step A reads the extension
  from it.
- The CT gap in [android.md](../spec/android.md) does not arise: Conscrypt returns before its CT check.
- Step B needs ML-DSA. Which API levels offer it to apps was not checked; `revokt-bc` covers the rest.

## 9. Budgets and limits

- The leaf is parsed under the existing 262,144-byte cap, checked before the parse. The test certificate with three
  cosignatures is 6,140 bytes.
- Step A costs one fact read at each parse, and one comparison per path.
- Steps B to D set their limits with their designs.

## 10. Tests

Fixtures come from BoringSSL's `crypto/x509/test/mtc`, with a licence entry.

Step A:
- `MtcPathTest`: every row of §6's table, in both presets, through `verifiedPath` and through step 4.
- `MtcPathTest` "an SCT extension changes nothing": an MTC with a valid SCT list, under a key enrolled in the test
  filter, still gives `MTC_UNCHECKED`, and CRLite is not asked.
- `MtcPathTest`: the same certificates on a walked or a fallback path, a spent budget included, fire no `MTC_UNCHECKED`.
- `MtcRouteTest`: socket, engine, the two-argument call, with and without a host, a failed platform path, and
  `verifiedPath`.
- `MtcPathTest` "the leaf's algorithm alone is not enough", and the same for the anchor's extension alone.
- `MtcRevocationTest`: denylist, OneCRL and CRLSet hits on the leaf and on the CA.
- `MtcExemptionTest`: `exemptAnchors` over a private MTC CA under `STRICT`.
- An emulator probe, `MtcPlatformDeviceTest`, that records whether the image accepts an MTC from a CA the test installs (§8).
  **It is the trigger for step B.**

Step B starts from BoringSSL's positive and negative sets and the draft's Appendix C vectors, with a fuzz target for the
proof decoder.

## 11. Work split

Items 1 to 3 are step A, built and not yet merged. The probe ran on two images (§8).

1. **spec**: replace the M5 text (§12), and make `ExemptionContext.chain` non-null. Before the API review closes.
2. **engine**: the MTC path test, the gate in `Decide.result` and `decideVerified`, fixtures, step A's tests. After 1.
3. **android**: the emulator probe. After 2.
4. **M3**: the CT rule skips an MTC path. Belongs to [certificate-transparency.md](certificate-transparency.md); needs
   2.
5. *Held:* the `MTCProof` decoder and the CA extension parser, with fuzzing.
6. *Held:* the inclusion proof, the signed message, the link check in `verifyOnce`, the memo key. After 5.
7. *Held:* the CRLite query for an MTC. Needs only 2, and #38 merged with a published filter that covers MTCs.
8. *Held:* the revoked ranges dataset and rule. Needs only 2, and a source.

## 12. Differences found between today's spec and code

No behaviour in the code contradicts the spec here. The plan is what must be corrected, which step A's change does:

| Where | What it says | Correction |
|---|---|---|
| spec §11, "M5" | `Evaluator.evaluate` only, routed by `credentialType`, own seam | §6: the ordinary flow |
| spec §4, `PathStatus` | "M5: NOT_APPLICABLE" | remove |
| spec §4, `ExemptionContext`, `RevoktEvent` | null `chain`; `credentialType` | remove |
| spec §3.2 | "M5 MTC tree heads" | "M5 MTC revoked ranges" |
| spec §3, "Verifier contract" | the engine always passes the TBS `signature` field | true until step B, which passes the CA's cosigner algorithm |
| `ExemptionContext.kt:9-10, 19-20`, `EvaluationRequest.kt:20` | comments that repeat the plan | remove |
| [ROADMAP.md](../../ROADMAP.md) "M5" | "routed by credential type and evaluated by their own seam" | reword |
| [references.md](../spec/references.md) | the draft at -05 | -09, in last call |
| [crema-approach.md](crema-approach.md) | an MTC evaluator seam backed by upki | upki has no such code yet |
| [README.md](README.md) of this folder | no row for this note | add one |

## 13. Open decisions for the maintainer

Decisions 1 to 3 are taken, each as recommended (B188). The others are open.

1. **Drop the "separate credential" plan?**
   (a) Yes, and make `chain` non-null now. BoringSSL, Chrome and Conscrypt all treat an MTC as an X.509 certificate
   with a different link check.
   (b) Keep the nullable `chain` in case the draft changes. It is in last call, and its abstract says "a new form of
   X.509 certificates".
   **Recommended: (a).**
2. **What does an MTC without a revocation answer fire?**
   (a) Its own rule, `MTC_UNCHECKED` (§6).
   (b) `NO_SCTS`: no new constant, but an existing exemption for ordinary certificates would silently cover MTCs.
   (c) Leave `PARSE_FAILED`: a false reason, and a rejection that `STRICT` users cannot lift.
   No reference has this case. **Recommended: (a).**
3. **When to build step A?**
   (a) Now, in a release before February 2027 if possible. Public servers may have MTCs from then, and Android can turn
   them on through a module update after an app has shipped. The change is small.
   (b) When the emulator probe first sees one accepted. By then `STRICT` apps fail.
   **Recommended: (a).**
4. **When to build step B?**
   (a) When both hold: a released Android image accepts MTCs, and the IESG has approved the draft. February 2027 does
   not change this: on Android the platform verifies the link and step A is enough, and on the JVM the handshake fails
   first.
   (b) Now, on -07, as BoringSSL and Conscrypt did.
   (c) Never. Then a plain Android delegate keeps `PARSE_FAILED`. webpki declined the feature because of its upkeep.
   **Recommended: (a).**
5. **Should revokt require a mirror's signature?**
   (a) No. Chrome does for public CAs, with a list others may not use. Conscrypt does not. The draft leaves it to the
   relying party.
   (b) Yes, with a list of our own, which makes this project a root programme.
   **Recommended: (a)**, looked at again if Mozilla or Android publishes a list for others.
6. **Which source for step D?**
   (a) Wait for Mozilla's, in Remote Settings.
   (b) Extract Chrome's ranges from its root store component. The policy text forbids using its cosigner lists
   elsewhere, and says nothing we found that permits this.
   (c) A list maintained by revokt.
   **Recommended: (a).**
7. **When to build step C, the CRLite query?**
   (a) When #38 is merged and a published filter covers MTCs. The work is one query path over data revokt already has.
   (b) Now, on the proposal. Its labels can change without notice.
   **Recommended: (a)**, with the issue watched.

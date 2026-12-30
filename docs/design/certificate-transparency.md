<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Certificate Transparency

## 1. Status

A design for milestone M3, built on [evaluation.md](evaluation.md). Not normative. Written on 2026-12-27 against `main`
at `e319a479`. References read: Firefox `cac25a6fa321` (our pin), Chromium `28653eed92b7`, Conscrypt `dbd45d1b1d69`,
mozilla/crlite `eb3b48887546`, upki `0e5a125e7105`, RFC 6962, C2SP `static-ct-api`. "Measured" means by a script; no
revokt code was run.

**Built**, all five parts of §11. The spec is the reference: [core §5.6, §5.7 and §7.6](../spec/revokt-spec.md), and
[ct-logs.md](../spec/ct-logs.md). What differs from this note:

- **A path that is not in date** is judged whatever root it ends at, and an exemption by anchor does not reach it. A source of the list
  starts the search for a path in date (B243, B247).
- **Every build with a source of the list** reads the roots the platform ships, since only a root known to be added is excused (B242).
- **Verified SCT signatures** are kept in the walk's memo (B246), and the verifier's failures are one finding for each different one (B244).
- **§10's devices:** the emulator matrix is API 28, 31, 34 and 36, and the CT tests run there; there is no pinned image of API 35 or 37 (B253).
- **The corpus test** runs wherever the large corpus is, not only at night (B241).

An **SCT** is a log's signed promise to publish a certificate. The **list** is the set of logs we
know.

## 2. What it is worth

CT makes it harder for a CA to issue a certificate nobody can see. **The guarantee:** with a usable list and a policy
that rejects on all three CT rules (§7.1) with no exemption, a leaf whose path CT applies to (§6.5) is accepted only if
revokt saw verified SCTs from enough logs that count, with two listed operators.

"Counts" is our rule over Mozilla's data. It does not prove that a log is qualified today, or that two operators were
independent when they signed. **Nothing is guaranteed** without the list configured (§7.2), nor while the first sync is
pending: connections are accepted, even once revokt is ready, since readiness does not wait for the network
(`CrliteRuntime.startTaskWithSync`). CT also does not stop a logged certificate that should not exist, colluding logs
(we check no inclusion proof), or whoever can forge a log's signature.

**It does not verify CRLite's input.** CRLite keeps reading unverified SCT log ids and timestamps:

- Invented embedded SCTs still give `NOT_COVERED` (`CrliteQuery.kt:201`), which both presets allow. Only a policy that
  rejects on CT stops them.
- Good TLS SCTs can meet CT while CRLite answers `NOT_COVERED` or `NO_SCTS` from the embedded ones.

**P-256 log keys.** Every listed log key is P-256. Browsers drop P-256 *CA* keys on 2027-03-15, but Chrome is "not
asking log operators to migrate off of P-256 at this time" (ct-policy list, 2026-12-04, thread `yX-_vJ-ha8U`). A policy
cannot distrust log keys ([policy.md](policy.md) §7).

## 3. What the references do

| | Firefox | Chrome | Android (Conscrypt) |
|---|---|---|---|
| Embedded SCTs | N distinct logs: 2 if the lifetime is at most 180 days, else 3; 2 operators; 1 log good today (`CTPolicyEnforcer.cpp`) | same (`chrome_ct_policy_enforcer.cc:283-323`) | same (`PolicyImpl.java:155-193`) |
| TLS SCTs | 2 logs good today, 2 operators | 1 good today, 2 operators over all deliveries (`:274`) | 2 logs, 2 operators (`:211-226`) |
| Retired log | counts if SCT and issuance are older | same (`:249`) | same idea |
| Applies to | built-in roots (`CertVerifier.cpp:312`) | known roots (`require_ct_delegate.cc:19`) | not user or inline anchors |
| Old list | 10 weeks: skipped (`CertVerifier.cpp:316`) | 70 days: treated as met (`:184`) | 70 days: fails open (`PolicyImpl.java:40`) |

"Good today" is Google's `qualified`, `usable` or `readonly`. upki enforces no CT (`FAQ.md:214`).

## 4. The list

### 4.1 Source

Mozilla Remote Settings, `security-state/ct-logs`, as the spec plans (`revokt-spec.md:1266`): 89 records, 45 KB, signed
like our other collections. It is made for CRLite; Firefox compiles in a list generated from Google's.

It lacks a log's state and retirement time. The publisher calls retired logs admissible
(`moz_kinto_publisher/main.py:1100-1104`), and `admissible` is true for all 89. `crlite_enrolled` starts `true` and the
script never changes it (`:1130`, `:1216-1218`), so `false` is a person's decision. Four logs have it: two decoys of
different operators ("Bogus placeholder log…", "Bogus RFC6962 log…"), and Sectigo's `Mammoth2026h2` and `Sabre2026h2`.

### 4.2 Which logs count

**A log counts when `admissible` and `crlite_enrolled` are both true; no other log counts for anything.** So one good
log plus a decoy fails.

Measured over every pair of listed logs, for a short-lived certificate with new SCTs: 3,219 pairs pass here. The browser
rule on Google's list refuses 222 of those, each with one of three logs named below, and accepts 136 that fail here,
each with a Sectigo log.

- **The Sectigo logs change nothing real.** They are read-only since 2025-09-18, so a certificate with their SCT was
  issued before that, for at most 398 days (Baseline Requirements §6.3.2). All expired by 2026-10-21.
- **Corpus:** `revokt-corpus` `ct-seed`, final certificates with an issuer in Mozilla's intermediates bundle. As of
  2026-12-27, 29,640 are unexpired; this rule and the browsers' agree on each: 29,616 pass, 24 have no SCTs. No
  certificate used the four logs. The corpus is not from real sites.

**What stays looser than browsers:**

- A retired log counts while Mozilla keeps it enrolled: today `Oak2026h2` (retired 2026-02-28), and `Sycamore2026h2` and
  `Willow2026h2`, which Google dropped on 2026-12-24 and 2026-12-23. All three have one operator, so a set still needs
  another log.
- Operators are today's, not those of the SCT's time.
- New logs are enrolled by default. Google serves clients it identifies as enforcing CT a frozen list with two logs
  whose private keys are public (ct-policy thread `qY3aOKr5-sU`). In `ct-logs` they would count, and revokt could not
  tell. None is labelled so today.

**Stricter:** a log that Mozilla un-enrols stops counting for old certificates too.

### 4.3 Reading a record

Fields read: `key`, `logID`, `operator`, `admissible`, `crlite_enrolled`, `tiled`. The changeset is refused
(`SCHEMA_REJECTED`, the old generation stays) when it has no records, a field is missing or mistyped, a `logID` is not
the SHA-256 of its `key`, or a `logID` appears twice. Only `tiled` may be absent (`false`): Mozilla's schema does not
require it. A `key` must be exactly one well-formed SPKI, and one that names P-256 must be the 91-byte uncompressed
form; else the changeset is refused too. Any other key type loads as *not checkable* (§6.3), or the first ML-DSA log
would freeze the list.

### 4.4 Sync and freshness

`OneCrlDatasetSync` is the template: a generation file alone, segment `ct-logs/all/`, `LAST_VERIFIED_POLL`, the same
rollback guard. `CT_LOGS` goes last in `SYNC_ORDER`; `MozillaRemoteSettings` maps it to `ct-logs` by default.

**The list is usable while `age < 70 days`; at exactly 70 days it is not**, as in Chrome (`:184`). Age is `now` minus
the last verified poll, or 0 when the clock is behind.

Chrome ages the list by its own date. `ct-logs` was 44 days old by its signed time and still current, so a signed-time
limit would reject working installations. The cost: the poll time is unsigned, so whoever can replay an old signed
changeset keeps it "fresh" until the signer's certificate expires, as for the preload set (`intermediates.md:149-150`).
Only a verified poll of `ct-logs` itself renews an unchanged list.

The list can go stale while CRLite is current, for example when its changesets are refused.

## 5. Where the rule runs

CT is a reported-path rule (evaluation.md §1): it reads `Verdict.path` in its own `guarded` block after CRLite's
(`Evaluate.kt:258-260`) and never changes it. When the shadow reuses the enforced path (evaluation.md §6), it reuses the
CT answer. When it chooses its own, it computes its own answer and shares only a cache of **signature answers**, keyed
by the SCT bytes, the delivery and, for an embedded SCT, the issuer key hash. A cached answer still costs budget.

The issuer is the second certificate of the reported path, as in Firefox (`CertVerifier.cpp:399`), and its hash is
`PathMatchCertificate.spkiHash`.

## 6. Judging the SCTs

### 6.1 Reading

`SctList.kt` stays as it is for CRLite. A second reader runs over the same bytes, held by `PathDecision.parses[0]`:

- **Embedded framing:** the extension's value is exactly one DER OCTET STRING holding the list, or it is ignored.
- **List:** every length must fit exactly. An empty list or item, or bytes after the list, and the whole list is
  ignored, as in Chrome (`ct_serialization.cc:251-264`). Firefox keeps earlier items.
- **Item:** version 0 and no bytes after the signature, or the item is ignored. Firefox accepts them; the corpus has
  none.
- **Two SCT-list extensions:** both ignored. Firefox refuses the certificate (`pkixcert.cpp:301`).
- **Log extensions:** for a `tiled` log they must parse and hold exactly one `leaf_index` (type 0) of 5 bytes. Other
  types are allowed. For other logs they are only signed over.
- **Time:** unsigned 64-bit, at most `now`, compared unsigned: above `Long.MAX_VALUE` is the future. Chrome allows 60
  seconds more.

### 6.2 What the log signed

RFC 6962 §3.2: version 0, signature type 0, the timestamp, the entry, the u16-prefixed SCT extensions. The entry is:

- **TLS SCT:** type 0 and the leaf's DER with a u24 length.
- **Embedded SCT:** type 1, the issuer key hash, and the u24-prefixed *precertificate TBS*: the leaf's TBS without its
  SCT-list extension. All other bytes stay, but the lengths of `[3]`, its SEQUENCE and the TBS are rewritten in minimal
  form. If no extension remains, `[3]` goes too (Firefox `CTObjectsExtractor.cpp:166-311`). It verified all 81,559 SCTs
  from listed logs in the corpus.

### 6.3 Checking

Each list is read in wire order. For each item the first line that matches decides, so an item with several problems has
one answer, and only an item that could otherwise count becomes *unjudged*:

1. the same bytes as an earlier item of this list: **ignored**;
2. it does not decode, or its version is not 0: **ignored**;
3. its log is unknown or does not count (§4.2): **ignored**;
4. its time is in the future, a `tiled` log's `leaf_index` is wrong, or it is embedded and the path has one certificate,
   so no issuer: **ignored**;
5. its log's key is not P-256: **unjudged**, `LOG_KEY`. No listed log has one today;
6. it does not name SHA-256 (4) with ECDSA (3): **ignored**;
7. it is embedded and the issuer cannot be read: **unjudged**, `ISSUER`;
8. this list has already used its 32 signature checks: **unjudged**, `BUDGET`;
9. the check, which costs one: `VERIFIED` is **good**; `INVALID` with no error is **ignored**; `UNSUPPORTED` or a throw
   (`INVALID` *with* an error, `Classified.kt`) is **unjudged**, `VERIFIER`.

The embedded and the TLS list each have their own 32; the most seen in one certificate is 13 SCTs.
`JcaSignatureVerifier` alone would also accept P-384 keys, hence line 5.

### 6.4 The policy

`meets(set)` is true when either holds:

1. its TLS SCTs come from at least 2 logs and 2 operators;
2. its embedded SCTs come from at least N logs and 2 operators. N is 2 when `notAfter − notBefore` is at most 180 days,
   else 3, and 3 when a date is missing or `notAfter` is before `notBefore`.

This is Firefox's policy without retirement.

### 6.5 The decision

The first row that matches answers.

| # | Condition | Status | Fires |
|---|---|---|---|
| 1 | no reported path, or no clock | none | nothing: the path's rule or `ENGINE_ERROR` speaks |
| 2 | an MTC path (the function of [merkle-tree-certificates.md](merkle-tree-certificates.md) §6) | none | nothing |
| 3 | the anchor's origin is `ADDED` (evaluation.md §5) | none | nothing |
| 4 | no configured source provides `CT_LOGS` | none | nothing (§7.2) |
| 5 | no list, and it is `pending` | none | nothing: CT **accepts**, like `NO_DATA` |
| 6 | no list, or it is 70 days old or more | `LIST_UNUSABLE` | `CT_LIST_UNUSABLE` |
| 7 | `meets(good)` | `MET` | nothing |
| 8 | `meets(good + unjudged)` | `SCT_NOT_JUDGED` | `CT_UNVERIFIED` |
| 9 | the caller did not say which SCTs came by TLS | `TLS_SCTS_NOT_OBSERVED` | `CT_UNVERIFIED` |
| 10 | otherwise | `NOT_MET` | `CT_NOT_MET` |

- **Origin:** `UNKNOWN` counts as `SYSTEM`, a preload-ended path included. The preload set plays no part.
- **Row 8** takes all unjudged SCTs together. A spent budget that could matter is never `CT_NOT_MET`. With over 32 SCTs naming
  real logs an attacker can turn `CT_NOT_MET` into `CT_UNVERIFIED`, never into `MET`.
- **Row 9:** unseen TLS SCTs could have met the policy. **revokt's trust managers get none of them, so `CT_NOT_MET` never fires
  there**; too few SCTs is `CT_UNVERIFIED`.
- Any other throw is `ENGINE_ERROR`.

## 7. Rules and presets

### 7.1 First outcomes

| Rule | Class | Exemptable | `DEFAULT` | `STRICT` | `BasicReason` |
|---|---|---|---|---|---|
| `CT_NOT_MET` | `EVIDENCE` | by an explicit `exempt()` | allow | **reject** | `UNSPECIFIED` |
| `CT_UNVERIFIED` | `NON_ANSWER` | yes, `exemptAnchors` included | allow | **reject** | `UNDETERMINED_REVOCATION_STATUS` |
| `CT_LIST_UNUSABLE` | `NON_ANSWER` | yes, `exemptAnchors` included | allow | **reject** | `UNDETERMINED_REVOCATION_STATUS` |

**Why a third rule.** In a trust manager `CT_UNVERIFIED` is CT's whole enforcement. If an outage fired it too, an app
that allows it to survive outages would also accept too few SCTs. Now it allows `CT_LIST_UNUSABLE` alone. The
alternative, a reason on the finding and an exemption helper, needs CT data in `ExemptionContext` and a new `Exemption`
function, and counts outages and bad certificates together. A rule needs one row and has its own counters.

The spec has the first two after one allowing minor (`:1416-1417`). The minor is dropped: CT ships before 1.0, `STRICT`
already rejects sites with no embedded SCTs (`NO_SCTS`), and no measured certificate had some but too few. To look
first, an app rejects only in its `shadowPolicy`.

`CT_NOT_MET` becomes exemptable, unlike in the spec. Where the platform does not mark its roots, CT applies to a private CA, and
`exemptAnchors` skips evidence rules (`PolicyForm.kt:68`).

### 7.2 `STRICT` without the list

`MozillaRemoteSettings` brings the list by default. An app with only a seed or its own sources has none and **gets no
CT: nothing fires**, as for an unconfigured `ONECRL` today. `validate()` then gives a `WARNING`, the new
`DiagnosticCode.CT_REJECTS_WITHOUT_LIST`, if a CT rule rejects. `STRICT`'s documentation must say so.

No preset requires `CT_LOGS`: `NO_DATA` would then reject private hosts too, and `NO_DATA_REJECTS_WITHOUT_LOCAL_DATA`,
an `ERROR`, would stop every enforcing `STRICT` app, as the list has no seed.

### 7.3 When the first sync fails

While the start task runs, CT is `pending` and **accepts**. If it ends without a list, `STRICT` rejects every public
site with `CT_LIST_UNUSABLE` until a later sync brings one, so the same site can pass and then fail. Sites under an
`ADDED` anchor keep working. An app that must work without Mozilla's server allows `CT_LIST_UNUSABLE`, and accepts that
whoever keeps blocking the sync switches CT off for it. See decision 3.

## 8. API additions

```kotlin
Rule.CT_NOT_MET(EVIDENCE, Layer.CT, true)
Rule.CT_UNVERIFIED(NON_ANSWER, Layer.CT, true)
Rule.CT_LIST_UNUSABLE(NON_ANSWER, Layer.CT, true)
Layer.CT; Dataset.CT_LOGS; DiagnosticCode.CT_REJECTS_WITHOUT_LIST

// EvaluationRequest.Builder: the TLS extension's SCT list as received. Empty: none sent. Null, the default: not observed.
public fun tlsScts(list: ByteArray?): Builder

// Finding.Ct: absent when the layer did not run (rows 1 to 5).
public val status: CtStatus // growable: MET, NOT_MET, LIST_UNUSABLE, SCT_NOT_JUDGED, TLS_SCTS_NOT_OBSERVED
public val unjudged: Set<CtUnjudged> // growable: LOG_KEY, ISSUER, BUDGET, VERIFIER; empty when all were judged
```

- `tlsScts` copies its input and keeps the three states through `newBuilder()` and `equals`. Over 65,537 bytes, the most
  a list and its length can be, `build()` throws. A malformed list was observed, and is ignored.
- `unjudged` holds §6.3's reasons, whatever the status. Only `VERIFIER` adds a second finding: `UnsupportedAlgorithm`
  for `UNSUPPORTED`, `VerifierError` for a throw, which gains `where: Layer`.
- `SignatureVerifier`'s KDoc must say "the exact signed bytes", not a certificate's TBS.
- OCSP SCTs cannot be passed: Firefox calls them "very rare" (`CertVerifier.cpp:369`), and Chrome is dropping them.

## 9. Android

- **Android's own CT** does not exist up to API 35, is opt-in on API 36 and on by default from 37. It sees TLS SCTs, and
  its rejection is final. revokt still checks what it accepts: Android fails open on a missing or old list.
- revokt does not call the 5-argument `checkServerTrusted`: an app cannot read the TLS SCT bytes it needs.
- No platform CT API is used, so API 28 and up behave alike.

## 10. Tests

- **Precertificate TBS:** equal to a real logged precertificate's; the SCT extension in each position and alone.
- **Reader:** each case of §6.1; timestamps `now`, `now + 1`, `Long.MAX_VALUE + 1`. Fuzz targets for the TBS and the
  list, as `test-plan.md:1168` promises.
- **Signatures:** real SCTs from an RFC 6962 and a tiled log; wrong issuer; each signed field changed.
- **Classifier:** each line of §6.3 and each pair of lines on one item, the earlier one winning; malformed log keys.
- **Policy:** 180 days and one second more; bad dates; one operator; one log twice; a good log plus each decoy fails.
- **Decision:** each row of §6.5 and each neighbouring pair; two unjudged SCTs that meet the policy only together; near
  misses of the MTC predicate. Two invented SCTs naming P-256 logs give `CT_NOT_MET` when TLS was observed and `CT_UNVERIFIED`
  when not; allowing `CT_LIST_UNUSABLE` changes neither.
- **Budget:** 32 bad SCTs before two good ones give `CT_UNVERIFIED`, 32 copies of one do not; a full embedded budget
  leaves TLS untouched. Property: a set that would be `MET` without a budget is never `NOT_MET` with one.
- **Shadow:** paths to a `SYSTEM` and an `ADDED` anchor differ; another issuer key is checked anew.
- **Data:** each refusal of §4.3; one millisecond under 70 days, and exactly 70; a CRLite sync does not renew it; a
  failed first sync; the diagnostic.
- **Corpus** nightly, list and time pinned. **Devices:** API 28, 35, 36, 37, and a TLS-only server. What was built differs: the
  levels are the emulator matrix's, and `CtDeviceTest` calls the trust manager with an engine of its own and gives the evaluator the
  list, with no handshake. The TLS-only server is `TlsSctsTest`'s, on the JVM.

## 11. Work split

1. **List:** record reader and fuzz target; then **sync, store, freshness**.
2. **SCT reader and precertificate TBS:** pure functions, fuzz targets.
3. **Judging:** §6.3, `meets`, corpus test. After 1 and 2.
4. **The layer:** decision, rules, presets, diagnostic, shadow. After 3, evaluation.md's path and origin work, and the
   MTC path test (M5 step A).
5. **`tlsScts`**, devices, documentation. After 4.

## 12. Changes to the spec

- `:1416-1417`: no allowing minor; the third rule; `CT_NOT_MET` exemptable; "SCTs unverifiable" becomes "could not be judged";
  OCSP is dropped.
- `ExemptionContext`'s KDoc promises "M3 SCTs": dropped. `android.md:78` loses "before M3".

## 13. Decisions

**Decided by the maintainer, 2026-12-27:** M3 stays, it uses Mozilla's `ct-logs`, and nobody is to be contacted. Known
then: Google says its own lists "may not be used to facilitate CT enforcement in TLS clients other than Chrome without
explicit written permission from Chrome's CT team" (googlechrome.github.io/CertificateTransparency/log_lists.html).
`ct-logs` is Mozilla's signed copy. We found nothing on whether the condition follows it. revokt never fetches Google's
list.

**Open:**

1. **Do the three rules reject in `STRICT` from the first release?** Firefox and Chrome enforce CT for everybody.
   *Options:* (a) yes; (b) one allowing release. *Recommendation:* (a), §7.1.
2. **An old or missing list in `STRICT`.** Firefox, Chrome and Conscrypt stop enforcing. *Options:* (a) reject; (b) stop
   too. *Recommendation:* (a): (b) lets whoever can block the sync switch CT off.
3. **Put the list in the seed?** Browsers ship theirs in the program. It would cover a failed first sync, but needs
   `seedFormat` 3, and seed data ages from its signed time, already 44 of 70 days. *Options:* (a) no seed; (b) a seed.
   *Recommendation:* (a), until a consumer reports the problem.
4. **May `CT_NOT_MET` be exempted?** Firefox and Chrome let an administrator exclude hosts and keys (`CertVerifier.cpp:329-331`,
   `chrome_require_ct_delegate.cc:181-184`). *Options:* (a) by `exempt()`, like `ONECRL`; (b) never, as in the spec.
   *Recommendation:* (a), §7.1.

<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Per-anchor distrust dates (M4)

Status: built; the rules are the spec's §4.2 and onecrl.md §3. This is the design, not normative; B204 and B206 to B209 say where
the build differs. Path selection, incomplete tests, anchor origin and the shadow are
[evaluation.md](evaluation.md)'s. Section numbers are [the spec](../spec/revokt-spec.md)'s unless they name another
file.

Sources, read on 2026-12-27: NSS `b6ab982f`, Firefox `75dd3802`, Chromium `28653eed`, OpenJDK `946c7a77`, AOSP
`ca-certificates` release branches, and that day's CCADB reports. Not read: Apple's and Microsoft's programs, and the
stores of shipped devices.

## 1. The problem

When a browser stops trusting a CA, it often keeps the certificates already issued and refuses new ones: "trust this
root only for certificates issued up to date D". A platform store holds a root or does not. `DISTRUST_AFTER` adds the date.

It matters most on Android. AOSP's `main` store still holds 14 of the 33 roots that Mozilla has dated since 2020. A
current JDK already rejects Entrust, Symantec, Camerfirma and Chunghwa by itself (`java.security:1480-1512`).

It does not protect against:
- **A CA that backdates.** The date compared is the leaf's `notBefore`, which the CA writes. A stolen CA key, or a
  broken algorithm, lets anyone do the same; [policy.md](policy.md) covers the second.
- **A root removed with no date.** Absence is never distrust: a private CA is absent too, and AOSP's Android 14 store
  reaches SwissSign RSA TLS Root CA 2022 - 1 only through a root NSS no longer trusts for servers (CCADB `288b4a9f`).
- **A chain whose anchor revokt cannot see** (§4).

A root that must be refused whatever the date belongs in OneCRL, which tests anchors and reaches apps by sync.

## 2. What the references do

| | Compared | Locally trusted root | Reaches users by |
|---|---|---|---|
| Firefox | leaf `notBefore <= D`, for the root's exact bytes (`NSSCertDBTrustDomain.cpp:1186-1287`) | exempt (1346-1363) | a Firefox release |
| Chrome | verified SCT times; `notBefore` supported, unused (`cert_verify_proc_builtin.cc:899-1021`) | exempt (1024-1029) | a signed component |
| OpenJDK | leaf `notBefore`, or everything, for the root's fingerprint (`ChunghwaTLSPolicy.java`, `EntrustTLSPolicy.java`) | not exempt | a JDK update |

webpki and Conscrypt's `TrustManagerImpl` have none. No Remote Settings collection carries one.

Current cases, from `certdata.txt`. "Set" is the date of the NSS commit.

| Root | SHA-256 | D (UTC) | Set |
|---|---|---|---|
| Entrust 2048, G2, EC1 | `6dc47172`, `43df5774`, `02ed0eb2` | 2024-11-30 23:59:59 | 2024-11-15 |
| Izenpe.com | `2530cc8e` | 2026-04-15 23:59:59 | 2026-09-08 |
| Firmaprofesional | `57de0583` | 2026-08-06 07:01:00 | 2026-11-05 |
| DigiCert Trusted Root G4 | `552f7bdc` | 2026-09-14 23:59:59 | 2026-11-13 |
| emSign Root CA - G1 | `40f6af03` | 2026-11-16 23:59:59 | 2026-11-05 |

- **Dates disappear.** 26 of the 33 roots have left the file, their dates with them.
- **Dates can be retroactive**, as Izenpe's was.
- **Stores hold other certificates for the same key.** AOSP's Android 10 and 12 stores hold only an earlier
  Firmaprofesional certificate (`04048028`).

## 3. Data

**Source: NSS `certdata.txt`**, the file Firefox compiles in. CCADB's report is unsigned and disagrees with it: that
day it showed DigiCert Trusted Root G4 without a date or website trust, and a date for Entrust G4 that NSS does not
have.

**The file** is `/revokt/distrust.json`, a second resource in the `revokt-denylist` jar. It cannot be a member of
`denylist.json`, because the loader refuses unknown members (`DenylistFile.kt`, `MEMBERS`).

```json
{"distrustFormat":1,"date":"2027.01.04",
 "inputs":[{"name":"nss","commit":"<40 hex>","sha256":"<64 hex of certdata.txt>"},
           {"name":"history","sha256":"<64 hex of distrust-history.json>"}],
 "anchors":[{"spkiSha256":"<64 hex>","distrustAfter":1776297599}]}
```

**Matching is by key**: the SHA-256 of the root's SPKI TLV, as the denylist does. The references match the certificate
because each ships its own copy. revokt reads someone else's store.

### Rules for the job

The output is a function of two inputs: `certdata.txt` at a commit, and `data/denylist/distrust-history.json`, a
reviewed file in revokt's repository. When a rule below fails, the run reports it and the jar keeps the previous
`distrust.json`, so a denylist update still ships.

1. **Dates.** `CKA_NSS_SERVER_DISTRUST_AFTER` is either `CK_BBOOL CK_FALSE` or 13 ASCII bytes `YYMMDDHHMMSSZ`. The
   year is `20YY`. A `YY` of 50 or more, an impossible calendar date, a second of 60 or any other form fails the run.
   `distrustAfter` is that instant in whole seconds since the epoch.
2. **Which roots.** Every root with a server date, whatever its trust bits. Entrust's server trust is off and its
   dates remain.
3. **Several certificates with one key.** Equal dates give one entry. Different dates, or a date on one and undated
   server trust on another, fail the run.
4. **The history file** has two lists. Each entry holds `spkiSha256`, `distrustAfter`, `nssCommit` and a one-line
   `reason`.
   - `departed`: roots no longer in `certdata.txt`. `nssCommit` is the last commit that held the date. The first
     version has the 26 roots, made by a script that walks NSS's history.
   - `corrections`: the maintainer's override for a key, applied last. A null date removes the entry. A further member, `answers`, is
     the date it corrects, null for none.
5. **Conflicts fail.** A `departed` key found in `certdata.txt` again, a key twice in one list, a correction that
   changes nothing or one that `answers` another date than today's fails the run, so neither list goes stale.
6. **Against the previous release**, verified by its attestation as the denylist job does. A key that is gone or a
   date that is later fails the run, unless `corrections` names it or `departed` now holds the same date. So when NSS
   drops a dated root, a person moves it to `departed`. An earlier date or a new key passes.
7. **Release** when either file's entries differ. The attestation predicate becomes version 2 and names both files.
   onecrl.md §3's "a jar holding only" and its packaging test change with it.

**Dates do not expire.** They stay in force for as long as the app ships the file, however old. An old file only
misses new dates and corrections. So there is no staleness entry.

### Rules for the loader

It follows onecrl.md §3: read once in `start()`, before the lifecycle flip, never stored or synced. The file is
refused whole when:
- it is over `MAX_JSON_BYTES`, is not JSON, or does not have exactly the four members;
- `distrustFormat` is not the integer 1, or `date` is not a calendar `YYYY.MM.DD`;
- `anchors` is empty, or an entry is not an object of exactly the two members;
- a `spkiSha256` is not 64 lowercase hex, or is not above the one before it;
- a `distrustAfter` is not an integer from 1 to 253402300799, the end of year 9999, so milliseconds cannot overflow.

A refused file gives the sticky warning `SEED_UNREADABLE` with `dataset = DISTRUST_AFTER`, and no generation. An absent one
gives neither, since older jars lack it. The two files load, fail and count as a local source independently.

**A forged file** can add hits, so reject chains, or leave hits out, which returns the app to the platform's answer.
By moving the reported path it can also bring an exemption by anchor into play (evaluation.md §7). As for the
denylist, revokt does not check the attestation at run time; whoever bundles the jar does.

## 4. Evaluation

`DISTRUST_AFTER` is a path rule. For a path that ends at an anchor:

- **hit** when the anchor's key is in `anchors` and the leaf's `notBefore`, in milliseconds, is greater than
  `distrustAfter * 1000`. Equal is clean. `DerTime` keeps milliseconds, so half a second after D is a hit. A null
  `notBefore` is a hit (test-plan.md §9.2);
- **clean** when the key is not listed, or the date is not passed;
- **incomplete** when the anchor's key or the leaf cannot be read.

Only the anchor is tested, as in every reference. A dated root cross-signed by an undated anchor gives a clean path.
An unreadable certificate between the two does not matter: a hit stands, and the other rules report the gap. The hit
is a `PathHit` with the anchor's `certSha256` and a null `recordId`.

### When the anchor is not visible

| Path state | `DISTRUST_AFTER` | `DEFAULT` | `STRICT` |
|---|---|---|---|
| Ends at a preload certificate | incomplete | allow | reject |
| The anchor or the leaf on the reported path cannot be read | incomplete | allow | reject |
| No path | no answer: the path's own rule speaks | as today | as today |

- An incomplete test on the reported path fires a new rule, `DISTRUST_AFTER_UNCHECKED`.
- **`DEFAULT` allows.** The platform accepted the chain, a dated root is rare, and nothing says this chain has one.
  Rejecting would break goal 3 for honest chains.
- **`STRICT` rejects.** It already refuses what it cannot evaluate, and a CA with a dated root could shape its chains
  to hide the anchor.
- **No path fires nothing new.** `NO_ISSUER` already rejects in `STRICT`. A second rule would only break the
  enterprise recipe that exempts it.
- **Names are never used.** An issuer name proves nothing about who signed.
- Residual for §10: in `DEFAULT`, a chain whose anchor revokt cannot see escapes the date.

With no `DISTRUST_AFTER` generation neither rule fires.

## 5. What it costs: old stores and cross-signed roots

A browser stops at its own copy of a new root. An old platform store may lack that root and reach an older, dated one
that cross-signed it. I looked for every such case in CCADB: live, unrevoked server CA certificates issued directly by
any of the 33 roots, whose key also leads to a root NSS trusts with no date. There are 40 certificates, and **one
case**.

**SSL.com TLS RSA Root CA 2022, cross-signed by Entrust Root CA - G2** (`aac42585`, valid to 2030-12-06). It is live:
`revokt-corpus`'s random CT sample has 44 leaves from one of the CAs below it, all issued after D. AOSP's
`ca-certificates` for Android 10, 12 and 14 lack the SSL.com root and hold Entrust G2; Android 16 has both. The JDK 27
store has the SSL.com root.

**The re-walk already solves it when the preload is loaded.** Mozilla's intermediates (the corpus snapshot of
2026-10-25) hold another certificate for the same root, issued by SSL.com Root Certification Authority RSA
(`336cd76b`, valid to 2040-02-15). All three old stores hold that issuer, and `openssl verify` accepts `336cd76b`
against each. After the hit on Entrust G2, the re-walk should go through it to an undated anchor. I have not run
revokt on it; §8 has the test.

What remains is an app with the distrust file and no `INTERMEDIATES` generation, on Android 14 or older, talking to a
server that sends the Entrust cross-certificate and not another one. The two servers I tried under this root
(`www.ssl.com` and SSL.com's test site) send the self-signed root instead. Others may not.

**Found while building:** this search kept only certificates that CCADB marks for server authentication, and CCADB leaves the
mark blank under a removed root. With those counted there are 79 certificates and three cases; core §4.2 lists them.

So an exception for Mozilla's keys is not worth having. The narrowest fix, if a real server turns up, is to ship
`336cd76b`'s DER as one named extra candidate for the re-walk: it must verify like any other certificate, so it can
only find a real path. That is decision 3.

The search is kept as a script, run in review whenever a key is added.

## 6. Rules and first outcomes

| `Rule` | Class | Layer | Exemptable | `DEFAULT` | `STRICT` | `BasicReason` |
|---|---|---|---|---|---|---|
| `DISTRUST_AFTER` | `EVIDENCE` | `DISTRUST_AFTER` (L5) | by an explicit `exempt()` | reject | reject | `UNSPECIFIED` |
| `DISTRUST_AFTER_UNCHECKED` | `UNEVALUABLE` | `DISTRUST_AFTER` | yes | allow | reject | `UNDETERMINED_REVOCATION_STATUS` |

**Reject from the first release.** M4 ships before 1.0, so the contract allows it. Browsers and the JDK already
enforce such dates; the data comes only with a jar the app chose. An app cannot observe the dates first while it
enforces: `ENFORCE` refuses a policy that lowers an evidence rule below its preset. It can look before it updates the jar, on an
instance under `OBSERVE`.

- Existing `revokt-denylist` users get the dates with an ordinary update, so the release notes lead with that.
- `exemptAnchors` never covers `DISTRUST_AFTER`, since it skips evidence rules. `DISTRUST_AFTER_UNCHECKED` joins `NO_ISSUER` in
  the set it skips for having no anchor to match.
- **The date applies whatever the anchor's origin.** Browsers exempt a root the user added. `ADDED` is not the same:
  an app's own bundle of public roots gets it too, and there the date should apply. An operator who means it writes
  `exempt(Rule.DISTRUST_AFTER, Exemption.anchorCertIn(...))`.
- Neither preset requires the dataset.

## 7. API and internal changes

```kotlin
enum class Rule    { /* EVIDENCE */ DISTRUST_AFTER; /* UNEVALUABLE */ DISTRUST_AFTER_UNCHECKED }
enum class Layer   { DISTRUST_AFTER }
enum class Dataset { DISTRUST_AFTER }
```

- No new class, finding or builder method. `Finding.Path` with a null `anchorCertSha256` already shows a missing anchor.
- The "distrust record" that §4 plans for `ExemptionContext` is dropped: `path.anchorCertSha256` is enough.
- Internal: `notBeforeMillis` on `PathMatchCertificate` (`Cert` has it, `MatchKeys` drops it), and the matcher.
- Nothing differs on Android except the stores. Cost: one set lookup per path, and a file of about 4 KB.

A date needs an NSS commit, the weekly job, the app's update and the user's: slow, but fit for a planned phase-out.

## 8. Tests

- `DistrustMatchTest`: one millisecond before D, at D, and one after; a null date; the earlier Firmaprofesional
  certificate.
- `DistrustPathTest`: one dated and one undated anchor, in both orders; walked, platform, fallback and `verifiedPath`;
  an anchor leaf; an unreadable intermediate with a hit; a one-certificate platform path.
- `DistrustUncheckedTest`: every row of §4's table in both presets, and with no generation.
- `DistrustOldStoreTest`: the SSL.com case on the Android 14 store, with and without the preload.
- `DistrustLoadTest`: each refusal of §3; each file broken while the other loads.
- `DistrustJobTest`: recorded inputs to exact output; each failing rule of §3.
- The properties of [evaluation.md §7](evaluation.md#7-what-can-and-cannot-be-promised), and `RuleGoldenTest`.
- Corpus: leaves under a dated root, counted before and after its date.

## 9. Work split

Needs evaluation.md §9 first.

1. `notBeforeMillis` on both kinds of path certificate.
2. The history file, its script, the `certdata.txt` parser, the job, predicate version 2 and onecrl.md §3's contract.
3. The loader and `Dataset.DISTRUST_AFTER`.
4. Both rules, the matcher and the old-store test.
5. The spec: §5.1's "`DISTRUST_AFTER`-unevaluable", §8's rows, §10's residual, and the exemption recipe.

## 10. Open decisions

Each recommended answer was taken (B199 to B203, for the maintainer to confirm).

1. **Whose dates.** Mozilla's (recommended). Chrome's are signed and arrive fast, but need verified SCTs, assume
   Chrome's own store, and constrain 44 roots, some undated at Mozilla. SCT dates wait for the CT design.
2. **An anchor revokt cannot see.** Allow in `DEFAULT` and reject in `STRICT` through `DISTRUST_AFTER_UNCHECKED`
   (recommended, §4); or allow in both, which needs no rule and leaves `STRICT` a silent gap.
3. **The SSL.com case without the preload.** Accept and document it (recommended), or ship the one extra certificate
   (§5).
4. **First outcome.** Reject in both presets from the first release (recommended, §6), or one release in the shadow
   only.
5. **A dated root that NSS drops.** Hold the file until a person records it (recommended), or carry it over
   automatically, which makes the output depend on the previous release.

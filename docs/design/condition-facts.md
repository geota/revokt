<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# More facts for conditions, and exemptions in CEL

Status: a design, not normative (issues #81 and #84). The facts of §2 were approved on 2026-12-28. All steps
of §9 are built, with §8's recommended answers (B230 to B237, B260 to B263, B270 to B274, B280 to B287); spec §4.1 is normative for conditions and §4.3 for exemptions. It extends
[policy.md](policy.md), whose rules, path selection and rollout stay. Section numbers are this note's unless they name another
file. "Spec" is [the spec](../spec/revokt-spec.md), and its §4.2 is M4's.

## 1. What it is for

| An app wants to | Condition, true means distrusted |
|---|---|
| block one CA key today, before a list has it | `cert.spkiSha256 == "<hash>"` |
| stop trusting a CA for certificates issued after a date | `!cert.isIssuer && root.spkiSha256 == "<hash>" && leaf.notBefore > timestamp("2026-12-31T23:59:59Z")` |
| the same for an intermediate, under any root | `cert.spkiSha256 == "<hash>" && leaf.notBefore > timestamp("2026-12-31T23:59:59Z")` |
| refuse short RSA keys | `cert.key == "RSA" && cert.rsaBits < 2048` |
| limit a certificate's lifetime | `!cert.isIssuer && root.isSystem && leaf.lifetimeSeconds >= 17280000` |
| accept only two roots for its API | `!cert.isIssuer && host.dns == "api.example.com" && !(root.spkiSha256 in ["<hash>", "<hash>"])` |
| keep a private root inside its own domain | `!cert.isIssuer && root.spkiSha256 == "<hash>" && !dnsWithin(host.dns, "corp.example")` |
| spare a private root from one part of a condition | `cert.isIssuer && cert.key == "EC_P256" && root.spkiSha256 != "<hash>" \|\| cert.key == "RSA" && cert.rsaBits < 2048` |

`!cert.isIssuer` in a condition about the leaf or the host gives one finding, not one per certificate on the path.

## 2. The facts

| Fact | Type | Condition | Exemption | Value |
|---|---|---|---|---|
| `cert.key`, `cert.isIssuer`, `root.isSystem` | | yes | no | as today (policy.md §3), but `root.isSystem` is unknown on a path whose root is not placed (below) |
| `cert.spkiSha256` | string | yes | no | SHA-256 of the certificate's whole `SubjectPublicKeyInfo` |
| `cert.rsaBits` | int | yes | no | significant bits of the RSA modulus |
| `leaf.notBefore` | timestamp | yes | no | the start of the first certificate's validity |
| `leaf.lifetimeSeconds` | int | yes | no | its `notAfter` minus its `notBefore` |
| `root.spkiSha256` | string | yes | no | SHA-256 of the root's whole `SubjectPublicKeyInfo` |
| `host.dns` | string | yes | yes | the DNS name the app connects to |
| `dnsWithin(host.dns, "corp.example")` | bool | yes | yes | true for `corp.example` and every name that ends in `.corp.example` |
| `root.certSha256` | string | no | yes | SHA-256 of the reported path's root certificate |
| `path.platformOnly` | bool | no | yes | the path's reason is `PLATFORM_ONLY` |

**Key hashes.** A hash names one encoding of a key. The same key encoded in another way has another hash, so list each known one.
A condition blocks a root's key, however often its certificate is reissued. An exemption trusts one certificate, as `anchorCertIn`
does, so a renewed root needs a new decision.

**`cert.rsaBits`** covers the three RSA identifiers of `KeyAlgorithmReader`. No reader today does: `StrictDer` checks two of them
and `KeyabilityKey` one. It needs its own, with a fuzz target, and the bit count that is private to `X5uFloor`.

**Times.** Both leaf facts are whole seconds, read in the strict form of spec §9.2. A time in any other form is unknown, but a
condition never meets one: such a leaf is `NOT_DER`, or `PARSE_FAILED` when the field has another type. The CA writes `notBefore` and can backdate it. After a key compromise,
block the key with no date. The CA/Browser Forum counts both end seconds of a lifetime, so more than its 200 days is `>=
17280000`, not `>`.

**The root.** `root.spkiSha256` and `root.certSha256` are known when the path ends at an anchor that M4 can place (spec §4.2,
`placedAsRoot`): one of the snapshot by name and key, or a certificate whose subject and issuer are one name and whose own key
verifies it. The walker's and the PKIX fallback's paths always do. They are unknown above a preload certificate, and on a path from
the platform or the caller whose last certificate is not placed: its real root may have been left out. Every path already carries
this check; for a path from the platform or the caller it runs only when asked, today for the distrust dates.

**The host** is host' (spec §5.1), so it is lowercase and has lost one trailing dot. It never comes from a certificate.

| host' | `host.dns` |
|---|---|
| a complete IPv4 or IPv6 address, read by a strict parser | no DNS name: equal to no literal, within no suffix |
| ASCII labels of letters, digits, `-` and `_`, each 1 to 63 long, 253 in all, the last one not a number | that name |
| missing, not ASCII, or anything else, such as `api.example.com:443` or `1.2.3` | unknown |

- **A condition on the host judges a handshake, not a request.** revokt's bindings give every host its own
  (spec §5.1 "Shared connections").
- **A condition on host and root judges revokt's path.** On the JVM, and over Android's plain delegate, the platform does not say
  which root it used (spec §10 residual 20).

## 3. Unknown, and not there

**revokt cannot tell: unknown.** revokt tries every value the fact can have and distrusts the certificate if any of them does.
One rule for all facts, the one today's `EC_UNNAMED` and unknown root origin already follow.

- One fact has one value in the whole expression. So `host.dns == "a.example" && host.dns != "a.example"` never matches.
- `Finding.DistrustedCertificate` gets `restedOnUnknown`: true when some value tried would not have distrusted the certificate.
- An unknown host is the same on every path. A match that holds whatever the root is cannot be cleared by another path. A condition that needs the host can reject
  every call that carries none: the 2-argument `checkServerTrusted`, `Revokt.evaluate(chain)`, an `SSLEngine` without a peer host.
- An author cannot ask whether a value is known and cannot give a default. Either would be a way to pass what revokt could not
  check.

**When a value is absent.** None of the approved facts needs a CEL optional:

| Absent | What it is | A condition | An exemption |
|---|---|---|---|
| RSA length of a key that is not RSA | does not exist | needs a `cert.key == "RSA"` guard | has no such fact |
| host missing or not usable (§2) | unknown | strict side: distrusts if any value would | not granted on it |
| a value that cannot be read | unknown | the same | not granted on it |
| a root missing or not placed | unknown | the same | not granted on it |

`RevoktCel.compileDistrustCondition` checks the guard: it refuses a condition whose answer for a key that is not RSA depends on `cert.rsaBits`, and
says what to add. `parse` checks the same. An IP address is not absent: it is known to be none of the names (§2).

**What changes from today:**

| Case | Today | Here |
|---|---|---|
| Root origin unknown, or an unnamed curve | a match | the same, with `restedOnUnknown` when it applies |
| Root key unknown | no such fact | tried as every key |
| Host, a time or an RSA length unknown | no such fact | tried as every value |
| A certificate that was read, whose key's algorithm was not | `DISTRUST_CONDITION_UNCHECKED` | tried as every algorithm: a match, `DISTRUST_CONDITION` (§8 point 1) |
| A certificate that was not read, or one missing above a preload certificate or above a last certificate that is not placed (§8 point 2) | `DISTRUST_CONDITION_UNCHECKED` if any key in that position can match; above one that is not placed, the path counts as tested in full | `DISTRUST_CONDITION_UNCHECKED` over every value of every `cert.*` fact |
| No path, a path not in date, one the platform refuses, a throw | `DISTRUST_CONDITION_UNCHECKED` | the same |

When the distrust dates put another path in the report (spec §4.2 "Which path counts", 3), the rules of the path it replaces stay, and
`DISTRUST_CONDITION_UNCHECKED` must fire too unless both were tested in full. Today only the replaced one is checked (#646).

The line is whether a finding can name the certificate. `DistrustedCertificate.key` becomes nullable: null when the algorithm
could not be read.

**A hit on the leaf ends the search for another path** only if the leaf is distrusted for every value of every `root.*` fact.
Today's test, both values of `root.isSystem` (`PathRules.leafAlways`), is not enough once another path can have another root key.

## 4. One table, without CEL in the app

A condition compares a fact only with literals, so it can tell only a few groups of values apart. The compiler works out the
groups, evaluates the expression once for each combination and writes down the answers. The app finds each value's group and reads
one answer. It needs no CEL, no expression runs in a handshake, and Android needs nothing new.

**No CEL engine in the app for now.** A value or feature that cannot be cut into such groups would raise the question again:
comparing two facts, arithmetic, text patterns, or a loop over a list. It is decided then, and nothing is reserved for it.

| Fact | Its groups |
|---|---|
| `cert.isIssuer`, `root.isSystem`, `path.platformOnly` | false, true |
| `cert.key` | the names that share an answer; the group with `UNKNOWN` is the rest |
| the hashes | the hashes that share an answer; every other hash |
| `cert.rsaBits`, `leaf.lifetimeSeconds`, `leaf.notBefore` | the ranges between the numbers compared with |
| `host.dns` | the names and suffixes that share an answer; every other host |

- Values are whole numbers, so every comparison is a range: `> 5` starts one at 6.
- A host belongs to its exact name if that is listed, else to the longest suffix it is within, else to the rest.
- A list of blocked keys is one group, whatever its length.

**The format.** It replaces the present one. Nothing is released, so there is one layout and it keeps `conditionFormat` 1 and
`facts`
1. The guide's `p256-issuers`, and a blocked key, `<hash>` standing for 64 digits:

```json
{"conditionFormat":1,"facts":1,"expression":"cert.isIssuer && root.isSystem && cert.key == \"EC_P256\"","axes":{"cert.key":[["EC_P256"]],"cert.isIssuer":[false,true],"root.isSystem":[false,true]},"distrusts":"10"}
{"conditionFormat":1,"facts":1,"expression":"cert.spkiSha256 == \"<hash>\"","axes":{"cert.spkiSha256":[["<hash>"]]},"distrusts":"8"}
```

- `axes` holds each fact the answer depends on, in the order of §2's table. A string fact lists its groups, the rest left out and
  last. A number fact lists where each range but the first starts, times in epoch seconds. A suffix is written `*.corp.example`,
  and includes `corp.example`.
- `distrusts` has one bit per combination, the last fact changing fastest, as lowercase hex digits. The first bit is a digit's
  highest, and unused bits are 0. It holds the answers before §3's rule for unknown values.
- **The compiler writes the smallest table.** It joins groups that share all their answers, drops a name that changes nothing, and
  leaves out a fact that changes nothing. So two conditions with the same answers have the same table.

**What carries over from policy.md §3**: ASCII on one line in a fixed order, `parse` reading back what `toJson()` wrote, 4 KiB of
expression, 250 levels, 16 KiB of JSON, `expression` unread, classification by the condition's own `facts` version, equality by
table and not by expression, and the refusal of a condition that distrusts nothing or everything. `parse` also refuses:

- an unknown fact, a literal not in its form, an empty group, a value listed twice, numbers out of order;
- a table that is not the smallest, one whose length does not fit its axes, and an unused bit that is set;
- more than **16,384** combinations. The compiler counts before it joins groups and names the facts that cost most.

The 4 KiB hold about 60 hashes. A longer list of keys is data, not a condition.

## 5. The language

Added to today's: `<`, `<=`, `>`, `>=`, whole-number literals, `timestamp("…")` and `dnsWithin`. `RevoktCel.compileDistrustCondition` checks each
literal against the fact beside it:

| Beside | A literal is |
|---|---|
| `cert.key` | a `KeyAlgorithm` name, as today |
| a hash | exactly 64 lowercase hex digits |
| a number | 0 or more |
| `leaf.notBefore` | `timestamp("2026-12-31T23:59:59Z")`: a real date, whole seconds, `Z` |
| `host.dns`, `dnsWithin` | a DNS name as the first row of §2's host table has it, lowercase, with no trailing dot, `*` or IP address |

A fact that is not a bool stands only directly beside a literal, in a list test, or in `dnsWithin`. So two facts are never
compared with each other, and there is no arithmetic. All else of CEL stays refused.

## 6. Exemptions

An exemption in CEL says when a rule that fired is lifted. It says what the four shipped helpers of `Exemption` say, in one text
that an app can load as data:

| CEL | Kotlin |
|---|---|
| `host.dns == "a.example"` | `hostIn` |
| `dnsWithin(host.dns, "corp.example")` | `hostSuffixIn` |
| `root.certSha256 == "<hash>"` | `anchorCertIn` |
| `path.platformOnly` | `platformOnly()` |

| Case | Rules | Expression |
|---|---|---|
| A private CA that CRLite does not cover | `NO_SCTS`, `NOT_ENROLLED`, `ISSUER_UNKNOWN_TO_MOZILLA` | `root.certSha256 == "<hash>" && dnsWithin(host.dns, "corp.example")` |
| A company chain only Android could complete | `NO_ISSUER` | `path.platformOnly && dnsWithin(host.dns, "corp.example")` |

```kotlin
// revokt-engine: no CEL dependency
public class CompiledExemption private constructor(…) : Exemption {
    public fun toJson(): String
    public companion object { @JvmStatic public fun parse(json: String): CompiledExemption }
}
// revokt-cel
public object RevoktCel { @JvmStatic public fun compileExemption(expression: String): CompiledExemption }

builder.exempt(Rule.NO_ISSUER, CompiledExemption.parse(json))
```

- **The same table and language, with other facts.** Its first member is `exemptionFormat` and its answers are `exempts`, so
  neither type loads the other's text.
- **The strict side is the other one.** With an unknown value it exempts only if every value would.
- **It must name something.** `compileExemption` and `parse` refuse one that lifts a rule for a host and a root that are both not
  listed, whatever the path's reason. That refuses `path.platformOnly` alone, `host.dns != "a.example"` and `root.certSha256 !=
  "<hash>"`.
- **Its root is one M4 can place, for every rule.** `anchorCertIn` takes the path's last certificate as it is, for all but M4's
  rules. So the engine must hand a compiled exemption the placement, which `ExemptionContext` does not show. The cost: an intermediate that a
  `<domain-config>` trusts for one host cannot be exempted by `root.certSha256`, only by host.
- It reads the same `ExemptionContext` as `anchorCertIn`, already filtered for its rule. Where that shows no root, the root is unknown:
  an empty path, one that ends at a preload certificate, a path out of date, and the other cases spec §4.2 hides it in.
- What can be exempted does not change. `DISTRUST_CONDITION_UNCHECKED`, `REVOKED`, `DENYLIST` and `CRLSET` cannot. An exemption of `DISTRUST_CONDITION`
  still lifts the whole condition, so an exception for one root belongs in the condition (§1, last row).
- **#81 asked for the presented chain. It is left out.** A server can add any certificate to what it sends, a private CA's
  included, so "a presented certificate has this key" proves nothing.

## 7. Values that were refused

"Later" means it needs a use and a design of its own.

| Value | Verdict | Reason |
|---|---|---|
| `cert.sha256` | later | blocks one certificate and is easily taken for a block of its key |
| `cert.isAnchor` | later | `root.spkiSha256` covers the known cases |
| CA flag, path length, key usages | no | the walker enforces them; a second reading could differ |
| signature algorithm or hash | later | first needs a definition of which signatures count; a root's own does not |
| key OIDs, curve OIDs, RSA exponent, raw parameters | no | a new kind of key gets a `KeyAlgorithm` name instead |
| serial, subject, issuer, key identifiers | no | they can repeat; the revocation lists pair them correctly |
| CN, organisation, country, policy OIDs | no | text a CA chose identifies nobody |
| extensions, URLs, raw bytes | no | no parsing of arbitrary data in a handshake |
| `leaf.notAfter` | later | no use yet; the platform checks expiry |
| `leaf.key`, `leaf.spkiSha256` | no | `!cert.isIssuer` with the `cert.*` fact says it |
| `issuer.*` | later | `cert.isIssuer` with a key hash covers most of it |
| root's key algorithm, name, store, "is private" | no | names identify nobody, and private cannot be known |
| root's distrust date | no | M4's `DISTRUST_AFTER` applies it |
| `host.ip`, address ranges | later | no use yet |
| the leaf's list of names | no | an honest-looking entry proves nothing |
| "every name of the leaf is within a suffix" | later | useful, but wildcards, IP and other name forms need a design |
| path status, reason, source, length, index | no | the fired rule says the status; the rest is the engine's search |
| the presented chain | no | a server can add anything to it |
| the rule, in an exemption | no | `exempt(rule, …)` names it |
| SCT count, log or time as sent | no | not verified, so anyone can write them |
| what CT verified | later | exists only after the path is chosen, so it cannot help choose it; M3 has its own rules |
| CRLite's answer, "is listed" | no | has its own rules, and no answer is not a good answer |
| a dataset's age, state or source | no | `requiredDatasets`, `fireStaleAfterMillis` and `STALE` do this |
| `now`, a certificate's age | later | a resumed session is not checked again, and a device's clock can be wrong |
| OS, API level, provider | no | the app picks its policy in code |
| TLS version, group, cipher, session | no | set in the TLS stack; not visible to an evaluation |
| Merkle Tree Certificate values | no | `MTC_UNCHECKED` covers them, and the details are not verified |

## 8. Open points

1. **A certificate whose key's algorithm cannot be read.** A match, so `DISTRUST_CONDITION` (recommended): one rule for unknown values, and
   the finding names the certificate. Both presets reject either way. The difference: `DISTRUST_CONDITION` can be exempted by root or host,
   `DISTRUST_CONDITION_UNCHECKED` cannot. Such an exemption already accepts there every key the condition distrusts, so it accepts nothing worse. Or keep `DISTRUST_CONDITION_UNCHECKED` for this case alone.
2. **A path whose last certificate M4 cannot place.** Treat the root as missing, as above a preload certificate (recommended): it
   may be the blocked key. Today a condition calls such a path tested in full, which B197 leaves open. The cost: an app whose
   `<domain-config>` trusts an intermediate for one host gets `DISTRUST_CONDITION_UNCHECKED` there under a condition on issuers, and cannot
   exempt it.
3. **A call without a host, under a condition on the host.** Reject what could match (recommended; it follows from the decision).
   The shadow counts these calls first, and `restedOnUnknown` marks them.
4. **An app that connects to an IP address.** It is no DNS name, so "only inside `corp.example`" rejects it and "for
   `api.example.com`" does not apply (recommended). Or unknown, which rejects both.
5. **The limits.** 16,384 combinations, and today's 4 KiB and 16 KiB (recommended, until measured on ART). An unknown value makes
   revokt read many combinations, so the benchmark must cover the largest table with every fact unknown. On a desktop JVM (2026-12-28,
   a timed loop, not JMH) one certificate costs 31 µs at the median there: 201 hashes in groups of their own, 11 groups of
   algorithms, 8,888 combinations and 16,371 bytes of JSON. The certificate's place on the path is always known and leaves half to read.
   Parsing that JSON costs 0.7 ms. ART is not measured.
6. **What an exemption may say.** The whole language, with §6's check on the table (recommended): it catches what is dangerous
   and nothing else. Or only `==`, `in`, `dnsWithin`, `&&` and `||`, as the proposal had it.
7. **Whether the exemption's text names its rule.** No (recommended): one private CA needs the same text for several rules, and
   `exempt()` names the rule. A signed remote instruction must then sign the rule too.
8. **When.** The new table and `cert.spkiSha256` before the first release that has conditions, so only one format is ever
   published (recommended). The other facts and exemptions after CT and before 1.0, as planned.
9. **A throw after the paths were tested**, in a CRLite query for example. Spec §4.1 says `DISTRUST_CONDITION_UNCHECKED` stays set. The code
   clears it, because the test was complete (`Accumulator.facts`; the recommended answer was taken, B235). Correct the spec's sentence and add a
   test (recommended): `ENGINE_ERROR` reports the throw, and the condition did pass the path. Or keep the sentence and change the
   code: then a failing CRLite query rejects in `DEFAULT` whenever a condition is set, and only then. A reviewer preferred this.
10. **Names.** `restedOnUnknown` and `CompiledExemption` (recommended).

## 9. Build order and tests

| Step | Work | Tests beside policy.md §10's |
|---|---|---|
| 1 | the table and its parser, for today's facts and `cert.spkiSha256`; the guide's JSON and spec §4.1 change with it | the old table's 44 answers for each guide example; each refusal of §4; equal answers give equal tables; fuzzing the parser |
| 2 | unknown values, `restedOnUnknown`, nullable `key`, the leaf rule of §3 | an independent enumeration of all values, for generated conditions; a leaf hit that another root clears |
| 3 | `root.spkiSha256`, `leaf.notBefore`, `leaf.lifetimeSeconds` | an unplaced and a missing root; one second on each side of every bound |
| 4 | `cert.rsaBits` | 2,047, 2,048 and 2,049 bits under each identifier; a malformed modulus; a condition without the guard |
| 5 | `host.dns`, `dnsWithin` | each row of §2's host table; every overload without a host; `evilcorp.example`; nested suffixes |
| 6 | exemptions | each equals its Kotlin helper wherever the host is a valid name and the root is placed; no unknown value exempts; both tables' texts swapped |

For every step, the compiled table equals direct CEL evaluation, for generated expressions and a value from each group. Benchmarks
run on ART as well as the JVM: no condition, one hash, and the largest table.

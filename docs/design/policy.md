<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Distrusting keys with a CEL condition

Status: a design, not normative (issues #81 and #84). Path selection, incomplete tests, anchor origin and the shadow are
[evaluation.md](evaluation.md)'s. Section numbers are [the spec](../spec/revokt-spec.md)'s unless they name another file.

## 1. The problem

An app must be able to stop trusting a whole kind of key, fast. The case that drives this design is an attack that recovers
private keys from P-256 public keys. OneCRL, a CRLSet and CRLite list certificates and issuers. None can say "no P-256".

**The browsers have set a date.** From 2027-03-15 Chrome stops trusting P-256 CA keys in chains to a Chrome Root Store root,
private PKIs excepted ([announcement](https://blog.google/security/keeping-https-connections-safe-in-chrome/)). Firefox stops
accepting publicly trusted chains with a P-256 intermediate or root
([announcement](https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/Hz2eddjL68c)). Neither touches a server's own
P-256 key. An Android or JVM app gets neither change by itself.

A break of P-256 fails three things: an **issuer's key** lets the attacker mint any certificate; the **server's own key** lets
the attacker impersonate that server; the **key exchange** lets the attacker read traffic, and no certificate check sees it.

**What it would cost.** In `revokt-corpus`'s random CT log sample (65,589 leaves, October 2026) about 22.5 % were issued by
a P-256 key, 36.7 % hold one, and 40.1 % are either. The issuer's curve is estimated from the signature's length, and the
sample counts certificates, not traffic. An app measures its own hosts (§5).

## 2. The shape

The app states a condition in CEL. It is asked about each certificate on a path, and true means "distrusted".

| Example | Meaning | Expression |
|---|---|---|
| `p256-issuers` | No P-256 issuer under a root the platform ships, close to the browsers' change | `cert.isIssuer && root.isSystem && cert.key == "EC_P256"` |
| `p256-anywhere` | No P-256 anywhere | `cert.key == "EC_P256"` |

**The engine holds no condition of its own.** These two, and `p256-any-issuer` without `root.isSystem`, are examples in the guide,
`docs/guide/distrusting-keys.md`, each as CEL and as compiled JSON ready to paste. A test proves them (§10).

**Version 1 has three facts, and each has few values.** So a condition has only 44 possible inputs: 11 key algorithms, issuer or
leaf, system root or not. The compiler evaluates all 44 and writes down which are distrusted. That table is the compiled form.

- The CEL compiler and runtime run where the condition is written: a build, a laptop, a server. The app holds the table.
- The core reads and applies a table with no CEL dependency. So the lever is in every app, and Android needs no extra module.
- No expression runs during a handshake, so none can fail or time out there. The work is one lookup per certificate tested,
  for each of the two policies, and the walker's budgets already limit the certificates.
- revokt knows exactly what a condition needs, so it can tell a path it tested in full from one it did not.

**`p256-issuers` is close to the browsers' change, not equal to it.** Chrome asks whether the root is in its own store.
`root.isSystem` asks whether the platform ships it:

- where the platform does not say (evaluation.md §5), a private root counts as shipped, so its chains can be rejected;
- a public root that the app bundles and the platform does not ship is not covered. Such an app leaves `root.isSystem` out.

Facts with many values (dates, numbers, names) cannot be tabled. They come later, with a runtime (§8).

| Part | Holds | Depends on CEL |
|---|---|---|
| `revokt-engine` | the facts, the table and its JSON, the rules and the finding | no |
| `revokt-cel`, new, optional, JVM 17 | the compiler, `RevoktCel.compile`, over `dev.cel:cel` | yes; none of its types is in revokt's API |

webpki has the same lever at a coarser grain: the caller passes the signature algorithms it accepts. Firefox and Chrome
compile the decision in. None of them has a policy language.

## 3. Writing, compiling and loading

### The facts

| Fact | Type | Value |
|---|---|---|
| `cert.key` | string | the key's algorithm, a `KeyAlgorithm` name |
| `cert.isIssuer` | bool | true for every certificate on the path but the first |
| `root.isSystem` | bool | whether the platform ships the path's root |

`KeyAlgorithm` is `RSA`, `EC_P256`, `EC_P384`, `EC_P521`, `EC_OTHER`, `EC_UNNAMED`, `ED25519`, `ED448`, `ML_DSA`, `SLH_DSA` or
`UNKNOWN`, and growable. It comes from the certificate's public key, never from a signature algorithm: `ecdsa-with-SHA256` names
a hash, not a curve.

| The key's `AlgorithmIdentifier` | `cert.key` |
|---|---|
| An EC algorithm (`id-ecPublicKey`, `id-ecDH`, `id-ecMQV`) and a named curve | that curve, or `EC_OTHER` for a valid OID not listed above |
| An EC algorithm with explicit parameters, such as P-256 written out in full, or with none or NULL | `EC_UNNAMED` |
| `rsaEncryption`, an RSA-PSS key, or X.509's `rsa` (`2.5.8.1.1`), which the JDK reads as an RSA key | `RSA` |
| Ed25519; Ed448; an ML-DSA set; an SLH-DSA set | `ED25519`; `ED448`; `ML_DSA`; `SLH_DSA` |
| Any other valid OID, one with an arc over 2^63 included | `UNKNOWN` |
| A malformed OID, malformed EC parameters, or trailing data | none: the key is unreadable |

**How deep the reader goes** (B191). Explicit parameters are well-formed when they have the structure of RFC 3279's
`ECParameters`: its fields, those of `FieldID` and those of `Curve`, each with its tag. No value is checked, and the field's own
parameters are one element of any tag, unread. An empty SEQUENCE is malformed, and so is SEC 1's extra `hash` field. An OID is
malformed when it is empty, ends inside an arc or has an arc with a leading `80` octet. An unreadable key is judged by its
position on the path (§4). It is never `UNKNOWN` or `EC_OTHER`. `Cert` reads some of these cases as an empty OID or a null curve,
so the facts have their own reader, `KeyAlgorithmReader`.

**A fact can be uncertain on a certificate revokt can read.** Then revokt evaluates the whole expression once for each consistent
set of values and takes the OR of the answers. It never expands one comparison on its own.

| Uncertain | Values tried |
|---|---|
| `EC_UNNAMED` | every `EC_*` value, itself included |
| Anchor origin `UNKNOWN` | `root.isSystem` true and false |

So a P-256 key written out in full is distrusted by `cert.key == "EC_P256"` and by its negation. The **effective table** is the
table after this step. It is computed once, when the condition is made.

### The language

`&&`, `||`, `!`, `==`, `!=`, `in`, `? :`, parentheses, and list, string and bool literals. No macros, functions or regular
expressions. More can be allowed later without breaking a condition. `RevoktCel.compile` throws `IllegalArgumentException` for:

- anything that does not parse, type-check to bool or fit 4 KiB of UTF-8, a misspelt fact included;
- anything else of CEL's. The check reads the parser's own tree, before the type checker rewrites names. The parser keeps repeated
  unary operators, since by default CEL drops them in pairs and `--cert.isIssuer` would compile;
- more than 250 levels of nesting;
- a list of mixed types. CEL types its elements `dyn`, so `cert.key in [true, "RSA"]` would compile;
- a string literal that is not a `KeyAlgorithm` name. CEL itself accepts `cert.key == "EC_P265"`, which would never match;
- an evaluation error on any of the 44 inputs;
- a condition whose effective table is empty or full. `cert.key != "EC_UNNAMED"` is true for 40 of the 44 inputs, and would still
  distrust every key;
- a condition whose JSON would be over `parse`'s 16 KiB. So what `toJson()` writes always parses.

### The compiled form

JSON text, read by the core's strict parser. `p256-issuers`, wrapped here:

```json
{"conditionFormat":1,"facts":1,
 "expression":"cert.isIssuer && root.isSystem && cert.key == \"EC_P256\"",
 "distrusts":{"EC_P256":["ISSUER_SYSTEM"]}}
```

`p256-anywhere` has `"distrusts":{"EC_P256":["LEAF_SYSTEM","LEAF_ADDED","ISSUER_SYSTEM","ISSUER_ADDED"]}`.

- `toJson()` writes one line of ASCII, always with the same member and name order, so equal text can be tested for.
- `conditionFormat` names the purpose and the layout. An exemption in CEL (#81) gets its own type and its own first member, so
  one can never be loaded as the other.
- `facts` is the version of the fact table. The compiler writes the lowest one that has every fact and name the expression uses.
- `distrusts` maps an algorithm to one or more of `LEAF_SYSTEM`, `LEAF_ADDED`, `ISSUER_SYSTEM` and `ISSUER_ADDED`. It holds
  the answers as evaluated, before the step for uncertain facts.
- `expression` is for people reading the JSON and for `toString()`. revokt never evaluates it and cannot tell whether it matches
  the table. It has no getter, since a later format may not have it.

`DistrustCondition.parse` does not trust the compiler. It throws `IllegalArgumentException` for a text or a `toJson()` over 16
KiB, a missing or unknown member, a member of the wrong type, an algorithm with no position, a format or `facts` version it cannot
apply, an unknown or repeated name, and an effective table that is empty or full. The format is not promised before 1.0. From 1.0,
format 1 stays readable.

**Each `facts` version keeps its complete classification of keys**, and revokt classifies a key by the condition's own version. So
when revokt learns to tell a kind of key apart, an older condition still sees the old name: `EC_OTHER` for a newly named curve,
`ML_DSA` for one of its parameter sets, `UNKNOWN` for an algorithm that had no name.

**Two conditions are equal** when their format, `facts` and `distrusts` are, whatever their expressions. The effective tables are
not compared: two conditions that differ only for `EC_UNNAMED` are not equal (B192). Conditions of different
formats are never equal.

### API

```kotlin
// revokt-engine
public class DistrustCondition private constructor(…) {
    public fun toJson(): String
    public companion object {
        @JvmStatic public fun parse(json: String): DistrustCondition
    }
}
public enum class KeyAlgorithm { … }   // growable

// RevoktPolicy
public val distrustCondition: DistrustCondition?
// RevoktPolicy.Builder
public fun distrustWhen(condition: DistrustCondition?): Builder   // replaces the condition; null clears it

// Finding: one per certificate, built as the others are
public class DistrustedCertificate private constructor(…) : Finding() {
    public val certSha256: ByteArray   // a fresh copy at each read
    public val key: KeyAlgorithm
    public val isIssuer: Boolean
    public val onReportedPath: Boolean
}

// revokt-cel
public object RevoktCel { @JvmStatic public fun compile(expression: String): DistrustCondition }
```

- A policy has **one** condition; `||` joins several. So there are no names to manage or replace.
- The table is not public API. `revokt-cel` builds a condition through a `@RevoktInternalApi` factory. 1.0 promises the class,
  format 1 and the facts, not how a condition is applied.

### On Android and on the JVM

| The app wants | It does | New dependency |
|---|---|---|
| one of the guide's examples | pastes the JSON | none |
| its own condition, on Android | pastes the JSON that a unit test compiles | `revokt-cel`, for tests only |
| its own condition, on a JVM | the same, or calls `RevoktCel.compile` at run time | `revokt-cel`, for tests or in the app |

```kotlin
// The app
val condition = DistrustCondition.parse(CONDITION_JSON)
revokt.policy = revokt.policy.newBuilder().distrustWhen(condition).build()

// Its unit test, with testImplementation("dev.revokt:revokt-cel")
@Test fun conditionIsCompiled() = assertEquals(
    RevoktCel.compile("""cert.isIssuer && !(cert.key in ["RSA", "EC_P384", "ML_DSA"])""").toJson(),
    CONDITION_JSON,
)
```

The first run fails and prints the JSON to paste. After that the test keeps the JSON equal to its expression. So Android needs no
Gradle plugin and no command line. An app whose tests hold protobuf-javalite puts this test in a plain JVM module (§9).

An app can also take a condition compiled after its release. The release fixes only the facts, the algorithm names and the
formats it can read.

## 4. Rules

| `Rule` | Class | Layer | Exemptable | Both presets | `BasicReason` | Fires when a condition is configured and |
|---|---|---|---|---|---|---|
| `POLICY` | `EVIDENCE` | none | yes, by an explicit `exempt()` | reject | `UNSPECIFIED` | a certificate on the reported path is distrusted |
| `POLICY_UNCHECKED` | `UNEVALUABLE` | none | no | reject | `UNDETERMINED_REVOCATION_STATUS` | there is no reported path that was tested in full |

- With nothing configured neither fires.
- **`POLICY_UNCHECKED` starts true and is cleared only by a full test.** A missing path, an unreadable certificate, a clock or
  walker failure all leave it set, with the exception below. For revocation, `DEFAULT` allows what it cannot
  evaluate, which is right when a missing answer usually means an honest server. Here a forger chooses the chain's shape.
- It is an exception to goal 3, which the consumer opts into. An app that prefers to connect sets its outcome to allow.
- It is not exemptable at first, because `exemptAnchors` would cover it silently. `false` to `true` stays possible later.
- An operator whose private CA is hit exempts `POLICY` by anchor or host. **The exemption covers the whole condition**, on that
  anchor or host. A condition with `root.isSystem` leaves out only roots known to be `ADDED`; where the platform does not
  say, a private CA needs the exemption.

**What a full test is.** The reported path is in date (evaluation.md §3), and every position on it has an answer. A certificate or
key revokt cannot read, and the issuers missing above a preload certificate, could be anything. If the effective table distrusts
no key in that position, the answer is "clean" all the same. Otherwise the test is incomplete.

| Condition | Path that ends at a preload certificate |
|---|---|
| Either example of §2 | incomplete: the missing root may be P-256 |
| `!cert.isIssuer && cert.key == "EC_P256"` | full: no issuer can match |

A hit on a certificate revokt can read stands beside an incomplete test, and both rules fire (evaluation.md §2). A `POLICY` that
fired also stands when the search among certificates that are not strict DER takes the reported path away (evaluation.md §3).

**Another path can clear a hit.** A P-256 issuer cross-signed by a system root and an added one passes `p256-issuers` through the
added root. On Android with a delegate that names its path, the platform must first accept that path for this host, or the hit
stands (evaluation.md §3). On the JVM and with Android's plain delegate, revokt's own checks are all there is. `p256-anywhere` is
stronger: only a path with no P-256 key at all clears it.

**A hit on the leaf ends the search for another path** only when the leaf is distrusted under both values of `root.isSystem`.
Otherwise another root can give another answer.

**When it does not apply.** Before `start()` and after `close()` only the platform's checks run, as for every rule.

**Android's plain delegate** cannot always name the path (`NO_ISSUER(PLATFORM_ONLY)`). Those chains are `POLICY_UNCHECKED`.
`validate()` warns when a condition meets that binding.

## 5. Turning it on

`p256-issuers` is for the change the browsers make in March. `p256-anywhere` is for a real break, and is the example here.

**Before**

1. Release the app with the code that receives an instruction, checks it and calls the setter. The instruction carries a
   condition's JSON.
2. Sign the exact bytes together with their purpose, the app and a revision number. The key ships in the app and does not depend
   on the algorithm in doubt. Sign tightening changes too: a forged one can cut the app off.
3. **Keep the recovery channel reachable under the new condition.** `p256-anywhere` also rejects a server with a P-256 key, so the
   channel's own chain, leaf included, must have none. Test it with the condition enforced.
4. Measure in the shadow, with the same code on Android and the JVM. The shadow chooses its own path (evaluation.md §6).

   ```kotlin
   val next = revokt.policy.newBuilder().distrustWhen(DistrustCondition.parse(json)).build()
   revokt.shadowPolicy = next
   revokt.addListener(object : RevoktListener {
       override fun onVerdict(event: RevoktEvent) {
           val shadow = event.shadowVerdict ?: return count("no shadow", event.host)
           val rejected = event.verdict is Verdict.Rejected
           if (rejected == shadow is Verdict.Rejected) return
           if (rejected) return count("newly accepted", event.host)
           val exempted = shadow.findings.filterIsInstance<Finding.Exempted>().map { it.rule }
           val causes = shadow.rules.filter { next.outcome(it) == Outcome.REJECT && it !in exempted }
           count("newly rejected by $causes", event.host)
       }
   }, executor)
   ```

   `shadow.rules` also holds rules that are allowed or exempted, hence the filter. A newly accepted host is possible
   (evaluation.md §7). `status()` counts lost events in `droppedEvents` and `droppedRejectedEvents`, for all listeners together.

**During**

1. **Check** the signature, the purpose, and that it is for this app. Refuse a revision that is lower, or equal with other
   content. To undo a change, sign a newer one.
2. **Build** the policy from `revokt.policy.newBuilder()`, on one thread. `distrustWhen` **replaces** the condition in force, so the
   new one must cover it, as `p256-anywhere` covers `p256-issuers`. Exemptions for `POLICY` still apply: review them.
3. **Store** the signed instruction in one atomic write, beside the last one that worked, before it takes effect. revokt stores
   neither. Every start applies the newest before any traffic, so a crash here cannot bring the old condition back.
4. **Set** `revokt.policy`. If `parse`, `build` or the setter throws, the old policy stays; report it. When the app starts and
   cannot read or apply the newest instruction, it talks to the recovery channel only.
5. **Replace the connections.** The setter does not close open connections. Stop the clients' requests, close their pools, then go
   on. A client over `revokt.sslContext()` resumes no TLS session made before the change (§8 "Resumed sessions"), so the
   `Revokt` instance stays. A context the app built around `revokt.trustManager` can resume one for up to a day: replace it.
6. **Verify**: `STARTED`, `ENFORCE`, both rules' outcomes `REJECT`, the exemptions, and a fresh connection to a
   test host with a P-256 key, which must fail with `POLICY`.

revokt provides no channel and publishes no emergency feed.

## 6. The presets

No preset has a condition; an app opts in. A preset with one would put a condition into the engine, which needs a decision of
its own.

## 7. If P-256 breaks: what else changes

- **revokt's own data.** Mozilla's content signatures are P-384, but their certificate chain accepts P-256 or stronger (§7.1);
  raising that floor is a code change. A CRLSet also needs an RSA proof ([crlset.md](../spec/crlset.md)).
- **CT.** Every log key in `ct-logs` is P-256 today, so SCTs could be forged. That can hide a missing log entry; it cannot make
  revokt accept what another rule rejects.
- **Key exchange.** The app disables P-256 groups in its TLS stack (`jdk.tls.namedGroups`; Android's platform stack has no
  such setting).

## 8. Later facts, and the runtime they need

| Possible fact | From | Fits the table |
|---|---|---|
| `cert.spkiSha256`, `cert.rsaBits` | the parser | no |
| `leaf.notBefore`, and the root's distrust date, which can be absent | M4 | no |
| what CT verified | M3, only after the path is chosen | not decided: it cannot take part in choosing the path |

None is designed here. The first one that does not fit needs `conditionFormat` 2, which carries an expression, and a module that
evaluates it: `revokt-cel` on the JVM and a new `revokt-cel-android`. That module brings its own loader. `DistrustCondition.parse`
refuses format 2, so an app without the module finds out before it sets a policy.

**What the Android module would add:** 0.38 MB of dex (0.18 MB zipped) shrunk with R8 9.0.32, 4.2 MB (1.6 MB) not shrunk. Measured
for minSdk 28 with `dev.cel:runtime-android` 0.16.0, its dependencies (Guava, protobuf-javalite and RE2/J are the large ones) and
only `==`, `!=`, `!` and `in`. The same shrinking to class files gave right answers on a JVM. It has not run on a device.

**What format 2 must follow**, from trials with that runtime:

- It carries only CEL's `Expr` message, not the type and reference maps. On load revokt walks the tree and accepts only listed
  functions, known facts and literals of the right type.
- 4 KiB, 128 nodes, no macros, and one budget per policy for all certificates and paths of an evaluation. 127 nodes took 1.3 µs per
  certificate on a desktop JVM, and 6 µs with an unknown fact. ART is still to be measured.
- §3's facts keep §3's rule for uncertainty. Any other fact revokt could not read is given to CEL as unknown. An unknown answer, an
  error or a spent budget is incomplete, and hits already found stay.
- A fact that can be absent is a CEL optional, never an empty default. Equality is by format, `facts` and
  compiled bytes.

## 9. Costs of this choice

- **Version 1 can say little more than a fixed setter could.** It adds combinations, `!` and one text form for remote delivery.
  CEL earns its place with the facts of §8.
- **An app in the field has the facts of its release.** "Distrust this one CA key" is not possible in version 1.
- **Mistakes move from the Kotlin compiler to `RevoktCel.compile`.** §3's checks refuse a misspelt name, but not a valid condition
  that says the wrong thing. Nor does `parse` notice a table that no longer matches its text; the app's test does (§3).
- **A finding names the certificate, not the part of the condition that matched.** With one setter per scope it could.
- **A new build dependency.** `dev.cel:cel` 0.15.0 (B190) and what it needs are 8.3 MB of jars, ANTLR and SnakeYAML among them,
  and it is below 1.0. It stays out of the app unless a JVM app compiles at run time. Test classpaths get it too.
- **Format 2 on Android is heavier.** Its runtime is marked `@Beta`, and protobuf-javalite holds the same class names as
  protobuf-java, so an app that has protobuf-java cannot add it as it is.

## 10. Tests

- `KeyAlgorithmTest`: every row of §3's table, from real SPKIs, and an empty parameter SEQUENCE.
- `DistrustConditionTest`: each refusal of §3; `toJson` and `parse` round trip; equality; the effective table for `EC_UNNAMED` and
  an `UNKNOWN` origin, apart and together, also under `!`, and for an expression that is false for every set of values.
- Fuzz targets for the key reader and for `DistrustCondition.parse`, each in the same PR as its parser.
- `RevoktCelTest`: each refusal of §3; for generated expressions, the table equals direct CEL evaluation on all 44 inputs.
- `GuideExamplesTest`, in `revokt-jsse`, reads `docs/guide/distrusting-keys.md` itself, so there is no second copy:
  - In the guide `<!-- condition: p256-issuers -->` stands before a `cel` block, and a `json` block follows. A `cel` or `json` block
    outside such a pair, a repeated name, or a set of names other than the test's fails.
  - The compiled expression's `toJson()` must equal the JSON block, character for character: a test of its own, in `revokt-cel`.
  - `parse` of the JSON block goes into a policy, which evaluates these chains and must give:

    | Chain | `p256-issuers` | `p256-any-issuer` | `p256-anywhere` |
    |---|---|---|---|
    | P-256 intermediate, system root | `POLICY` | `POLICY` | `POLICY` |
    | P-256 system root | `POLICY` | `POLICY` | `POLICY` |
    | P-256 intermediate, added root | passes | `POLICY` | `POLICY` |
    | P-256 leaf, RSA issuers | passes | passes | `POLICY` |
    | no P-256 | passes | passes | passes |

  - The guide is a declared input of the test task. `ci.yml` skips Gradle for a PR that changes only documentation, so its `changes`
    job must count `docs/guide/` as code.
- `consumers/android-consumer` runs §3's unit test against the published `revokt-cel`, and `verifyDex` finds no CEL class in the
  app.
- `ConditionGoldenTest`: the JSON of every release still loads and gives the same answer for a fixed set of SPKIs, among them
  a curve and an ML-DSA parameter set that a test-only newer `facts` version names.
- `PolicyPathTest`: P-256 as leaf, intermediate and root; cross-signed with a clean RSA path; two paths that share
  an intermediate, one to a `SYSTEM` and one to an `ADDED` root; an anchor leaf; a leaf hit that depends on the root.
- `AlternativePathTest`, on each Android image: a `<domain-config>` that allows only one of two cross-signed roots; one that allows
  both; a host in the CT gap; a plain delegate.
- `PolicyUncheckedTest`: every path status; a preload terminal, an unreadable certificate and an unreadable key, each with both
  rows of §4's table; an expired issuer; a path taken away after a hit; a throwing clock; no L1/L2 data. Each rejects in `DEFAULT`
  with a condition where §4 says so, and is unchanged without.
- The properties of [evaluation.md §7](evaluation.md#7-what-can-and-cannot-be-promised).
- `AnchorOriginTest`: a marked store, a store with no marks, an unreadable store, one unreadable entry, a custom trust
  manager; on each JDK and image.
- Benchmarks: no condition (no measurable change), and one.

## 11. Work split

The first version is items 1 to 7. It follows MTC step A and comes before M4. The value and its compiler are built and not yet
merged (B189 to B192): `KeyAlgorithm` and its reader, `DistrustCondition` with `parse`, their fuzz targets, `revokt-cel`, and the
Android consumer's test. No policy takes a condition there. Left:

1. evaluation.md §9 items 1 to 3 and 5. For policies without a condition these change only `onReportedPath`. L1/L2 with no path
   and the paths' dates, which change verdicts for every policy, are in `main` (B180, B181).
2. The facts from `Cert` and the platform path's certificates, through the reader.
3. Anchor origin and `systemAnchors()`.
4. `distrustWhen`, both rules and the finding.
5. `revokt-cel`: merge what is built.
6. The shadow's own run.
7. The guide: the examples with `GuideExamplesTest` and the `ci.yml` change, and §5's runbook, tried once from end to end. After 5
   and 6.
8. Later, when someone needs it: a command line over `compile`.

**The date.** An app needs MTC step A done, a revokt release with items 1 to 7, its own release and time in the shadow, all before
2027-03-15. That is 11 weeks from this decision (2026-12-27), so it is tight. If time runs short, only publishing `revokt-cel` can
wait: the pasted examples need no compiler. An app that misses the date still accepts chains the browsers reject; nothing else
fails.

## 12. Open decisions

1. **How a condition reaches the app in version 1.** As a table (recommended, §2), or as an expression with the CEL runtime in the
   app from the start: a module the app must have added before the emergency, and no more to say with these three facts.
2. **`cert.spkiSha256` in version 1**, to distrust one CA key the same day. No (recommended): it brings the runtime, and the date
   is close. It is the best reason for format 2.
3. **What the guide recommends.** `p256-issuers` for the March change and `p256-anywhere` for a real break (recommended).
4. **A chain revokt cannot check while a condition is on.** Reject (recommended, §4), or allow and leave a way around it.
5. **The rules' names.** `POLICY` and `POLICY_UNCHECKED` (recommended): later facts are not about keys, and a rule's name is fixed
   from 1.0. Or keep `DISTRUSTED_KEY` and `KEY_UNCHECKED`.
6. **If Android's question about another path cannot be built** (evaluation.md §9 item 5). The hit stands (recommended). It then
   rejects an honest chain whose platform path has a hit though the platform would accept a clean one. That needs an issuer
   certified twice, and the shadow counts it. Or accept what the walker built, as on the JVM.

<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Distrusting keys by algorithm, and CEL later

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

A fixed set of restrictions in the core, as values. No callback and no expression language in this step.

- The lever must be in the app before the emergency, so it cannot need a dependency most apps leave out.
- A value can be compared, printed and serialised by the app. A callback cannot, and the shadow would have to assume that
  two callbacks always differ.
- Each scope's needs are known, so revokt can tell a path it tested from one it did not. With a callback it cannot.

webpki has the same lever at a coarser grain: the caller passes the signature algorithms it accepts. Firefox and Chrome
compile the decision in.

## 3. API

```kotlin
public enum class KeyScope {           // growable
    /** Every certificate that issues, on a path to a root the platform ships or whose origin is unknown. As the browsers do. */
    SYSTEM_ISSUERS,
    /** Every certificate that issues, whatever the root. */
    ISSUERS,
    /** Every certificate on the path, the server's own included. */
    ALL,
}

public enum class KeyAlgorithm {       // growable
    RSA, EC_P256, EC_P384, EC_P521, EC_OTHER, EC_UNNAMED, ED25519, ED448, ML_DSA, SLH_DSA, UNKNOWN,
}

// RevoktPolicy
public val distrustedKeys: Map<KeyScope, Set<KeyAlgorithm>>
// RevoktPolicy.Builder
public fun distrustKeys(scope: KeyScope, algorithms: Collection<KeyAlgorithm>): Builder   // replaces that scope's set; empty clears it

// Finding, growable
public class DistrustedKey { val certSha256: ByteArray; val algorithm: KeyAlgorithm; val scope: KeyScope; val onReportedPath: Boolean }
```

The browsers' change, and then the emergency lever:

```kotlin
policy.newBuilder().distrustKeys(KeyScope.SYSTEM_ISSUERS, listOf(KeyAlgorithm.EC_P256)).build()
policy.newBuilder().distrustKeys(KeyScope.ALL, listOf(KeyAlgorithm.EC_P256)).build()
```

**Reading the key.** The algorithm comes from the certificate's public key, never from a signature algorithm:
`ecdsa-with-SHA256` names a hash, not a curve.
- The curve is read from the parameters, for `id-ecPublicKey`, `id-ecDH` and `id-ecMQV` alike.
- `EC_OTHER` is a named curve not listed above. It matches only when listed.
- `EC_UNNAMED` is a key whose parameters do not name a curve, such as P-256 written out in full. It matches whenever any `EC_*`
  value is listed, because it may be that curve.
- `UNKNOWN` is a well-formed key with an algorithm revokt does not know. It matches only when listed.
- An RSA-PSS key is `RSA`.
- A key that does not decode makes the test incomplete. It is not `UNKNOWN`.

**Findings.** One per certificate, algorithm and scope. The getters return copies that cannot be changed.

## 4. Rules

| `Rule` | Class | Layer | Exemptable | Both presets | `BasicReason` | Fires when a restriction is configured and |
|---|---|---|---|---|---|---|
| `DISTRUSTED_KEY` | `EVIDENCE` | none | yes, by an explicit `exempt()` | reject | `UNSPECIFIED` | it hits on the reported path |
| `KEY_UNCHECKED` | `UNEVALUABLE` | none | no | reject | `UNDETERMINED_REVOCATION_STATUS` | there is no reported path that was tested in full |

- With nothing configured neither fires.
- **`KEY_UNCHECKED` starts true and is cleared only by a full test.** A missing path, a preload terminal, an unreadable
  certificate, a clock or walker failure all leave it set. For revocation, `DEFAULT` allows what it cannot evaluate, which is
  right when a missing answer usually means an honest server. Here a forger chooses the chain's shape.
- It is an exception to goal 3, which the consumer opts into. An app that prefers to connect sets its outcome to allow.
- It is not exemptable at first, because `exemptAnchors` would cover it silently. `false` to `true` stays possible later.
- An operator whose private CA is hit exempts `DISTRUSTED_KEY` by anchor or host. **The exemption covers every restriction the policy
  has**, on that anchor or host: the restrictions are one rule. An app that needs a narrower exception uses `SYSTEM_ISSUERS`, which
  leaves private CAs alone.

**When it does not apply.** Before `start()` and after `close()` only the platform's checks run, as for every rule.

**Android's plain delegate** cannot always name the path (`NO_ISSUER(PLATFORM_ONLY)`). Those chains are `KEY_UNCHECKED`.
`validate()` warns when a restriction meets that binding.

## 5. Turning it on

1. **Shadow first.** Put the restriction on `shadowPolicy`. The cost is the number of events whose enforced verdict accepts and
   whose shadow verdict rejects with `DISTRUSTED_KEY` or `KEY_UNCHECKED`, counted apart. `RevoktEvent.host` names the site.
   `shadowWouldRejects` counts winning rules only and is not that number.
2. **Then the policy.** The setter takes effect at the next full handshake.
3. **Changes delivered to a running app must be authenticated**, tightening ones included: a forged change can clear a
   restriction or cut the app off, and an old one can be replayed. The signature must not depend on the algorithm in doubt. revokt provides no channel and
   publishes no emergency feed.
4. **Open connections and resumed sessions.** Neither validates a certificate again. The setter invalidates the client sessions
   of the contexts revokt built and still holds, as far as the provider allows. An app that needs certainty closes its
   connection pool and builds new clients over a new `Revokt` instance, because `sslContext()` returns the same context again.

## 6. The presets

The restriction is opt-in at first. The browsers' date is not a reason to change `DEFAULT` by itself: revokt would also reject
chains Chrome accepts, namely private CAs on platforms that do not mark their roots and every chain it cannot follow. After
measurements from the shadow, a later decision can put `SYSTEM_ISSUERS` with `EC_P256` in a preset, in a release and never by the clock.

## 7. If P-256 breaks: what else changes

- **revokt's own data.** Mozilla's content signatures are P-384, but their certificate chain accepts P-256 or stronger (§7.1);
  raising that floor is a code change. A CRLSet also needs an RSA proof ([crlset.md](../spec/crlset.md)).
- **CT.** Every log key in `ct-logs` is P-256 today, so SCTs could be forged. That can hide a missing log entry; it cannot make
  revokt accept what another rule rejects.
- **Key exchange.** The app disables P-256 groups in its TLS stack (`jdk.tls.namedGroups`; Android's platform stack has no
  such setting).

## 8. CEL

CEL comes after M4, for conditions nobody predicted. It gets its own rules and its own findings, so an exemption for a key
restriction never lifts a CEL condition. What is settled:

- An optional module. The JVM artifact compiles and evaluates; the Android one evaluates compiled expressions only, because
  `dev.cel:runtime-android` has no compiler. That runtime and its dependencies are about 5 MB of jars before shrinking.
- A condition that rejects and one that exempts are different types.
- A fact that can be absent is an optional, never an empty default. An error while evaluating rejects, or does not exempt.

What its spec must settle before any code, from the review of the first draft:

- a versioned compiled format that names its purpose, its fact schema and its operators, checked again on load without
  trusting whoever compiled it;
- a bound on total work: conditions times certificates times paths times two policies;
- how a condition says which facts it needs, so that evaluation.md §2's completeness works for it;
- whether `EC_P256` in an expression also matches `EC_UNNAMED`, as it does here;
- how two conditions are compared for the shadow.

## 9. Tests

- `KeyAlgorithmTest`: every value; explicit parameters equal to P-256; `id-ecDH` with a named curve; a key that does not decode.
- `DistrustedKeyTest`: P-256 as leaf, intermediate and root, per scope; cross-signed with a clean RSA path; two paths that share
  an intermediate, one to a `SYSTEM` and one to an `ADDED` root; an anchor leaf.
- `KeyUncheckedTest`: every path status, a preload terminal, an unreadable certificate, a throwing clock, no L1/L2 data; each
  rejects in `DEFAULT` with a restriction and is unchanged without.
- The properties of [evaluation.md §7](evaluation.md#7-what-can-and-cannot-be-promised).
- `AnchorOriginTest`: a marked store, a store with no marks, an unreadable store, a custom trust manager; on each JDK and image.
- Benchmarks: no restriction (no measurable change), and one.

## 10. Work split

1. evaluation.md §9 items 1 to 4. For policies without a restriction only `onReportedPath` and the treatment of expired paths
   change.
2. `KeyAlgorithm` and the facts from `Cert` and the platform path's certificates.
3. Anchor origin and `systemAnchors()`.
4. `distrustKeys`, both rules and the finding.
5. The shadow's own run.
6. Session invalidation.
7. The guide: "distrust an algorithm today".

## 11. Open decisions

1. **What the guide recommends first.** `SYSTEM_ISSUERS`, as the browsers do (recommended), with `ALL` as the step for a
   practical attack.
2. **A chain revokt cannot check while a restriction is on.** Reject (recommended, §4), or allow and leave a way around it.
3. **The presets.** Opt-in until measured (recommended, §6).

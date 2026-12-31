<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Distrusting a kind of key, or one CA

Your app can refuse servers whose certificates use a kind of key you no longer trust. This page shows how, with P-256 as the
example. P-256 is a widely used elliptic curve. It also shows how to [block one CA](#one-cas-key) by its key, to
[stop trusting a root from a day on](#a-root-from-a-day-on), to refuse [short RSA keys](#short-rsa-keys) and
[certificates that are valid for too long](#certificates-valid-for-too-long), and to write a rule for
[one of your hosts](#one-host-one-root) or for [all but your company's hosts](#your-companys-root-for-your-companys-hosts). revokt has no such rule of its own: nothing here happens until you turn it on.

revokt is not released yet, and the API and the JSON on this page can change before 1.0. Every example here is run by a test.

## Why you may want this

**The browsers have set a date.** From 2027-03-15 Chrome stops trusting P-256 CA keys under the public roots it ships with
([announcement](https://blog.google/security/keeping-https-connections-safe-in-chrome/)), and Firefox stops accepting public
certificates issued through a P-256 CA
([announcement](https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/Hz2eddjL68c)). Neither change reaches your app by
itself. Neither is about a server's own P-256 key.

**P-256 might be broken one day.** Then anyone could work out a private key from a certificate, and you would want to stop
trusting P-256 the same day, without waiting for a system update.

**A CA's key might be stolen.** Then you may want to stop trusting that CA today, before any list of revoked certificates has it.

## How it works

A server sends a chain of certificates: its own first, then the CAs that issued it, up to a root that the device trusts. You write
a **condition**, and revokt asks it about each certificate on that path. If the answer is true for any of them, that path is
refused, and so is the connection unless revokt finds another path to a trusted root with no such certificate.

A condition can use nine facts:

| Fact | Meaning |
|---|---|
| `cert.key` | the kind of key, such as `"EC_P256"` or `"RSA"` |
| `cert.spkiSha256` | the hash of the certificate's key, to name one key exactly |
| `cert.rsaBits` | the length of an RSA key, such as 2048; see [Short RSA keys](#short-rsa-keys) |
| `cert.isIssuer` | true for a CA certificate, false for the server's own |
| `root.isSystem` | true when the root came with the device or the JDK, false when somebody added it, such as your company's CA |
| `root.spkiSha256` | the hash of the root's key |
| `leaf.notBefore` | when the server's own certificate starts to be valid |
| `leaf.lifetimeSeconds` | how long the server's own certificate is valid: its end minus its start, in seconds |
| `host.dns` | the name the connection was opened for, in lowercase: `host.dns == "api.example.com"`, or `dnsWithin(host.dns, "example.com")` for that name and every name below it |

Each example below has two parts. The first is the condition in CEL, a small expression language, for people to read. The second is
the same condition as JSON. **Your app needs only the JSON**: copy the whole line.

## The examples

### P-256 CAs under public roots

Start here. It is close to what the browsers do in March 2027. Servers with a P-256 key of their own still work, and so does your
private CA.

<!-- condition: p256-issuers -->
```cel
cert.isIssuer && root.isSystem && cert.key == "EC_P256"
```

```json
{"conditionFormat":1,"facts":1,"expression":"cert.isIssuer && root.isSystem && cert.key == \"EC_P256\"","axes":{"cert.key":[["EC_P256"]],"cert.isIssuer":[false,true],"root.isSystem":[false,true]},"distrusts":"10"}
```

It is not exactly the browsers' rule. They look at their own list of roots, and revokt looks at the device's or the JDK's. If your
app bundles a public root that the device does not ship, use the next example.

### Any P-256 CA

This also refuses your private CA if its key, or the key of a CA below it, is P-256. See
[Let your private CA through](#let-your-private-ca-through).

<!-- condition: p256-any-issuer -->
```cel
cert.isIssuer && cert.key == "EC_P256"
```

```json
{"conditionFormat":1,"facts":1,"expression":"cert.isIssuer && cert.key == \"EC_P256\"","axes":{"cert.key":[["EC_P256"]],"cert.isIssuer":[false,true]},"distrusts":"4"}
```

### No P-256 at all

> [!WARNING]
> **This breaks a large part of the web.** In a random sample of 65,589 public certificates from October 2026, about 4 in 10 had a
> P-256 key or were issued by one. Your own servers may be among them. Keep this for the day P-256 is really broken, and measure it
> before that day.

<!-- condition: p256-anywhere -->
```cel
cert.key == "EC_P256"
```

```json
{"conditionFormat":1,"facts":1,"expression":"cert.key == \"EC_P256\"","axes":{"cert.key":[["EC_P256"]]},"distrusts":"8"}
```

### One CA's key

This refuses every server whose path goes through one CA, a root or an intermediate. The long number is the CA's key hash. **The
one here is made up: put your CA's in its place, in all three places.**

<!-- condition: blocked-key -->
```cel
cert.spkiSha256 == "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
```

```json
{"conditionFormat":1,"facts":1,"expression":"cert.spkiSha256 == \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"","axes":{"cert.spkiSha256":[["0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"]]},"distrusts":"8"}
```

**How to get the hash.** Run this in a unit test, with the CA's certificate in a file (PEM or DER). It needs the
`revokt-testing` library, and prints the hash that revokt itself computes:

<!-- snippet: revokt-jsse/src/test/kotlin/dev/revokt/jsse/GuideExamples.kt#hash -->
```kotlin
@OptIn(RevoktTestingApi::class)
fun keyHash(caFile: File): String {
    val certificates = caFile.inputStream().use { CertificateFactory.getInstance("X.509").generateCertificates(it) }
    val ca = certificates.single() as X509Certificate
    val read = TestOutputs.presentedChainOf(listOf(ca))
    require(read.parsed(0)) { "revokt cannot read this certificate" }
    return read.spkiSha256(0).joinToString("") { "%02x".format(it) }
}
```

It fails when the file does not hold exactly one certificate. **Do not use other tools for this**, such as `openssl` or
`publicKey.encoded`: they can write the key anew, in other bytes, and then the hash matches nothing.

Good to know:

- **It is the hash of the key, not of the certificate.** The "SHA-256 fingerprint" that browsers show is of the certificate, and
  blocks nothing here.
- **It is the hash of the key's exact bytes.** The same key can be written in more than one way, and each has another hash. Another
  certificate of the CA is blocked too only if it has the key in the same bytes. Take the hash from every certificate of the CA you
  know, and list each one.
- **Someone who has a blocked root's private key can write that key in another way** and send it as a new copy of the root. That helps
  them only if the platform then names their copy as the root, and Android's Conscrypt names the copy in its own store.
- **A CA can have several keys**, and a new key has a new hash. Block each one.
- **A server can still work through another CA.** If its CA is also signed by a CA you did not block, and revokt knows that path, the
  connection is accepted. To block the servers below an intermediate whatever is above it, use the intermediate's own hash.
- For several keys, or to join this with another example, write the condition yourself, such as
  `cert.spkiSha256 in ["<hash>", "<hash>"]`, and let `RevoktCel.compileDistrustCondition` of the `revokt-cel` library print the JSON in a unit test.

### A root, from a day on

This stops trusting a root for new certificates only. Servers whose certificate starts before 2026-10-01 still work, until they
renew. The hash is made up: put the root's in its place, in all three places. [One CA's key](#one-cas-key) says how to get it, and
what it says about hashes is true here too. For another day, let `RevoktCel.compileDistrustCondition` print the JSON.

<!-- condition: root-from-a-day -->
```cel
!cert.isIssuer && root.spkiSha256 == "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210" && leaf.notBefore >= timestamp("2026-10-01T00:00:00Z")
```

```json
{"conditionFormat":1,"facts":1,"expression":"!cert.isIssuer && root.spkiSha256 == \"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\" && leaf.notBefore >= timestamp(\"2026-10-01T00:00:00Z\")","axes":{"cert.isIssuer":[false,true],"leaf.notBefore":[1790812800],"root.spkiSha256":[["fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"]]},"distrusts":"20"}
```

The CA itself writes the start date into the certificate. A CA that lies, or whose key was stolen, can write an earlier one. Then
block its key without a date.

### Short RSA keys

This refuses an RSA key below 2048 bits anywhere on the path, the root's too.

<!-- condition: short-rsa -->
```cel
cert.key == "RSA" && cert.rsaBits < 2048
```

```json
{"conditionFormat":1,"facts":1,"expression":"cert.key == \"RSA\" && cert.rsaBits < 2048","axes":{"cert.key":[["RSA"]],"cert.rsaBits":[2048]},"distrusts":"8"}
```

No other key has an RSA length, so revokt refuses a condition whose answer for another key depends on it. Writing
`cert.key == "RSA" &&` before the comparison is the simplest way.

### Certificates valid for too long

Public CAs agreed on a limit: a server certificate issued from 2026-03-15 on may be valid for 200 days at most
([Baseline Requirements](https://cabforum.org/working-groups/server/baseline-requirements/requirements/), section 6.3.2). This
refuses a longer one under a public root. Certificates from before that day could be longer, and still work.

<!-- condition: long-lived -->
```cel
!cert.isIssuer && root.isSystem && leaf.notBefore >= timestamp("2026-03-15T00:00:00Z") && leaf.lifetimeSeconds >= 17280000
```

```json
{"conditionFormat":1,"facts":1,"expression":"!cert.isIssuer && root.isSystem && leaf.notBefore >= timestamp(\"2026-03-15T00:00:00Z\") && leaf.lifetimeSeconds >= 17280000","axes":{"cert.isIssuer":[false,true],"root.isSystem":[false,true],"leaf.notBefore":[1773532800],"leaf.lifetimeSeconds":[17280000]},"distrusts":"0100"}
```

17280000 seconds are 200 days. The rule counts the first and the last second too, so a certificate of exactly 200 days has
17279999 here. The condition goes by the start of validity, not the day of issue, so a certificate issued on 2026-03-15 that starts a
day earlier gets through. From 2027-03-15 on the limit is 100 days, so change the condition then.

### One host, one root

This refuses a connection to `api.example.com` when the path revokt found ends at another root than the one you name. The hash is made
up: put the root's in its place, in all three places. [One CA's key](#one-cas-key) says how to get it.

revokt judges the path it found, and the host the connection was opened for. The platform may have used another path, two hosts can share
one connection, and sometimes revokt is not told the host, which then counts as any. [Limits](#limits) says when.

<!-- condition: one-host -->
```cel
!cert.isIssuer && host.dns == "api.example.com" && root.spkiSha256 != "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
```

```json
{"conditionFormat":1,"facts":1,"expression":"!cert.isIssuer && host.dns == \"api.example.com\" && root.spkiSha256 != \"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\"","axes":{"cert.isIssuer":[false,true],"root.spkiSha256":[["abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"]],"host.dns":[["api.example.com"]]},"distrusts":"20"}
```

If the host changes to a CA under another root, your app is cut off from it until you send a new condition. To allow a second root,
use `!(root.spkiSha256 in ["<hash>", "<hash>"])`.

### Your company's root, for your company's hosts

This refuses a root for every host but `corp.example` and the names below it. The hash is made up here too, and what the example above
says about paths and hosts is true here as well.

<!-- condition: company-root -->
```cel
!cert.isIssuer && root.spkiSha256 == "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789" && !dnsWithin(host.dns, "corp.example")
```

```json
{"conditionFormat":1,"facts":1,"expression":"!cert.isIssuer && root.spkiSha256 == \"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\" && !dnsWithin(host.dns, \"corp.example\")","axes":{"cert.isIssuer":[false,true],"root.spkiSha256":[["abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"]],"host.dns":[["*.corp.example"]]},"distrusts":"40"}
```

Good to know, for both:

- **The name is the one the connection was opened for**, never one from the certificate. Write names in lowercase, without a port.
- **A server that your app reaches by its IP address has no name.** It is no host you can name, so `company-root` refuses that root there.
- An `OkHttpClient` wired by hand with `sslContext()`, or with OkHttp's own `hostnameVerifier` set again, [shares connections](../../README.md#what-to-know-before-you-ship): a second host
  then gets the first one's verdict.

### Which servers each P-256 example refuses

| Server's chain | `p256-issuers` | `p256-any-issuer` | `p256-anywhere` |
|---|---|---|---|
| P-256 CA under a public root | refused | refused | refused |
| P-256 public root | refused | refused | refused |
| P-256 CA under your private root | works | refused | refused |
| only the server's own key is P-256 | works | works | refused |
| no P-256 | works | works | works |

## Turn it on

### 1. Watch first

Do not enforce a new condition at once. Put it in the **shadow policy**: revokt then works out what it would refuse, and refuses
nothing. Set it where you build your `Revokt`, after any `policy` of your own:

<!-- snippet: revokt-jsse/src/test/kotlin/dev/revokt/jsse/GuideExamples.kt#watch -->
```kotlin
// Revokt { ...; watch(CONDITION_JSON) }
fun Revokt.Builder.watch(conditionJson: String) {
    val condition = DistrustCondition.parse(conditionJson)
    shadowPolicy = policy.newBuilder().distrustWhen(condition).build()
}
```

This way you learn what would break before a user does.

A listener tells you which servers would be refused:

<!-- snippet: revokt-jsse/src/test/kotlin/dev/revokt/jsse/GuideExamples.kt#listen -->
```kotlin
// revokt.addListener(NewRefusals { host, rules -> report(host, rules) }, executor)
class NewRefusals(
    private val report: (host: String?, rules: Set<Rule>) -> Unit,
) : RevoktListener {
    override fun onVerdict(event: RevoktEvent) {
        val shadow = event.shadowVerdict
        if (event.verdict is Verdict.Accepted && shadow is Verdict.Rejected) report(event.host, shadow.firedRules)
    }
}
```

`firedRules` can also name rules that did not cause the refusal. Look for these two:

- `DISTRUST_CONDITION`: a certificate on the path matches your condition.
- `DISTRUST_CONDITION_UNCHECKED`: revokt could not check the whole path. See [Limits](#limits).

`revokt.counters().shadowWouldRejects` has the totals for each rule. The host names are your users' data: report them with care.

### 2. Then enforce

When the reports show only what you expect, make the condition part of the real policy. It takes effect for new connections:

<!-- snippet: revokt-jsse/src/test/kotlin/dev/revokt/jsse/GuideExamples.kt#enforce -->
```kotlin
fun enforce(
    revokt: Revokt,
    conditionJson: String,
) {
    val condition = DistrustCondition.parse(conditionJson)
    revokt.policy =
        revokt.policy
            .newBuilder()
            .distrustWhen(condition)
            .build()
}
```

A policy holds one condition. Setting another replaces it, so the new one must include what the old one refused. In your next
release, set `policy` with the condition where you build your `Revokt`.

### Let your private CA through

If a condition refuses a CA that you run and trust, exempt its root:

<!-- snippet: revokt-jsse/src/test/kotlin/dev/revokt/jsse/GuideExamples.kt#exempt -->
```kotlin
fun RevoktPolicy.trusting(privateRoot: X509Certificate): RevoktPolicy {
    val sha256 = MessageDigest.getInstance("SHA-256").digest(privateRoot.encoded)
    return newBuilder().exempt(Rule.DISTRUST_CONDITION, Exemption.anchorCertIn(listOf(sha256))).build()
}
```

- The whole condition stops applying to servers under that root. All other revokt rules still apply.
- It replaces an earlier exemption for `DISTRUST_CONDITION`. For several roots, pass all their hashes in one list.
- Set it in the shadow policy too, so that you measure what you will enforce.
- It may not help when an intermediate certificate has expired, or looks expired because the device's clock is wrong. If your server still
  sends an old intermediate, remove it.
- It does not help against `DISTRUST_CONDITION_UNCHECKED`, which cannot be exempted.
- [Letting your company's servers through](exemptions.md) shows how to write one as text, for one domain too.

## What a refused user sees

The connection fails, as it does for a server with a bad certificate. revokt shows no message and offers no "continue anyway".
Trying again does not help. Your code gets an `SSLException`, and among its causes is a `RevoktCertificateException` with a text like
`revokt rejected the chain: DISTRUST_CONDITION (path FOUND)`.

Without help from you, that looks like a network problem. You can tell the two apart and say so, for example "This server's
security certificate is no longer accepted":

<!-- snippet: revokt-jsse/src/test/kotlin/dev/revokt/jsse/GuideExamples.kt#explain -->
```kotlin
fun refusedByCondition(failure: Throwable): Boolean =
    generateSequence(failure) { it.cause }
        .filterIsInstance<RevoktCertificateException>()
        .any {
            it.verdict?.rejectingRule == Rule.DISTRUST_CONDITION ||
                it.verdict?.rejectingRule == Rule.DISTRUST_CONDITION_UNCHECKED
        }
```

## Emergency runbook

For the day P-256 is broken and you cannot wait for an app update. revokt does not send you an alert or a new condition: you need
your own way to reach your installed apps. The steps below were tried from end to end in a test, `GuideRunbookTest`.

### Before: prepare this now

1. **Ship the code that receives an instruction.** An instruction is the JSON of a condition, a number that goes up each time, and
   the name of your app.
2. **Sign the instruction**, and put the public key in the app. Do not use a P-256 key for this. Sign every instruction, also one
   that only adds a refusal: a forged one could cut your app off.
3. **Make sure the instruction can still arrive.** The server that sends it must work under `p256-anywhere`, so neither its own
   certificate nor its CAs may use P-256. Test that with the condition enforced.
4. **Watch `p256-anywhere` in the shadow policy.** You then know what it breaks.

### During: send the instruction

In the app:

1. **Check** the signature, the app's name and the number. Refuse a number that is lower than the last one, or the same number with
   other content.
2. **Store** the instruction, in one step that cannot stop halfway. Keep the last one that worked. revokt stores no condition for
   you.
3. **Enforce** it, as [above](#2-then-enforce). If that throws, the old policy is still in force: report it.
4. **Close the open connections**, since the change is only for new ones. With OkHttp, stop your requests with
   `dispatcher.cancelAll()`, then call `connectionPool.evictAll()`. If you built an `SSLContext` of your own around
   `revokt.trustManager`, replace it: it can bring back an old session, for up to a day by the JDK's default.
5. **At every start**, set the newest stored instruction before the first request. If it cannot be read, talk only to the server that
   sends instructions.

Then check that it works:

- This returns true:

  <!-- snippet: revokt-jsse/src/test/kotlin/dev/revokt/jsse/GuideExamples.kt#check -->
  ```kotlin
  fun isEnforcing(revokt: Revokt): Boolean =
      revokt.state.value.lifecycle == RevoktLifecycle.STARTED &&
          revokt.enforcement == Enforcement.ENFORCE &&
          revokt.policy.distrustCondition != null &&
          revokt.policy.outcome(Rule.DISTRUST_CONDITION) == Outcome.REJECT &&
          revokt.policy.outcome(Rule.DISTRUST_CONDITION_UNCHECKED) == Outcome.REJECT
  ```

- A new connection to a test server with a P-256 key fails with `DISTRUST_CONDITION`.
- The server that sends instructions still answers.

### After: undo it

Send a new instruction with a higher number and the condition you want now. Never send the old one again: the app refuses its lower
number, and so it should.

## Limits

**revokt refuses what it cannot check.** While a condition is enforced, a server whose path revokt cannot check in full is refused
with `DISTRUST_CONDITION_UNCHECKED`. Otherwise an attacker could hide a bad key by sending a confusing chain. Watching first shows you whether
this happens to your servers. These cases are known:

- **Android, a CA for one domain only.** If your network security config trusts a CA in one `<domain-config>`, revokt cannot see that
  you added it. It treats it like a public CA, so `p256-issuers` can refuse it, with `DISTRUST_CONDITION`. Exempt its root. If the CA you trust there is
  an intermediate, revokt cannot see the root above it. The P-256 examples, `blocked-key` and `short-rsa` then refuse its servers, and an
  exemption does not help. `root-from-a-day` and `long-lived` look only at the server's own certificate: they take the root for any, and
  refuse it only when its dates match.
- **Android 16, Certificate Transparency and `<domain-config>`.** Android can require a public record of a certificate. Some servers
  send the proof of it during the handshake, not in the certificate. If your config has any `<domain-config>`, revokt cannot confirm
  the path of such a server, and refuses it. An exemption does not help.
- **Android, a trust manager of your own.** If you give revokt a simple `X509TrustManager`, without the `checkServerTrusted` that also
  takes a host name, it cannot always name the path. Those servers are refused. `revokt.validate(Enforcement.ENFORCE)` warns about this with
  `CONDITION_ON_PLAIN_DELEGATE`.
- **A trust manager of your own that names a path.** A condition judges the path your trust manager names. So it must return the path it
  verified, with the root at its end, never the list the server sent. Otherwise a server can choose which root your condition sees.
- **revokt cannot always tell which root a path ends at.** A condition on `root.spkiSha256` then takes the root for any, so it can
  refuse a server under another root.
- **The platform may have used another root.** Android usually says which path it accepted. The JDK does not, nor does a simple
  `X509TrustManager`: a condition then judges the path revokt found from the server's certificates. When a CA is signed by two
  roots, these can differ.
- **revokt is not always told the host.** Ktor's CIO engine never says it, and code of yours that calls a trust manager without a host
  does not either. The host then counts as any: `one-host` refuses every server under another root, and `company-root` every server
  under that root. Use another engine with conditions on the host.
- **The list of the device's roots could not be read.** This is rare. revokt then treats every root as a public one until the app
  restarts. Exempt your private CA if this must never affect it.

### Connecting anyway

If servers you need are refused with `DISTRUST_CONDITION_UNCHECKED`, you can let revokt connect when it cannot check. This does not help
against `DISTRUST_CONDITION`: exempt the root for that.

<!-- snippet: revokt-jsse/src/test/kotlin/dev/revokt/jsse/GuideExamples.kt#unchecked -->
```kotlin
fun RevoktPolicy.connectingUnchecked(): RevoktPolicy =
    newBuilder().rule(Rule.DISTRUST_CONDITION_UNCHECKED, Outcome.ALLOW).build()
```

**This weakens the condition for every server, not only for yours.** revokt still refuses a bad key that it sees. But a server with a bad
key can get through if it finds a chain that the platform accepts, in which revokt does not see that key, and that no other rule refuses. So use it when the condition is there to find old servers, and
not when it must stop an attacker, as in the [emergency runbook](#emergency-runbook). `isEnforcing` there returns false with this setting.

### Not covered

**What a condition does not cover:**

- connections that do not go through revokt, such as a `WebView`, and connections made before `revokt.start()`;
- connections that are already open;
- the key exchange. If P-256 is broken, recorded traffic that used it can be read, and no certificate check can see that. On the JVM,
  the system property `jdk.tls.namedGroups` chooses the curves. Android's own TLS has no such setting.

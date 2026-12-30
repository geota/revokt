<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Letting your company's servers through

A strict policy also refuses servers for which revokt gets no clear answer. Your company's own servers can be among them. An **exemption** lets them
through and leaves the rule in force for everybody else. This page shows how to write one as text, which your app can load like any
other setting.

revokt is not released yet, and the API and the JSON on this page can change before 1.0. Every example here is run by a test.

## How it works

A policy has rules, such as `NOT_ENROLLED`. When a rule would refuse a server, revokt asks the exemption you gave that rule. If it says
yes, the rule is lifted for this connection. You write it in CEL, a small language for such questions, and it can ask this:

| In CEL | What it asks |
|---|---|
| `host.dns == "git.corp.example"` | is the app connecting to this host? |
| `dnsWithin(host.dns, "corp.example")` | is it this domain, or a name below it? |
| `root.certSha256 == "<hash>"` | does the server's path end at this root certificate? |
| `path.platformOnly` | could only the platform complete the path, and not revokt? |

Join them with `&&` (and), `||` (or) and `!` (not).

**A doubt never lets a server through.** If revokt cannot tell the host or the root, the exemption lifts the rule only if it would for any.
The root is also unknown when an intermediate certificate of the path has expired.

Some rules cannot be lifted at all: a certificate that is revoked, for one.

## A private CA

CRLite, Mozilla's list of revoked certificates, is about public CAs only. For a server of your company's CA, revokt gets one of three answers from it,
and `STRICT` refuses all three:

- `NO_SCTS`: the certificate has none of the signed promises that public certificates carry, and CRLite cannot be asked without them.
- `NOT_ENROLLED`: CRLite does not follow this CA.
- `ISSUER_UNKNOWN_TO_MOZILLA`: the same, and Mozilla does not list the CA either.

`STRICT` does not refuse everything that CRLite cannot answer: a certificate too new for the list (`NOT_COVERED`) is let through, with or
without an exemption.

This lets your company's CA through, for your company's hosts. The long number is the hash of the root's certificate. **The one here is made up: put
your root's in its place, in all three places.**

<!-- condition: company-ca -->
```cel
root.certSha256 == "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" && dnsWithin(host.dns, "corp.example")
```

```json
{"exemptionFormat":1,"facts":1,"expression":"root.certSha256 == \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\" && dnsWithin(host.dns, \"corp.example\")","axes":{"host.dns":[["*.corp.example"]],"root.certSha256":[["0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"]]},"exempts":"8"}
```

Give it to those three rules:

<!-- snippet: revokt-jsse/src/test/kotlin/dev/revokt/jsse/ExemptionGuideExamples.kt#company -->
```kotlin
// Revokt { ...; policy = strictExceptCompany(COMPANY_CA_JSON) }
fun strictExceptCompany(exemptionJson: String): RevoktPolicy {
    val company = CompiledExemption.parse(exemptionJson)
    return RevoktPolicy.STRICT
        .newBuilder()
        .exempt(Rule.NO_SCTS, company)
        .exempt(Rule.NOT_ENROLLED, company)
        .exempt(Rule.ISSUER_UNKNOWN_TO_MOZILLA, company)
        .build()
}
```

`STRICT` refuses your servers for other reasons too, such as `NO_DATA` before the first download. In Kotlin you can also ask for the root
without any CEL. This lets every server under your root through, for each rule of `STRICT` that means "no clear answer" about a complete path:

<!-- snippet: revokt-jsse/src/test/kotlin/dev/revokt/jsse/ExemptionGuideExamples.kt#root -->
```kotlin
// Revokt { ...; policy = strictExceptUnder(privateRoot) }
fun strictExceptUnder(privateRoot: X509Certificate): RevoktPolicy {
    val sha256 = MessageDigest.getInstance("SHA-256").digest(privateRoot.encoded)
    val root = Exemption.anchorCertIn(listOf(sha256))
    return RevoktPolicy.STRICT
        .newBuilder()
        .exempt(Rule.NO_SCTS, root)
        .exempt(Rule.NOT_ENROLLED, root)
        .exempt(Rule.ISSUER_UNKNOWN_TO_MOZILLA, root)
        .exempt(Rule.NO_DATA, root)
        .exempt(Rule.STALE, root)
        .exempt(Rule.CT_UNVERIFIED, root)
        .exempt(Rule.CT_LIST_UNUSABLE, root)
        .exempt(Rule.MTC_UNCHECKED, root)
        .build()
}
```

Leave out the rules that you want to keep. There is no call that exempts a root from all rules at once, so your code shows what you gave up.

This prints the hash of a root's certificate:

```sh
openssl x509 -in root.pem -outform DER | openssl dgst -sha256
```

It is the hash of the whole certificate, not of its key as in [Distrusting a kind of key](distrusting-keys.md). When your company renews its root,
the hash changes: list both with `root.certSha256 in ["<old>", "<new>"]` before the servers move.

An exemption does not tell you whether your CA has revoked a certificate. On the JVM, the JDK can ask it:
[Asking a private CA](private-ca.md).

An `OkHttpClient` wired by hand with `sslContext()`, or with OkHttp's own `hostnameVerifier` set again, [shares connections](../../README.md#what-to-know-before-you-ship): a second host
then gets the first one's verdict.

## A chain that only Android could complete

Some servers leave out a certificate that they should send. Android may still know it, and revokt then has no path to check. If your
policy refuses that, with `NO_ISSUER`, this lets your company's hosts through:

<!-- condition: platform-only -->
```cel
path.platformOnly && dnsWithin(host.dns, "corp.example")
```

```json
{"exemptionFormat":1,"facts":1,"expression":"path.platformOnly && dnsWithin(host.dns, \"corp.example\")","axes":{"host.dns":[["*.corp.example"]],"path.platformOnly":[false,true]},"exempts":"4"}
```

<!-- snippet: revokt-jsse/src/test/kotlin/dev/revokt/jsse/ExemptionGuideExamples.kt#platform -->
```kotlin
// Revokt { ...; policy = needingPath(PLATFORM_ONLY_JSON) }
fun needingPath(exemptionJson: String): RevoktPolicy =
    RevoktPolicy.DEFAULT
        .newBuilder()
        .rule(Rule.NO_ISSUER, Outcome.REJECT)
        .exempt(Rule.NO_ISSUER, CompiledExemption.parse(exemptionJson))
        .build()
```

There is no path here, so there is no root to ask for: with `root.certSha256 == "<hash>" &&` it would never let anything through. Better still, fix the server.

## Watch first

Put the new policy in the **shadow policy**. revokt then works out what it would do, and does nothing about it. This tells you which
servers the exemption lets through, and for which rules:

<!-- snippet: revokt-jsse/src/test/kotlin/dev/revokt/jsse/ExemptionGuideExamples.kt#watch -->
```kotlin
// Revokt { ...; shadowPolicy = strictExceptCompany(COMPANY_CA_JSON) }
// revokt.addListener(Lifted { host, rules -> report(host, rules) }, executor)
class Lifted(
    private val report: (host: String?, rules: List<Rule>) -> Unit,
) : RevoktListener {
    override fun onVerdict(event: RevoktEvent) {
        val findings = event.shadowVerdict?.findings.orEmpty()
        val rules = findings.filterIsInstance<Finding.Exempted>().map { it.rule }
        if (rules.isNotEmpty()) report(event.host, rules)
    }
}
```

If a host turns up that is not your company's, the exemption is too wide. To see what the policy would still refuse, use the listener in
[Watch first](distrusting-keys.md#1-watch-first). The host names are your users' data: report them with care.

## Write your own

The app needs only the JSON. Compile it in a unit test, with `revokt-cel` as a test dependency, and compare:

<!-- snippet: revokt-cel/src/test/kotlin/dev/revokt/cel/GuideConditionsTest.kt#compare -->
```kotlin
// assertCompiled("path.platformOnly && dnsWithin(host.dns, \"corp.example\")", PLATFORM_ONLY_JSON)
fun assertCompiled(
    cel: String,
    json: String,
) = assertEquals(RevoktCel.compileExemption(cel).toJson(), json)
```

**Do not edit the JSON by hand.** revokt refuses a text that was cut or has a space too many, but it cannot see that an edited answer no longer fits
the CEL beside it. The test can. A comment in the CEL (`//`) ends at a line feed and at nothing else.

An exemption must name a host or a root. revokt refuses one that would let through a host and a root it does not name, such as
`path.platformOnly` alone or `host.dns != "a.example"`. It cannot see the rest, so check yourself:

- **Is the domain yours?** `dnsWithin(host.dns, "com")` is every host below `com`.
- **Did you mean `&&`?** `root.certSha256 == "<hash>" || dnsWithin(host.dns, "corp.example")` lets through any host under that root,
  and any root for those hosts.
- **Do you ask for another root?** Write `root.certSha256` with `==` or `in` only, never with `!=` or inside `!( )`. A copy of a root
  can have the same name and key and another hash, so "any root but this one" can be true for this one too.
- **Is the root private?** The hash of a public CA's root, alone, lets a large part of the web through.

## Limits

- **An address is no name.** For `https://192.0.2.1`, only a question about the root can say yes.
- **The root must be one revokt knows for a root.** If your `network_security_config.xml` trusts an intermediate CA for one domain, ask
  for the host instead.
- **An old intermediate can be in the way.** If your server still sends an expired intermediate before the renewed one, a question about the
  root can say no. With Mozilla's feed, revokt looks for the renewed one itself and usually finds it. Better remove the old one from the server.
- **The device's clock must be right.** With a wrong one your intermediate certificate can look expired, and a question about the root then says no.
- `Exemption.anchorCertIn`, which you write in Kotlin, has these last two limits too.
- **It does not switch a rule off for you.** An exemption of `NOT_ENROLLED` does nothing about `NO_DATA`. Exempt each rule that you need.
- A rule has one exemption: a second `exempt` for the same rule replaces the first.

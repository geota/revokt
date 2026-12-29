<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Requiring Certificate Transparency

Your app can refuse servers whose certificate was not made public. This page shows what revokt checks, what it does by default, and
how to turn the refusal on without breaking your users.

revokt is not released yet, and the API on this page can change before 1.0. Every Kotlin block here is run by a test.

## What it is

Public **logs** record the certificates that CAs issue. A certificate that somebody got by tricking a CA then shows up where the
owner of the domain can see it. A log confirms each entry with a signed receipt, an **SCT**. Chrome, Firefox and Safari refuse a
public certificate without enough of them.

revokt checks the receipts itself: that known logs signed them for exactly this certificate, and that they come from at least two
logs of two operators (three logs when the certificate is valid for more than 180 days). It gets the list of known logs from
Mozilla's feed, so you need `remoteSettings(MozillaRemoteSettings.DEFAULT)`. Without the feed there is no check, and
`revokt.validate()` warns with `CT_REJECTS_WITHOUT_LIST` if your policy asks for one.

It proves that logs promised to publish the certificate. It does not prove that the certificate is honest, only that it can be seen.

## What the presets do

| What revokt finds | Rule | `DEFAULT` | `STRICT` |
|---|---|---|---|
| enough good SCTs in the certificate | none | works | works |
| too few, or none | `CT_UNVERIFIED` | works | refused |
| no list of logs, or one 70 days old | `CT_LIST_UNUSABLE` | works | refused |
| no path to a root | `NO_ISSUER` | works | refused |
| a private CA that was added to the device or the app | none | works | works |

`DEFAULT` checks and counts, and refuses nothing for it. There is a third rule, `CT`, for a server that has too few SCTs for certain.
You see it only if your app has [a TLS stack of its own](#a-tls-stack-of-your-own): a server can also send SCTs in the TLS handshake,
and revokt cannot see those there, so it says `CT_UNVERIFIED`.

## Turn it on

`STRICT` refuses much more than this. To add only Certificate Transparency to your policy:

<!-- snippet: revokt-jsse/src/test/kotlin/dev/revokt/jsse/CtGuideExamples.kt#require -->
```kotlin
fun RevoktPolicy.requiringCt(): RevoktPolicy =
    newBuilder()
        .rule(Rule.CT, Outcome.REJECT)
        .rule(Rule.CT_UNVERIFIED, Outcome.REJECT)
        .rule(Rule.CT_LIST_UNUSABLE, Outcome.REJECT)
        .rule(Rule.NO_ISSUER, Outcome.REJECT)
        .build()
```

All four are needed. Without `NO_ISSUER`, a server whose path revokt cannot find is not checked at all. Without `CT_LIST_UNUSABLE`,
somebody who blocks revokt's downloads switches the check off.

### 1. Watch first

Put the new policy in the **shadow policy**. revokt then works out what it would refuse, and refuses nothing. Set it where you build
your `Revokt`, after any `policy` of your own:

<!-- snippet: revokt-jsse/src/test/kotlin/dev/revokt/jsse/CtGuideExamples.kt#watch -->
```kotlin
// Revokt { ...; watchCt() }
fun Revokt.Builder.watchCt() {
    shadowPolicy = policy.requiringCt()
}
```

`revokt.status().shadowWouldRejects` has the totals for each rule. A listener tells you which servers would be refused:
[Distrusting a kind of key](distrusting-keys.md#1-watch-first) has one to copy. This function says why:

<!-- snippet: revokt-jsse/src/test/kotlin/dev/revokt/jsse/CtGuideExamples.kt#why -->
```kotlin
fun ctStatus(verdict: Verdict): CtStatus? =
    verdict.findings
        .filterIsInstance<Finding.Ct>()
        .firstOrNull()
        ?.status
```

It returns null when Certificate Transparency had nothing to say, as for a private CA that was added.

### 2. Then enforce

When the reports show only what you expect, set `policy = policy.requiringCt()` where you build your `Revokt`.

A refused connection fails like one with a bad certificate, and trying again does not help. Your code gets an `SSLException` with a
`RevoktCertificateException` among its causes, whose `verdict?.rule` names the rule. Tell your users that the server's certificate was
refused, or it looks like a network problem.

## Private CAs

A company's own certificates are in no public log. revokt therefore does not check a server whose root was **added** by the user or
by your app. On the JVM that is a root in your trust store that the JDK does not ship; on Android, one that the system does not ship.

In some places revokt cannot tell that a root was added, and refuses its servers:

- **Android, a CA for one domain only:** your network security config trusts it in a `<domain-config>`.
- **A JDK whose list of roots is not marked**, as in the packages of some Linux distributions.
- **An expired intermediate:** the server still sends it, and revokt finds no other path. The exemption below does not help here.
  Renew the intermediate.

For the first two, exempt the root:

<!-- snippet: revokt-jsse/src/test/kotlin/dev/revokt/jsse/CtGuideExamples.kt#private -->
```kotlin
fun RevoktPolicy.withoutCtUnder(privateRoot: X509Certificate): RevoktPolicy {
    val sha256 = MessageDigest.getInstance("SHA-256").digest(privateRoot.encoded)
    val root = Exemption.anchorIn(listOf(sha256))
    return newBuilder()
        .exempt(Rule.CT, root)
        .exempt(Rule.CT_UNVERIFIED, root)
        .exempt(Rule.CT_LIST_UNUSABLE, root)
        .build()
}
```

All other rules still apply to those servers, and `NO_ISSUER` is one of them.

## A server that sends its SCTs only by TLS

Most certificates carry their SCTs inside. A few servers send them in the TLS handshake instead, and a browser accepts that. The JDK,
OkHttp, Ktor and Android do not show them to an app, so revokt answers `CT_UNVERIFIED` and your policy refuses a server that is fine.

If the server is yours, get a certificate with SCTs inside: nearly every public CA issues them that way. If not, exempt the host:

<!-- snippet: revokt-jsse/src/test/kotlin/dev/revokt/jsse/CtGuideExamples.kt#host -->
```kotlin
fun RevoktPolicy.withoutCtFor(hosts: List<String>): RevoktPolicy =
    newBuilder().exempt(Rule.CT_UNVERIFIED, Exemption.hostIn(hosts)).build()
```

A certificate without any SCTs then works for that host too. An exemption replaces an earlier one for the same rule, so if you also
exempt a private CA, join the two with `or`.

### A TLS stack of your own

If your app speaks TLS through a library that shows the extension, such as BouncyCastle's low-level TLS API, let your platform check
the chain first. Then ask revokt, and close the connection when this returns false:

<!-- snippet: revokt-jsse/src/test/kotlin/dev/revokt/jsse/CtGuideExamples.kt#ask -->
```kotlin
// path: as your platform verified it, server first and root last. scts: as the extension held them.
fun mayConnect(
    revokt: Revokt,
    path: List<X509Certificate>,
    host: String,
    scts: ByteArray?,
): Boolean {
    val request =
        EvaluationRequest
            .Builder()
            .verifiedPath(path.map { it.encoded })
            .host(host)
            .tlsScts(scts)
            .build()
    return revokt.evaluator.evaluate(request) is Verdict.Accepted
}
```

- Pass an empty array only when your client asked for the extension and the server sent none. revokt then answers `CT`.
- Pass null when your client did not ask, or when the TLS session was resumed.
- `evaluator.evaluate` counts nothing and reports to no listener.

## When the first download fails

Until the first download of the list ends, these rules refuse nothing: a connection does not wait for it. What happens then depends on how
it ended:

- **It worked.** The list is stored, if you gave revokt a `storage` on disk, and serves for 70 days without another download.
- **It failed**, because the user is offline or something blocks it. Every server with a public certificate is refused with
  `CT_LIST_UNUSABLE`, until a later download works. revokt tries again by itself.

If your app must work on its first start without Mozilla's server, let that one rule allow. Whoever can block the download then
switches the check off:

<!-- snippet: revokt-jsse/src/test/kotlin/dev/revokt/jsse/CtGuideExamples.kt#offline -->
```kotlin
fun RevoktPolicy.allowingNoCtList(): RevoktPolicy = newBuilder().rule(Rule.CT_LIST_UNUSABLE, Outcome.ALLOW).build()
```

The seed jars hold no list of logs.

## Limits

- Connections that do not go through revokt are not checked, such as a `WebView`, and neither are those made before `revokt.start()`.
- revokt does not ask the logs whether they really published the certificate.
- A public root in your own trust store that the platform does not ship, or no longer ships, counts as added. Its servers are not
  checked.
- Android 16 and later can check Certificate Transparency too, before revokt does, and they do see the SCTs of the TLS handshake. An
  exemption in revokt does not change what Android refuses.

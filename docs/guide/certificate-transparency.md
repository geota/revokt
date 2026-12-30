<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Requiring Certificate Transparency

Your app can refuse servers whose certificate does not come with signed promises to publish it. This page shows what revokt checks,
what it does by default, and how to turn the refusal on without breaking your users.

revokt is not released yet, and the API on this page can change before 1.0. Every Kotlin block here is run by a test.

## What it is

Public **logs** record the certificates that CAs issue, so that the owner of a domain can find one that somebody got by tricking a CA.
An **SCT** is a log's signed promise to publish a certificate. Browsers ask public certificates for them too, each by its own rules.

revokt checks that known logs signed the SCTs for exactly this certificate, and that there are enough of them:

- **in the certificate:** from two logs, or three when the certificate is valid for more than 180 days;
- **in the TLS handshake:** from two logs. Only [a TLS stack of your own](#a-tls-stack-of-your-own) can show revokt these.

The logs must belong to at least two operators, and the two kinds are never added up.

The list of known logs comes with Mozilla's feed, `remoteSettings(MozillaRemoteSettings.DEFAULT)`: the logs that Mozilla accepts and
that its CRLite data covers. Without the feed there is no check, and `revokt.validate(Enforcement.ENFORCE)` warns with
`CT_REJECTS_WITHOUT_LIST` if your policy asks for one.

Enough SCTs mean that logs promised to publish the certificate. They do not prove that it was published, or that it is honest.

## What each policy does

| What revokt finds | Rule | `DEFAULT` | This page | `STRICT` |
|---|---|---|---|---|
| enough good SCTs in the certificate | none | works | works | works |
| too few, or none | `CT_UNVERIFIED` | works | refused | refused |
| no list of logs, or one 70 days old | `CT_LIST_UNUSABLE` | works | refused | refused |
| no path to a root | `NO_ISSUER` | works | refused | refused |
| a certificate revokt cannot read | `PARSE_FAILED` | works | refused | refused |
| an error inside revokt | `ENGINE_ERROR` | works | refused | refused |
| a private root that was added | none | works | works | works |
| the first download of the list has not ended | none | works | works | works |
| a Merkle Tree Certificate | `MTC_UNCHECKED` | works | works | refused |

"This page" is the policy below. The table shows these rules alone: `STRICT` has more, and they refuse most private CAs, and servers that
send their SCTs only by TLS. A third rule, `CT_NOT_MET`, says that a server has too few SCTs for certain. revokt's trust managers never say that,
since they do not get the SCTs of the TLS handshake: they say `CT_UNVERIFIED`.

## Turn it on

To add only Certificate Transparency to your policy:

<!-- snippet: revokt-jsse/src/test/kotlin/dev/revokt/jsse/CtGuideExamples.kt#require -->
```kotlin
// Revokt { ...; policy = RevoktPolicy.DEFAULT.requiringCt() }
fun RevoktPolicy.requiringCt(): RevoktPolicy =
    newBuilder()
        .rule(Rule.CT_NOT_MET, Outcome.REJECT)
        .rule(Rule.CT_UNVERIFIED, Outcome.REJECT)
        .rule(Rule.CT_LIST_UNUSABLE, Outcome.REJECT)
        .rule(Rule.NO_ISSUER, Outcome.REJECT)
        .rule(Rule.PARSE_FAILED, Outcome.REJECT)
        .rule(Rule.ENGINE_ERROR, Outcome.REJECT)
        .build()
```

The last four close a gap each:

- `CT_LIST_UNUSABLE`: somebody who blocks revokt's downloads would switch the check off.
- `NO_ISSUER` and `PARSE_FAILED`: a server is not checked when revokt cannot find its path, or cannot read its certificate.
- `ENGINE_ERROR`: an error can stop revokt before it has checked.

Two gaps remain: the time until the first download ends, and Merkle Tree Certificates, a new kind that carries no SCTs.

### 1. Watch first

Put the new policy in the **shadow policy**. revokt then works out what it would refuse, and your real `policy` goes on deciding. Set it
where you build your `Revokt`, after any `policy` of your own:

<!-- snippet: revokt-jsse/src/test/kotlin/dev/revokt/jsse/CtGuideExamples.kt#watch -->
```kotlin
// Revokt { ...; watchCt() }
fun Revokt.Builder.watchCt() {
    shadowPolicy = policy.requiringCt()
}
```

`revokt.counters().shadowWouldRejects` counts each refusal once, under its first rule. A listener tells you which servers would be refused:
[Distrusting a kind of key](distrusting-keys.md#1-watch-first) has one to copy. This function says why, for its `event.shadowVerdict`:

<!-- snippet: revokt-jsse/src/test/kotlin/dev/revokt/jsse/CtGuideExamples.kt#why -->
```kotlin
fun ctStatus(verdict: Verdict): CtStatus? =
    verdict.findings
        .filterIsInstance<Finding.Ct>()
        .firstOrNull()
        ?.status
```

It returns null when Certificate Transparency had no answer, as for a private root that was added.

### 2. Then enforce

When the reports show only what you expect, set the policy itself, `policy = RevoktPolicy.DEFAULT.requiringCt()`. If yours is not
`DEFAULT`, call `requiringCt()` on it: it keeps your exemptions, also one for `NO_ISSUER`.

A refused connection usually fails with an `SSLException`, as for a bad certificate. Look for a `RevoktCertificateException` among its
causes: its `verdict?.rejectingRule` names the rule. Tell your users that the server's certificate was refused, or it looks like a network
problem. Trying again helps only when revokt has newer data by then, after `CT_LIST_UNUSABLE` for example.

## Private CAs

A company's own certificates often have no SCTs. revokt does not ask for them when it knows that the root was **added** by the user or
by your app: on the JVM a root in your trust store that the JDK does not ship, on Android one that the system does not ship. A public root
that you added yourself counts too.

In some places revokt cannot tell, and refuses the servers:

- **Android, a CA for one domain only:** your network security config trusts it in a `<domain-config>`.
- **The platform's own roots could not all be read**, or are not marked, as in the JDK packages of some Linux distributions.
- **An expired intermediate:** the server still sends it, and revokt finds no other path. The exemption below does not help here.
  Renew the intermediate.

For the first two, exempt the root:

<!-- snippet: revokt-jsse/src/test/kotlin/dev/revokt/jsse/CtGuideExamples.kt#private -->
```kotlin
// Revokt { ...; policy = ctExceptUnder(privateRoot) }
fun ctExceptUnder(privateRoot: X509Certificate): RevoktPolicy {
    val root = Exemption.anchorCertIn(listOf(sha256Of(privateRoot)))
    return RevoktPolicy.DEFAULT
        .requiringCt()
        .newBuilder()
        .exempt(Rule.CT_NOT_MET, root)
        .exempt(Rule.CT_UNVERIFIED, root)
        .exempt(Rule.CT_LIST_UNUSABLE, root)
        .build()
}

fun sha256Of(root: X509Certificate): ByteArray = MessageDigest.getInstance("SHA-256").digest(root.encoded)
```

All other rules still apply to those servers. **A rule has one exemption: a new one replaces the old.** If you start from a policy that
exempts one of these rules already, [join the two](#both). `validate` warns about the exemption of `CT_NOT_MET`, which is what you want here.

## A server that sends its SCTs only by TLS

Most certificates carry their SCTs inside. A few servers send them in the TLS handshake instead, which revokt's trust managers do not get.
They answer `CT_UNVERIFIED`, and your policy refuses a server that is fine.

If the server is yours, get a certificate with SCTs inside. If not, exempt the host:

<!-- snippet: revokt-jsse/src/test/kotlin/dev/revokt/jsse/CtGuideExamples.kt#host -->
```kotlin
// Revokt { ...; policy = ctExceptFor(listOf("api.example.com")) }
fun ctExceptFor(hosts: List<String>): RevoktPolicy =
    RevoktPolicy.DEFAULT
        .requiringCt()
        .newBuilder()
        .exempt(Rule.CT_UNVERIFIED, Exemption.hostIn(hosts))
        .build()
```

A certificate without any SCTs then works for that host too. The exemption goes by the host name. Ktor's CIO engine
does not tell revokt the host, so the exemption never works there.

An `OkHttpClient` wired by hand with `sslContext()`, or with OkHttp's own `hostnameVerifier` set again, [shares connections](../../README.md#what-to-know-before-you-ship): a second host
then gets the first one's verdict.

### Both

This exempts a private root and a host:

<!-- snippet: revokt-jsse/src/test/kotlin/dev/revokt/jsse/CtGuideExamples.kt#joined -->
```kotlin
// Revokt { ...; policy = ctExcept(privateRoot, listOf("api.example.com")) }
fun ctExcept(
    privateRoot: X509Certificate,
    hosts: List<String>,
): RevoktPolicy {
    val root = Exemption.anchorCertIn(listOf(sha256Of(privateRoot)))
    return RevoktPolicy.DEFAULT
        .requiringCt()
        .newBuilder()
        .exempt(Rule.CT_NOT_MET, root)
        .exempt(Rule.CT_UNVERIFIED, root or Exemption.hostIn(hosts)) // import dev.revokt.or
        .exempt(Rule.CT_LIST_UNUSABLE, root)
        .build()
}
```

### A TLS stack of your own

Some libraries show an app the SCTs of the handshake, such as BouncyCastle's low-level TLS API. Such an app can ask revokt itself. **First
let your platform verify the chain and the host name: revokt checks neither here.** Your `Revokt` must be started, with Mozilla's feed
and a policy that requires Certificate Transparency. Close the connection, before you send anything, when this returns false **or
throws**:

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

True means that your policy allows the connection, also where it could not check. For proof of enough SCTs, ask for
`ctStatus(verdict) == CtStatus.MET` as well. `evaluate` counts nothing and reports to no listener.

- **The path** ends with the root. A Java `CertPath` leaves it out, so add it. If your platform names no path, use `presented` with the
  certificates the server sent, in place of `verifiedPath`.
- **The SCTs** are the extension's content as received, which begins with the list's own two-byte length.
- **An empty array** says that your client asked and the server sent none. If the SCTs in the certificate are not enough either, revokt
  answers `CT_NOT_MET`.
- **Null** says that you do not know: your client did not ask, or the TLS session was resumed. Never turn null into an empty array.

## When there is no list

A list works while the last download that confirmed it is less than 70 days old. With a `storage` on disk it survives a restart. The
seed jars hold none.

Until the first download ends, a connection does not wait for it, and these rules refuse nothing if there is no list. If there is still
none afterwards, because the user is offline or something blocks it, every server with a public certificate is refused with
`CT_LIST_UNUSABLE`. So it is with a list that is too old. revokt tries again by itself.

If your app must work on its first start without Mozilla's server, let that one rule allow. Whoever can block the download then
switches the check off:

<!-- snippet: revokt-jsse/src/test/kotlin/dev/revokt/jsse/CtGuideExamples.kt#offline -->
```kotlin
// Revokt { ...; policy = ctOnceThereIsAList() }
fun ctOnceThereIsAList(): RevoktPolicy =
    RevoktPolicy.DEFAULT
        .requiringCt()
        .newBuilder()
        .rule(Rule.CT_LIST_UNUSABLE, Outcome.ALLOW)
        .build()
```

## Limits

- Only new connections that go through revokt are checked, after `revokt.start()` and with `Enforcement.ENFORCE`. A `WebView` is not. Open and
  resumed connections have [limits of their own](../../README.md#what-to-know-before-you-ship).
- revokt does not ask the logs whether they published the certificate.
- Android can check Certificate Transparency too, before revokt does: on Android 16 if your network security config asks for it, and by
  default for apps that target Android 17. An exemption in revokt does not change what Android refuses.

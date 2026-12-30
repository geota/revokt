<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Asking a private CA whether a certificate is revoked

The lists that revokt reads are about public CAs. If your company runs a CA of its own, only that CA knows which of its certificates it has
revoked. This page shows how to ask it on the JVM, with the JDK's own checker in front of revokt.

revokt itself asks nobody. The JDK can ask over **OCSP**, a small protocol: "is this certificate still good?". The service that answers is
the CA's **responder**, and its address is in each certificate.

revokt is not released yet, and the API on this page can change before 1.0. The Kotlin and the table here are run by a test, on JDK 17, 21, 25
and 27. [Android cannot do this](#android).

## Turn it on

revokt runs behind a trust manager that you may choose, its **delegate**. This one trusts your company's root and nothing else, and asks the
responder about every certificate below the root:

<!-- snippet: revokt-jsse/src/test/kotlin/dev/revokt/jsse/PrivateCaGuideExamples.kt#delegate -->
```kotlin
// val company = askingTheCa(privateRoot)
// revokt.sslContext(company), or with OkHttp: OkHttpClient.Builder().revokt(revokt, company)
fun askingTheCa(
    privateRoot: X509Certificate,
    options: Set<PKIXRevocationChecker.Option> = emptySet(),
): X509TrustManager {
    val checker = CertPathValidator.getInstance("PKIX").revocationChecker as PKIXRevocationChecker
    checker.options = options + PKIXRevocationChecker.Option.NO_FALLBACK // OCSP only, no CRLs
    val parameters = PKIXBuilderParameters(setOf(TrustAnchor(privateRoot, null)), X509CertSelector())
    parameters.addCertPathChecker(checker)
    val factory = TrustManagerFactory.getInstance("PKIX")
    factory.init(CertPathTrustManagerParameters(parameters))
    return factory.trustManagers.single() as X509TrustManager
}
```

- **Use it for your company's servers only**, in a client of their own. It refuses every public server. Your other clients keep
  `revokt.sslContext()`.
- **Other roots work the same way.** revokt finds the platform's trust store by itself and has no setting for another one. An app that trusts
  other roots passes a trust manager of its own, as here.
- **Call it once and keep the result.** revokt makes a trust manager for each new delegate, and an instance holds at most 16 at a time (`limits { maxTrustManagers }`).

## What happens

The JDK decides first. revokt sees only the servers that the JDK let through.

| What the responder says | As above | With `SOFT_FAIL` |
|---|---|---|
| the certificate is good | works | works |
| the certificate is revoked | refused | refused |
| nothing: it is down, or somebody blocks it | refused | works |
| an HTTP error | refused | works |
| "try later" | refused | works |
| "I do not know this certificate" (`unknown`) | refused | works |
| "I do not answer you" (`unauthorized`) | refused | refused |
| an answer with a wrong signature | refused | refused |
| nobody to ask: the certificate has no address | refused | refused |

Where the table says "works", your policy decides next. revokt has no data about your CA, so the responder's answer makes no difference to it:

- **`DEFAULT`** lets the server through.
- **`STRICT`** refuses it, also when the responder says that the certificate is good. Exempt your CA first:
  [Letting your company's servers through](exemptions.md#a-private-ca).

**What the JDK refuses, revokt does not see.** There is no verdict, `revokt.counters()` does not count it, no listener hears of it, and neither
`Enforcement.OBSERVE` nor `Enforcement.OFF` lets it through. The connection fails with an `SSLException`. For a revoked certificate, one of its causes
is a `CertificateRevokedException`.

## If the responder does not answer

As above, your app cannot connect while the responder is down. To connect anyway, pass `setOf(PKIXRevocationChecker.Option.SOFT_FAIL)`. **It
also lets a revoked certificate through whenever the lookup fails.** Somebody who can put a stolen certificate between your app and your
server can often block the lookup too. Soft fail helps against mistakes, and little against them.

Soft fail does not cover everything, as the last three rows show. Try it with your own CA before you rely on it.

Each lookup is a request during the handshake. The JDK waits up to 15 seconds for a connection and then up to 15 for data, for each certificate.
Start the JVM with `-Dcom.sun.security.ocsp.timeout=3` to make both 3 seconds.

## If your issuing CA has no responder

Often there is a CA between the root and the servers, and its own certificate must name a responder too. If it does not, every
connection is refused, with soft fail as well. `PKIXRevocationChecker.Option.ONLY_END_ENTITY` asks about the server's certificate alone. You then do not
notice when the CA in between is revoked.

## Who learns what

**Each lookup tells the responder which certificate is being checked**, and so which server your app is about to use, from which address
and when. The request usually goes over plain HTTP, so the network in between can read it too.

A server can avoid the lookup for its own certificate: it fetches the answer itself and sends it in the handshake (**stapling**). The JDK asks
servers for that by default, and uses what it gets:

- With a good stapled answer, the responder is not asked about the server's certificate. It is still asked about the CA in between.
- A stapled answer that says "revoked", or has a wrong signature, is refused, with soft fail too.

## Limits

- **Only a full handshake asks.** A resumed TLS session and an open connection go on after the certificate is revoked. revokt ends
  sessions when its own data changes, but it does not know about your CA. The JDK resumes a session for up to a day. To shorten that, set `sessionTimeout`, in
  seconds, on the `clientSessionContext` of `revokt.sslContext(company)` before you connect. More on this is in
  [the README](../../README.md#what-to-know-before-you-ship).
- **Nothing is remembered.** The JDK asks again in every full handshake.

## Android

Android cannot do this, by its sources for Android 16 and 17 (the SDK's `android-36.1` and `android-37.0`):

- Its `TrustManagerFactory` does not accept the parameters above. `RootTrustManagerFactorySpi` and Conscrypt's `TrustManagerFactoryImpl` both throw an
  `InvalidAlgorithmParameterException`.
- Its trust manager, Conscrypt's `TrustManagerImpl`, never asks a responder: it turns revocation checking off, and adds a checker only when
  the server stapled an answer, for the server's certificate alone.

So on Android, a server of your CA is checked only if it staples. We have read this and not run it.

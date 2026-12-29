// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class, RevoktTestingApi::class)

package dev.revokt.engine.evaluate

import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.DistrustCondition
import dev.revokt.Finding
import dev.revokt.KeyAlgorithm
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.RevoktTestingApi
import dev.revokt.Verdict
import dev.revokt.canonicalSubject
import dev.revokt.engine.generation.GenerationSnapshot
import dev.revokt.engine.parse.TestDer
import dev.revokt.engine.walker.AnchorOrigins
import dev.revokt.engine.walker.ExpectedWalk
import dev.revokt.engine.walker.MatchKeys
import dev.revokt.engine.walker.RootIdentity
import dev.revokt.engine.walker.WalkerCerts
import dev.revokt.engine.walker.WalkerFixture
import dev.revokt.engine.walker.bytesHash
import dev.revokt.engine.walker.keyHash
import dev.revokt.testing.CertId
import dev.revokt.testing.FixtureCert
import dev.revokt.testing.FixtureOids
import dev.revokt.testing.FixtureWorld
import dev.revokt.testing.KeyId
import dev.revokt.testing.SymKey
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

/** The two conditions of docs/design/policy.md §2 and others, as compiled, with the chains to ask them about. */
internal object Conditions {
    private const val ISSUER = ""","cert.isIssuer":[false,true]"""
    private const val SYSTEM = ""","root.isSystem":[false,true]"""

    /** A condition on P-256 keys and what [axes] adds. */
    private fun p256(
        expression: String,
        axes: String,
        distrusts: String,
    ): DistrustCondition =
        DistrustCondition.parse(
            """{"conditionFormat":1,"facts":1,"expression":"$expression",""" +
                """"axes":{"cert.key":[["EC_P256"]]$axes},"distrusts":"$distrusts"}""",
        )

    val P256_ISSUERS = p256("p256-issuers", ISSUER + SYSTEM, "10")
    val P256_ANYWHERE = p256("p256-anywhere", "", "8")

    /** `!cert.isIssuer && cert.key == "EC_P256"`. */
    val P256_LEAF = p256("p256-leaf", ISSUER, "8")

    /** `!cert.isIssuer && root.isSystem && cert.key == "EC_P256"`. */
    val P256_LEAF_SYSTEM = p256("p256-leaf-system", ISSUER + SYSTEM, "40")

    /** `cert.spkiSha256 in [...]`, over the keys of [blocked]. */
    fun blocking(vararg blocked: FixtureCert): DistrustCondition =
        DistrustCondition.parse(
            """{"conditionFormat":1,"facts":1,"expression":"blocked",""" +
                """"axes":{"cert.spkiSha256":[[${blocked.map {
                    it.keyHash.hex()
                }.sorted().joinToString { "\"$it\"" }}]]},""" +
                """"distrusts":"8"}""",
        )

    /** `!cert.isIssuer && root.spkiSha256 == ... && leaf.notBefore >= ...`: [root]'s key, and [second] since 1970. */
    fun dated(
        root: FixtureCert,
        second: Long,
    ): DistrustCondition =
        DistrustCondition.parse(
            """{"conditionFormat":1,"facts":1,"expression":"dated","axes":{"cert.isIssuer":[false,true],""" +
                """"leaf.notBefore":[$second],"root.spkiSha256":[["${root.keyHash.hex()}"]]},"distrusts":"20"}""",
        )
}

/** This policy with [condition]. */
internal fun RevoktPolicy.distrusting(condition: DistrustCondition?): RevoktPolicy =
    newBuilder().distrustWhen(condition).build()

internal fun distrusted(v: Verdict): List<Finding.DistrustedCertificate> =
    v.findings.filterIsInstance<Finding.DistrustedCertificate>()

internal fun distrusted(
    c: FixtureCert,
    isIssuer: Boolean,
    onReportedPath: Boolean = true,
    key: KeyAlgorithm? = KeyAlgorithm.EC_P256,
    restedOnUnknown: Boolean = false,
): Finding.DistrustedCertificate =
    Finding.DistrustedCertificate
        .Builder()
        .certSha256(c.bytesHash.toByteArray())
        .key(key)
        .isIssuer(isIssuer)
        .onReportedPath(onReportedPath)
        .restedOnUnknown(restedOnUnknown)
        .build()

/** A world of certificates and one evaluation over them. Anchors named in [added] are not the platform's. */
internal class ConditionWorld {
    val w = FixtureWorld()

    fun p256(): SymKey = w.key(FixtureOids.EC_KEY, FixtureOids.P256)

    fun root(
        cn: String,
        key: SymKey = w.key(),
    ): FixtureCert = w.root(cn, cn, key)

    /** A CA certificate named [cn] under [issuer]. */
    fun ca(
        cn: String,
        issuer: FixtureCert,
        key: SymKey = w.key(),
    ): FixtureCert = w.cert(cn, w.name(cn), issuer.subject, key, issuer.key)

    private val links = HashSet<Pair<CertId, KeyId>>()

    /** A root whose key's algorithm cannot be read, which signed the certificates given to [unreadSigned]. */
    fun unreadRoot(cn: String): FixtureCert = w.name(cn).let { w.endEntity(cn, it, it, UNREAD_SPKI) }

    /** [child] is signed by the key of an [unreadRoot]. */
    fun unreadSigned(child: FixtureCert): FixtureCert =
        child.also { links += CertId.of(it.tbs) to KeyId.of(UNREAD_SPKI) }

    /** Another certificate of [ca], its name and key, under [issuer]. */
    fun cross(
        ca: FixtureCert,
        issuer: FixtureCert,
    ): FixtureCert = w.cert("${ca.label}/${issuer.label}", ca.subject, issuer.subject, ca.key, issuer.key)

    fun leaf(issuer: FixtureCert): FixtureCert =
        w.cert("leaf", w.name("leaf.example"), issuer.subject, w.leafKey(), issuer.key)

    /** A leaf with a real P-256 key, since CRLite's profile looks at the point. */
    fun p256Leaf(issuer: FixtureCert): FixtureCert =
        w.endEntity("leaf", w.name("leaf.example"), issuer.subject, P256_SPKI, issuer.key)

    /** A P-256 end entity whose issuer is itself. */
    fun p256SelfIssued(): FixtureCert = w.name("leaf.example").let { w.endEntity("self", it, it, P256_SPKI) }

    fun <T> expired(block: () -> T): T = w.withValidity(validity("250101000000Z", "270101000000Z"), block)

    /** What [block] makes is valid from [from] to [to], each as a UTCTime, or a GeneralizedTime with four digits of year. */
    fun <T> valid(
        from: String,
        to: String,
        block: () -> T,
    ): T = w.withValidity(validity(from, to), block)

    private fun validity(
        from: String,
        to: String,
    ): ByteArray = TestDer.seq(time(from), time(to))

    private fun time(text: String): ByteArray =
        TestDer.tlv(if (text.length == UTC_TIME) 0x17 else 0x18, TestDer.ascii(text))

    fun fixture(
        presented: List<FixtureCert>,
        anchors: List<FixtureCert>,
        preload: List<FixtureCert> = emptyList(),
    ): WalkerFixture =
        WalkerFixture(
            "condition",
            "",
            presented.map { it.der },
            anchors.map { it.der },
            w.ok + links,
            ExpectedWalk(ExpectedWalk.Kind.NOT_FOUND),
            preload = preload.map { it.der },
        )

    /** What the platform says it ships: every anchor not in [added]; [complete] as it reports. */
    fun origins(
        anchors: List<FixtureCert>,
        added: List<FixtureCert> = emptyList(),
        complete: Boolean = true,
    ): AnchorOrigins =
        AnchorOrigins.over(
            // One more root, so that a platform whose every anchor here is added still says so.
            (anchors - added.toSet() + OTHER)
                .map {
                    RootIdentity.of(MatchKeys.of(WalkerCerts.parse(it.der)), ::canonicalSubject)
                }.toSet(),
            anchors.map { MatchKeys.of(WalkerCerts.parse(it.der)) },
            complete,
            canonicaliser = ::canonicalSubject,
        )

    @Suppress("LongParameterList") // One evaluation's inputs, each but the chain and the policy defaulted.
    fun run(
        presented: List<FixtureCert>,
        anchors: List<FixtureCert>,
        policy: RevoktPolicy,
        added: List<FixtureCert> = emptyList(),
        origins: AnchorOrigins = origins(anchors, added),
        preload: List<FixtureCert> = emptyList(),
        snapshot: GenerationSnapshot = layers(),
        engine: StubEngine = StubEngine.always(CrliteQueryResult.NOT_REVOKED),
        host: String? = null,
    ): Run {
        val f = fixture(presented, anchors, preload)
        return Run(f.presented, policy, snapshot, engine, host, origins = origins) { Run.decideFixture(f, null, it) }
    }

    private companion object {
        /** The characters of a UTCTime with seconds. */
        const val UTC_TIME = 13

        /** An RSA key under an OID that ends inside an arc. */
        val UNREAD_SPKI: ByteArray =
            TestDer.seq(
                TestDer.seq(TestDer.tlv(0x06, TestDer.bytes(0x2a, 0x86))),
                TestDer.tlv(0x03, TestDer.bytes(0x00, 0x01)),
            )

        val P256_SPKI: ByteArray =
            KeyPairGenerator
                .getInstance("EC")
                .apply { initialize(ECGenParameterSpec("secp256r1")) }
                .generateKeyPair()
                .public.encoded

        val OTHER = FixtureWorld().let { it.root("Other", "Some other shipped root", it.key(FixtureOids.RSA_KEY)) }
    }
}

/** A snapshot whose OneCRL lists [listed]. */
internal fun listed(vararg listed: FixtureCert): GenerationSnapshot = layers(Dataset.ONECRL to listing(*listed))

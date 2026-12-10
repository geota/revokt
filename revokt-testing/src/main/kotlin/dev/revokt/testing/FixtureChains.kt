// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.testing

import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktTestingApi

/** leaf → I → R with R in the snapshot, the chain most rows start from. */
@RevoktTestingApi
public class Honest(
    public val w: FixtureWorld = FixtureWorld(),
    leafIssuer: ByteArray? = null,
    intermediateIssuer: ByteArray? = null,
    intermediateSubject: ByteArray? = null,
    rsa: Boolean = false,
    leafAki: ByteArray? = null,
    leafExtensions: List<ByteArray> = emptyList(),
    intermediateExtensions: List<ByteArray> = emptyList(),
    leafSubject: ByteArray? = null,
) {
    private val sig = if (rsa) FixtureOids.SHA256_RSA else SymOids.SIGNATURE
    public val root: FixtureCert = w.root("R", "Root", if (rsa) w.key(FixtureOids.RSA_KEY) else w.key(), sig)
    public val intermediate: FixtureCert =
        w.cert(
            "I",
            intermediateSubject ?: w.name("Intermediate"),
            intermediateIssuer ?: root.subject,
            if (rsa) w.key(FixtureOids.RSA_KEY) else w.key(),
            signer = root.key,
            sigOid = sig,
            extensions = intermediateExtensions,
        )
    public val leaf: FixtureCert =
        w.cert(
            "L",
            leafSubject ?: w.name("leaf.example"),
            leafIssuer ?: intermediate.subject,
            signer = intermediate.key,
            sigOid = sig,
            extensions = listOfNotNull(leafAki?.let { FixtureWorld.aki(it) }) + leafExtensions,
            key = w.leafKey(),
        )

    /** The honest path. */
    public val path: List<FixtureCert> get() = listOf(leaf, intermediate, root)

    /** A certificate named like the intermediate under a fresh key no link names: an `INVALID` exploration. */
    public fun junk(
        n: Int,
        subject: ByteArray = intermediate.subject,
    ): List<FixtureCert> = List(n) { w.cert("J$it", subject, w.name("Junk issuer $it")) }

    /** One recorded row of this chain's world, the snapshot the root by default ([FixtureWorld.fixture]). */
    @Suppress("LongParameterList") // FixtureWorld.fixture's columns, the snapshot and the defaults included.
    public fun fixture(
        id: String,
        variant: String = "",
        presented: List<FixtureCert>,
        walk: WalkColumn,
        snapshot: List<FixtureCert> = listOf(root),
        status: PathStatus = WalkColumn.statusOf(walk),
        reason: PathReason? = WalkColumn.reasonOf(walk),
        preload: List<FixtureCert> = emptyList(),
    ): RecordedFixture = w.fixture(id, variant, presented, snapshot, walk, status, reason, preload)

    /** (o)'s attacker CA: a second key that verifies the leaf, named like the intermediate, certified by the root. */
    public fun subCa(): FixtureCert =
        w.cert("S", intermediate.subject, root.subject, signer = root.key).also { w.verifies(leaf, it.key) }
}

/** A chain of [depth] intermediates under one root: leaf, I1 … I`depth` (I1 issued the leaf), root. */
@RevoktTestingApi
public class Deep(
    depth: Int,
    public val w: FixtureWorld = FixtureWorld(),
) {
    public val root: FixtureCert = w.root("R", "Root")
    public val intermediates: List<FixtureCert>
    public val leaf: FixtureCert

    init {
        val chain = ArrayList<FixtureCert>()
        var parent = root
        for (n in depth downTo 1) {
            parent = w.cert("I$n", w.name("Intermediate $n"), parent.subject, signer = parent.key)
            chain.add(0, parent)
        }
        intermediates = chain
        leaf = w.cert("L", w.name("leaf.example"), parent.subject, signer = parent.key, key = w.leafKey())
    }

    public val path: List<FixtureCert> get() = listOf(leaf) + intermediates + root
}

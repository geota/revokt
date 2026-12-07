// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

import dev.revokt.NoIssuerReason
import dev.revokt.TerminalKind
import dev.revokt.testing.FixtureCert
import dev.revokt.testing.FixtureWorld
import dev.revokt.testing.Honest
import dev.revokt.testing.RecordedFixture
import dev.revokt.testing.RecordedFixtures
import dev.revokt.testing.WalkColumn
import dev.revokt.testing.WalkerRowsAr
import dev.revokt.testing.WalkerRowsAs
import dev.revokt.testing.WalkerRowsAsPkix
import okio.ByteString
import okio.ByteString.Companion.decodeHex

/**
 * The §9 walker rows recorded in revokt-testing ([RecordedFixtures], #391), read back as this package's
 * [WalkerFixture]: the Walk column string parsed by [WalkColumn.parse], its path labels mapped to the certificates'
 * bytes hashes, and the reason to the walker's [NoIssuerReason]. Every assertion stays [WalkerHarness.check]'s.
 */
internal fun fromRecorded(r: RecordedFixture): WalkerFixture {
    val column = WalkColumn.parse(r.walk)
    val byLabel = r.labels.entries.associate { (hash, label) -> label to hash }
    val anchors = r.snapshot.map { WalkerHarness.hash(it).hex() }.toSet()
    // A path's terminal is implied (RecordedFixture): an anchor when its last certificate is in the snapshot, else a
    // preload certificate.
    val terminal =
        column.path?.last()?.let { if (byLabel[it] in anchors) TerminalKind.ANCHOR else TerminalKind.PRELOAD }
            ?: TerminalKind.ANCHOR
    return WalkerFixture(
        id = r.id,
        variant = r.variant,
        presented = r.presented,
        snapshot = r.snapshot,
        ok = r.links,
        walk =
            ExpectedWalk(
                kind =
                    when (column.kind) {
                        WalkColumn.Kind.FOUND -> ExpectedWalk.Kind.FOUND
                        WalkColumn.Kind.NOT_FOUND -> ExpectedWalk.Kind.NOT_FOUND
                        WalkColumn.Kind.BUDGET -> ExpectedWalk.Kind.BUDGET
                    },
                path =
                    column.path?.map { label ->
                        checkNotNull(byLabel[label]) { "$r: no certificate labelled $label" }.decodeHex()
                    },
                leafKey = column.leafKey?.decodeHex(),
                reason = column.reason?.let { NoIssuerReason.valueOf(it.name) },
                unsupportedOids = column.unsupportedOids,
                verifications = column.verifications,
                maxVerifications = column.maxVerifications,
                candidatesExplored = column.candidatesExplored,
                terminal = terminal,
            ),
        unsupported = r.unsupported,
        label = { h -> h.hex().let { r.labels[it] ?: it.take(8) } },
        recorded = r,
        preload = r.preload,
    )
}

private fun rows(id: String): List<WalkerFixture> = RecordedFixtures.row(id).map(::fromRecorded)

/** The SHA-256 of [FixtureCert.der], as this package's walker types hash certificates. */
internal val FixtureCert.bytesHash: ByteString get() = bytesHashHex.decodeHex()

/** The SHA-256 of [FixtureCert.key]'s SPKI. */
internal val FixtureCert.keyHash: ByteString get() = keyHashHex.decodeHex()

/** The fixture label of the certificate whose bytes hash is [bytesHash]. */
internal fun FixtureWorld.label(bytesHash: ByteString): String = label(bytesHash.hex())

/** A row of this world with an engine-side [ExpectedWalk] (findings included), for rows that are not recorded. */
internal fun FixtureWorld.fixture(
    id: String,
    variant: String,
    presented: List<FixtureCert>,
    snapshot: List<FixtureCert>,
    walk: ExpectedWalk,
): WalkerFixture =
    WalkerFixture(
        id = id,
        variant = variant,
        presented = presented.map { it.der },
        snapshot = snapshot.map { it.der },
        ok = ok,
        walk = walk,
        label = { label(it.hex()) },
    )

/** A row of this chain's world with an engine-side [ExpectedWalk], the snapshot the root by default. */
internal fun Honest.fixture(
    id: String,
    variant: String = "",
    presented: List<FixtureCert>,
    walk: ExpectedWalk,
    snapshot: List<FixtureCert> = listOf(root),
): WalkerFixture = w.fixture(id, variant, presented, snapshot, walk)

/** Rows (a) to (r), recorded in revokt-testing. */
internal object WalkerFixturesAToR {
    fun a(): List<WalkerFixture> = rows("a")

    fun b(): List<WalkerFixture> = rows("b")

    fun c(): List<WalkerFixture> = rows("c")

    fun d(): List<WalkerFixture> = rows("d")

    fun e(): List<WalkerFixture> = rows("e")

    fun f(): List<WalkerFixture> = rows("f")

    fun g(): List<WalkerFixture> = rows("g")

    fun h(): List<WalkerFixture> = rows("h")

    fun i(): List<WalkerFixture> = rows("i")

    fun k(): List<WalkerFixture> = rows("k")

    fun k2(): List<WalkerFixture> = rows("k2")

    fun l(): List<WalkerFixture> = rows("l")

    fun m(): List<WalkerFixture> = rows("m")

    fun n(): List<WalkerFixture> = rows("n")

    fun o(): List<WalkerFixture> = rows("o")

    fun p(): List<WalkerFixture> = rows("p")

    fun q(): List<WalkerFixture> = rows("q")

    fun r(): List<WalkerFixture> = rows("r")
}

/** Rows (s1) to (aj), recorded in revokt-testing. */
internal object WalkerFixturesS1ToAj {
    fun s1(): List<WalkerFixture> = rows("s1")

    fun s2(): List<WalkerFixture> = rows("s2")

    fun t(): List<WalkerFixture> = rows("t")

    fun v(): List<WalkerFixture> = rows("v")

    fun v2(): List<WalkerFixture> = rows("v2")

    fun w(): List<WalkerFixture> = rows("w")

    fun y(): List<WalkerFixture> = rows("y")

    fun y2(): List<WalkerFixture> = rows("y2")

    fun z(): List<WalkerFixture> = rows("z")

    fun aa(): List<WalkerFixture> = rows("aa")

    fun ac(): List<WalkerFixture> = rows("ac")

    fun ad(): List<WalkerFixture> = rows("ad")

    fun ae(): List<WalkerFixture> = rows("ae")

    fun af(): List<WalkerFixture> = rows("af")

    fun ah(): List<WalkerFixture> = rows("ah")

    fun ai(): List<WalkerFixture> = rows("ai")

    fun aj(): List<WalkerFixture> = rows("aj")
}

/** Row (aq), recorded in revokt-testing. */
internal object WalkerFixturesAq {
    fun aq(): List<WalkerFixture> = rows("aq")
}

/** Row (ar), recorded in revokt-testing, and its extension builders. */
internal object WalkerFixturesAr {
    fun ar(): List<WalkerFixture> = rows("ar")

    fun caWithPathLen(pathLen: Int): ByteArray = WalkerRowsAr.caWithPathLen(pathLen)

    fun keyUsage(vararg content: Int): ByteArray = WalkerRowsAr.keyUsage(*content)

    fun eku(vararg purposes: String): ByteArray = WalkerRowsAr.eku(*purposes)
}

/** Row (as), recorded in revokt-testing (its mozilla::pkix forms included), and its extension builders. */
internal object WalkerFixturesAs {
    fun `as`(): List<WalkerFixture> = rows("as")

    fun san(vararg names: ByteArray): ByteArray = WalkerRowsAs.san(*names)

    fun dns(name: String): ByteArray = WalkerRowsAs.dns(name)

    fun nameConstraints(
        permitted: List<ByteArray> = emptyList(),
        excluded: List<ByteArray> = emptyList(),
    ): ByteArray = WalkerRowsAs.nameConstraints(permitted, excluded)
}

/** Rows (at) to (aw), M2's preload (spec §7.4 "The walk"), recorded in revokt-testing. */
internal object WalkerFixturesAtToAw {
    fun at(): List<WalkerFixture> = rows("at")

    fun au(): List<WalkerFixture> = rows("au")

    fun av(): List<WalkerFixture> = rows("av")

    fun aw(): List<WalkerFixture> = rows("aw")
}

/** Row (as)'s mozilla::pkix forms, recorded in revokt-testing, and their name builders. */
internal object WalkerFixturesAsPkix {
    fun all(): List<WalkerFixture> = WalkerRowsAsPkix.all().map(::fromRecorded)

    fun rdn(
        oid: String,
        value: String,
        tag: Int = FixtureWorld.UTF8_STRING,
    ): ByteArray = WalkerRowsAsPkix.rdn(oid, value, tag)

    fun name(vararg rdns: ByteArray): ByteArray = WalkerRowsAsPkix.name(*rdns)

    fun dirName(vararg rdns: ByteArray): ByteArray = WalkerRowsAsPkix.dirName(*rdns)

    fun email(address: String): ByteArray = WalkerRowsAsPkix.email(address)

    fun ip(vararg b: Int): ByteArray = WalkerRowsAsPkix.ip(*b)
}

// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.testing

import dev.revokt.RevoktTestingApi

/**
 * The recorded §9 walker fixtures (spec §3 `revokt-testing`, spec §9 "Walker fixtures"): every row whose verifier is
 * the §9.1 [SymVerifier], rows (a) to (aw) less (j) and (j2), which need a real verifier, less the rows a decision
 * cuts before the walk ((x), (ab), (ag)), which have no Walk column. Rows (at) to (aw) fill the preload column (M2,
 * spec §7.4). Each call builds the rows afresh at runtime, from
 * the generator's primitives; nothing is read from disk.
 */
@OptIn(RevoktTestingApi::class)
public object RecordedFixtures {
    private val rows: Map<String, () -> List<RecordedFixture>> =
        linkedMapOf(
            "a" to WalkerRowsAToR::a,
            "b" to WalkerRowsAToR::b,
            "c" to WalkerRowsAToR::c,
            "d" to WalkerRowsAToR::d,
            "e" to WalkerRowsAToR::e,
            "f" to WalkerRowsAToR::f,
            "g" to WalkerRowsAToR::g,
            "h" to WalkerRowsAToR::h,
            "i" to WalkerRowsAToR::i,
            "k" to WalkerRowsAToR::k,
            "k2" to WalkerRowsAToR::k2,
            "l" to WalkerRowsAToR::l,
            "m" to WalkerRowsAToR::m,
            "n" to WalkerRowsAToR::n,
            "o" to WalkerRowsAToR::o,
            "p" to WalkerRowsAToR::p,
            "q" to WalkerRowsAToR::q,
            "r" to WalkerRowsAToR::r,
            "s1" to WalkerRowsS1ToAj::s1,
            "s2" to WalkerRowsS1ToAj::s2,
            "t" to WalkerRowsS1ToAj::t,
            "v" to WalkerRowsS1ToAj::v,
            "v2" to WalkerRowsS1ToAj::v2,
            "w" to WalkerRowsS1ToAj::w,
            "y" to WalkerRowsS1ToAj::y,
            "y2" to WalkerRowsS1ToAj::y2,
            "z" to WalkerRowsS1ToAj::z,
            "aa" to WalkerRowsS1ToAj::aa,
            "ac" to WalkerRowsS1ToAj::ac,
            "ad" to WalkerRowsS1ToAj::ad,
            "ae" to WalkerRowsS1ToAj::ae,
            "af" to WalkerRowsS1ToAj::af,
            "ah" to WalkerRowsS1ToAj::ah,
            "ai" to WalkerRowsS1ToAj::ai,
            "aj" to WalkerRowsS1ToAj::aj,
            "aq" to WalkerRowsAq::aq,
            "ar" to WalkerRowsAr::ar,
            "as" to WalkerRowsAs::`as`,
            "at" to WalkerRowsAtToAw::at,
            "au" to WalkerRowsAtToAw::au,
            "av" to WalkerRowsAtToAw::av,
            "aw" to WalkerRowsAtToAw::aw,
        )

    /** The row ids, in table order. */
    public val ids: List<String> get() = rows.keys.toList()

    /** Every case of row [id], in the row's case order; [IllegalArgumentException] for an id not in [ids]. */
    public fun row(id: String): List<RecordedFixture> =
        requireNotNull(rows[id]) { "no recorded walker row ($id); the rows are $ids" }()

    /** Every case of every row, in table order. */
    public fun all(): List<RecordedFixture> = rows.values.flatMap { it() }
}

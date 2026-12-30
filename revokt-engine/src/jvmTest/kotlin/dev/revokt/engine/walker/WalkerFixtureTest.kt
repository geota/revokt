// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.walker

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * The expected Walk column of the §9 walker fixtures, in the walker-only harness (spec §9, §5.1): one test per row id,
 * every case of the row, the cross-call memo cleared. The rows themselves are [WalkerFixturesAToR] and
 * [WalkerFixturesS1ToAj]. Rows (aq), (ar) and (as) say `part` (docs/dev/fixtures.md): no test checks their `Finding.Path`
 * fields and verdict, and [RecordedFixtureTest] checks their status and reason with the fallback disabled only.
 */
class WalkerFixtureTest {
    private fun run(rows: List<WalkerFixture>): List<Walk> {
        assertTrue(rows.isNotEmpty())
        return rows.map { WalkerHarness.check(it) }
    }

    @Test
    fun `walker (a) random-key fake issuer`() {
        run(WalkerFixturesAToR.a())
    }

    @Test
    fun `walker (b) ECDSA-recovered second key`() {
        run(WalkerFixturesAToR.b())
    }

    @Test
    fun `walker (c) RSA duplicate-signature key`() {
        run(WalkerFixturesAToR.c())
    }

    @Test
    fun `walker (d) recovered-key fake with an unsupported own signature under a real anchor`() {
        run(WalkerFixturesAToR.d())
    }

    @Test
    fun `walker (e) 8, 16 and 63 related junk ahead of the real intermediate`() {
        assertEquals(3, run(WalkerFixturesAToR.e()).size)
    }

    @Test
    fun `walker (f) cross-signed chain with both roots in the snapshot gives the first path`() {
        run(WalkerFixturesAToR.f())
    }

    @Test
    fun `walker (g) chain omitting the intermediate is NO_CANDIDATE`() {
        run(WalkerFixturesAToR.g())
    }

    @Test
    fun `walker (h) self-signed non-anchor and an A-B loop`() {
        run(WalkerFixturesAToR.h())
    }

    @Test
    fun `walker (i) related junk at the leaf is Found within MAX_EXPLORED and Budget one past it`() {
        run(WalkerFixturesAToR.i())
    }

    @Test
    fun `walker (k) same-key decoy with garbage signature`() {
        run(WalkerFixturesAToR.k())
    }

    @Test
    fun `walker (k2) EC-key decoy under an RSA-signed leaf`() {
        run(WalkerFixturesAToR.k2())
    }

    @Test
    fun `walker (l) public cross-certificate to a retired non-anchor root first`() {
        run(WalkerFixturesAToR.l())
    }

    @Test
    fun `walker (m) sound path then 62 related junk stops at the first path`() {
        run(WalkerFixturesAToR.m())
    }

    @Test
    fun `walker (n) unsupported candidate on a dead branch with a supported path found`() {
        run(WalkerFixturesAToR.n())
    }

    @Test
    fun `walker (o) second certified key verifying the leaf, the presented order picks the one key`() {
        run(WalkerFixturesAToR.o())
    }

    @Test
    fun `walker (p) PrintableString and UTF8String issuer names chain by canonical form`() {
        run(WalkerFixturesAToR.p())
    }

    @Test
    fun `walker (q) depth-9 bridge`() {
        run(WalkerFixturesAToR.q())
    }

    @Test
    fun `walker (r) TBS and outer signature algorithm mismatches walk to Found`() {
        val rows = WalkerFixturesAToR.r()
        run(rows)
        // The finding is decide's (#124), from the parser's flag: set for the OID mismatch, clear for NULL vs absent.
        assertEquals(
            listOf(true, false),
            rows.map { WalkerCerts.cert(it.presented[0]).algorithmIdMismatch },
        )
    }

    @Test
    fun `walker (s1) 62 related junk ahead of the honest intermediate, the attacker CA last, is Found through I`() {
        run(WalkerFixturesS1ToAj.s1())
    }

    @Test
    fun `walker (s2) 255 related junk ahead of the honest intermediate is Budget with no path`() {
        run(WalkerFixturesS1ToAj.s2())
    }

    @Test
    fun `walker (t) 300 related junk ahead of the honest intermediate is Budget`() {
        run(WalkerFixturesS1ToAj.t())
    }

    @Test
    fun `walker (v) honest chain against a 200-anchor snapshot`() {
        run(WalkerFixturesS1ToAj.v())
    }

    @Test
    fun `walker (v2) honest chain with a retired-root cross-certificate presented`() {
        run(WalkerFixturesS1ToAj.v2())
    }

    @Test
    fun `walker (w) dense cross-certified mesh reports leaf to I to anchor`() {
        run(WalkerFixturesS1ToAj.w())
    }

    @Test
    fun `walker (y) junk below the leaf spends the one work budget and aborts the walk`() {
        run(WalkerFixturesS1ToAj.y())
    }

    @Test
    fun `walker (y2) store root sorts first below the leaf`() {
        run(WalkerFixturesS1ToAj.y2())
    }

    @Test
    fun `walker (z) unrelated unsupported key OID records nothing`() {
        run(WalkerFixturesS1ToAj.z())
    }

    @Test
    fun `walker (aa) root-issued leaf with the root presented has one path`() {
        run(WalkerFixturesS1ToAj.aa())
    }

    @Test
    fun `walker (ac) an honest issuer unrelated by encoding is no candidate`() {
        run(WalkerFixturesS1ToAj.ac())
    }

    @Test
    fun `walker (ad) mutually cross-signing same-name junk spends MAX_EXPLORED`() {
        run(WalkerFixturesS1ToAj.ad())
    }

    @Test
    fun `walker (ae) related candidate verifies but is unanchored`() {
        run(WalkerFixturesS1ToAj.ae())
    }

    @Test
    fun `walker (af) a link the walker cannot reproduce is UNANCHORED`() {
        run(WalkerFixturesS1ToAj.af())
    }

    @Test
    fun `walker (ah) duplicate-signature subtrees spend MAX_EXPLORED`() {
        run(WalkerFixturesS1ToAj.ah())
    }

    @Test
    fun `walker (ai) a 17-certificate path is Found and an 18-certificate one is a dead end`() {
        run(WalkerFixturesS1ToAj.ai())
    }

    @Test
    fun `walker (aj) two unrelated anchored leaf issuers are no candidates in any order`() {
        assertEquals(4, run(WalkerFixturesS1ToAj.aj()).size)
    }

    @Test
    fun `walker (aq, part) an issuer that is not an anchor must be a CA`() {
        assertEquals(12, run(WalkerFixturesAq.aq()).size)
    }

    @Test
    fun `walker (ar, part) an issuer must respect pathLenConstraint, keyCertSign and extKeyUsage`() {
        assertEquals(16, run(WalkerFixturesAr.ar()).size)
    }

    @Test
    fun `walker (as, part) an issuer's nameConstraints, an anchor's included, bind every certificate below it`() {
        assertEquals(45, run(WalkerFixturesAs.`as`()).size)
    }
}

// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0
package dev.revokt.consumer

import dev.revokt.Outcome
import dev.revokt.RevoktLimits
import dev.revokt.RevoktTestingApi
import dev.revokt.VerifyResult
import dev.revokt.testing.CertId
import dev.revokt.testing.ChainGenerator
import dev.revokt.testing.KeyId
import dev.revokt.testing.ReferenceWalker
import dev.revokt.testing.SymVerifier

/** A Kotlin consumer resolves the KMP root artifact and sees the public surface without opt-ins (spec §3.1 item 4). */
fun main() {
    check(RevoktLimits.MAX_CHANGESET_RECORDS == 1_024) { "MAX_CHANGESET_RECORDS is not 1,024" }
    check(Outcome.entries.size == 2) { "Outcome is not the closed two-value enum" }
    testKit()
    println("kotlin-consumer: ok")
}

/** revokt-testing (spec §3): SymVerifier and the reference walker are public, so this compiles without an opt-in. */
private fun testKit() {
    val tbs = byteArrayOf(1)
    val spki = byteArrayOf(2)
    val verifier = SymVerifier(setOf(CertId.of(tbs) to KeyId.of(spki)), emptySet())
    check(verifier.verify(byteArrayOf(), spki, tbs, byteArrayOf()) == VerifyResult.VERIFIED) { "SymVerifier link" }
    check(ReferenceWalker(emptyList(), verifier).walk(emptyList()).isEmpty()) { "an empty chain has no keys" }
    generatedWorld()
}

/** The §9.1 generator is `@RevoktTestingApi`: a consumer opts in. */
@OptIn(RevoktTestingApi::class)
private fun generatedWorld() {
    val world = ChainGenerator.generate(seed = 1)
    val keys = ReferenceWalker(world.anchors, world.verifier()).walk(world.presented)
    check(keys == setOf(world.honestKey)) { "the reference walker misses the honest key: $keys" }
}

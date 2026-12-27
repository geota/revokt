// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.generation

import dev.revokt.PreparedGeneration
import dev.revokt.RevoktInternalApi
import dev.revokt.engine.walker.absorb

/**
 * A `CRLITE` generation as its dataset entry carries it (spec §3.2 "Ownership", §5.1 flow step 2): the [prepared]
 * generation every issuer key of an evaluation is asked of, and its [coverageEndMillis], read once, before the entry is
 * published. Compared by identity: two generations can share an id, so an id never says which one a snapshot holds.
 *
 * Until the published reference holds it, the loader that prepared it closes it on any failure; from then on only the
 * engine's own `close()` ends it, so a reader that holds a replaced snapshot still gets its generation's answers.
 */
@OptIn(RevoktInternalApi::class)
internal class CrliteHandle(
    val prepared: PreparedGeneration,
    val coverageEndMillis: Long?,
) {
    val generationId: String = prepared.generationId

    override fun toString(): String = "CrliteHandle($generationId)"

    companion object {
        /**
         * [prepared] with its coverage end: null when the engine cannot tell, or when the getter throws, except that a
         * fatal error is rethrown (spec §3.2, §5.5).
         */
        @Suppress("TooGenericExceptionCaught") // An injected engine's getter that throws means it cannot tell (§3.2).
        fun of(prepared: PreparedGeneration): CrliteHandle =
            CrliteHandle(
                prepared,
                try {
                    prepared.coverageEndMillis
                } catch (t: Throwable) {
                    absorb(t)
                    null
                },
            )
    }
}

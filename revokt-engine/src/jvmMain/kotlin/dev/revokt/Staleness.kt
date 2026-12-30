// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:JvmName("StalenessDurations")

package dev.revokt

import dev.revokt.engine.policy.StalenessTable
import java.time.Duration

/**
 * A dataset's staleness thresholds (spec §4, §8), stored as milliseconds with `java.time.Duration` accessors and
 * factories; Kotlin also has `Staleness.of` over `kotlin.time.Duration`. [staleAfterMillis] is the loud threshold only
 * (`DataState.stale`); [fireStaleAfterMillis] is the only threshold at which `Rule.STALE` fires, and null means it
 * never fires for the dataset. Both are non-negative. A fire threshold below the loud one is accepted here and
 * refused by `RevoktPolicy.Builder.build()` (§4 B check). A value: equality is by both thresholds.
 */
public class Staleness private constructor(
    public val staleAfterMillis: Long,
    public val fireStaleAfterMillis: Long?,
) {
    init {
        require(staleAfterMillis >= 0) { "staleAfter is non-negative, got $staleAfterMillis ms" }
        require(fireStaleAfterMillis == null || fireStaleAfterMillis >= 0) {
            "fireStaleAfter is non-negative, got $fireStaleAfterMillis ms"
        }
    }

    public fun staleAfter(): Duration = Duration.ofMillis(staleAfterMillis)

    public fun fireStaleAfter(): Duration? = fireStaleAfterMillis?.let(Duration::ofMillis)

    internal fun toTable(): StalenessTable = StalenessTable(staleAfterMillis, fireStaleAfterMillis)

    override fun equals(other: Any?): Boolean =
        other is Staleness &&
            staleAfterMillis == other.staleAfterMillis &&
            fireStaleAfterMillis == other.fireStaleAfterMillis

    override fun hashCode(): Int = 31 * staleAfterMillis.hashCode() + fireStaleAfterMillis.hashCode()

    override fun toString(): String =
        "Staleness(staleAfterMillis=$staleAfterMillis, fireStaleAfterMillis=$fireStaleAfterMillis)"

    public companion object {
        @JvmStatic
        public fun ofMillis(
            staleAfter: Long,
            fireStaleAfter: Long?,
        ): Staleness = Staleness(staleAfter, fireStaleAfter)

        /**
         * [staleAfter] and [fireStaleAfter] in whole milliseconds, truncated toward zero. Any negative duration, a
         * sub-millisecond one included, and one beyond `Long` milliseconds throw `IllegalArgumentException`.
         */
        @JvmStatic
        public fun of(
            staleAfter: Duration,
            fireStaleAfter: Duration?,
        ): Staleness {
            val fire = fireStaleAfter?.let { durationMillis("fireStaleAfter", it) }
            return ofMillis(durationMillis("staleAfter", staleAfter), fire)
        }

        internal fun of(table: StalenessTable): Staleness = ofMillis(table.staleAfterMillis, table.fireStaleAfterMillis)
    }
}

/**
 * [staleAfter] and [fireStaleAfter] in whole milliseconds (Kotlin only; Java uses the `java.time` overload), under that
 * overload's rule, so an infinite duration throws too.
 */
@JvmSynthetic
public fun Staleness.Companion.of(
    staleAfter: kotlin.time.Duration,
    fireStaleAfter: kotlin.time.Duration?,
): Staleness =
    ofMillis(
        durationMillis("staleAfter", staleAfter),
        fireStaleAfter?.let { durationMillis("fireStaleAfter", it) },
    )

/**
 * [d] in whole milliseconds, truncated toward zero. The sign is read before the conversion, which turns a negative
 * duration under a millisecond into 0; an overflow of `toMillis()` is an argument error, as a negative value is.
 */
internal fun durationMillis(
    name: String,
    d: Duration,
): Long {
    require(!d.isNegative) { "$name is non-negative, got $d" }
    return try {
        d.toMillis()
    } catch (e: ArithmeticException) {
        throw IllegalArgumentException("$name does not fit in Long milliseconds: $d", e)
    }
}

/** The `kotlin.time` form, under the same rule: the only one past `Long` milliseconds is infinite, which would clamp. */
internal fun durationMillis(
    name: String,
    d: kotlin.time.Duration,
): Long {
    require(!d.isNegative()) { "$name is non-negative, got $d" }
    require(d.isFinite()) { "$name is finite, got $d" }
    return d.inWholeMilliseconds
}

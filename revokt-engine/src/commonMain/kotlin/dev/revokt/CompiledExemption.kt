// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import kotlin.jvm.JvmStatic

/** An [Exemption] written in CEL (spec §4.3). Not built yet. */
public class CompiledExemption private constructor() : Exemption {
    public fun toJson(): String = NOT_BUILT

    override fun isExempt(context: ExemptionContext): Boolean = false

    public companion object {
        private const val NOT_BUILT = "not built"

        @JvmStatic
        public fun parse(json: String): CompiledExemption =
            throw UnsupportedOperationException("$NOT_BUILT: ${json.length}")

        /** `revokt-cel`'s way in. */
        @RevoktInternalApi
        public fun compiled(
            expression: String,
            literals: Map<String, Set<Any>>,
            exempts: (values: Map<String, Any>) -> Boolean,
        ): CompiledExemption = throw UnsupportedOperationException("$NOT_BUILT: $expression $literals $exempts")
    }
}

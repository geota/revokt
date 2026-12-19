// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.buildlogic

import com.code_intelligence.jazzer.junit.FuzzTest
import java.math.BigInteger
import java.nio.charset.CharacterCodingException

/**
 * Spec §9.1 target for the jar verifier's JSON reader ([StrictJson], [VerifyDenylistJarTask]): any bytes either fail as
 * [StrictJson.Malformed] or as text that is not UTF-8, or give a value that, written back as JSON, reads as the same
 * value; an object never holds a key twice, and every number is an exact integer. With `JAZZER_FUZZ` unset JUnit
 * replays `StrictJsonFuzzTestInputs/` in `check` (duplicate, escaped-duplicate and fractional members, an exponent, a
 * large integer, nesting, trailing text). It states `-max_len=4194305`, `RevoktLimits.MAX_JSON_BYTES` + 1, the cap on
 * the file it reads; build-logic's targets are not in the nightly matrix (CONTRIBUTING §7, #587).
 */
class StrictJsonFuzzTest {
    @FuzzTest(maxDuration = "60s")
    fun parse(data: ByteArray) {
        fuzzerTestOneInput(data)
    }

    companion object {
        /** The static entry point a standalone Jazzer driver calls (CONTRIBUTING §6). */
        @JvmStatic
        fun fuzzerTestOneInput(data: ByteArray) {
            val value =
                try {
                    StrictJson.parse(data)
                } catch (_: StrictJson.Malformed) {
                    return
                } catch (_: CharacterCodingException) {
                    return
                }
            val again = StrictJson.parse(write(value).toByteArray())
            check(again == value) { "a value that does not read back as itself" }
        }

        private fun write(value: Any?): String =
            when (value) {
                null -> "null"
                is Boolean, is BigInteger -> value.toString()
                is String -> quote(value)
                is List<*> -> value.joinToString(",", "[", "]") { write(it) }
                is Map<*, *> -> value.entries.joinToString(",", "{", "}") { quote(it.key as String) + ":" + write(it.value) }
                else -> error("a value StrictJson does not make: ${value::class.java.name}")
            }

        /** [s] as a JSON string of ASCII alone, every other character escaped, so even a lone surrogate reads back. */
        private fun quote(s: String): String =
            s.map { c -> if (c < ' ' || c > '~' || c == '"' || c == '\\') "\\u%04x".format(c.code) else "$c" }.joinToString("", "\"", "\"")
    }
}

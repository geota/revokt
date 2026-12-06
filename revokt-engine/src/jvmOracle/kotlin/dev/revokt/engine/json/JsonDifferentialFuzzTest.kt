// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.json

import com.code_intelligence.jazzer.junit.FuzzTest
import dev.revokt.engine.oracle.RevoktOracle

/**
 * Spec §9.1 target "JSON and canonical JSON (differential against `canonical_json`)" (#100): every input is held to
 * [JsonFuzzTest]'s properties, then goes through revokt and through `canonical_json` 0.7.0 in process ([RevoktOracle],
 * the Panama binding of `native/revokt-oracle`), and any difference outside [CanonicalJsonDifferential]'s three
 * declared classes is a finding. It is part of the jvmOracle compilation, so it exists only under `-Prevokt.native`
 * (DECISIONS B112): the PR tier never builds it and replays [JsonFuzzTest]'s committed inputs JDK-only, as before;
 * fuzz.yml fuzzes it nightly with the oracle built (DECISIONS B115). Its seeds are [JsonFuzzTest]'s committed inputs,
 * which revokt-engine's build copies into `JsonDifferentialFuzzTestInputs/`; with `JAZZER_FUZZ` unset jvmOracleTest
 * replays them through both. `-max_len=4194305`, `RevoktLimits.MAX_JSON_BYTES` + 1, as [JsonFuzzTest]
 * (`JsonFuzzLimitsTest` keeps both at the cap + 1).
 */
internal class JsonDifferentialFuzzTest {
    @FuzzTest(maxDuration = "60s")
    fun againstCanonicalJson(data: ByteArray) {
        fuzzerTestOneInput(data)
    }

    companion object {
        /** The static entry point a standalone Jazzer driver calls (CONTRIBUTING §6; fuzz.yml's replay and minimiser). */
        @JvmStatic
        fun fuzzerTestOneInput(data: ByteArray) {
            JsonFuzzTest.fuzzerTestOneInput(data)
            val reply = RevoktOracle.instance.canonicalJson(data)
            val answer =
                when (reply.code) {
                    RevoktOracle.OK -> CanonicalJsonDifferential.OracleAnswer(reply.body, null)
                    RevoktOracle.REJECTED -> CanonicalJsonDifferential.OracleAnswer(null, reply.text())
                    RevoktOracle.PANICKED -> CanonicalJsonDifferential.OracleAnswer(null, reply.text(), panicked = true)
                    else -> error("canonical_json answered code ${reply.code}")
                }
            CanonicalJsonDifferential.compare(data, answer)
        }
    }
}

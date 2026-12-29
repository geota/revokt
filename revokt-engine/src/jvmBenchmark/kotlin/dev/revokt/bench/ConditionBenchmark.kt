// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.bench

import dev.revokt.DistrustCondition
import dev.revokt.RevoktInternalApi
import dev.revokt.TerminalKind
import dev.revokt.engine.evaluate.FoundPath
import dev.revokt.engine.evaluate.ask
import dev.revokt.engine.parse.CertificateParse
import dev.revokt.engine.parse.CertificateParser
import dev.revokt.engine.policy.Answer
import dev.revokt.engine.policy.KeyFacts
import dev.revokt.engine.policy.LeafFacts
import dev.revokt.engine.policy.RootFacts
import dev.revokt.engine.walker.AnchorOrigins
import dev.revokt.engine.walker.MatchKeys
import org.openjdk.jmh.annotations.Benchmark
import org.openjdk.jmh.annotations.BenchmarkMode
import org.openjdk.jmh.annotations.Mode
import org.openjdk.jmh.annotations.OutputTimeUnit
import org.openjdk.jmh.annotations.Scope
import org.openjdk.jmh.annotations.State
import java.util.concurrent.TimeUnit

/**
 * What a condition costs for one certificate where it costs most (spec §4.1 "Unknown values"): 16,200 combinations, near
 * the limit of 16,384, with the root and both of the leaf's times unknown. The certificate's place is always known,
 * and its answers are all alike, so each of its 8,100 combinations is read.
 */
@State(Scope.Benchmark)
@BenchmarkMode(Mode.SampleTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
public open class ConditionBenchmark {
    private val root = "0a".repeat(32)
    private val condition: DistrustCondition =
        DistrustCondition.compiled(
            "largest",
            mapOf(
                "cert.isIssuer" to emptySet(),
                "root.isSystem" to emptySet(),
                "root.spkiSha256" to setOf(root),
                "leaf.notBefore" to (1L..22L).map { it * STEP }.toSet(),
                "leaf.lifetimeSeconds" to (1L..22L).map { it * STEP }.toSet(),
            ),
        ) {
            val from = it.getValue("leaf.notBefore") as Long
            val life = it.getValue("leaf.lifetimeSeconds") as Long
            // A literal alone answers other than its two neighbours, so no two ranges merge.
            val odd = (from % STEP == 0L && from > 0) != (life % STEP == 0L && life > 0)
            it["cert.isIssuer"] == true && odd xor (it["root.spkiSha256"] == root) xor (it["root.isSystem"] == true)
        }

    init {
        val digits =
            condition
                .toJson()
                .substringAfterLast(":\"")
                .removeSuffix("\"}")
                .length
        check(digits * BITS_A_DIGIT == COMBINATIONS) { "the table has ${digits * BITS_A_DIGIT} combinations" }
    }

    private val path = existingPath()

    /** An existing condition, asked about github.com's path [ASKED] times, since one time is near the clock's step. */
    @Benchmark
    public fun existingCondition(): Int = (1..ASKED).count { ask(p256Issuers, AnchorOrigins.NONE, path).complete }

    /** The guide's `one-host` without its host: one root for every host, as often about the same path. */
    @Benchmark
    public fun oneRoot(): Int = (1..ASKED).count { ask(oneRoot, AnchorOrigins.NONE, path, HOST).complete }

    /** The guide's `one-host`, for the host it names. */
    @Benchmark
    public fun oneHost(): Int = (1..ASKED).count { ask(oneHost, AnchorOrigins.NONE, path, HOST).complete }

    @Benchmark
    public fun largestTableUnknown(): Boolean =
        condition.distrusts(KeyFacts.UNKNOWN, isIssuer = false, LeafFacts.UNKNOWN, RootFacts.UNKNOWN, null) ==
            Answer.NONE

    private companion object {
        const val STEP = 10L
        const val ASKED = 1_000
        const val COMBINATIONS = 16_200
        const val BITS_A_DIGIT = 4
        val p256Issuers =
            DistrustCondition.parse(
                """{"conditionFormat":1,"facts":1,"expression":"p256-issuers",""" +
                    """"axes":{"cert.key":[["EC_P256"]],"cert.isIssuer":[false,true],"root.isSystem":[false,true]},""" +
                    """"distrusts":"10"}""",
            )

        const val HOST = "api.example.com"
        val rootAxis = """"root.spkiSha256":[["${"ab".repeat(32)}"]]"""
        val oneRoot = leafCondition(rootAxis, "4")
        val oneHost = leafCondition("""$rootAxis,"host.dns":[["$HOST"]]""", "20")

        fun leafCondition(
            axes: String,
            distrusts: String,
        ): DistrustCondition =
            DistrustCondition.parse(
                """{"conditionFormat":1,"facts":1,"expression":"leaf","axes":{"cert.isIssuer":[false,true],$axes},""" +
                    """"distrusts":"$distrusts"}""",
            )

        fun existingPath(): FoundPath {
            val certs =
                BenchInputs.chain("github.com").map {
                    MatchKeys.of((CertificateParser.parse(it) as CertificateParse.Parsed).certificate)
                }
            return FoundPath(certs, TerminalKind.ANCHOR)
        }
    }
}

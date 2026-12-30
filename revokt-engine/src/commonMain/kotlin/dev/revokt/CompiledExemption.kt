// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import dev.revokt.engine.policy.Answer
import dev.revokt.engine.policy.CompiledForm
import dev.revokt.engine.policy.Fact
import dev.revokt.engine.policy.FactTable
import dev.revokt.engine.policy.HostName
import okio.ByteString.Companion.toByteString
import kotlin.jvm.JvmStatic

/**
 * An [Exemption] written in CEL and held as text (spec §4.3), as a table over what the shipped helpers ask: the DNS name that
 * the TLS stack or the caller gives for the handshake, the hash of the root's certificate, and whether only the platform could complete the path.
 *
 * It lifts a rule only when it would for every value of what revokt cannot tell, and the last certificate of a path counts as the root only
 * where it is known to be that and no certificate between it and the server's is out of date. One that would lift a rule for a host and a root it does not name is refused.
 *
 * It is asked at a handshake. With revokt's bindings every host has its own; an OkHttp client that an app wires by hand can
 * send a second host's request over the first one's connection (spec §5.1 "Shared connections").
 *
 * It is compiled by `RevoktCel.compileExemption` of the `revokt-cel` artifact, which an app needs in its tests only: the app holds the text
 * [toJson] wrote and reads it with [parse]. Two are equal when their tables are, whatever their expressions. Immutable.
 */
public class CompiledExemption private constructor(
    private val expression: String,
    private val table: FactTable,
) : Exemption {
    /** One line of ASCII JSON, always in the same order: the only text that [parse] reads as an equal exemption with this expression. */
    public fun toJson(): String = FORM.write(expression, table)

    override fun isExempt(context: ExemptionContext): Boolean {
        val answer =
            table.read { axis ->
                when (axis.fact) {
                    Fact.HOST_DNS -> axis.tried(HostName.read(context.host), axis::groupOfHost)

                    Fact.ROOT_CERT_SHA256 -> axis.tried(context.root(), axis::groupOf)

                    Fact.PLATFORM_ONLY -> listOf(axis.groupOf(context.path.reason == PathReason.PLATFORM_ONLY))

                    // A condition's, which no exemption's table has.
                    else -> axis.all
                }
            }
        // The opposite of a condition's side: SOME is a doubt, and a doubt lifts nothing.
        return answer == Answer.ALL
    }

    /** The hash of the root the path ends at; null where there is none, the path is out of date, or it is not known to be one. */
    private fun ExemptionContext.root(): String? =
        path.anchorCertSha256
            ?.takeIf { rootPlaced() }
            ?.toByteString()
            ?.hex()

    override fun equals(other: Any?): Boolean = other is CompiledExemption && table == other.table

    override fun hashCode(): Int = table.hashCode()

    override fun toString(): String = "CompiledExemption($expression)"

    /** What it answers for a host and a root that it does not name. */
    private fun forStrangers(): Answer =
        table.read { axis -> if (axis.fact == Fact.PLATFORM_ONLY) axis.all else listOf(axis.size - 1) }

    public companion object {
        private val FORM = CompiledForm("exemption", "exemptionFormat", "exempts", Fact.EXEMPTION)

        /**
         * The exemption in [json], a text [toJson] wrote.
         *
         * @throws IllegalArgumentException for any other text, one with another space or order too, for a format or facts version this
         * release does not read, and for an exemption that lifts nothing, or lifts a rule for a host and a root that are both not named.
         */
        @JvmStatic
        public fun parse(json: String): CompiledExemption {
            val (expression, table) = FORM.read(json)
            val exemption = CompiledExemption(expression, table)
            require(exemption.toJson() == json) { "the exemption is not as toJson() writes it" }
            require(table.read { it.all } != Answer.NONE) { "the exemption lifts nothing" }
            require(exemption.forStrangers() == Answer.NONE) {
                "the exemption names no host and no root: it lifts a rule for any that it does not list. Add " +
                    "root.certSha256 == \"...\" or dnsWithin(host.dns, \"...\") with && to the whole expression"
            }
            return exemption
        }

        /**
         * `revokt-cel`'s way in: the exemption whose table holds [exempts]' answers, or [IllegalArgumentException] where
         * [parse] would refuse it. [literals] and the values are as [DistrustCondition.compiled] has them, over the facts of an exemption.
         */
        @RevoktInternalApi
        public fun compiled(
            expression: String,
            literals: Map<String, Set<Any>>,
            exempts: (values: Map<String, Any>) -> Boolean,
        ): CompiledExemption = parse(FORM.write(expression, FactTable.over(Fact.EXEMPTION, literals, exempts)))
    }
}

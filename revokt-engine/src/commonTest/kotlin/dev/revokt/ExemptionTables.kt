// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt

import dev.revokt.engine.parse.TestCert
import okio.ByteString.Companion.decodeHex

/** Compiled exemptions and the contexts to ask them about (spec §4.3). */
@OptIn(RevoktInternalApi::class)
internal object ExemptionTables {
    val A = "0a".repeat(32)
    val B = "b1".repeat(32)
    val OTHER = "ff".repeat(32)

    /** One value of each fact, as the compiler gives it: "" for a host or root that no literal names. */
    class Values(
        val host: String,
        val root: String,
        val platformOnly: Boolean,
    ) {
        fun within(suffix: String): Boolean = HostTables.within(host, suffix)
    }

    /** An exemption with [hosts], names and suffixes such as `*.corp.example`, and [roots]. */
    fun compiled(
        hosts: Collection<String> = emptyList(),
        roots: Collection<String> = emptyList(),
        expression: String = "x",
        exempts: Values.() -> Boolean,
    ): CompiledExemption =
        CompiledExemption.compiled(
            expression,
            mapOf("host.dns" to hosts.toSet(), "root.certSha256" to roots.toSet(), "path.platformOnly" to emptySet()),
        ) {
            Values(
                it.getValue("host.dns") as String,
                it.getValue("root.certSha256") as String,
                it.getValue("path.platformOnly") as Boolean,
            ).exempts()
        }

    private val chain =
        PresentedChain
            .Builder()
            .certificates(listOf(TestCert().der))
            .build()

    /** What an exemption is asked about: [root] is the path's last certificate, [placed] as the root or not. */
    fun context(
        host: String? = null,
        root: String? = null,
        placed: Boolean = true,
        reason: PathReason? = null,
    ): ExemptionContext =
        ExemptionContext
            .Builder()
            .rule(Rule.NO_SCTS)
            .chain(chain)
            .path(
                Finding.Path
                    .Builder()
                    .status(if (reason == null) PathStatus.FOUND else PathStatus.NO_ISSUER)
                    .source(ChainSource.RECONSTRUCTED)
                    .reason(reason)
                    .anchorCertSha256(root?.decodeHex()?.toByteArray())
                    .build(),
            ).host(host)
            .nowMillis(1_700_000_000_000)
            .rootPlaced { placed }
            .build()
}

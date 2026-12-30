// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

@file:OptIn(RevoktInternalApi::class)

package dev.revokt.jsse

import dev.revokt.CrliteChannel
import dev.revokt.CrliteQueryResult
import dev.revokt.Dataset
import dev.revokt.Freshness
import dev.revokt.HttpFetcher
import dev.revokt.KotlinRevocationEngine
import dev.revokt.PlatformTrust
import dev.revokt.RevoktInternalApi
import dev.revokt.RevoktPolicy
import dev.revokt.Rule
import dev.revokt.SystemAnchors
import dev.revokt.engine.generation.DatasetGeneration
import dev.revokt.testing.FakeRevokt
import java.io.File
import java.io.IOException
import java.security.KeyPair
import java.security.cert.X509Certificate
import kotlin.test.assertSame

/** The blocks of the page at [path], read from the page itself, so there is no second copy (spec test-plan.md). */
internal open class GuidePage(
    path: String,
) {
    private val root = File(checkNotNull(System.getProperty("revokt.guideRoot")) { "revokt.guideRoot" })
    val lines: List<String> = root.resolve(path).readLines()

    /** One fenced block: its [language], its [text] without the fence's indent, and the last non-blank line [before] it. */
    class Block(
        val language: String,
        val text: String,
        val before: String,
    )

    class Condition(
        val cel: String,
        val json: String,
    )

    val blocks: List<Block> =
        buildList {
            var i = 0
            while (i < lines.size) {
                val language = lines[i].trim().takeIf { it.startsWith("```") }?.removePrefix("```")
                if (language != null) {
                    val end = (i + 1 until lines.size).first { lines[it].trim() == "```" }
                    val before =
                        lines
                            .take(i)
                            .lastOrNull { it.isNotBlank() }
                            .orEmpty()
                            .trim()
                    add(Block(language, lines.subList(i + 1, end).joinToString("\n").trimIndent(), before))
                    i = end
                }
                i++
            }
        }

    /** Each marked `cel` block with the `json` block right after it, by name; anything else about them fails. */
    val conditions: Map<String, Condition> =
        buildMap {
            for ((i, block) in blocks.withIndex()) {
                val stray = block.language == "json" && (block.before != "```" || blocks[i - 1].language != "cel")
                check(!stray) { "no condition before: ${block.text}" }
                if (block.language != "cel") continue
                val name = checkNotNull(CONDITION.matchEntire(block.before)) { "no name: ${block.text}" }.groupValues[1]
                val json = blocks[i + 1].also { check(it.language == "json") { "$name has no JSON" } }
                check(put(name, Condition(block.text, json.text)) == null) { "$name twice" }
            }
        }

    /** The guide's Kotlin by region name, and the same regions of the source file each block names. */
    val snippets: Map<String, Pair<String, String>> =
        buildMap {
            for (block in blocks.filter { it.language == "kotlin" }) {
                val (file, region) =
                    checkNotNull(SNIPPET.matchEntire(block.before)) { "no source: ${block.text}" }.destructured
                // By lines: a Windows checkout has CRLF.
                val source = root.resolve(file).readLines().joinToString("\n", postfix = "\n")
                val tested = source.substringAfter("// region $region\n").substringBefore("// endregion $region\n")
                check(put(region, block.text to tested.trimEnd()) == null) { "$region twice" }
            }
        }

    fun json(name: String): String = conditions.getValue(name).json

    private companion object {
        val CONDITION = Regex("<!-- condition: ([a-z0-9-]+) -->")
        val SNIPPET = Regex("<!-- snippet: (\\S+)#([a-z]+) -->")
    }
}

internal object Guide : GuidePage("docs/guide/distrusting-keys.md")

internal object CtGuide : GuidePage("docs/guide/certificate-transparency.md")

/** The JDK's trust, on a platform that ships [roots]. */
internal class Shipping(
    private val roots: List<X509Certificate>,
) : PlatformTrust by JvmPlatformTrust() {
    override fun systemAnchors(): SystemAnchors = SystemAnchors.of(roots, complete = true)
}

/**
 * Real chains for the guide's table: a public root with an RSA key and one with a P-256 key, both shipped, and a private
 * root the user added.
 */
open class GuideFixtures : EvidenceFixtures() {
    private val rsa = rsaKeys()
    internal val publicRoot = ca("Public Root", null, keys = rsaKeys())
    internal val privateRoot = ca("Private Root", null, keys = rsaKeys())

    /** [root]'s key is P-256. */
    internal val platform = platform(publicRoot, root, privateRoot)
    internal val rsaLeafKeys: KeyPair = rsa

    internal val publicP256Ca = under(ca("Public P-256 CA", publicRoot))
    internal val p256Root = under(ca("RSA CA", root, keys = rsa))
    internal val privateP256Ca = under(ca("Private P-256 CA", privateRoot))
    internal val p256Leaf = ca("Public RSA CA", publicRoot, keys = rsa).let { listOf(leaf(it), it.certificate) }
    internal val clean = under(ca("Public RSA CA", publicRoot, keys = rsa))

    /** A server with an RSA key under [issuer]. */
    private fun under(issuer: Ca): List<X509Certificate> = listOf(leaf(issuer, keys = rsa), issuer.certificate)

    internal fun starting(configure: Revokt.Builder.() -> Unit = {}): Revokt =
        FakeRevokt
            .builder()
            .platformTrust(Shipping(listOf(publicRoot.certificate, root.certificate)))
            .apply(configure)
            .build()
            .also { it.start() }

    /** revokt under exactly [policy], with a CRLite generation of now that makes [rule] fire for every key. */
    internal fun answering(
        rule: Rule,
        policy: RevoktPolicy = RevoktPolicy.DEFAULT,
        feed: Boolean = true,
        configure: Revokt.Builder.() -> Unit = {},
    ): Revokt =
        starting {
            // STRICT asks for a seed; the generation below then takes its place.
            channel(CrliteChannel.COMPAT)
            revocationEngine(KotlinRevocationEngine())
            seed(ScriptedSeed({ TestSeed.bytes }).source)
            if (feed) remoteSettings(TestSeed.remoteSettings)
            http(HttpFetcher { throw IOException("offline") })
            configure()
        }.also {
            val now = System.currentTimeMillis()
            val held = DatasetGeneration("crlite-1", Freshness.RECORD_LAST_MODIFIED, false, now, null, false, true)
            val answer = if (rule == Rule.NO_SCTS) CrliteQueryResult.NO_SCTS else CrliteQueryResult.NOT_ENROLLED
            it.publishGeneration(Dataset.CRLITE, held.copy(crlite = answeringHandle("crlite-1") { answer }))
            if (rule == Rule.ISSUER_UNKNOWN_TO_MOZILLA) it.installPreload("$now", listOf(publicP256Ca[1]))
            it.policy = policy
            assertSame(policy, it.policy)
        }
}

// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.jsse

import dev.revokt.PlatformTrust
import dev.revokt.SystemAnchors
import dev.revokt.testing.FakeRevokt
import java.io.File
import java.security.KeyPair
import java.security.cert.X509Certificate

/** The blocks of docs/guide/distrusting-keys.md, read from the page itself, so there is no second copy (spec test-plan.md). */
internal object Guide {
    private const val PATH = "docs/guide/distrusting-keys.md"
    private val CONDITION = Regex("<!-- condition: ([a-z0-9-]+) -->")
    private val SNIPPET = Regex("<!-- snippet: (\\S+)#([a-z]+) -->")
    private val COMMAND = Regex("<!-- command: ([a-z]+) -->")
    private val root = File(checkNotNull(System.getProperty("revokt.guideRoot")) { "revokt.guideRoot" })
    val lines: List<String> = root.resolve(PATH).readLines()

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
        blocks.filter { it.language == "kotlin" }.associate { block ->
            val (file, region) =
                checkNotNull(SNIPPET.matchEntire(block.before)) { "no source: ${block.text}" }.destructured
            // By lines: a Windows checkout has CRLF.
            val source = root.resolve(file).readLines().joinToString("\n", postfix = "\n")
            val tested = source.substringAfter("// region $region\n").substringBefore("// endregion $region\n")
            region to (block.text to tested.trimEnd())
        }

    /** The guide's shell commands by name. */
    val commands: Map<String, String> =
        blocks.filter { it.language == "sh" }.associate { block ->
            checkNotNull(COMMAND.matchEntire(block.before)) { "no name: ${block.text}" }.groupValues[1] to block.text
        }

    fun json(name: String): String = conditions.getValue(name).json
}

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
}

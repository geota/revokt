// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.cel

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals

// region compare
// assertCompiled("path.platformOnly && dnsWithin(host.dns, \"corp.example\")", PLATFORM_ONLY_JSON)
fun assertCompiled(
    cel: String,
    json: String,
) = assertEquals(RevoktCel.compileExemption(cel).toJson(), json)
// endregion compare

/** The CEL text of each example in docs/guide/ compiles to the JSON beside it, character for character. */
class GuideConditionsTest {
    private val example =
        Regex("<!-- condition: (\\S+) -->\n```cel\n(.*?)\n```\n\n```json\n(.*?)\n```\n", RegexOption.DOT_MATCHES_ALL)

    /** Each example of [file]: its name, its CEL and its JSON. */
    private fun examples(file: String): List<List<String>> {
        // By lines: a Windows checkout has CRLF.
        val guide = File(checkNotNull(System.getProperty("revokt.guide")) { "revokt.guide" }).resolve(file)
        val page = guide.readLines().joinToString("\n", postfix = "\n")
        val examples = example.findAll(page).map { it.destructured.toList() }.toList()
        assertEquals(page.lines().count { it == "```cel" }, examples.size, "each cel block is an example")
        return examples
    }

    @Test
    fun `the guide's exemptions compile to the JSON beside them`() {
        val examples = examples("exemptions.md")
        assertEquals(listOf("company-ca", "platform-only"), examples.map { it[0] })
        for ((_, cel, json) in examples) assertCompiled(cel, json)
    }

    @Test
    fun `the guide's CEL compiles to the JSON beside it`() {
        val examples = examples("distrusting-keys.md")
        val names =
            listOf(
                "p256-issuers",
                "p256-any-issuer",
                "p256-anywhere",
                "blocked-key",
                "root-from-a-day",
                "short-rsa",
                "long-lived",
                "one-host",
                "company-root",
            )
        assertEquals(names, examples.map { it[0] })
        for ((name, cel, json) in examples) assertEquals(json, RevoktCel.compileDistrustCondition(cel).toJson(), name)
    }
}

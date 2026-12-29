// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.cel

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals

/** The CEL text of each example in docs/guide/distrusting-keys.md compiles to the JSON beside it, character for character. */
class GuideConditionsTest {
    private val example =
        Regex("<!-- condition: (\\S+) -->\n```cel\n(.*?)\n```\n\n```json\n(.*?)\n```\n", RegexOption.DOT_MATCHES_ALL)

    @Test
    fun `the guide's CEL compiles to the JSON beside it`() {
        // By lines: a Windows checkout has CRLF.
        val guide = File(checkNotNull(System.getProperty("revokt.guide")) { "revokt.guide" })
        val page = guide.readLines().joinToString("\n", postfix = "\n")
        val examples = example.findAll(page).map { it.destructured.toList() }.toList()
        assertEquals(page.lines().count { it == "```cel" }, examples.size, "each cel block is an example")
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
        for ((name, cel, json) in examples) assertEquals(json, RevoktCel.compile(cel).toJson(), name)
    }
}

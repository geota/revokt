// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.crlset

import dev.revokt.engine.json.Json
import dev.revokt.engine.json.JsonObject
import dev.revokt.engine.json.JsonParseException
import dev.revokt.engine.json.JsonString

/**
 * The CRX archive's `manifest.json` (crlset.md "The archive"): a JSON object under spec §7.1's JSON rules whose `version`
 * is a string of one to four dot-separated decimal components, each 0 to 4294967295 with no leading zero but `0`
 * itself. The rest of the manifest is not read. The version is what the next update check sends as `v`.
 */
internal object CrlSetManifest {
    private const val MAX_COMPONENTS = 4
    private const val MAX_COMPONENT: Long = 0xFFFF_FFFFL
    private const val MAX_COMPONENT_DIGITS = 10

    /** The `version` of the manifest [bytes], or [CrlSetMalformedException]. */
    fun version(bytes: ByteArray): String {
        val manifest =
            try {
                Json.parse(bytes)
            } catch (e: JsonParseException) {
                throw CrlSetMalformedException("manifest.json is not JSON: ${e.message}", e)
            } as? JsonObject ?: malformed("manifest.json is not a JSON object")
        val version = (manifest["version"] as? JsonString)?.value ?: malformed("manifest.json has no string version")
        if (!valid(version)) malformed("manifest.json's version is not 1 to 4 decimal components")
        return version
    }

    private fun malformed(message: String): Nothing = throw CrlSetMalformedException(message)

    private fun valid(version: String): Boolean {
        val components = version.split('.')
        return components.size <= MAX_COMPONENTS && components.all(::component)
    }

    private fun component(text: String): Boolean =
        text.isNotEmpty() &&
            text.length <= MAX_COMPONENT_DIGITS &&
            text.all { it in '0'..'9' } &&
            (text == "0" || text[0] != '0') &&
            text.toLong() <= MAX_COMPONENT
}

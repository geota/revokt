// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.ct

import okio.ByteString.Companion.toByteString
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.util.Base64

/** Generated `ct-logs` records (ct-logs.md "Records"): invented operators and fresh keys, never a real log's. */
internal object CtLogFixtures {
    fun spki(curve: String = "secp256r1"): ByteArray =
        KeyPairGenerator
            .getInstance("EC")
            .apply { initialize(ECGenParameterSpec(curve)) }
            .generateKeyPair()
            .public.encoded

    fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    fun sha256(bytes: ByteArray): ByteArray = bytes.toByteString().sha256().toByteArray()

    /** A log's members as JSON text, by name; [json] writes them as a record. */
    fun members(
        spki: ByteArray,
        operator: String = "Operator A",
    ): Map<String, String> =
        mapOf(
            "key" to "\"${b64(spki)}\"",
            "logID" to "\"${b64(sha256(spki))}\"",
            "operator" to "\"$operator\"",
            "admissible" to "true",
            "crlite_enrolled" to "true",
            "tiled" to "true",
        )

    fun json(
        id: String,
        members: Map<String, String>,
        lastModified: Long = 1,
    ): String =
        (mapOf("id" to "\"$id\"", "last_modified" to "$lastModified") + members)
            .entries
            .joinToString(",", "{", "}") { (k, v) -> "\"$k\":$v" }
}

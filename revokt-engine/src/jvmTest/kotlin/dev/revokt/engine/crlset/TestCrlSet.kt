// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.crlset

import dev.revokt.engine.seed.parse.TestZip
import okio.Buffer
import okio.ByteString.Companion.toByteString
import java.util.Base64

/**
 * A test `crl-set` writer (crlset.md "The `crl-set` file"): a header of JSON members written as given, in order, and
 * records written byte by byte, so each clause has a file that breaks it alone. The defaults are production's shape:
 * `Version`, `ContentType`, `Sequence`, `DeltaFrom`, `NumParents`, the three lists and `NotAfter`.
 */
internal class TestCrlSet {
    /** The header's members as raw JSON values, in order; a null value omits the member. */
    val members: LinkedHashMap<String, String?> =
        linkedMapOf(
            "Version" to "0",
            "ContentType" to "\"CRLSet\"",
            "Sequence" to "10968",
            "DeltaFrom" to "0",
            "NumParents" to "0",
            "BlockedSPKIs" to "[]",
            "KnownInterceptionSPKIs" to "null",
            "BlockedInterceptionSPKIs" to "[]",
            "NotAfter" to "1796884356",
        )

    /** The header's bytes instead of the members'. */
    var header: String? = null

    /** The header length written instead of the header's own. */
    var headerLength: Int? = null

    /** Each record: a parent and its serials. */
    val records: MutableList<Pair<ByteArray, List<ByteArray>>> = mutableListOf()

    /** Bytes after the records. */
    var tail: ByteArray = ByteArray(0)

    fun set(
        key: String,
        json: String?,
    ): TestCrlSet = apply { members[key] = json }

    fun record(
        parent: ByteArray,
        vararg serials: ByteArray,
    ): TestCrlSet = apply { records += parent to serials.toList() }

    fun headerJson(): String =
        header
            ?: members.entries.filter { it.value != null }.joinToString(",", "{", "}") { "\"${it.key}\":${it.value}" }

    fun bytes(): ByteArray {
        val h = headerJson().encodeToByteArray()
        val out = Buffer().writeShortLe(headerLength ?: h.size).write(h)
        for ((parent, serials) in records) {
            out.write(parent).writeIntLe(serials.size)
            for (s in serials) out.writeByte(s.size).write(s)
        }
        return out.write(tail).readByteArray()
    }

    companion object {
        /** The SHA-256 of [bytes]. */
        fun sha256(bytes: ByteArray): ByteArray = bytes.toByteString().sha256().toByteArray()

        /** A distinct 32-byte value for [n], standing in for a hash. */
        fun hash(n: Int): ByteArray = sha256("hash $n".encodeToByteArray())

        fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

        /** A JSON array of the padded base64 of [hashes]. */
        fun list(vararg hashes: ByteArray): String = hashes.joinToString(",", "[", "]") { "\"${b64(it)}\"" }

        fun manifest(version: String = "10968"): ByteArray =
            """{"manifest_version":2,"name":"CRLSet","version":"$version"}""".encodeToByteArray()

        /**
         * A CRX archive as production's (references.md "#520 sources"): stored entries `crl-set`, `manifest.json`,
         * `LICENSE`, `_metadata/` and `_metadata/verified_contents.json`, flags `0x0800`.
         */
        fun archive(
            crlSet: ByteArray = TestCrlSet().bytes(),
            manifest: ByteArray = manifest(),
        ): TestZip =
            TestZip().apply {
                add(CrxArchive.CRL_SET, crlSet, TestZip.STORED)
                add(CrxArchive.MANIFEST, manifest, TestZip.STORED)
                add("LICENSE", "Copyright 2015 The Chromium Authors".encodeToByteArray(), TestZip.STORED)
                add("_metadata/", ByteArray(0), TestZip.STORED)
                add("_metadata/verified_contents.json", "[]".encodeToByteArray(), TestZip.STORED)
                for (e in entries) e.flags = 0x0800
            }
    }
}

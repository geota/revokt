// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.onecrl

import dev.revokt.engine.generation.PathEvidence
import dev.revokt.engine.walker.PathMatchCertificate
import okio.ByteString
import okio.ByteString.Companion.toByteString

/**
 * One OneCRL generation's entries (onecrl.md §2 "A OneCRL hit"), the [PathEvidence] the L2 layer tests every certificate
 * of a found path with, the anchor included. A certificate is hit by each record whose `issuerName` and `serialNumber`
 * bytes equal its `rawIssuer` and `rawSerial` exactly, or whose `subject` and `pubKeyHash` bytes equal its `rawSubject`
 * and `SHA-256(rawSpki)` exactly (§5.5's fields): no name canonicalisation, and the serial's sign byte and leading zeros
 * kept, as Firefox's `get_revocation_state` keys them (`cert_storage/src/lib.rs:405-440`,
 * `NSSCertDBTrustDomain.cpp:1770-1793`).
 *
 * Each map takes an entry's two byte strings to the ids of the records that give it, in record order. The instance is
 * immutable and does no I/O, as the handshake path needs; [OneCrlRecords.read] builds it.
 */
internal class OneCrlSet(
    issuerSerial: Map<Pair<ByteString, ByteString>, List<String>>,
    subjectKey: Map<Pair<ByteString, ByteString>, List<String>>,
) : PathEvidence {
    private val issuerSerial: Map<Pair<ByteString, ByteString>, List<String>> =
        issuerSerial.mapValues { it.value.toList() }
    private val subjectKey: Map<Pair<ByteString, ByteString>, List<String>> =
        subjectKey.mapValues { it.value.toList() }

    /** The number of records that gave an entry. */
    val size: Int = this.issuerSerial.values.sumOf { it.size } + this.subjectKey.values.sumOf { it.size }

    /** The records that hit [cert], issuer-and-serial entries first, each once (a record gives one entry). */
    fun hits(cert: PathMatchCertificate): List<String> =
        hits(cert.issuerRaw.toByteString(), cert.serial.toByteString(), cert.subjectRaw.toByteString(), cert.spkiHash)

    /**
     * The records that hit a certificate whose `rawIssuer`, `rawSerial`, `rawSubject` and `SHA-256(rawSpki)` are
     * [issuer], [serial], [subject] and [spkiSha256].
     */
    fun hits(
        issuer: ByteString,
        serial: ByteString,
        subject: ByteString,
        spkiSha256: ByteString,
    ): List<String> {
        val bySerial = issuerSerial[issuer to serial].orEmpty()
        val byKey = subjectKey[subject to spkiSha256].orEmpty()
        return if (byKey.isEmpty()) bySerial else bySerial + byKey
    }

    /** onecrl.md §4: `path[index]` is tested on its own bytes, whatever its place on the path. */
    override fun hits(
        path: List<PathMatchCertificate?>,
        index: Int,
    ): List<String?> = hits(requireNotNull(path[index]))

    override fun toString(): String = "OneCrlSet($size entries)"
}

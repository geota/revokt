// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.crlset

import dev.revokt.SignatureVerifier
import dev.revokt.SyncStopReason
import dev.revokt.engine.verify.crx.Crx3
import dev.revokt.engine.verify.crx.Crx3Result

/** Why a CRX gave no CRLSet: the two crlset.md sync failures a CRX's bytes can cause, each as its [stopReason]. */
internal enum class CrlSetFailure(
    val stopReason: SyncStopReason,
) {
    /** A clause of "CRX3 verification". */
    CRX_INVALID(SyncStopReason.CRX_INVALID),

    /** A clause of "The archive", the manifest or "The `crl-set` file". */
    CRLSET_MALFORMED(SyncStopReason.CRLSET_MALFORMED),
}

/** What [CrlSetCrx.read] found: the [Read] CRLSet, or why there is none ([Failed]). */
internal sealed class CrlSetRead {
    /** A verified CRX's manifest [version] and its parsed `crl-set` [file]. */
    class Read(
        val version: String,
        val file: CrlSetFile,
    ) : CrlSetRead() {
        override fun toString(): String = "Read(version $version, $file)"
    }

    /** [failure], with a [detail] for the log and the verifier's message when it threw ([verifierError]). */
    class Failed(
        val failure: CrlSetFailure,
        val detail: String,
        val verifierError: String? = null,
    ) : CrlSetRead() {
        override fun toString(): String = "Failed($failure: $detail${verifierError?.let { ", $it" } ?: ""})"
    }
}

/**
 * A CRLSet CRX from its bytes to its parsed `crl-set`, as both a sync and a store load take it (crlset.md "Install,
 * rollback and the store": Load verifies the CRX and parses the `crl-set` again): [Crx3.verify] under the two pins, then
 * the archive and manifest ([CrxArchive]), then the file ([CrlSetFile.parse]). Nothing is read from the archive before
 * every proof verifies. The caller caps [crx] at `MAX_CRX_BYTES` and maps the failure to its `SyncStopReason` or failed load.
 */
internal object CrlSetCrx {
    fun read(
        crx: ByteArray,
        crlSetKeySha256: ByteArray,
        publisherKeySha256: ByteArray,
        verifier: SignatureVerifier,
        maxCrxBytes: Long = CrxArchive.MAX_CRX_BYTES,
    ): CrlSetRead =
        when (val verified = Crx3.verify(crx, crlSetKeySha256, publisherKeySha256, verifier)) {
            is Crx3Result.Invalid -> {
                CrlSetRead.Failed(
                    CrlSetFailure.CRX_INVALID,
                    "${verified.clause}: ${verified.detail}",
                    verified.verifierError,
                )
            }

            is Crx3Result.Verified -> {
                try {
                    val contents = CrxArchive.read(crx, verified.archiveOffset, maxCrxBytes)
                    CrlSetRead.Read(contents.manifestVersion, CrlSetFile.parse(contents.crlSet))
                } catch (e: CrlSetMalformedException) {
                    CrlSetRead.Failed(CrlSetFailure.CRLSET_MALFORMED, e.message.orEmpty())
                }
            }
        }
}

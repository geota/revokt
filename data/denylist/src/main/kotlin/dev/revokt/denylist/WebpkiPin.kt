// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.denylist

/**
 * rustls-webpki's `DISTRUSTED_SPKIS`, pinned in the repository (onecrl.md §3; the maintainer's decision of
 * 2026-12-16, B173). The job does not parse Rust: it checks that the newest release's `src/verify_cert.rs` and every
 * file the list names are byte for byte the ones read at [VERSION], and then uses the pinned hashes. Any difference
 * fails the run, naming the new version and the changed files, for the maintainer to review the upstream diff and
 * re-pin.
 */
internal object WebpkiPin {
    /** The release the list was read from. */
    const val VERSION = "0.103.17"

    /** The SHA-256 of that release's `src/verify_cert.rs`, which declares the list. */
    const val VERIFY_CERT_SHA256 = "45e6206915970575822fb8bd14244c40d8c42da92b2ed36d9c4943d4d599c6e3"

    /** One list entry: its file under `src/`, the file's SHA-256, and the SHA-256 of the file wrapped as a SEQUENCE. */
    class Entry(
        val file: String,
        val fileSha256: String,
        val spkiSha256: String,
    )

    /** The list, in its order in `src/verify_cert.rs` at [VERSION]. */
    val ENTRIES: List<Entry> =
        listOf(
            Entry(
                "data/distrusted/EMDVTLSCAG3B.spki.der",
                "2d5f988ee3ceaf696845a34299ca3e05816429cdb5de92427889533175f97b95",
                "ebed6475c2c2d80fcb199f3fe8dd6e6b3ce60b77eb15d4e42c3dec0c6f5b5105",
            ),
            Entry(
                "data/distrusted/EMDVTLSCAG3C.spki.der",
                "616e9a92539c40f454813f7fb8ae4a6db719498495215774f02d8b8b5a615d36",
                "49dd353dc2b919a3770645117d0e60c16115e7d1bc259eefe734b00ea434fe5f",
            ),
            Entry(
                "data/distrusted/EMEVTLSCAG3B.spki.der",
                "bdf5ab18303069ebc3e3ddbb0fc0613693acef01b2fb7be1a0624aab60fbff0d",
                "e0254c7fcdc265e2f0f8a428dabb75ab4ae039b4872d62f5ee57f0877d5a8a41",
            ),
            Entry(
                "data/distrusted/EMEVTLSCAG3C.spki.der",
                "b941c7577b918f7b9a9374aff3b02d8eda92545c86adb5b5268d1e121fe58ce2",
                "5c0660a2b164910d8ff589c18e14552e9e0ec237dcefe2cb736d41a4811f81a0",
            ),
            Entry(
                "data/distrusted/EMOVTLSCAG3B.spki.der",
                "7f09de2d155cc9fbc2dc4585f2c134ea3fc04ea9d9b3e31fa2d6bf9fdc0a02a2",
                "43bffa19d6ef651451f6841e019931e96f6f2eaeff28ab4b6f1ce4576de2717b",
            ),
            Entry(
                "data/distrusted/EMOVTLSCAG3C.spki.der",
                "6fc13706463e00b2cd2ae357f86de2441e59d501e322c7a02a531a9871e450f6",
                "63ecefee431d49523bc1136c4e72d0206a477086caf606cd5cf025686c109cf8",
            ),
            Entry(
                "data/distrusted/EMOVCSCAG3B.spki.der",
                "e8263cea915a92109a29fb497105dceeeb58fa099c2552c4082aff1e1a9a33b2",
                "ec4ffa1ad0ac88081314b7aaffef6a91f97cd57291bb5ba686c5415f5eb4f6b6",
            ),
            Entry(
                "data/distrusted/EMOVCSCAG3C.spki.der",
                "09f75d128061fcdc6d31d8317ce3fe0aea4dab2c66777ce548858dd23f763ce7",
                "92c063d67e8f14db71d288e11266ffdaf69cbf115f7bab14f3bc2f68d25e0e30",
            ),
        )
}

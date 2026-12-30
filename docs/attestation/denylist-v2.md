# Denylist predicate, version 2

Predicate type: `https://github.com/geota/revokt/blob/main/docs/attestation/denylist-v2.md`

This is the in-toto predicate the weekly data job (`.github/workflows/release-seed.yml`, CONTRIBUTING §9) attests for
each `revokt-denylist-<version>.jar` it releases ([onecrl.md §3](../spec/onecrl.md#3-the-bundled-denylist)). The
statement's subject is that jar, by its SHA-256. The job signs it with the workflow's GitHub OIDC identity through
Sigstore, alongside an SLSA build provenance attestation of the same jar.

The predicate repeats facts the jar already holds, so a reader can audit a denylist without unpacking it. Nothing
signs the inputs: a Chromium commit, a crates.io index checksum and an NSS commit are pinned, not signed. This attestation
is the denylist's whole authenticity, which revokt does not check at run time; the denylist can only add `DENYLIST`
hits, and the distrust dates `DISTRUST_AFTER` hits (onecrl.md §3, spec §10). Anyone can rebuild `/revokt/denylist.json` and
`/revokt/distrust.json` from the inputs they name and compare them byte for byte (B152).

## Fields

| Field | Type | Meaning |
|---|---|---|
| `version` | string | `YYYY.MM.DD`, the run's UTC date, which is also the jar's version and the file's `date` |
| `denylistFormat` | integer | the file's `denylistFormat`, 1 |
| `file.name` | string | the denylist's entry in the jar, `revokt/denylist.json` |
| `file.sha256` | string | the file's SHA-256, lowercase hex |
| `inputs` | array | the file's `inputs`, member for member |
| `entries` | integer | the number of `spkiSha256` entries |
| `distrust.distrustFormat` | integer | the distrust file's `distrustFormat`, 1 |
| `distrust.date` | string | its `date`: the version, or an earlier release's when a rule of the dates failed and the jar keeps that release's file |
| `distrust.file.name` | string | its entry in the jar, `revokt/distrust.json` |
| `distrust.file.sha256` | string | its SHA-256, lowercase hex |
| `distrust.inputs` | array | its `inputs`, member for member |
| `distrust.entries` | integer | the number of its `anchors` |

`denylistFormat`, `file`, `inputs` and `entries` are the denylist's, as in version 1.

The job fails rather than attest a denylist when any of these is untrue:
- the jar lacks one of the two files, or holds anything but them, the manifest and `META-INF/LICENSE-DATA`;
- either file would not load under onecrl.md §3 "Loading";
- the denylist's `date` is not the version, or the distrust file's is after it;
- the `inputs` of a file built in this run are not the inputs the job read and verified in the same run;
- the entries of both files equal the previous release's (then nothing is released).

## Use

- Verify a jar before bundling it:

  ```
  gh attestation verify revokt-denylist-<version>.jar --repo geota/revokt \
    --signer-workflow geota/revokt/.github/workflows/release-seed.yml --source-ref refs/heads/main \
    --predicate-type https://github.com/geota/revokt/blob/main/docs/attestation/denylist-v2.md
  ```

  Without `--predicate-type`, the same command checks the provenance attestation.
- The job reads the previous release's files from its jar, verified this way, to decide whether anything changed
  (`.github/scripts/denylist_previous.sh`): the release `denylist-YYYY.MM.DD`, its jar's predicate naming that version
  and the SHA-256 of each file in it, and both attestations from the commit the release's tag names
  (`--source-digest <commit>`).

A change to these fields that a reader would notice is version 3, under a new predicate type. [Version 1](denylist-v1.md) had no
`distrust` and was never attested for a release.

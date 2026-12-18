# Denylist predicate, version 1

Predicate type: `https://github.com/geota/revokt/blob/main/docs/attestation/denylist-v1.md`

This is the in-toto predicate the weekly data job (`.github/workflows/release-seed.yml`, CONTRIBUTING §9) attests for
each `revokt-denylist-<version>.jar` it releases ([onecrl.md §3](../spec/onecrl.md#3-the-bundled-denylist)). The
statement's subject is that jar, by its SHA-256. The job signs it with the workflow's GitHub OIDC identity through
Sigstore, alongside an SLSA build provenance attestation of the same jar.

The predicate repeats facts the jar already holds, so a reader can audit a denylist without unpacking it. Nothing
signs the denylist's inputs: a Chromium commit and a crates.io index checksum are pinned, not signed. This attestation
is the denylist's whole authenticity, which revokt does not check at run time; the denylist can only add `DENYLIST`
hits (onecrl.md §3, spec §10). Anyone can rebuild `/revokt/denylist.json` from the inputs it names and compare it byte
for byte (B152).

## Fields

| Field | Type | Meaning |
|---|---|---|
| `version` | string | `YYYY.MM.DD`, the run's UTC date, which is also the jar's version and the file's `date` |
| `denylistFormat` | integer | the file's `denylistFormat`, 1 |
| `file.name` | string | the file's entry in the jar, `revokt/denylist.json` |
| `file.sha256` | string | the file's SHA-256, lowercase hex |
| `inputs` | array | the file's `inputs`, member for member |
| `entries` | integer | the number of `spkiSha256` entries |

The job fails rather than attest a denylist when any of these is untrue:
- the jar holds no `revokt/denylist.json`, or anything but it, the manifest and `META-INF/LICENSE-DATA`;
- the file would not load under onecrl.md §3 "Loading";
- its `date` is not the version;
- its `inputs` are not the inputs the job read and verified in the same run;
- its `spkiSha256` equals the previous release's (then nothing is released).

## Use

- Verify a jar before bundling it:

  ```
  gh attestation verify revokt-denylist-<version>.jar --repo geota/revokt \
    --signer-workflow geota/revokt/.github/workflows/release-seed.yml --source-ref refs/heads/main \
    --predicate-type https://github.com/geota/revokt/blob/main/docs/attestation/denylist-v1.md
  ```

  Without `--predicate-type`, the same command checks the provenance attestation.
- The job reads the previous release's file from its jar, verified this way, to decide whether anything changed
  (`.github/scripts/denylist_previous.sh`): the release `denylist-YYYY.MM.DD`, its jar's predicate naming that version
  and the SHA-256 of the file in it, and both attestations from the commit the release's tag names
  (`--source-digest <commit>`).

A change to these fields that a reader would notice is version 2, under a new predicate type. Version 1 stays as it is.

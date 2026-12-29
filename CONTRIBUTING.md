<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Contributing to revokt

revokt, a Kotlin TLS revocation library, is not affiliated with Revokt (revokt.com).

This file is the rulebook: how work is picked up, how it is checked in, and what every gate enforces. The spec in
`docs/spec/revokt-spec.md` is the source of truth for behaviour; this file is the source of truth for process.
Agents read `AGENTS.md` first (it points back here). Governance is in `GOVERNANCE.md`.

## 1. Sources of truth and how they change

1. **The spec** is normative, in these files: `docs/spec/revokt-spec.md`, the core (the behaviour of the current
   milestone and what the next one builds on); `docs/spec/test-plan.md` (§9: the CI tiers, the fixture rows,
   §9.1 fuzzing and the walker properties, §9.2 the parser oracle, §9.3 the cross-engine suite); and the
   companions the core points to, each a self-contained block of one section: `docs/spec/testing.md` (§3's
   `FakeRevokt` and output-type factories), `docs/spec/name-constraints.md`
   (§5.1's nameConstraints rule), `docs/spec/trust-managers.md` (§5.1's trust managers per delegate and anchor refresh),
   `docs/spec/android.md` (§5.2's Android binding), `docs/spec/ktor.md` (§5.4's Ktor adapters),
   `docs/spec/store.md` (§6.5's store, with §3's storage seam it runs on),
   `docs/spec/seed-archive.md` (§6.5's seed archive and writer),
   `docs/spec/x5u-chain.md` (§7.1's x5u chain), `docs/spec/intermediates.md` (§7.4's intermediate preloading),
   `docs/spec/onecrl.md` (§7.5's OneCRL and denylist, with §5.5's L1/L2 layer), `docs/spec/crlset.md` (§7.5's
   Chrome CRLSets) and `docs/spec/ct-logs.md` (§7.6's CT log list). Beside them,
   `docs/spec/references.md` is the verification log (Appendix A), `docs/spec/CHANGELOG.md` holds the "Changes in
   revision N" blocks, and `docs/design/` holds non-normative notes for later milestones and cut features, each
   promoted into the core when its milestone starts. A code PR that implements a section says so with the `Spec:`
   trailer in its PR body.
   **Keeping the core small** (revision 59, #216): a new sentence enters the core only with a fixture id or a test
   name that checks it; rationale goes to an ADR; pseudocode for an internal function gives way to the code and its
   property tests; the core states the present, with no revision, issue or decision references (the changelog and
   `docs/decisions/` carry those); and each milestone ends with a deletion pass against a budget of 40,000 words for the
   core, counted by `wc -w docs/spec/revokt-spec.md`. Words, not lines, because the core mixes hard-wrapped prose
   with signature lines thousands of characters long, so a line count measures wrapping more than content; words
   rather than bytes, because bytes overweight long identifiers and the non-ASCII `§` and `→`. The 0.2 pass (#399)
   left the core at about 37,300 words; 0.3's promotions (#355, #373) took it to the budget, and the 0.3 pass (#442)
   moved the store and the WorkManager worker into companions, leaving it at about 34,200. Every other rule of this paragraph binds the
   companions as it binds the core: a new sentence names its fixture id or test, the text states the present with
   no revision, issue or decision references, and rationale and pseudocode stay out. Only the word budget leaves
   them out, and they are no loophole: text moves to one only as a self-contained normative block that a core
   section points to.
2. **Spec changes are `spec` PRs**, reviewed like code, merged before the code that depends on them. A spec
   diff under 20 lines that is inseparable from its code may ride in the code PR, which then also carries
   the `kind/spec` label and the reviewer checks the spec diff against the three growability contracts
   (§4 Rule model, §3.2 engine seam, §11 milestones).
   **Changelog fragments** (#272): a PR that edits `revokt-spec.md`, `test-plan.md`, a companion or `references.md`
   adds `docs/spec/changes/<issue>.md`, named after its issue, holding its changelog bullets as they will read in the
   revision's block (`- **#<issue>:** …`, with nested bullets as needed). A second PR on the same issue appends to
   that file. No other PR writes `CHANGELOG.md`'s newest block or the core's status line, so two open spec PRs
   never conflict in `docs/spec/`.
   **The cut**: when the maintainer decides a revision is done, `uv run --no-project python -I tools/spec_cut.py
   --summary "<what it is about>"` collects the fragments in issue order under "### Changes in revision N (<summary>,
   <date>)", deletes them, and sets the status line to revision N and the date. The status line names the newest cut
   revision. The result is its own PR, titled `spec(<scope>): cut revision N`; that title is how PR-lint recognises
   the cut, and the only PR allowed to write the newest block and the status line.
3. **ADRs** (`docs/adr/NNNN-title.md`, MADR format) record decisions the spec states but does not argue.
   Accepted 2026-10-22 unless dated:
   - ADR-0001 `PARSE_FAILED` and `ENGINE_ERROR` allow in `DEFAULT`; a flip is a later minor via the §4 grace rule.
   - ADR-0002 Two presets, `DEFAULT` and `STRICT`; `shadowPolicy` is the migration path, not a third preset.
   - ADR-0003 `revokt-engine` (multiplatform core) and `revokt-jsse` (JVM facade) stay separate artifacts through 0.3.
   - ADR-0004 The repository lives under the maintainer's personal account (§13 item 1) and uses only
     features that are free for public repositories there; the organisation-only features (merge queue,
     teams, the path-scoped required-reviewer rule) are replaced as section 7 states. Moving to an
     organisation not named "Revokt" is revisited when a third maintainer joins.
   - ADR-0005 **Solo-maintainer phase.** Until `MAINTAINERS.md` lists a second maintainer, no human can
     approve the maintainer's own PRs (GitHub forbids self-approval). Compensating controls, all enforced:
     rulesets require every status check but 0 approvals; every PR carries an **independent review** by a
     fresh-context agent pass (a review that did not write the code; its output is a PR comment under the
     heading `Independent review`, and PR-lint requires it); the `cooling` check is **paused** (a hold for a
     second reader means nothing with one reader; it activates with the second maintainer); no release is cut
     and no `1.0` promise is made in this phase (§14 requires two release-capable maintainers and external review
     before 1.0). The phase ends, and the two-person rule of section 5 activates, in the PR that adds the
     second maintainer.
   - ADR-0006 (2026-11-16) **An agent team under one maintainer.** Replaces ADR-0005's control list with the
     process in use: a coordinator agent and up to about three builders; a fresh-context reviewer for every PR,
     and a follow-up review after each must-fix round; the coordinator merges; the maintainer answers the
     decision questions and reads every must-fix finding. Every gate runs as one account, so the gates guard
     against mistakes, not against the process being skipped.
4. **Issues** are the unit of work (section 2). **Milestones** are `0.1`, `0.2`, `0.3`, `0.4`, `1.0`, as §11.
5. Nothing else is authoritative: not chat transcripts, not a PR description that disagrees with the spec,
   not a comment in code. When code and spec disagree, the spec wins and the code is the bug, unless a
   `spec` PR says otherwise. **Disagreement between maintainers**: the current spec text wins until a `spec`
   PR has the approvals section 5 requires; while there are two maintainers, the one `MAINTAINERS.md` names
   as lead for the current milestone breaks a tie and records it in an ADR.

## 2. How work is picked up

- **One issue per task.** A task issue has: an imperative title, the milestone, the spec sections it
  implements, the acceptance test (which §9 fixture ids, or which new fixture), its dependency issues, and
  labels from the fixed set below. A task issue without a spec reference gets `needs-spec` and is not picked
  up; `kind/ci`, `kind/build`, `kind/docs` and `kind/chore` issues cite the CONTRIBUTING section instead.
  Bug reports cite the failing test or the steps; triage adds the spec reference.
- **What is next is computed, not guessed.** `./gradlew specStatus` reads `docs/spec/test-plan.md` (the §9
  fixture lists), `docs/spec/revokt-spec.md` (the §11 table) and the test tree and prints, per milestone: every §9 fixture id and §11 deliverable, whether a test or
  module implements it, and the open issue that claims it. Its output is committed as `docs/dev/status.md`
  and regenerated by CI (a stale file fails `check`, like the API dump). An agent or contributor picks the
  first unclaimed item on the critical path below; a maintainer's "Current focus" line at the top of
  `ROADMAP.md` overrides the order. (Adopted from PhotoCraft's ordered checklist: roadmap, gap list,
  measured scorecard, automated parity command.)
- **Claiming.** Collaborators assign themselves. Anyone else comments `/claim`; a workflow assigns the
  commenter (one assignee per issue). An issue idle for 14 days is unassigned by a maintainer. A PR that
  implements an open, unclaimed issue is still welcome; a PR that references no issue is closed by PR-lint
  with a template comment asking for one. PRs opened by Renovate are exempt from the issue-link and
  template-section checks; the completing maintainer adds the Trailers block (`Spec: none (deps)` and
  their `Signed-off-by`), which the `trailers` check still enforces.
- **Sizing.** A PR is reviewable: under about 1000 added lines of **production source** (tests, fixtures,
  corpora and dumps excluded), one issue, everything that issue's acceptance test needs and nothing else, in
  whatever modules that takes. PR-lint adds `size/XL` above 1000 (400 until #211, when a quarter of all PRs
  carried it) and the PR must state the exception
  (the clubcard port's 1:1 translation files, generated API dumps, the bootstrap PR). Larger work is split
  into stacked issues (`part 1/3`).
- **Order.** §11 gives each milestone's scope; the critical path below and each issue's dependency list give
  the order. The 0.1 critical path: bootstrap PR (section 2, "Bootstrap") → `revokt-clubcard` port landing
  with recorded oracle goldens (the native oracle job that regenerates goldens follows it) → DER/TBS parser
  with the §9.2 oracle → `Rule` model and golden fixture → `index.bin` reader/writer and `GenerationFiles`
  → `RevocationEngine` and the Kotlin engine → `SymVerifier`, generator and reference walker → JSON and
  canonical JSON. The 0.2 critical path is the walker chain, #107 → #121 → #124 → #133 → #135 → #143 →
  #147 → #150, and the other chains join it: the types (#104 → #120 → #122 and #123) at #133, the JSSE
  binding (#110 → #127 → #139) at #143, and the data path (#108 → #125 and #126 → #137) at #147. The long
  pole branches off at #133: #133 → #134 (the adversarial review of the walker and the `Rule` model) → #144
  (the walker fuzzer, its P1–P8 gate run in #213's scheduled fuzzing) → #150.
- **Bootstrap.** The first PR (build-logic, the module skeletons the milestone needs, the workflows, the
  gate configs, the repo files listed in GOVERNANCE.md) is exempt from the size rule, carries `Spec: none (bootstrap)`,
  and its Tests section says "build-logic TestKit tests only". Rulesets (Appendix B) are applied by a
  maintainer immediately after it merges and the exported JSON lands in the next PR. `build`, `ci`, `docs`
  and `chore` PRs may state `Tests: none, no behaviour change`, which PR-lint accepts for those types.
- **One task in flight per builder.** A builder works on one issue and keeps one open draft at a time; its next
  issue starts when the first is merged, closed, or parked as `blocked` with a note. The coordinator runs up to
  about three builders at once, each in an area of the code the others are not touching (ADR-0006).
  Contributors' PRs on the same file set as an open draft carry a note in both issues. When `main` moves,
  "require branches to be up to date" asks for an update before merge: use GitHub's **Update branch** button
  or merge `main` into the branch (the squash hides the merge commit); a rebase after review starts needs the
  reviewer's okay in the thread, since it is a force-push.
- **Draft early.** Open the PR as a draft on the first commit so CI runs; mark ready only when every required
  check is green. A first-time contributor's workflow runs need a maintainer's approval; ask in the PR if
  nothing has started within two days.
- **Labels (fixed set, applied by a labeler workflow from paths and the template):** `area/<module>`,
  `kind/{feat,fix,spec,test,ci,build,docs,chore}`, `security` (touches a protected path), `ai-assisted`,
  `needs-spec`, `blocked`, `good-first-issue`, `quarantine`, `size/XL`, `run/android` (triggers the emulator tier on a PR).

## 3. Repository conventions

**Layout** (one Gradle module per published §3 artifact; names are the artifact ids):

```
revokt/
  build-logic/                 included build: convention plugins (kmp-library, jvm-library, android-library, data-artifact) and the verification tasks below, with TestKit tests
  gradle/libs.versions.toml    the only place a version is written
  gradle/verification-metadata.xml, gradle/verification-keyring.keys   checksums and exported PGP keys (offline verification)
  gradle/*.lockfile, settings-gradle.lockfile, buildscript-gradle.lockfile, build-logic/**.lockfile
  revokt-clubcard/ revokt-engine/ revokt-jsse/ revokt-bc/ revokt-cel/ revokt-okhttp/ revokt-ktor-core/ revokt-ktor-*/
  revokt-android/ revokt-android-work/ revokt-testing/ revokt-bom/
  revokt-engine-upki/          included in settings only under -Prevokt.native (JDK 22 API, built on JDK 25, and cargo; CI-only, never published)
  native/                      Cargo workspace (revokt-upki-shim, revokt-oracle) and the Go producer and zlint CLIs; NOT Gradle modules; the Rust crates built by the native CI job, the Go CLIs by their golden recorder
  consumers/                   maven-consumer, java-consumer, kotlin-consumer, android-consumer (the §3.1/§9 consumer builds; run under -Prevokt.ci), android-minified (MinifiedConsumerTest's app, a root-build module under -Prevokt.ci)
  data/seed/                   the weekly seed job (builds the revokt-seed-<channel> jars, GitHub release assets in 0.2; section 9)
  data/denylist/               the weekly denylist job (builds the revokt-denylist jar, a GitHub release asset; section 9)
  corpus/                      committed fixture corpora (small) with their SHA-256 manifest; the large corpus is the public revokt-corpus repository, pinned by tag + manifest
  docs/spec/ docs/adr/ docs/dev/
  LICENSE LICENSES/ NOTICE SECURITY.md MAINTAINERS.md GOVERNANCE.md CODEOWNERS CODE_OF_CONDUCT.md CONTRIBUTING.md AGENTS.md CLAUDE.md -> AGENTS.md REUSE.toml
```

The 0.1 bootstrap creates `build-logic`, `revokt-clubcard`, `revokt-engine`, `revokt-bom`, `consumers/` and
`native/`; the other modules, their `area/` labels and their CI jobs arrive with their milestone.

**`AGENTS.md` is a map, not a manual** (OpenAI's lesson; the GitHub study's "commands early, exact
boundaries, concrete examples"): section 0, the three boundary lists of section 12, the exact commands of
Appendix C, and a reading list into `docs/` (`docs/spec/`, `docs/adr/`, `docs/dev/status.md`,
`docs/dev/local.md`, `docs/dev/fixtures.md`). It grows by one rule: **when the same correction is given
twice, it is added to `AGENTS.md` in that PR.** Module-level `AGENTS.md` files exist only where a module's
commands or boundaries differ (`revokt-clubcard/AGENTS.md` for the MPL port rules, `native/AGENTS.md`).

**Toolchain (pinned; the scaffold facts).** Gradle 9.9.2 wrapper with `distributionSha256Sum` (ahead of KGP 2.4.21's tested range, whose newest is 9.7.0; no compatibility warning; revisit at Kotlin 2.5); Kotlin 2.4.21;
AGP 9.5.3 with its built-in Kotlin (no AGP 8.x runs on Gradle 9.6 or later, which removed an internal API AGP 8 uses;
newer than the AGP 9.3 that Kotlin 2.4 states support for, verified on this build; DECISIONS.md B46), applied only by the
Android modules, which settings include only under `-Prevokt.ci`; JDKs from `actions/setup-java`, each
`distribution: temurin` step with `verify-signature: true` so that a download whose GPG check fails also fails the job
(`test_setup_java.py`; the seed build's own archive is checked against a pinned SHA-256 instead), never
auto-provisioned (`org.gradle.java.installations.auto-download=false`, no foojay resolver); `jvmToolchain(21)`
to build, `-Xjdk-release=17` and `jvmTarget = 17` on every jvm module (spec revision 38; Android consumers dex it with
AGP 8.10.0+, the floor `consumers/android-consumer` measures), `jvmToolchain(22)` only inside
`revokt-engine-upki`; `org.gradle.configuration-cache=true`, `org.gradle.caching=true` (local cache only;
no remote cache, section 7); `gradle/actions/setup-gradle`
with `cache-read-only` on every branch but `main`; Kotlin/Native's compiler distribution (downloaded by KGP
from JetBrains' CDN, outside lockfiles and verification metadata) cached under `~/.konan` by Kotlin version;
Robolectric `android-all` jars cached and `robolectric.offline=true` (one level, SDK 36: a locked, verified dependency
the android-library convention syncs to the directory Robolectric reads); runner images `ubuntu-24.04`, `macos-15`,
`windows-2025`; `.gitattributes` marks `corpus/` and fixtures `-text` so Windows checkouts hash identically.

**Language and style.**
- Formatting: **ktlint** with `ktlint_code_style = ktlint_official` in `.editorconfig` (stated explicitly,
  since IntelliJ's "official" style and ktlint's default differ); formatting is never a review topic, run
  `./gradlew ktlintFormat`. **detekt** for complexity, naming, forbidden APIs and the custom rules below;
  detekt-formatting is off and detekt style rules that overlap ktlint are disabled; committed config; **no
  baseline file, ever** (a detekt upgrade that adds rules is fixed in the upgrade PR or the new rule is
  configured off with a `kind/chore` follow-up issue; `size/XL` is acceptable for that PR).
- `explicitApi()` on every published module. `internal` by default; opt-in markers `@RevoktInternalApi`
  (error level) and `@RevoktTestingApi` (warning level) exactly as §3.1 and `testing.md`, both with `BINARY`
  retention (the API-dump tool filters on them).
- **Every custom rule's message is a remediation instruction** (OpenAI's practice: "the error message tells
  the agent how to fix it"): `Public constructor on final class dev.revokt.Foo: give it a private constructor
  and a nested Builder (CONTRIBUTING §3, spec §4), or add it to allowedClasses with a reason`, never a bare
  rule name. The same applies to the build-logic verification tasks and to `specStatus`.
- **Custom detekt rules** (a `revokt-detekt-rules` module inside build-logic, each with tests):
  - `PublicConstructorOnFinalClass`: a public constructor on a final, effectively-public class, exempting
    structurally: classes named `Builder`, classes whose supertype simple name ends in `Exception`/`Error`,
    `object`/`enum`/`annotation`/`fun interface`, declarations annotated with either opt-in marker, and a
    configured `allowedClasses` FQN list (the §4 service types: `KotlinRevocationEngine`, `JvmPlatformTrust`,
    `AndroidPlatformTrust`, `JcaSignatureVerifier`, `PkixPathBuilderFallback`, the `HttpFetcher`
    implementations, `RevoktSyncWorker`, `SymVerifier`, `ReferenceWalker`, `BcSignatureVerifier`). No type resolution, so it runs on commonMain.
  - `NoDataOrValueClassOnPublicSurface` on published modules (§4).
  - `ClubcardPortRules` in `…clubcard.port`: no `inline fun`, no `const val` (§3.1 item 5).
  - `ForbiddenImport` in a dedicated `detektCommonMain` task that the kmp-library plugin registers over
    `src/commonMain/kotlin` with `detekt-common.yml` (`java.*`, `javax.*`, `kotlin.jvm.Volatile`), no classpath,
    attached to `check`; a TestKit test asserts the task exists. This is the fast check; **the purity compile
    (`:revokt-engine:compileKotlinLinuxX64 -Prevokt.purityGate`) is the authoritative gate** (an FQN use
    without an import bypasses detekt); `-Prevokt.ci` sets `revokt.purityGate` as well, so `ci-extras` and
    a local `-Prevokt.ci` run include it. The purity job compiles only; `linuxX64Test` and the native test
    binary link are disabled by the convention plugin.
  - `NoHttpClientInTests`: `java.net.http.*`, `java.net.URL`, `java.net.HttpURLConnection`,
    `javax.net.ssl.HttpsURLConnection` forbidden in test sources outside `**/fetch/**` and the live checks
    (the project's loopback TLS fixtures, ours rather than the spec's, live under `fetch`); advisory, since
    the real no-network gate is the runner (section 6).
- **API-level safety for Android consumers**: **animal-sniffer** with the `gummy-bears-api-28` signature on
  every jvm module an Android module depends on (`revokt-engine-jvm`, `revokt-jsse`, `revokt-okhttp`,
  `revokt-ktor-*`), wired into `check`. This is what catches `completeAsync`, `List.of`, `readAllBytes`
  and `setAuthenticator`; Android lint only analyses a module's own sources, so lint `NewApi` stays fatal on
  the real Android modules (`revokt-android`, `revokt-android-work`, `consumers/android-consumer`) and is
  not the guard for the jvm modules.

**Licensing and headers.**
- Apache-2.0 everywhere except `revokt-clubcard` (MPL-2.0) and, if the §12 trigger fires, the upki pair.
- Every source file has an SPDX header (`SPDX-License-Identifier`, `SPDX-FileCopyrightText`); port files add
  the upstream provenance line (§3.1 item 2). `REUSE.toml` expresses the per-path licences; **`reuse lint`**
  runs on every PR; a build-logic task `verifyHeaderLocations` fails when an `MPL-2.0` header appears
  outside `revokt-clubcard/src/*/kotlin/**/port/**` (§3.1 item 3, the header-location rule).
- `verifyPomLicenses` (build-logic task on `check`) reads every publication's generated POM (KMP root and
  `-jvm` included): `revokt-clubcard` exactly `MPL-2.0`, everything else exactly `Apache-2.0` (§3.1 item 1). The
  data artifacts have no POM in 0.2: the seed jar carries "No copyright claimed; contains Mozilla Remote Settings
  data" in its manifest and as `META-INF/LICENSE-DATA`, which `verifySeedJar` checks (#145).

**Dependencies.**
- Versions only in `libs.versions.toml`. **Locking**: `lockMode = STRICT`, every lockfile committed; a
  build-logic task `resolveAndLockAll` resolves every resolvable configuration so entries for the purity,
  native and Android configurations are not dropped; the recipe is in `docs/dev/deps.md`:
  `./gradlew resolveAndLockAll --write-locks --write-verification-metadata sha256,pgp --export-keys -Prevokt.purityGate -Prevokt.native -Prevokt.ci --no-configuration-cache`,
  then the same without `--write-locks`, `pgp` and `--export-keys`, which adds a SHA-256 beside every signature.
- **Verification**: `verification-metadata.xml` (checksums and PGP) with the exported
  `verification-keyring.keys` committed, so verification is offline; `<trusted-artifacts>` for `-sources`
  and `-javadoc` jars so IDE sync works; the Gradle wrapper JAR is checked by `gradle/actions/wrapper-validation`.
  A new dependency's entries are part of the PR that adds it, and the reviewer checks a new trusted key's
  fingerprint against the upstream project's published key.
- **Updates**: Renovate, grouped weekly, pinned digests for Actions and Docker images, automerge off,
  `platformCommit` not needed (commit signing is not required, section 4). Renovate cannot regenerate
  lockfiles or verification metadata on the hosted plan, so **a maintainer completes every Renovate PR** by
  running the recipe above and pushing to the Renovate branch; if the project later self-hosts Renovate,
  that becomes a `postUpgradeTasks` step. (Dependabot now understands version catalogs too; Renovate is
  chosen for grouping and digest pinning.)
- `verifyDependencyScopes` (build-logic task on `check`) inspects the outgoing `apiElements`/`jvmApiElements`
  and `runtimeElements` variants: Okio and `revokt-clubcard` never in an api variant; kotlinx-coroutines in
  `revokt-engine`'s api variant; `revokt-engine` in `revokt-jsse`'s api variant; OkHttp, Ktor and bcprov only in their own binding (§3 "Dependency scopes");
  JMH and kotlinx-benchmark in no published variant, only in revokt-engine's unpublished `jvmBenchmark` compilation (#146).
- The dependency ingress files (`libs.versions.toml`, `verification-metadata.xml`, `verification-keyring.keys`,
  every lockfile, `renovate.json`, `.commitlintrc.cjs`, `REUSE.toml`, `detekt*.yml`) are CODEOWNERS paths.

**Generated and committed, on purpose.** API dumps from the standalone **Kotlin binary-compatibility
validator** (0.18.x: `apiDump`/`apiCheck`, `nonPublicMarkers`, Android library support, `klib { enabled = false }`
as §3's purity-gate paragraph; not the Kotlin Gradle plugin's still-experimental `checkKotlinAbi`),
lockfiles, verification metadata and keyring, corpus manifests, `docs/dev/status.md` (from `specStatus`),
Jazzer regression inputs (`src/test/resources/<pkg>/<Class>Inputs/`, the only location Jazzer reads),
`docs/dev/rulesets/*.json`. Everything else the build can produce is not committed (Scorecard
`Binary-Artifacts`): no jars, no `.so`, no generated sources, no reports. Corpora are data: small ones under
`corpus/` with their SHA-256 manifest (capped at a few MB); the large corpus is the **public** `revokt-corpus`
repository, checked out by CI into `build/corpus` at the tag `gradle/corpus-pin.properties` pins with its
manifest's SHA-256, cached by the pin, and read by the replay (#14) from a Gradle property so a local run can skip it;
`verifyCorpusManifest` always checks `corpus/` against its manifest and, when the property is set, checks
`build/corpus`'s manifest against the pinned hash and its files against that manifest.

**Oracles are tools, never shipped** (FilmCraft's rule for FFmpeg, stated for ours): `revokt-oracle`, the
Go producer CLI, `rust-query-crlite`, `clubcard-crlite` and the upki engine are test oracles and fixture
generators; nothing under `native/`, `revokt-engine-upki` or revokt-engine's `jvmOracle` compilation (the
`revokt-oracle` Panama binding, compiled only under `-Prevokt.native`) is linked, bundled, published or reachable
from a published module's dependency graph, and `verifyDependencyScopes` asserts it.

**Ratchets never go down** (PhotoCraft's `FLOOR` rule): the count of implemented §9 fixture ids in
`docs/dev/status.md` may not decrease (`specStatus` fails `check` if it does, and the quarantine rule in
section 6 keeps fixture tests from being deleted); the Kover floors may only be raised; a removal from an
API dump needs `!` in the title; `MAX_*` limits in `RevoktLimits` change only through a `spec` PR.

## 4. Branches and commits

**Branching: trunk-based.** `main` is the only long-lived branch and is always releasable at the current
milestone's level. `release/0.x` branches exist only for backports (section 9) and are protected like `main`.
(kotlinx.coroutines uses `develop`; one branch with squash merges and "require up to date" keeps history
linear and the rulesets simple.)

Branch names: `<type>/<issue>-<slug>` (`feat/42-tbs-parser`). Branches are deleted on merge.

**Commits on a branch** are the contributor's business: `fixup!`/`squash!` commits are fine and disappear
at squash; every branch commit still carries the human `Signed-off-by` (`git commit -s`), because the DCO app
checks each one (it skips bot authors). A commit that builds on its own is a norm, not a gate. Never rewrite
`main`. Force-push on your own branch is fine before review starts; after a review comment, push fixups so
the reviewer sees the delta.

**What reaches `main` is the squash commit**, whose message GitHub builds from the PR title and the PR body
(repository setting "default to pull request title and description"; auto-merge uses it unchanged). The rules therefore apply
to the **PR title** (commitlint, Appendix A) and the **PR body's Trailers block** (PR-lint):

```
<type>(<scope>)!: <imperative description, ≤ 72 chars, no trailing period>

<PR body: What and Why; wrap is not enforced, URLs are fine>

Spec: §5.1, §9 (k)                       or   Spec: none (<one-line reason>)
Fixes: #42
BREAKING CHANGE: <only when a published API dump changes non-additively or a preset row changes>
Co-authored-by: <vendor model name and version> <vendor no-reply address>   (AI-assisted PRs, section 12)
Signed-off-by: Name <email>              (the human author's; copied from the branch commits)
```

- **Types** (closed set): `feat`, `fix`, `perf`, `refactor`, `test`, `docs`, `build`, `ci`, `chore`, `revert`,
  `spec`. `spec` is ours. `feat`/`fix` drive the changelog and SemVer; `!` or `BREAKING CHANGE` is required for
  a non-additive API-dump change or a preset-row change. GitHub's revert button produces `Revert "…"`; retitle
  it `revert(<scope>): …` with the reverted SHA in the body.
- **Scopes** (closed set): module short names (`clubcard`, `engine`, `jsse`, `bc`, `cel`, `okhttp`, `ktor`,
  `android`, `work`, `testing`, `bom`, `oracle`, `upki`, `seed`) plus `repo`, `deps`, `release`, `consumers`.
- **`Spec:`** is required on `feat`, `fix`, `perf` and `refactor` with a module scope; for `repo`, `deps`,
  `release`, `consumers` scopes and for every other type it is `Spec: none (<reason>)` or absent. PR-lint
  enforces this from the PR body.
- **`Signed-off-by`** is the DCO (§3.1 item 9; we have no CLA). It is always a human's name and email, never
  an agent identity. A maintainer never adds a sign-off on a contributor's behalf; a PR whose author will not
  sign is closed and the change is reimplemented from the issue, not from the diff.
- **Commit signing is not required.** The squash commit is signed by GitHub's web-flow key on merge; requiring
  contributor signatures would add friction for outside contributors and agents while the signature on `main`
  would still be GitHub's. Maintainers enable vigilant mode on their accounts; release tags are signed by the
  release workflow with the release key (section 9).
- The `trailers` check (PR-lint, re-run on every `edited` and `synchronize` event) fails when the PR body
  lacks a trailer that any branch commit carries (`Co-authored-by`, `Signed-off-by`), so disclosure survives
  the squash.

## 5. Pull requests

**One PR = one issue = one logical change**, where the unit is the issue's acceptance test (section 2).
The template (`.github/PULL_REQUEST_TEMPLATE.md`) has mandatory sections; PR-lint fails when one is empty or
a trailer rule is violated:

1. **What** (one paragraph) and **Why** (link the issue).
2. **Spec**: sections implemented and "no observable behaviour outside the spec", or the `spec` PR link; a PR
   that edits the spec names its fragment, `docs/spec/changes/<issue>.md` (section 1).
3. **Tests**: fixture ids or test names added or changed; for a bug, the test that failed first and the CI
   run or local command that showed it red (the squash hides the first commit, so the PR records it). A change
   to an existing test's assertion is named here, with the reason. Then the commands run and their results,
   exactly as run.
4. **API**: "no public API change" or the `api/*.api` diff summary and the `!` justification.
5. **Risk and rollout**: the §10 item touched, or "none"; any preset row, data format or `seedFormat` involved.
6. **AI assistance**: "none", or which parts an agent wrote (sets the `ai-assisted` label).
7. **Handoff** (AGENTS.md §12; PR-lint requires it when a `Co-authored-by` trailer is present): JDK and OS,
   gates not run locally and why, assumptions made, files touched outside the issue's module, open questions.
   Each assumption lands in a spec revision or is dropped.
8. **Checklist**: spec cited · tests added · `./gradlew check` green locally (or which part was skipped and
   why) · API dump updated · headers present · dependency entries added · fuzz target added for any new parser.
9. **Trailers** block, **last in the template** (PR-lint checks it is last), which GitHub copies verbatim
   into the squash body with the rest of the description, so `git interpret-trailers` parses them. The
   squash subject is the PR title plus ` (#N)`, so it runs to about 80 characters; the 72-character limit
   applies to the PR title.

**Review rules.**
- **The two-person rule (§14) is: the author plus one approving maintainer who is a code owner of every
  protected path the PR touches, and neither of them is an agent.** GitHub's "require review from code
  owners" is satisfied by one owner's approval; every maintainer is listed by handle in `CODEOWNERS` for the
  protected paths (collaborators with write access, since a personal account has no teams), and the author
  cannot approve their own PR, so with two maintainers this is exactly what GitHub enforces. The
  path-scoped required-reviewer ruleset rule is organisation-only, so a small Action (`protected-paths`)
  reads `MAINTAINERS.md` and the changed paths and fails until the required number of **maintainer**
  approvals is present: one while `MAINTAINERS.md` lists two, two for PRs whose author is not a maintainer
  once it lists three or more; it passes at once when no protected path changed, and during the
  solo-maintainer phase (ADR-0005) it passes at once, before reading any path (#211), and `pr-lint` requires the
  `Independent review` comment instead; the PR that adds the second maintainer switches it on by itself. `pr-lint`
  fails once `MAINTAINERS.md` lists two maintainers while the `cooling` schedule is off (#211).
  It reads `MAINTAINERS.md` and `.github/protected-paths.txt` **from the base branch**
  (`ref: ${{ github.event.pull_request.base.sha }}`), never from the PR head, so a PR cannot add its author
  to the list or shrink the paths; it runs on `pull_request` (`opened`, `synchronize`, `reopened`) and
  `pull_request_review` (`submitted`, `dismissed`) with `contents: read` and `pull-requests: read`, and it
  never counts an approval from the handle that the head commits' `Signed-off-by` names. Stated plainly:
  while two maintainers exist the Action adds nothing GitHub does not already enforce through code-owner
  review; it becomes a boundary at three.
- Protected paths (CODEOWNERS and the `protected-paths` Action, one list, kept in `.github/protected-paths.txt`): `revokt-clubcard/**`,
  `**/verify/**`, `**/walker/**`, `**/RevoktTrustManager*`, `**/parser/**`, `**/parse/**`, `**/fetch/**`, `**/signature/**`,
  `revokt-testing/**` (the oracle the walker properties rest on), `data/seed/**`, `.github/**`, `build-logic/**`, the dependency ingress files (section 3), `docs/spec/**`,
  `gradle/corpus-pin.properties` (which corpus CI trusts) and `gradle/oracle-matrix.properties` (which oracle versions
  it replays).
- Ordinary paths: one maintainer approval (0 during the solo-maintainer phase, ADR-0005, where the
  `Independent review` comment, a follow-up review after each must-fix round, and the maintainer's read of every
  must-fix finding and decision question stand in, ADR-0006). The author never
  approves their own PR. Agent review comments are advisory once a second maintainer exists; the human
  approval is the only approval. "Require approval of the most recent
  reviewable push" is on, so a push after approval re-requests it.
- Every review thread is resolved before merge (fixed, or declined with a reason the reviewer accepts).
- Reviewers review against the spec first, then the code; a reviewer who finds the spec wrong asks for a
  `spec` PR rather than approving a quiet divergence.
- **Merge: squash only, by auto-merge** ("require branches to be up to date before merging" is on, so the
  required checks always ran against the current `main`; a maintainer enables auto-merge after approving
  and GitHub merges when the checks pass; in the solo phase the coordinator merges instead, with
  `gh pr update-branch` and then `gh pr merge --squash` once every required check is green, ADR-0006). Linear
  history required. **The cost of having no merge queue,
  stated honestly**: when `main` moves under an approved PR, "Update branch" (or a merge-base change) dismisses
  the approval as stale, the full required-check matrix reruns, and a maintainer re-approves before auto-merge
  fires. Mitigations: approve and enable auto-merge one PR at a time on a busy day; the **author** updates the
  branch, not the reviewer; on fork PRs "allow edits from maintainers" must be on for a maintainer to update
  it at all. "Require approval of the most recent reviewable push" stays on (it is the control that makes a
  late push by the author visible).
- Stale: a draft idle for 30 days is closed with a note unless labelled `blocked`; the branch stays.
- **Triage SLA**: every new issue and PR gets a maintainer label or comment within 7 days; an outside PR gets
  a first review within 14 days or a dated note saying when.

## 6. Verification and testing

The spec's §9 tiers are the CI tiers. **What a PR can break, a PR must test; what only the nightly can test,
the nightly blocks the release.**

**The local gate.** `./gradlew check` is **JDK-only and offline**: unit tests, committed fixtures and the
corpus replay with recorded oracle goldens (§9.2 D1–D3 and D8 offline), Jazzer regression inputs (`JAZZER_FUZZ`
unset), the `Rule`/precedence/golden-fixture tests, ktlint, detekt (including `detektCommonMain`),
`apiCheck`, animal-sniffer, `verifyPomLicenses`, `verifyDependencyScopes`, `verifyHeaderLocations`,
`verifyCorpusManifest`, `verifyKeyExpiry` and the Kover per-package floors. It needs no Android SDK, no Rust, no Go, no network.
`-Prevokt.ci` adds the Android modules (lint `NewApi` fatal, Robolectric tests), the consumer builds
(`consumers/*`; the Maven one runs `publishToMavenLocal` then `mvn -B verify`, online until `~/.m2` is pre-seeded) and the
purity compile; `-Prevokt.native` adds `revokt-engine-upki` (JDK 25, and cargo for its shim), revokt-engine's
`jvmOracle` compilation and its `jvmOracleTest` (JDK 25, and cargo for `revokt-oracle`) and the native builds. The full local
approximation of a PR run is `./gradlew check -Prevokt.ci` plus `reuse lint`, `actionlint` and
`npx commitlint` on the intended title; measured durations are published in `docs/dev/local.md` after the
bootstrap. If a local tool is missing, say so in the PR and push; **CI is authoritative, and "green" means
every required check in Appendix B passes**.

**Every PR (required checks, offline except where noted):**
- **Documentation-only PRs** (every path changed between the PR's base and head is a Markdown file outside a source
  set and `corpus/`, or a file under `docs/` that is not a `*.py` or `*.sh` script; the old path of a rename counts
  too) skip the JDK and OS matrix: a pass-through job reports the same
  `check (…)` names, and `ci-extras` runs only `specStatusCheck`, so a spec change still cannot leave
  `docs/dev/status.md` stale. A push, or a path filter that did not finish, runs everything (#211).
- `check` on JDK 17, 21, the current LTS and the current feature release (Linux; §9.2 matrix), each at the latest
  patch at run time (`check-latest`; the test JDK's patch and vendor are inputs of the replay's tests, so a cached result never stands
  in for another patch, and a patch that changes an outcome fails `check` until the records are regenerated), with
  the Conscrypt dimension inside each job (`gradle/oracle-matrix.properties` names the JDKs and the Conscrypt uber
  versions; `jvmTest` replays on the current Conscrypt and `jvmTestConscryptPrevious` on the previous minor, both in
  `check`; `verifyOracleMatrix` keeps CI and the nightly in step with the file), and the OkHttp dimension (`test`
  runs `revokt-okhttp`'s tests on the OkHttp 4.12 it compiles against, `testOkHttp5` on the newest 5.x, both in
  `check`; DECISIONS.md B39); Kover instrumentation only on the JDK 21 job; `check` on JDK 21 on macOS and Windows for `revokt-engine` and `revokt-jsse` only (file
  locking, `ATOMIC_MOVE`).
- `ci-extras` on Linux/JDK 21: `-Prevokt.ci` (Android lint and Robolectric from 0.3, consumer builds, purity). The
  purity compile has no nightly job: this one runs it on every PR and push.
- Static (the `static` job): `reuse lint`, `actionlint` (actions pinned by SHA; top-level
  `permissions: contents: read`, and a job that needs more names it; `pr-lint`, `protected-paths` and `cooling` also
  have `pull-requests: read` at the top, `cooling` with `checks: write`;
  no `pull_request_target` with checkout), wrapper validation, labeler. As their
  own checks: `commitlint` on the title; `pr-lint` (template, trailers, `Spec:` rule, issue link,
  `Independent review` comment in the solo phase; runs on `opened`, `edited`, `synchronize`);
  `protected-paths` (section 5; passes at once in the solo phase); `cooling` (section 8; green at once for other paths, and
  throughout the solo phase); `DCO` (the app's check). ktlint,
  detekt and `specStatus` run inside `check`.
- Security: CodeQL in its own job (Kotlin needs a traced build; it compiles `compileKotlinJvm`
  `compileDebugKotlin` without tests, on its own budget; when a Kotlin bump leaves CodeQL's supported window,
  the `kind/ci` PR that bumps Kotlin sets CodeQL `continue-on-error` with an expiry issue), OSV-Scanner on
  the lockfiles (needs network; an unfixable finding is allow-listed in `osv-scanner.toml` with an expiry
  date), `dependency-review-action` with a licence allow-list, secret scanning with push protection
  (repository setting).
- **No network in the test jobs**: `step-security/harden-runner` with `egress-policy: block` on the Linux
  `check` jobs and `ci-extras` (#211), as their first step. The allow-list in `ci.yml` names only the hosts the
  setup needs: GitHub and its Actions cache and artifact storage, Adoptium, the Gradle distribution and plugin
  portal, Maven Central, Google's Maven, and JetBrains' downloads for the Kotlin/Native compile. Loopback is
  allowed, so the project's loopback TLS fixtures run; a test's connection to any other host fails. A
  test could still reach an allowed host; `NoHttpClientInTests` is the second line. The seed job
  (`release-seed.yml`, section 9) blocks egress too, each job allowing only its own hosts: Mozilla's three
  Remote Settings hosts are allowed only in its build job. The fuzz corpus's read and prune jobs and the
  nightly's Android jobs block too; the other jobs stay on `audit`. harden-runner does not run on macOS and Windows,
  so those two jobs rely on `NoHttpClientInTests` alone; the table marks them advisory.
  harden-runner can succeed without its block, and no step checks that it is in force: the block is an extra layer,
  not what protects a credential (#604).
- Coverage: Kover branch floor of 90 % per parser package over the committed replay (§9.1), as a hard rule.
  The path walker, the store, the updater and the fetch layer have floors a little under their measured branch
  coverage (#161: walker 98.96 %, store 94.26 % at f2c54fc; #212: `update` 90.66 % and `fetch` 95.87 % at 22b2191,
  floors 90 and 95). The floors may only be raised. They are the coverage ratchet: no check compares with a
  coverage artifact from `main` (#212 removed that comparison, which failed a PR that deleted well-covered code
  and tied a required check to artifact storage).

**Nightly and on release branches (blocking for a release, informational on `main`):** the nightly goes red only
when something breaks. An upstream release is news, not breakage: the two release watches below open one issue
each, rewrite it while the news holds, close it once the pins are current, and stay green (#211).
- The native job: builds `native/` (Rust cdylib, Go CLI) and `revokt-engine-upki`, runs the §9 oracles and the
  `revokt-oracle` Panama binding's tests (`jvmOracleTest`), the
  end-to-end CRLite oracle over the pinned corpus, the cross-engine suite (0.2+), and regenerates oracle
  goldens for corpus admission.
- The producer job (spec §9.2; weekly, on every producer, certificate-transparency-go, zcrypto or Go pin change, and
  before each release): oracle 4 at the pin and at `mozilla/crlite` `main` over the union corpus, plus at least
  100 000 fresh CT entries; publishes the D8 gap by clause.
- The EA replay (spec §9.2, revision 40): D1 over the committed corpus on the matrix's JDK early-access release.
- The Conscrypt release watch: keeps the issue "chore(oracle): admit the newest Conscrypt release" open while a
  Conscrypt release is newer than the matrix's current one (a newer one is admitted under §3 and rolled into
  `gradle/oracle-matrix.properties`; no unverified Conscrypt artifact is resolved in CI). A version it cannot read
  fails the job.
- The upki release watch (spec §3.2, Appendix A): keeps the issue "chore(upki): admit the newest upki release or
  upki-revocation tag" open while `rustls/upki` has a GitHub release (pre-releases excluded) or C2SP an
  `upki-revocation/*` tag newer than the `upki` and `upki-revocation` pins in `gradle/oracle-matrix.properties`, a
  stable release or tag is in a scheme it does not understand, or the pinned tag no longer points at
  `upki-revocation.commit`. A missing or unpublished pin, or an API it cannot read, fails the job. Admitting one
  is a `spec` change: re-verify the Appendix A facts, roll the pin, re-record the index golden
  (`native/revokt-oracle/record-upki-index.sh`; `verifyOracleMatrix` checks it names the pin) and re-run the
  cross-engine suite (0.2+).
- Fuzzing (`fuzz.yml`, #115, #213): the nightly fuzzing tier, in place of ClusterFuzzLite until OSS-Fuzz admits the
  project (#119 closed). Nightly at 03:47 UTC for 300 s a target, and when a maintainer dispatches it (1 to 3,600 s
  a target), on GitHub-hosted runners, one job per target that `./gradlew fuzzTargets` lists. The fuzz job holds no
  secret. GitHub disables a public repository's scheduled workflows after 60 days with no repository activity; a
  maintainer re-enables the nightly from the Actions tab if that happens.
  - `build-logic`'s target (`StrictJsonFuzzTest`) is not in the nightly matrix: its committed inputs replay in
    build-logic's `check`, and that is enough (#587). Its parser never ships, and reads only the denylist jar the same
    build just wrote (`VerifyDenylistJarTask`); the denylist job's parsers of external bytes are in the matrix
    (`ChromiumListFuzzTest`, `CrateArchiveFuzzTest`). An included build would also need its own copy of the fuzz
    drivers. Revisit this if build-logic comes to parse bytes it did not produce.
  - When the target fails once fuzzing has started, the job replays a control, the empty input, then each saved crash,
    timeout or oom input alone under the same harness (the module's `fuzzReplay`, §9.1). The failure is a **finding**
    only if an input fails again and the control passes (#321); ClusterFuzz likewise re-runs a crash to check that it
    reproduces. Each input gets one attempt, and any non-zero exit counts as failing again; the control guards against
    a failure that is systematic (the harness, the build, the runner). Jazzer's Java reproducers (`Crash_<sha1>.java`,
    which hold the input) go under the job's temporary directory, never the checkout.
    Anything else (no saved input, a control that fails too, or no input that fails again) is a **run failure**: the
    job fails with a fixed error and no advisory is filed.
  - On a finding, it minimises each input (libFuzzer's `-minimize_crash=1`). It then seals one file per saved input: a
    gzipped tar of the input, the minimised input, the JUnit XML and the fuzzer, minimiser and replay logs (which can
    quote the input), encrypted with `age -a` to the `FUZZ_AGE_RECIPIENT` repository variable (an `age1…` public key;
    the job fails without one). A run failure is sealed the same way, without minimising.
  - It uploads the sealed files and a manifest (target, module, Jazzer's `DEDUP_TOKEN`, whether it reproduced) as the
    7-day artifact `fuzz-finding-<target>` for a finding, or `fuzz-run-failure-<target>` for a run failure, and fails.
    Its log shows the target, the verdict and the `DEDUP_TOKEN` (a hash of the finding's stack frames), never the
    input.
  - Each target's generated corpus goes up, from a run without a finding, as the 1-day artifact
    `fuzz-corpus-<target>`; an upload the account's storage quota refuses does not fail the run. The corpus job, on a
    fresh runner that never checks out or runs anything of the repository, for `main` only, checks the artifacts as
    data (a directory per known target, regular files named as libFuzzer names corpus units, the SHA-1 of their
    content, each no larger than its target's `-max_len`, at most 5,000 a target and 512 MiB in all) and adds them,
    never removing or overwriting one, under `corpus/<Class>-<method>/` in the private `geota/revokt-fuzz-corpus`. Only
    it holds `CFL_CORPUS_TOKEN` (contents write on that repository only), read by a git credential helper from the
    environment.
  - The seed job feeds the corpus back (#265). For `main` only, on a fresh runner that never checks out or runs
    anything of the repository but `.github/scripts/fuzz_corpus.py`, it clones the corpus repository with
    `CFL_CORPUS_READ_TOKEN`, a fine-grained personal access token with "Contents: Read" on `geota/revokt-fuzz-corpus`
    only, in the same `fuzz-corpus` environment (renew it before it expires). It stages each current target's units as
    data: regular files named by their SHA-1, within the target's `-max_len` (a larger unit is left out), at most
    40,000 units and 128 MiB a target and 512 MiB in all (a target over them starts from its committed inputs, with a
    warning, until the prune shrinks it); anything else in a target's directory rejects the whole corpus. It hands
    them over as the 1-day artifact `fuzz-seed`. The fuzz job checks a complete download of that artifact the same way
    before it uses any of it (a malformed one fails the job; a failed download falls back to the committed inputs),
    starts its target from those units and the committed inputs, and uploads only the units it added. Without the
    secret, or without the artifact, every target starts from its committed inputs. The seed and prune jobs block
    egress beyond GitHub's git, API and artifact hosts, and their credential helper answers for `https://github.com`
    only, with git-lfs's downloads, pushes and hooks off.
  - Weekly, Sunday at 09:17 UTC, or when a maintainer dispatches it with `prune`, the run prunes the corpus
    repository instead of fuzzing. The seed job then reads under the prune's higher caps (200,000 units and 512 MiB a
    target, 2 GiB in all), so a target that outgrew the seed's is still merged. One merge job per target, secret-free,
    checks `fuzz-seed`, merges the target's units into a fresh directory with libFuzzer's `-merge=1` (the module's
    `fuzzMerge`), checks that the result is a subset of what was read, and uploads it with the list of its unit names.
    The prune job, on a fresh runner with `CFL_CORPUS_TOKEN`, takes only a download that matches those lists exactly,
    checks each result again and, only if the repository is still at the commit the seed job read, replaces each merged
    target's directory with its result in one commit: a prune can remove units, never add one. A unit over its
    target's current `-max_len` (after the cap is lowered) is not seeded, and the next prune drops it, as ClusterFuzz's
    pruning does; unlike libFuzzer's own merge output, no cut-down copy is kept. A merge that fails,
    needs more than one attempt (a unit crashed or timed out; the next nightly, seeded with that unit, files it as a
    finding) or keeps no unit fails its job and leaves its target unchanged. A prune run with no seed to merge (no
    `CFL_CORPUS_READ_TOKEN`, or a failed `fuzz-seed` upload) fails the seed job and changes nothing.
    - A target over even the prune's caps, or one whose units are all over its `-max_len` (nothing is left to merge),
      is left out with an error, and the prune job fails the run once the others are pushed. To recover, trim that
      target's directory in `geota/revokt-fuzz-corpus` by hand (delete it, or all but a sample of its units within
      `-max_len`; the nightly regrows what still adds coverage), then dispatch `fuzz` with `prune`. A target whose
      units are all over its `-max_len` usually heals without a trim: the nightly seeds nothing for it, so the corpus
      job pushes its new units, all within `-max_len`, and the next prune drops the over-length ones.
    - Residual risk, accepted: the merge jobs run the fuzzed code on corpus input, and any job of the run can upload a
      `fuzz-merged-<target>` artifact for any target. A misbehaving merge job can therefore make the prune delete
      units of any target, though never add one; the corpus repository's history restores them.
  - **The corpus is not treated as secret.** The committed seed inputs are public, and while the 1-day artifact lasts
    any signed-in GitHub user can download a night's corpus; the corpus repository is private for its size, not its
    content. Findings are different: a target that fails uploads no corpus, and its inputs and logs leave the job
    only sealed with `age`.
  - The advisory job then runs on a fresh runner, only for a run of `main`, with the `FUZZ_ADVISORY_TOKEN` secret
    of the `fuzz-advisory` environment, whose deployment branches are limited to `main`. The token is a fine-grained
    personal access token of an administrator, for this repository only, with "Repository security advisories: Read
    and write"; renew it before it expires. The job never checks out the tree or runs Gradle: it fetches only
    `.github/scripts/fuzz_advisory.py` at the run's commit. It downloads only the `fuzz-finding-*` artifacts. The script
    checks them as hostile data, skips a manifest not marked reproduced, and files one private **draft security
    advisory** per new `DEDUP_TOKEN` (`fuzz: <target> <token>`), at most 8 per run, with
    each sealed file inline.

  To triage a finding:
  1. Open the draft advisory (Security → Advisories). Copy the armoured block from the draft advisory into
     `finding.age`, then run `rage -d -i <identity-file> finding.age > finding.bin` (`age -d -i` works too), and
     `tar -xzf finding.bin` for the input, the minimised input and the logs.
  2. If the advisory job failed or was skipped (a dispatch of another branch files no advisory), or a file was too
     large to inline, use the run's `fuzz-finding-<target>` artifact instead (within its 7 days):
     `gh run download <run-id> -n fuzz-finding-<target>`, then decrypt each `finding-<n>.tar.age` the same way. A run
     failure files no advisory; its `fuzz-run-failure-<target>` artifact decrypts the same way, and is usually the
     harness or the runner, not an input.
  3. Reproduce it: save the input under the target's `src/jvmTest/resources/<package>/<Class>Inputs/`, or pass it to the
     target. Triage follows SECURITY.md, and the fix CONTRIBUTING §8.
  4. Delete the decrypted files once the advisory holds what triage needs.

  Rotating the key means setting the variable to the new public key; older advisories and artifacts need the old key.
- Android emulator matrix (API 28, 31, 34, 36) on hosted Linux runners with KVM, from the pinned system
  images (§11), including the null-host probe, the StrictMode main-thread probe and the API-28 futures
  fixture; triggered by schedule, `workflow_dispatch`, and the `run/android` label on a PR. The four levels run
  Google's Play images (user builds, no root), and an AOSP userdebug image on API 36 is the variant §11 names for
  the steps that need root. `gradle/oracle-matrix.properties` pins the emulator and each image by revision and
  SHA-256 (`verifyOracleMatrix` checks the shapes, the API levels and the variant). DECISIONS D13 (B87): each
  nightly `android` job downloads its emulator and image from Google and verifies the SHA-256 before use; nothing
  goes into the Actions cache, whose 10 GB the Gradle caches and the corpus fill, and the job's Gradle cache is
  read-only. Each job boots its image, checks its `ro.build.type` (`userdebug` for the variant, `user` otherwise),
  logs the image fingerprint and the Conscrypt APEX version, and runs `connectedCheck` for the Android modules, whose instrumented tests run on
  androidx.test's AndroidJUnitRunner (#385; androidx.test is `androidTestImplementation` only), and writes the suite's
  `revokt-device` log records (the 5-arg probe among them) to the step summary. A module whose instrumentation run
  crashed before its tests, or ran none, fails the job: AGP reports such a run as passing (#389). Robolectric on the
  PR tier covers storage directories, WorkManager scheduling (`WorkManagerTestInitHelper`) and the lifecycle
  observer. Pure path-building and detection logic may run on Robolectric, and every assertion over platform trust
  runs on the emulator. Every parser, Conscrypt and StrictMode assertion is emulator-only.
- Minified-build tests (R8 with the shipped consumer rules): `MinifiedConsumerTest` (#389) runs on one image of the
  emulator matrix (`36`, chosen in `nightly.yml`), nightly and on `run/android`, against the minified release build of
  `consumers/android-minified`, whose own R8 rules keep nothing of revokt's. The other images skip it.
- The reproducible-build check (two clean builds on different runner images and dates, byte-identical jars), SBOM
  generation.
- **JVM benchmarks** (#146, `docs/dev/benchmarks.md`): `./gradlew :revokt-engine:benchmarkBaseline` runs JMH over
  `Evaluator.evaluate`, the warm handshake (fresh evaluation, signature memo populated; B164), the engine's query
  and `prepare`, and writes the verifications per honest handshake and the p50, p95 and p99 in
  `perf/baseline.json`'s schema; `check` only builds them.
- **Benchmarks on the physical ARM device live in a private sibling repository** (`revokt-bench`, same
  account): a personal account has no runner groups, and a self-hosted runner attached to a public
  repository is reachable by any fork's `pull_request` workflow, which GitHub's own hardening guide says
  "should almost never" be done. `revokt-bench` checks out the public repository at the nightly SHA on a
  schedule, runs on an ephemeral runner the device starts from its own cron only during the nightly window,
  holds no secrets, and publishes the numbers back as a commit to `perf/baseline.json` through a PR on the
  public repository. Private repositories may use self-hosted runners at no cost.
- Live checks (Remote Settings reachability, filter size versus `CAP_NEAR_LIMIT`) are informational only.

**Test conventions.**
- Names: with a §9 fixture, `` `<§9 list> (<id>) <behaviour>` `` (`` `walker (k) same-key decoy with garbage signature` ``;
  the list name disambiguates §9's several lettered lists); without one, `` `<area> <behaviour>` ``. Kotlin
  backtick names in test sources; no `@DisplayName`.
- **A bug fix starts with the failing test** (first commit red, second commit green; the PR's Tests section
  names the red run). A fix without a test needs a maintainer's written exception in the PR.
- Determinism: no wall clock (`Clock`/`TimeSource` injected, §4), no network (the runner enforces it), seeded
  randomness with the seed printed on failure, no sleeps.
- **Flaky tests.** A test that fails twice without a code change is quarantined the same day. The process: the
  person or agent who hits it re-runs the job once; on the second failure they open a `quarantine` issue with
  both run links and say so in the PR; **the tag is applied by a maintainer, or in a separate
  `test(<scope>): quarantine <name>` PR, never inside the feature PR** (that would be weakening a gate). A
  quarantined test is excluded from the gate and listed in every CI summary. One that carries a §9 fixture id
  is **never deleted**: after 14 days it blocks the next release instead. One without a fixture id is fixed or
  deleted within 14 days with a maintainer's written reason.
- Every parser or decoder that reads bytes it did not produce has a Jazzer `@FuzzTest` (JUnit ≥ 5.9) with the
  static `fuzzerTestOneInput` wrapper in the same PR (§9.1), and states its `-max_len` (the cap + 1) in its KDoc;
  `./gradlew fuzzTargets` discovers it (in a Kotlin Multiplatform module's `src/jvmTest`, or a plain-JVM module's
  `src/test`, #573), so the nightly runs it with no workflow change. A target that calls the
  `revokt-oracle` cdylib in process lives in revokt-engine's `src/jvmOracle` (DECISIONS B112), beside its JDK-only
  target in `src/jvmTest`: `fuzzTargets` marks it `oracle`, and `fuzz.yml` builds the cdylib and runs it, and its
  replay, minimiser and merge, under `-Prevokt.native` (B115).
- Differential oracles record goldens at corpus admission (§9.2 schema), so PRs never need Rust or Go.
- **Garbage-collection pass** (OpenAI's practice against "functionally correct but poorly maintainable"
  agent code): the last issue of every milestone is a `kind/chore` pass over the modules the milestone
  touched, run by the agent in a fresh context with the brief "simplify, deduplicate, delete dead code;
  change no observable behaviour", delivered as one PR with no `feat` or `fix` inside and reviewed like any other.

**Definition of done for a PR:** spec cited and matched · tests per the rules above · every required check
green · API dump diff reviewed · `docs/dev/status.md` regenerated · changelog entry implied by the title ·
approvals per section 5 · threads resolved · squash-merged by auto-merge (in the solo phase, by the coordinator,
ADR-0006). Done means merged.

## 7. Enforcement map

| Convention | Tool | Where | Blocking | Live / planned |
|---|---|---|---|---|
| Title grammar, types, scopes | commitlint (`.commitlintrc.cjs`, Appendix A) on the PR title | PR (`opened`, `edited`, `synchronize`) | yes | live |
| Trailers, `Spec:` rule, template sections, issue link, AI-assistance section, the Handoff section of an agent-written PR | PR-lint workflow (ours) on the PR body, including the `trailers` check | PR (`opened`, `edited`, `synchronize`) | yes | live |
| Changelog fragments (section 1): a spec edit adds `docs/spec/changes/<issue>.md`; only the cut PR (`spec(<scope>): cut revision N`) writes `CHANGELOG.md`'s newest block or the core's status line | PR-lint on the PR's file list and diff | PR (`opened`, `edited`, `synchronize`) | yes | live |
| DCO sign-off on every commit (bots skipped) | DCO GitHub app (free; installed by the owner, after which `DCO` joins the required checks) | PR | yes once installed | planned: the app is not installed, and `DCO` is not a required check yet |
| Required checks, linear history, no force-push, no deletion, 1 approval, last-push approval, conversation resolution, code-owner review, require up to date before merge (in the solo phase, ADR-0005: 0 approvals and the three approver-dependent rules off) | **rulesets** (free on public repositories, personal accounts included; JSON exported to `docs/dev/rulesets/`), on `main` and `release/*`; tag ruleset on `v*` | GitHub | yes | live, in the solo configuration |
| Two-person rule on protected paths | CODEOWNERS with every maintainer's handle (one owner approval is what GitHub enforces; the second person is the author) + the `protected-paths` Action counting maintainer approvals from `MAINTAINERS.md` (passes at once in the solo phase, #211) | GitHub; PR | yes | planned: activates with the second maintainer; until then `protected-paths` passes at once |
| Formatting | ktlint | `check` | yes | live |
| Complexity, forbidden APIs, custom rules | detekt + `revokt-detekt-rules` | `check` | yes | live |
| commonMain purity | detekt `detektCommonMain` (fast) and the `linuxX64` compile under `-Prevokt.purityGate` (authoritative) | `check`; `ci-extras` | yes | live |
| API-28 safety of jvm modules | animal-sniffer `gummy-bears-api-28` | `check` | yes | live: `revokt-engine`'s jvm main and benchmark compilations, and `revokt.jvm-library`, on `revokt-jsse`, `revokt-okhttp`, `revokt-ktor-core`, `revokt-ktor-okhttp`, `revokt-ktor-java` (its engine's `java.net.http` types excepted, which Android lacks), `revokt-ktor-cio`, `revokt-ktor-android`, `revokt-testing`, `revokt-bc` and `revokt-cel` |
| License headers, per-path licences, header location, POM licences | `reuse lint`; `verifyHeaderLocations`; `verifyPomLicenses` | PR job; `check` | yes | live |
| Dependency scopes | `verifyDependencyScopes` | `check` | yes | live |
| Public API freeze | binary-compatibility-validator `apiCheck` with `nonPublicMarkers` | `check` | yes | live |
| Dependency integrity | locking (`STRICT`), verification metadata + committed keyring, wrapper validation; `verifyKeyExpiry` (no key trusted beyond exact versions expires within 90 days, `docs/dev/deps.md`) | `check`; PR job; nightly | yes | live |
| Dependency updates and licences | Renovate (maintainer-completed); `dependency-review-action` | scheduled; PR | PRs; yes | `dependency-review` live; Renovate: `renovate.json` committed, no Renovate PR yet |
| Vulnerable dependencies | OSV-Scanner (allow-list with expiry) | PR | yes | live |
| SAST | CodeQL (own job, compile-only) | PR + weekly | yes (with the Kotlin-window exception) | live |
| Secrets | secret scanning + push protection; top-level `permissions: contents: read` (section 6 names three exceptions); Actions allow-list; Actions may not approve PRs; fork runs need approval | repository settings; actionlint | yes | live (secret scanning and push protection on) |
| No network in tests | harden-runner `egress-policy: block` with the setup's hosts allowed (Linux `check`, `ci-extras`); `NoHttpClientInTests` (everywhere, and alone on macOS and Windows) | test jobs | Linux yes; macOS/Windows advisory | live (#211); section 6 names the other blocking jobs |
| Workflow hygiene | actionlint; SHA-pinned actions; no `pull_request_target` checkout; `cache-read-only` off `main`; no cache in release/repro jobs | PR job; review | yes | live |
| Coverage | Kover per-package branch floors | `check` | yes | live |
| Spec inventory and ratchets | `specStatus` (stale `docs/dev/status.md` or a decreased fixture count fails) | `check` | yes | live |
| §9.2 version matrix | `gradle/oracle-matrix.properties`; `verifyOracleMatrix` (CI and the nightly match it); `jvmTestConscryptPrevious`; the nightly EA replay; the Conscrypt and upki release watches (an issue each, never red on news) | `check`; nightly | yes; for a release | live |
| Independent review in the solo phase | PR-lint requires the `Independent review` comment (ADR-0005) | PR | yes while solo | live |
| Fuzzing | Jazzer regression on PRs; `fuzz.yml` nightly, with the corpus pushed to the private corpus repository; OSS-Fuzz once admitted | `check`; nightly | nightly blocks release | Jazzer regression live; `fuzz.yml` nightly live from #213; OSS-Fuzz planned |
| Oracles, cross-engine suite, emulator matrix, minified build | nightly jobs; `run/android` label; the emulator matrix's pins in `gradle/oracle-matrix.properties`, downloaded and verified per job (D13) | nightly | release | native oracles live; cross-engine suite planned (#142); emulator matrix live from #384 (`EmulatorSmokeTest` on every image; the device tests land with their issues); minified build live from #389 (`MinifiedConsumerTest` on one image) |
| Producer drift and CT sample | the scheduled producer job (spec §9.2) | weekly; pin bumps; release | release | planned |
| Device benchmarks | the private `revokt-bench` repository's scheduled job on the ephemeral device runner | nightly | release (regression threshold) | planned |
| Reproducible builds, SBOM (CycloneDX, `jvmRuntimeClasspath` for KMP modules, attested), provenance (`actions/attest-build-provenance`, SLSA Build L2; L3 if the publish step moves to a reusable workflow), PGP signatures, release environment with a second maintainer's approval, tag ruleset | release workflow (section 9) | release | yes | planned: `release.yml` exists and is disabled in the solo phase |
| Seed data artifacts: the pinned JDK build, Mozilla's signature verified, smoke load, monotonic `<ts>`, provenance and seed attestations, draft-then-publish, `seed-publish` environment | `release-seed.yml` (section 9) | weekly | the seed release | built (#149); publishing off until `SEED_PUBLISH_ENABLED` and `seed-publish` exist |
| Denylist data artifact: inputs pinned by commit and index checksum, the loader's own check, change-only release, provenance and denylist attestations, draft-then-publish, `seed-publish` environment | `release-seed.yml` (section 9) | weekly | the denylist release | built (#525); publishing off with the seeds' |
| Project health | OpenSSF Scorecard weekly + badge; per-check targets in `docs/dev/scorecard.md` (the maximum the default token allows on a personal account, with the measured score recorded; `Packaging` and `Signed-Releases` need the jars, `.asc`, `.sigstore.json` and `.intoto.jsonl` attached to the GitHub release, since Scorecard reads release assets, not Maven Central) | scheduled | informational | live |
| Owner-power audit trail | a weekly job (`housekeeping`'s `rulesets-audit`) compares the live rulesets, environment reviewers and repository merge settings with `docs/dev/rulesets/` (written by `.github/scripts/rulesets_export.sh`) and opens or updates one issue holding the diff, closing it when they match again; only the members that need an admin read (the bypass list, seven merge settings) are ever left out, and only when they come back unreadable without `RULESETS_AUDIT_TOKEN`; any other absent or null member, a removed protection included, is a difference (on a personal account every control reduces to the owner's good faith plus this public trail and the key custody split of section 9) | scheduled | issue on diff | live (#241); until `RULESETS_AUDIT_TOKEN` (Administration: read, in the `audit` environment, `main` only) is set, github.token cannot read the rulesets' bypass list or seven of the nine merge settings (`allow_auto_merge`, `allow_merge_commit`, `allow_rebase_merge`, `allow_squash_merge`, `delete_branch_on_merge`, `squash_merge_commit_message`, `squash_merge_commit_title`), so those go unchecked; `has_issues` and `web_commit_signoff_required` are checked |
| Labels, size, stale, claim | labeler, `size/XL` from PR-lint (above 1000 production lines), stale (exempts `blocked`), `/claim` workflow | PR / scheduled | PR-lint yes | live |
| 24-hour cooling on `data/seed/**`, release workflows and `**/verify/**` | the `cooling` check: reports success at once for other paths and throughout the solo-maintainer phase (ADR-0005), else turns green 24 h after the head SHA first reached CI, through its hourly schedule (off in the solo phase, #211); advisory fixes and reverts exempt | PR | yes (once two maintainers exist) | live, paused in the solo phase |
| Trademark rule (§13) | PR-lint greps docs for `revokt.com`; README carries the disambiguation sentence | PR | yes | live |

**What the gates prove.** Every gate, the merge and every token run as the one maintainer account, so the gates
guard against mistakes, not against the process being skipped: `pr-lint` sees that an `Independent review` comment
exists, not who wrote it. ADR-0006 and each PR's comments are the record that the process was followed.

No gate may be skipped with `[skip ci]`, a disabled rule, a baseline file, a `@Suppress` without a one-line
justification and the reviewer's explicit okay, or an allow-list entry without an expiry date. `@Suppress`
uses and active allow-list entries are listed in every CI summary.

**Everything above is free for a public repository on a personal account**: rulesets, CODEOWNERS,
environments with required reviewers and deployment-branch limits, tag rulesets, unlimited Actions minutes
on standard Linux, macOS, Windows and Linux-ARM runners, self-hosted runners, GitHub Apps owned by the
account, CodeQL, secret scanning with push protection, dependency graph and `dependency-review-action`,
private vulnerability reporting and advisories with temporary private forks, artifact attestations on public
repositories, the DCO app, Mend's hosted Renovate, OSV-Scanner, Scorecard, a private corpus repository
(no cloud bucket), Sigstore's public instance and Central Portal publishing. **Not
available on a personal account and therefore not relied on**: the merge queue, teams, the path-scoped
required-reviewer rule, "restrict who can push" by team, and larger hosted runners; paid services (Develocity,
a remote build cache, cloud fuzzing storage) are not used. If the project moves to an organisation later
(ADR-0004), the merge queue and the required-reviewer rule replace auto-merge and the `protected-paths` Action
with no change to the rules themselves. **What a personal account cannot prevent**: the owner can edit or
disable a ruleset, change merge settings, edit environment reviewers and secrets, remove a collaborator,
uninstall an app, or delete the repository. The second maintainer's protection is therefore the public audit
trail (the exported rulesets JSON and the weekly audit above, which files an issue on any difference), the release key custody
split (section 9), and the fact that every one of those actions is visible to anyone with read access.

**Red `main`.** A failing required check on `main` is reverted first and investigated second; nothing
merges onto red `main` except the revert. An external-service failure (OSV database, CodeQL outage) is
handled by a time-boxed allow-list entry with an expiry date, in a `kind/ci` PR.

## 8. Security-sensitive paths and embargoed fixes

Protected paths (section 5) additionally require: the `security` label (auto-applied); the "Risk" section
naming the §10 item or "none"; a fuzz target for any new byte parser; and, for `data/seed/**`, the release
workflows and `**/verify/**`, the 24-hour `cooling` check and a **verification note** comment in the PR from
one maintainer to the other naming what was verified. In the solo-maintainer phase (ADR-0005) the cooling check is
paused, its hourly schedule is off (#211; the PR that adds the second maintainer turns it back on, and `pr-lint`
fails until it does), and the note is the maintainer's own.

**Embargoed security fixes** are developed in a GitHub security advisory's temporary private fork, where
Actions do not run and rulesets are not enforced. The written exception: both maintainers run
`./gradlew check -Prevokt.ci` locally and record the head SHA and their run output in the advisory; the same
two-person review applies in the advisory; the fix is merged through the advisory flow as one squash commit
with the trailers; the post-merge CI run on `main` must be green before the release that ships it; the
bypass is recorded in the advisory. `SECURITY.md` carries the 90-day disclosure policy (§14), the private
reporting channel (GitHub private vulnerability reporting on), and the consumer verification recipe (the
PGP fingerprint, a Gradle `trusted-key` snippet, `gh attestation verify`).

## 9. Releases, data artifacts and versioning

- SemVer; `0.x` until M2 (§11); deprecation `WARNING → ERROR → removal in a major` (§11), restated here so a
  contributor reading only this file sees it. Tags `vX.Y.Z` under a tag ruleset (only the release workflow
  creates them). **Backports**: security fixes only, to the latest `0.x` minor; after 1.0, to the latest
  minor of the previous major for 12 months, through `release/*` branches protected like `main`.
- **The version being developed** is `revokt.version` in `gradle.properties`. Bump its minor in a `chore` PR when the
  next milestone opens: its `major.minor` is the current minor that `verifyRuleGrowability` holds new `Rule` rows and
  `ALLOW → REJECT` flips to (§4 growability, #73). `check` runs `verifyRuleGrowability` from 0.3 on: before that
  nothing is released, so the contract protects no one (#211); `./gradlew verifyRuleGrowability` runs it on demand. The release workflow passes the tag's version instead. The contract
  starts afresh only in the PR whose base is on the previous major, so changes a new major makes to the fixture go in the
  PR that bumps the major. The same PR sets `PolicyTable.CURRENT_MINOR` (revokt-engine) to the new `major.minor`: the
  `flippedIn` grace rules read it, and `RevoktPolicyTest` fails while the two disagree.
- **The oldest supported release** is `revokt.oldestSupportedVersion` in `gradle.properties`: the `X.Y.Z` of the
  oldest supported minor's newest release, which the weekly seed job smoke-loads with, empty until the first release.
  It is the one place that names it: STRICT locking and dependency verification name the exact version anyway, so a
  tag-derived version would still need a commit for each release. Set it in a `chore(release)` PR once a release is
  on Maven Central, and in that PR run `docs/dev/deps.md`'s commands for its lockfile and verification entries. After
  the first release, or in `0.x` a new minor's, the weekly job fails until that PR merges, by design: the tag says a
  release exists. After a patch release it keeps loading with the earlier patch of the same minor until then. The smoke
  sources (`data/seed/src/smoke`) must compile against both this commit and that release, so a change to them or to the
  `@RevoktInternalApi` seam they call keeps the older form working: `check` compiles them against the release
  (`:revokt-seed:compileSmokeOldestSupported`; against this commit while the property is empty), so such a break fails
  the PR rather than the weekly job.
- **Release workflow** (never by hand): `workflow_dispatch` by a maintainer on `main` → build on the pinned
  toolchain → `apiCheck` and the golden-fixture diff rule (§4 growability) → reproducible-build check → SBOM →
  **`release` environment**, whose required reviewers are both maintainers with "Prevent self-review" on
  (so the one who did not dispatch must approve) and whose deployment branches are `main` and `v*` → signed tag creation by `revokt-release[bot]` (a GitHub App owned by the account with
  contents permission only, the sole bypass actor of the `v*` tag ruleset; the tag is signed with the release
  key) → PGP signing and attestations (`id-token: write` and
  `attestations: write` only in the publish job) → Central Portal upload with `publishingType = USER_MANAGED`,
  so a second human presses Publish in the portal after checking the staged artefacts' hashes against the
  attestation (the namespace is a Central Portal organisation with both maintainers as members, so both can
  see the staged deployment; a Portal deployment is otherwise visible only to its uploader) → GitHub
  release with the changelog, the jars, `.asc`, `.sigstore.json` and provenance attached.
- **Central Portal publishing is a user token plus a PGP key** (no OIDC trusted publishing exists for the
  Portal; the spec's §10 and §14 say so since rev32). Both live only as `release`-environment secrets. **Key
  custody** (in `MAINTAINERS.md`): one release key generated offline, fingerprint published in `SECURITY.md`
  and on a keyserver, held by both maintainers, rotated at each major or on any suspicion, revocation
  certificate held by the second maintainer; the Portal token belongs to a Portal account that holds only
  this namespace (tokens are per account, not per namespace) and is rotated with the key.
- **Changelog** generated from the Conventional Commits titles (git-cliff with the custom `spec` type) and
  **hand-edited only to add** the notes the spec requires: every preset-row flip (§4), every `exemptable`
  change, every data-format or `store.version` change, every `seedFormat` bump. Each release also states
  its **AI-authorship figure** (Aider's practice): the share of merged PRs carrying `Co-authored-by` and the
  share of new lines from those PRs by `git blame`, with formatting commits in `.git-blame-ignore-revs`.
- **Data artifacts** (`revokt-seed-*`) are, in 0.2, **GitHub release assets with attestations, not on Maven Central**
  (the maintainer's decision, 2026-11-23). An app bundles the jar itself. Maven publishing, with a separate Portal
  account owning only the data namespace, is a later decision. Never in the BOM (§7.2).
  - **The weekly job:** `.github/workflows/release-seed.yml`, Monday 05:41 UTC and on dispatch, one run at a time. It
    has its own CODEOWNERS entry and is a release workflow for the cooling check (section 8).
  - **The `build` job** has read permissions only:
    - it installs the pinned Temurin 21 build from its tarball, checked against a SHA-256 in the workflow, with
      Gradle's toolchain detection off, since the archive bytes are that JDK's (§6.5);
    - it verifies Mozilla's content signature before packaging (§7.1 verification, §6.5 archive layout);
    - it smoke-loads each jar through the public API with the run's own commit and with the oldest supported engine
      minor (`smokeLoadSeed<Channel>`, `smokeLoadOldestSeed<Channel>`). For the second, the smoke sources are compiled
      and run against `dev.revokt:revokt-jsse:<revokt.oldestSupportedVersion>` from Maven Central, under dependency
      verification, with the jar alone. Until a minor is released, the property is empty and the oldest supported minor
      is the run's own commit, as only the latest `0.x` minor is supported. The job passes the newest `vX.Y.Z` tag
      (`-Prevokt.newestRelease`), and fails when a release exists that the property does not name, when it names a
      version not released, or, in `0.x`, a release of an older minor; a named release that does not resolve or verify
      fails it too, never falling back to the run's commit. The publish job's SHA-256 check covers the jar both loaded;
    - it refuses a seed whose signed `<ts>` is older than the last seed release's for that channel (§7.2). That
      release's jar, fetched by the release's id and the asset's id, must verify by its attestation, as this workflow's
      on `main` at the commit the release's tag names (`--source-digest`, so a jar attested by another run never passes
      under a tag at another commit), and again by Mozilla's content
      signature (`seed_verify.sh`, `:revokt-seed:seedTimestamp<Channel>`: the engine's format-independent
      `verifySeedSignature`, no network, so a seed format change never strands the job). The `<ts>` that verifies,
      its `records.json` `<ts>` and the attested one must be equal. A seed equal on every channel publishes nothing. The first seed release has no floor,
      but the newest `seed-*` tag must have a published seed release, so deleting releases neither resets the floor
      nor lowers it to an older release. The job exports the floor's tag and its jars' SHA-256 for the publish job.
  - **The `publish` job** runs on `main` only, in the `seed-publish` environment, and only when the repository
    variable `SEED_PUBLISH_ENABLED` is `true` and the dispatch is not a `dry-run`. It holds `contents: write`,
    `id-token: write` and `attestations: write`:
    - it attests each jar twice: SLSA provenance, and the seed predicate (`docs/attestation/seed-v1.md`), which
      holds the changeset timestamp, the placed record ids, each attachment's size and SHA-256, and the JDK build;
    - it checks the jars and predicates against the build job's SHA-256, and refuses an existing `seed-YYYY.MM.DD`
      tag, release or draft;
    - before signing, it resolves the last seed release again (`seed_floor.sh --resolve`) and requires the tag and jar
      digest the build compared with (`release_publish.sh floor`), so a publish-only rerun after the floor moved fails
      and needs a full rerun;
    - it creates that release as a draft, never "Latest", with both channels' jars and the `.sigstore.json` bundles
      (the provenance also as `.intoto.jsonl`, for Scorecard), and from then on addresses it by its id;
    - it reads the draft's assets back and requires the smoke-loaded SHA-256 and both attestations, from the API and
      from the attached bundles;
    - it claims the `seed-YYYY.MM.DD` tag at the run's commit with a create-only ref (`POST /git/refs`, which fails
      when the tag exists), so a tag made since the preflight stops the run while the release is still a draft;
    - only then does it publish the draft by its id, which is the announcement, and it requires the tag to be exactly a
      lightweight tag on the run's commit (`release_publish.sh publish`, tested by `test_release_publish.py`).
  - **`seed-publish`:** deployment branch `main` only; the maintainers as required reviewers ("Prevent self-review"
    off in the solo phase); no administrator bypass; no secrets. `SEED_PUBLISH_ENABLED` is set only after the
    environment exists, and unset if it is ever deleted: a job naming a missing environment creates it with no
    protection. The job uses no secret at all: `GITHUB_TOKEN`, and the attestations' OIDC identity.
  - **Before `SEED_PUBLISH_ENABLED` is set** (both lanes): `refs/tags/seed-*` and `refs/tags/denylist-*` tag rulesets
    that block deleting or moving those tags but not creating them (the publish jobs create them), and GitHub
    immutable releases on, so a published release's tag and assets cannot change. A draft stays editable between the
    job's read-back and its publication, so only the maintainers may write releases (repository write access).
  - **Recovery after a publish job failed at or after the claim** (`release_publish.sh publish`, whose error names the
    tag and the release id). A failure there may leave the tag claimed, even when the claim's response was lost, and
    every later run of that lane then fails, as the newest tag has no published release. One maintainer recovers, with
    the tag rulesets active; no one else writes releases (creates, edits, uploads to, publishes or deletes one) until
    the recovery is done. The freeze covers tags too: no publish job of that lane is running or queued (cancel a
    queued run, or wait until a running one ends, before step 1), and no one creates the affected tag until the
    decision to delete or publish the draft is made. Change nothing before the state is read:
    1. Read, each read succeeding in full: the run and its original commit (`gh run view <run-id> --json headSha`; a
       re-run keeps it) and the publish job's log, which names the release id; the release by that id
       (`gh api repos/geota/revokt/releases/<id>`); the complete release listing, drafts included, with a maintainer's
       token (`gh api --paginate 'repos/geota/revokt/releases?per_page=100'`); and the exact ref
       (`gh api repos/geota/revokt/git/ref/tags/<tag>`). A read that fails, times out or answers other than one
       expected result (other than the ref's 404, step 3) is a stop: change nothing, and read again later.
    2. If that release is already public, inspect it by step 4's checks before any cleanup, and delete nothing; if it
       fails one, handle it as a security incident (SECURITY.md).
    3. Delete the draft only on positive identification: the release by id is a draft named the expected `<tag>` and
       is the id the run's log names; the complete listing holds exactly one release named `<tag>`, with that id and
       `draft: true` (if the listing and the read by id disagree, stop); and the ref
       is confirmed absent, a 404 for the exact ref and no `refs/tags/<tag>` in
       `gh api repos/geota/revokt/git/matching-refs/tags/<tag>`. Then delete it by id
       (`gh api -X DELETE repos/geota/revokt/releases/<id>`) and dispatch the workflow again. Anything else is a stop.
    4. If the ref exists and the release is still a draft, publish that release id, and only it, when every one of
       these holds:
       - its `tag_name` is the expected `seed-YYYY.MM.DD` or `denylist-YYYY.MM.DD`, it is the id the run's log names,
         and no other release or draft has that name;
       - the ref is a direct `commit` at the run's original commit: a lightweight tag, not an annotated one;
       - its assets are exactly the set the job uploads, none missing and none extra: for a seed, both
         `revokt-seed-<channel>-<version>.jar`, `revokt-seed-<version>.provenance.sigstore.json`,
         `revokt-seed-<version>.intoto.jsonl` and both `revokt-seed-<channel>-<version>.jar.seed.sigstore.json`; for
         the denylist, `revokt-denylist-<version>.jar`, `revokt-denylist-<version>.provenance.sigstore.json`,
         `revokt-denylist-<version>.intoto.jsonl` and `revokt-denylist-<version>.jar.denylist.sigstore.json`;
       - downloaded by asset id (note each name's id), each jar's SHA-256 is the run's (`COMPAT_SHA256` and
         `DEFAULT_SHA256`, or `SHA256`, in the publish job's log), the `.intoto.jsonl` equals the provenance bundle,
         and each jar verifies with `gh attestation verify <jar> --repo geota/revokt --signer-workflow
         geota/revokt/.github/workflows/release-seed.yml --source-ref refs/heads/main --source-digest <the run's commit>
         --deny-self-hosted-runners`, for provenance and with `--predicate-type` of its predicate, both from the API and
         again with `--bundle` for each attached bundle.

       Immediately before publishing, read the release by id and the exact ref again: still a draft, the same
       `tag_name`, exactly the asset ids and names verified, and the ref still a direct `commit` at the run's commit.
       Then publish it (`gh api -X PATCH repos/geota/revokt/releases/<id> -F draft=false -f make_latest=false`).
       Afterwards check the response and read the release by id and the exact ref once more: the same id, the expected
       `tag_name`, `draft` false, the verified asset ids, and the ref a direct `commit` at the run's commit. A
       difference before publishing is a stop; one after it is a security incident.
    5. Never delete a tag that is a lightweight tag on the run's commit: the run may have claimed it with its response
       lost. Any other state (a ref at another commit or annotated, a failed or partial read, more than one release
       with that name, an asset missing, extra, changed or not verifying) stays as it is, failing closed, while the
       maintainer finds out how it arose; the lane stays blocked until then.
  - **The denylist** (`revokt-denylist`, onecrl.md §3) is built by the same workflow's `denylist` job, read-only, and
    released by its `denylist-publish` job under the same switch, branch and environment, as `denylist-YYYY.MM.DD`. The
    build job reads Chromium's `main` through Gitiles, rustls-webpki's newest release from crates.io (B173) and, for the
    distrust dates in the same jar, NSS's `master` from GitHub (B199),
    verifies the `.crate` against the index checksum, and checks the file with the engine's own loader
    (`:revokt-denylist:verifyDenylistJar`, data/denylist/README.md); it releases only when the entries differ from the
    last release's, whose jar, fetched by release and asset id, must verify by both attestations from the commit its tag
    names first (`denylist_previous.sh`), the newest `denylist-*` tag being that release's. A release that drops
    entries fails unless a maintainer's dispatch names exactly them (`denylist-allow-removal`, B173). The publish job attests
    the jar under SLSA provenance and `docs/attestation/denylist-v2.md` after checking the previous release is still the one
    compared with, then drafts, reads back, claims the tag and publishes as the seed job does. A failed rule of the distrust
    dates keeps the last release's dates in the jar and fails the run's last job, `denylist-held`: read its reason in the
    `denylist` job's warning, then change `data/denylist/distrust-history.json` in a PR (data/denylist/README.md).
- The `0.x` promise: no compatibility promise before 1.0, but the API dumps are committed and every
  non-additive diff needs `!`, so the history shows every break on purpose.

## 10. Licensing containment, naming and governance

Project rules moved out of the spec's §3.1, §13 and §14, which point here, by the 0.2 deletion pass. As elsewhere
in this file, a bare § is a spec section. The item numbers are the spec's, so "§3.1 item 3" in code and docs is item 3
of section 10.1, and "§13 item 1" item 1 of section 10.2.

### 10.1 Containing the MPL port (spec §3.1)

MPL-2.0 is file-level copyleft. Upstream files carry the Exhibit A header only, **no Exhibit B**.
1. One module, own `LICENSE` and `NOTICE`; every publication's POM lists MPL-2.0 only; CI asserts.
2. 1:1 translation files in `…clubcard.port` with SPDX and provenance headers; glue in `…clubcard.api` under Apache.
3. `reuse lint` on every PR plus the header-location rule.
4. `public` + `@RevoktInternalApi` (error-level opt-in, engine only), BCV `nonPublicMarkers = ["dev.revokt.RevoktInternalApi", "dev.revokt.RevoktTestingApi"]` (so testing builders never enter the 1.0 dump), `implementation` scope. The cross-artifact plumbing `Revokt` (revokt-jsse) drives in revokt-engine (identity registry, store lock, loader, `generationEpoch`/`policyEpoch`, the `RevocationEngine` seam of §3.2) is public under `@RevoktInternalApi`; a Kotlin consumer compile runs beside the Java one in CI, since `@JvmSynthetic` members are invisible to BCV.
5. No `inline fun`, no `const val` in the port.
6. Never shaded or merged into another Apache artifact.
7. `UPSTREAM.md`; weekly drift job; re-syncs translate the upstream diff.
8. `-sources.jar` on Central; POM license picked up by notice tooling.
9. Contributions under MPL-2.0; DCO.
10. Exit path: nothing MPL is supported API; the oracle corpus is the acceptance test.

### 10.2 Naming and publishing (spec §13)

**Decision: `revokt`** (what was verified, and the trademark call: [core-rationale.md §13](docs/design/core-rationale.md#13-naming-and-publishing)).
Consequences:
1. Register `revokt.dev` and claim `dev.revokt` on Central before the first tag; the repository lives
   under the maintainer's account, never a `Revokt` organisation.
2. README and POM description open with "revokt, a Kotlin TLS revocation library, is not affiliated
   with Revokt (revokt.com)"; no `.com` anywhere in docs or artifacts; the project never uses the
   bare word as a product name in marketing contexts outside the JVM ecosystem.
3. Artifact ids per §3; POM license Apache-2.0 except `revokt-clubcard`.
4. Trademark risk: the decision, and when it is revisited, are in [core-rationale.md §13](docs/design/core-rationale.md#13-naming-and-publishing).
5. The OkHttp and Android README quickstarts add the `revokt-seed-<channel>` jar (a GitHub release asset in 0.2,
   §7.2) beside the binding, so the `SeedSource.bundled()` default resolves (§4, §6.5).

### 10.3 Governance and maintenance (spec §14)

A project with two release-capable maintainers (under the maintainer's personal account, section 10.2); Central Portal publishing from CI only, through a protected release environment with a second maintainer's approval, PGP-signed, with provenance attestations (no OIDC trusted publishing exists for the Portal);
`MAINTAINERS.md` (what keeps working untouched for a year; the pinned-root retention rule); the
section 10.1 containment checks on every PR; weekly upstream-drift and `mozilla/crlite` release watchers;
`SECURITY.md` with a 90-day disclosure policy; two-person review on the trust manager, walker,
verifiers and clubcard module; external review before 1.0; **the walker and the `Rule` model get a
dedicated adversarial review once they are implemented (after the walker, `reconstruct` and decision steps 1–8
merge) and before the §9.1 walker fuzzer runs against them**, since every review round so far found its hole there.
**Before 0.2 ships, the §9.1 walker fuzzer must pass P1–P8 against the implementation.**

## 11. Where we depart from the reference repos, and why

- OkHttp and Okio reject LLM-assisted contributions outright. revokt accepts them **with disclosure** and
  human ownership (section 12), because the codebase is built with agents from day one and hiding that
  would make the public history dishonest.
- kotlinx.coroutines uses a `develop` branch; we use trunk-based `main` with squash auto-merge.
- OkHttp runs Spotless; we run ktlint and detekt with committed config and custom rules, and make both blocking.
- Many projects require signed commits; we require the DCO and not signatures (section 4), since the
  commit on `main` is GitHub-signed either way.
- Square and JetBrains keep their repositories under organisations; revokt starts under a personal account
  (§13, ADR-0004), which costs the merge queue and teams and nothing else that matters at two maintainers.

### Appendix A. `.commitlintrc.cjs` (title only)

```js
module.exports = {
  extends: ['@commitlint/config-conventional'],
  rules: {
    'type-enum': [2, 'always', ['feat', 'fix', 'perf', 'refactor', 'test', 'docs', 'build', 'ci', 'chore', 'revert', 'spec']],
    'scope-enum': [2, 'always', ['clubcard', 'engine', 'jsse', 'bc', 'cel', 'okhttp', 'ktor', 'android', 'work', 'testing', 'bom', 'oracle', 'upki', 'seed', 'repo', 'deps', 'release', 'consumers']],
    'scope-empty': [2, 'never'],
    'header-max-length': [2, 'always', 72],
    // subject-case stays config-conventional's default (never sentence/start/pascal/upper), so `feat(engine): add Rule model` passes
  },
  ignores: [(m) => /^chore\(deps\)/.test(m)],           // Renovate PRs; PR-lint's exemption is in section 2
};
```

The `Spec:` requirement, the trailer survival and the template sections are PR-lint's job (a small workflow
over the PR body), not commitlint's, because they depend on the type and on the branch commits.

### Appendix B. Rulesets (exported to `docs/dev/rulesets/`; applied right after the bootstrap PR merges)

`main` and `release/*`: require a PR; 1 approval; dismiss stale approvals on push; require approval of the most
recent reviewable push; require review from code owners (in the solo-maintainer phase, ADR-0005: 0 approvals, and the
last-push-approval, code-owner-review and unattributed-changes rules off, since each needs an approver other than the
single owner);
required status checks `check (17)`, `check (21)`, `check (lts)`, `check (feature)`,
`check (windows)` (on a documentation-only PR, a pass-through job reports these names, section 6), `ci-extras`,
`static`, `commitlint`, `pr-lint` (includes `trailers` and, in the solo phase, the `Independent review` comment),
`protected-paths` (passes at once in the solo phase), `DCO` (the app's exact check name; added once the app is installed), `codeql`, `osv`, `dependency-review`,
`cooling` (reports success at once unless the PR touches `data/seed/**`, the release workflows or
`**/verify/**`; paused throughout the solo phase, section 8); `check (macos)` runs on every PR and push to `main` but is not required, since runner shortages kept stalling merges; require branches to be up to date before merging; squash merge only (repository
setting: allow squash merging only, default message "pull request title and description", auto-merge enabled);
require conversation resolution; require linear history; block force pushes and deletions; bypass list empty
(the repository owner included; the owner can still edit the ruleset, which the weekly Scorecard run and the
exported JSON make visible). Tags `v*`: creation only by `revokt-release[bot]` (section 9); no deletion, no update.

### Appendix C. Local workflow (`docs/dev/local.md`)

```
./gradlew specStatus                              # what is implemented, what is next (also writes docs/dev/status.md)
git switch -c feat/42-tbs-parser main
# tests first
./gradlew check                                   # JDK-only, offline; the PR-tier core
./gradlew check -Prevokt.ci                       # adds Android, consumers, purity (needs the Android SDK)
./gradlew apiDump                                 # only when the public surface changed; commit the diff
git commit -s                                     # human sign-off on every commit; fixup! commits are fine
gh pr create --draft --template .github/PULL_REQUEST_TEMPLATE.md   # title in Conventional Commits; fill every section; mark ready when every required check is green
# after approval the maintainer runs: gh pr merge --squash --auto
# solo phase (ADR-0006): after the independent review the coordinator runs gh pr update-branch, then gh pr merge --squash
```

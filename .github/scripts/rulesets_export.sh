#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 revokt contributors
# SPDX-License-Identifier: Apache-2.0
#
# The owner-power audit trail's export (CONTRIBUTING §7, #241): the repository's rulesets, environments and merge
# settings, as GH_TOKEN can read them, into $1 (normally docs/dev/rulesets), one canonical JSON file each (keys sorted,
# the volatile members created_at, updated_at, _links, node_id and current_user_can_bypass removed). The weekly
# housekeeping job runs it to compare with the committed files; a maintainer runs it, with a token that may read the
# rulesets' bypass list, to refresh them: `REPO=geota/revokt .github/scripts/rulesets_export.sh docs/dev/rulesets`.
#
# The seven merge settings come from GraphQL, which gives them to any token that can read the repository. REST gives them
# only to one with contents: write (docs.github.com/en/rest/repos/repos#get-a-repository), which the audit's token must
# not have. A setting the answer lacks is written as null, which rulesets_compare.sh reports as a difference.
set -euo pipefail

out=${1:?usage: rulesets_export.sh <directory>}
repo=${REPO:-${GITHUB_REPOSITORY:?REPO or GITHUB_REPOSITORY}}
mkdir -p "$out"
drop='del(.created_at, .updated_at, ._links, .node_id, .current_user_can_bypass)'

gh api "repos/$repo/rulesets?includes_parents=false" | jq -S "sort_by(.id) | map($drop)" >| "$out/rulesets.json"
for id in $(jq -r '.[].id' "$out/rulesets.json"); do
  case $id in '' | *[!0-9]*) echo "a ruleset id that is not a number" >&2; exit 1 ;; esac
  gh api "repos/$repo/rulesets/$id" | jq -S "$drop" >| "$out/ruleset-$id.json"
done
# gh exits 1 on a GraphQL error, a refused field included; only an answer without data fails the export.
# shellcheck disable=SC2016 # $owner and $name are GraphQL variables
merge=$(gh api graphql -f owner="${repo%%/*}" -f name="${repo#*/}" -f query='query($owner: String!, $name: String!) {
  repository(owner: $owner, name: $name) { squashMergeAllowed mergeCommitAllowed rebaseMergeAllowed autoMergeAllowed
    deleteBranchOnMerge squashMergeCommitTitle squashMergeCommitMessage } }') ||
  jq -e '.data | type == "object"' <<<"$merge" >/dev/null
gh api "repos/$repo" | jq -S --argjson merge "$merge" '$merge.data.repository as $m | {
  allow_squash_merge: $m.squashMergeAllowed, allow_merge_commit: $m.mergeCommitAllowed,
  allow_rebase_merge: $m.rebaseMergeAllowed, allow_auto_merge: $m.autoMergeAllowed,
  delete_branch_on_merge: $m.deleteBranchOnMerge, squash_merge_commit_title: $m.squashMergeCommitTitle,
  squash_merge_commit_message: $m.squashMergeCommitMessage, has_issues, web_commit_signoff_required}' \
  >| "$out/repository.json"
gh api "repos/$repo/environments" | jq -S '[.environments[] | {name,
  protection_rules: [.protection_rules[] | {type, reviewers: [.reviewers[]? | {type, login: .reviewer.login}],
  prevent_self_review}], deployment_branch_policy}] | sort_by(.name)' >| "$out/environments.json"

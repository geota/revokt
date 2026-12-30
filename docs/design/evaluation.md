<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Path evaluation shared by the later milestones

Status: a design, not normative. [policy.md](policy.md), [distrust.md](distrust.md),
[certificate-transparency.md](certificate-transparency.md) and
[merkle-tree-certificates.md](merkle-tree-certificates.md) build on it and must not redefine what is here. Today's rules are
[the spec](../spec/revokt-spec.md) §4 "Path aggregation" and [onecrl.md §4](../spec/onecrl.md#4-the-l1l2-path-layer), which
since B180 and B181 test L1/L2 with no path and check the dates of a path. §9 lists what is left to build.

## 1. Three kinds of rule

- **Path rules** say something about one path and take part in choosing `Verdict.path`: `DENYLIST`, `ONECRL` and `CRLSET` (L1/L2)
  today, then `DISTRUST_CONDITION` ([policy.md](policy.md)) and `DISTRUST_AFTER` (M4), "the new path rules" below.
- **CRLite**, where it applies, is asked for every distinct issuer key found on any completed path, the ineligible preload paths
  included, and one `REVOKED` rejects whichever path is reported. This does not change.
- **Reported-path rules** read `Verdict.path` once it is chosen and never change the choice: CT, and `MTC_UNCHECKED`.

## 2. Two facts per path rule and path

For each path rule in force and each path, revokt keeps two independent facts:

- its **hits**, each with the certificate and what matched;
- whether the test was **complete**: every fact the rule needs was there.

A hit on an incomplete path is both, and both are reported: a P-256 intermediate below an unreadable certificate fires
`DISTRUST_CONDITION` and `DISTRUST_CONDITION_UNCHECKED`. In force means that the rule's dataset has a generation, or that the policy configures
the rule. The rule's outcome plays no part, as today.

## 3. Which paths, and which one is reported

**Eligible** are the paths that end at an anchor, or those that end at a preload certificate when none ends at an anchor. A path
is **in date** when every certificate above the leaf, an anchor excepted and a preload terminal included, has both validity dates
and is inside them at the evaluation's clock read. A platform path, a `verifiedPath`, a fallback path and a leaf that is itself an
anchor count as in date, because someone else validated them. This is B181's rule, built for L1/L2. A path the walker built may
not be the one the platform validated, and the server chooses which certificates the walker sees first.

**Android, when a policy has a condition** ([policy.md](policy.md)) and the delegate can name its path: a path from the re-walk is
eligible only if the **platform accepts it for this host**. revokt passes its certificates to `PlatformTrust.verifiedChain`, and
the answer must be the same path, its root compared as in §5. So the anchors of a `<domain-config>` hold for the alternative too.

- An alternative the platform did not confirm is not eligible. The first path stays the reported one, and its hit stands.
- One alternative is asked about per policy at most, the first that would be in group 1 below. The two policies share an answer.
- A first path the platform did not name is asked about too: after a failed step 4 (the CT gap, [android.md](../spec/android.md)),
  with no host, or where the platform's own path is not strict DER. Refused, it stays reported and the condition is unchecked.

One residual stays (§7): the JVM and Android's plain delegate have nothing to ask, so there a path stays as the walker built it.

**Reported** is the first eligible path in the first of these groups that is not empty:

1. no hits, in date, and complete for every path rule;
2. no hits, in date, and complete for L1/L2 (an ancestor or a key could not be seen, which only the new rules need);
3. a hit, a path in date before one that is not;
4. the rest.

For a new rule, a path that is not in date is incomplete. For L1/L2, **when no eligible path is in date**, none of them is the
platform's, and today's code (B181):

- fires each rule with a hit on any path found, the preload paths included;
- tests what was presented too, as with no path (§4), and fires each rule with a hit there;
- reports `PATH_BUDGET_EXCEEDED`, and no path, when the re-walk spent its budget.

So an expired certificate cannot stand in for a listed one, and a chain with nothing listed keeps its verdict on a wrong clock.

Groups 1, 3 and 4 are today's algorithm. Group 2 keeps an unknown answer from pushing the choice to a path that OneCRL lists.

**Fired**, when an eligible path is in date, are the path rules with a hit on the reported path, and for each new rule that is
incomplete on it, that rule's own unchecked rule (§4). With none in date the new rules do the same on the path that is reported,
and L1/L2 fire as above. An L1/L2 test that could not be completed, on any path, is `ENGINE_ERROR` as today, whatever is reported.
Today the search among non-strict certificates (below) drops its own failure when another candidate passes; that stays.

**The re-walk** runs when the first path is not in group 1, under its existing budgets, and stops at the first eligible path that
is. Exceptions:
- none for a fallback path, a caller's `verifiedPath`, or a leaf that is itself an anchor (decision step 2), which are judged
  alone;
- none after an L1/L2 hit on the leaf, which is on every path, or a `DISTRUST_CONDITION` hit on it that holds whatever the root is, when the
  first path is in date. Past one that is not, the search goes on and the leaf's hits count on every path found. A CRLSet serial
  hit on the leaf depends on the parent, and ends the search on purpose. A `DISTRUST_AFTER` hit is about the anchor and never ends it,
  also on a one-certificate platform path;
- none when an incomplete L1/L2 test, or a missing ancestor above a preload terminal, is the **only** reason to search. In the
  second case the first walk has already found that no anchor can be reached. A hit still starts the search.

**The search among certificates that are not strict DER** (onecrl.md §4) runs when the first walk's path ends at a preload
certificate, and when the reported path is not in date. It compares L1/L2 rules only. The new rules take no part in it. When it
replaces the path by `NOT_DER` or a spent budget, the rules already fired, the failures and the issuer keys stay, as today; the
new status is added, every hit is marked off the reported path, and `DISTRUST_CONDITION_UNCHECKED` fires if a condition is configured.

**`onReportedPath`** means that this hit was made on the reported path, not that its certificate is on it. The two differ once
a rule depends on the path's anchor.

## 4. Path states

| State | L1/L2 | `DISTRUST_CONDITION` | `DISTRUST_AFTER` |
|---|---|---|---|
| Ends at an anchor (walked, platform or fallback) | tested | tested | tested |
| Named by the platform or the caller, its last certificate not known to be the root | tested | the root unknown; complete only if the condition can distrust no issuer | incomplete |
| Caller's `verifiedPath` | tested, alone | tested, alone | tested, alone |
| Ends at a preload certificate | tested | tested as far as visible; complete only if the condition can distrust no issuer | incomplete |
| A certificate on it cannot be read | incomplete | complete only if the condition can distrust nothing in that position. One that was read, with a key that was not, is tried as every algorithm | complete if the leaf and the anchor can be read |
| The leaf is itself the anchor | tested | the leaf only, as a leaf | tested |
| No reported path | on `NO_ISSUER` and `PARSE_FAILED`, every presented certificate revokt can read and every anchor that issued one; a hit fires its rule (B180). Nothing on `NOT_DER`, nor on a first walk's spent budget with a leaf revokt can read | incomplete | not in force: the path status speaks |

| New rule | Unchecked rule |
|---|---|
| `DISTRUST_CONDITION` | `DISTRUST_CONDITION_UNCHECKED`, which rejects by default: the policy asked for the check |
| `DISTRUST_AFTER` | `DISTRUST_AFTER_UNCHECKED` ([distrust.md](distrust.md)) |

- **A budget the re-walk spends** changes nothing while an eligible path is in date: the first walk's status and the complete paths
  stay. With none in date the status is `PATH_BUDGET_EXCEEDED` (§3). A budget status that still carries a fallback path
  is judged by that path, and its own rule fires beside it.
- **No decision at all** (the clock or the walk threw): the path is `NOT_WALKED`, the boundary error and the data rules fire as
  today, and `DISTRUST_CONDITION_UNCHECKED` fires if a condition is configured. No exemption and no shadow runs.

## 5. Where an anchor comes from

One internal answer for the certificate a path ends at. The anchor snapshot carries an index of the roots the platform ships, so
the question can be asked of any terminal, also one that is not in the snapshot (a platform path, a `verifiedPath`):

| `AnchorOrigin` | Meaning |
|---|---|
| `SYSTEM` | the platform ships it as a trusted root |
| `ADDED` | the platform says which roots it ships, and this is not one but an anchor of the snapshot |
| `UNKNOWN` | the platform does not say, or the certificate is in neither place |

- **Source.** `PlatformTrust.systemAnchors(): SystemAnchors?`, a default method returning null. It holds the roots read and
  `complete`, false when an entry could not be read. On the JVM the roots are the
  `cacerts` entries whose alias carries the JDK's ` [jdk` mark; on Android the `system:` aliases of `AndroidCAStore`.
- A root is matched by canonical subject (`PlatformTrust.canonicalSubject`, else the exact bytes) and exact public key, not by its
  bytes as a whole: Android can report the server's copy of a root it ships, and a
  byte match would call that `ADDED`.
- When `complete` is false a match is still `SYSTEM`, and everything else is `UNKNOWN`.
- The index is read for a condition, and always with a source of the CT log list, and rebuilt with the snapshot, also when only the marks changed. A root an earlier read
  named, and after a build without a read or a read that was not complete every root it does not name, is `UNKNOWN`: a delegate can trust a root the platform dropped. An unreadable terminal is `UNKNOWN`.
- A store that cannot be read, or holds no marked entry (Linux distributions replace `cacerts`), gives `UNKNOWN` for all.
- **It does not depend on revokt's data.** A distrust list, a preload set or a missing file never changes the answer, so
  adding data cannot change what an unrelated rule applies to.
- `ADDED` is about how the root came to be trusted, not about who runs it. A public CA's root that
  the platform does not ship, bundled by an app, is `ADDED`; such an app writes a condition without `root.isSystem`.
- For `UNKNOWN`, a condition is evaluated with the root as `SYSTEM` and as `ADDED`, and either answer can distrust. An operator's
  private CA on such a platform needs an explicit `exempt()` by anchor: `exemptAnchors` skips evidence rules.
- A path that ends at a preload certificate has no anchor, so its origin is `UNKNOWN`.

## 6. The shadow policy

The shadow shares the enforced evaluation's inputs: the presented chain, the clock read, the snapshots, the first walk's
decision **as it was before any path rule ran**, and the verified-signature memo.

- When neither policy has a condition, whether or not a `DISTRUST_AFTER` generation is loaded (B208), the shadow reuses the chosen path and
  the CRLite answers, as today.
- Otherwise the shadow chooses its own path: the path rules, the re-walk, CRLite over **its own** set of issuer keys, and the
  reported-path rules, with its own budgets, after the enforced verdict is final. No comparison of the two policies decides this. A
  shortcut for equal policies can come later, with a measurement.

A key only one of them found counts only for that one. The re-walk must therefore be repeatable: today it re-reads the
presented chain through state that counts dropped certificates, so a second run would count them twice.

## 7. What can and cannot be promised

**Not promised: "adding a path rule only adds rejections".** A leaf's issuer can be cross-signed under roots A and B. If the
policy exempts `NO_SCTS` under B, a new hit on A's path moves the report to B, and a rejection becomes an acceptance. This is
already true of a new OneCRL record today. An exemption by anchor says "this anchor is fine", and B's path is a real path.

**A residual, already there today.** An alternative path is one the walker built: signatures, names, CA constraints and the
dates are checked. The platform's other rules are not repeated on it: algorithm constraints, and Android's anchors per
domain. On Android §3 closes this for a policy with a condition, except for the plain delegate. The
platform did accept the presented chain. This goes to the spec's §10.

Promised, and each a property to test on the generated chains of §9.1:

- A rejection by the platform in the handshake's own check (flow step 1) is final.
- With a condition configured, an accepted chain has a reported path with no `DISTRUST_CONDITION` hit and a complete test of the condition,
  or an outcome or exemption that names `DISTRUST_CONDITION` or `DISTRUST_CONDITION_UNCHECKED`.
- With `DISTRUST_AFTER` in force, an accepted chain has no reported path, or one without a `DISTRUST_AFTER` hit that no outcome or exemption
  names.
- With no exemptions, every rule rejecting, CT not in force and the data rules' answers held fixed, adding a path rule never turns
  a rejection into an acceptance. CT is excluded because it reads the reported path: a new hit can move the report to an anchor
  where CT does not apply, or to another issuer key.
- Among the completed paths, a preload path is reported beside one that ends at an anchor only when no anchor path is in date and the
  preload path has the L1 or L2 hit (B181). It never answers a condition then: `DISTRUST_CONDITION_UNCHECKED` fires.
- An incomplete test is never reported as complete.
- The shadow never changes the enforced verdict, its findings or its counters.

## 8. Order and first outcomes

New rules are appended to their class group in this order. `Verdict.rejectingRule` names the first that rejects.

| Rule | Class | Ships | First outcome |
|---|---|---|---|
| `DISTRUST_CONDITION` | `EVIDENCE` | with the condition | reject in both presets; fires only when configured |
| `DISTRUST_CONDITION_UNCHECKED` | `UNEVALUABLE` | with the condition | reject in both presets; fires only when configured |
| `DISTRUST_AFTER` | `EVIDENCE` | M4 | distrust.md |
| `DISTRUST_AFTER_UNCHECKED` | `UNEVALUABLE` | M4 | distrust.md |
| `MTC_UNCHECKED` | `NON_ANSWER` | M5 step A | allow in `DEFAULT`, reject in `STRICT` |
| `CT_NOT_MET` | `EVIDENCE` | M3 | certificate-transparency.md |
| `CT_UNVERIFIED` | `NON_ANSWER` | M3 | certificate-transparency.md |
| `CT_LIST_UNUSABLE` | `NON_ANSWER` | M3 | certificate-transparency.md |

All ship before 1.0, so the contract allows a rejecting first outcome. No path rule ships allowing in a preset, because it
would steer the choice of path without rejecting anything.

## 9. Changes to today's code

Built: L1/L2 with no path (B180), and the dates (B181), with the re-walk they start. Left:

1. A path test keeps completeness per rule. Today `PathTester` keeps the rules hit per path, and one completeness per path.
   Hits stay per path until the reported path is known, for `onReportedPath` to say which were made on it.
2. `Answered` keeps the decision from before the path layer, and the presented chain is read once per evaluation.
3. The path layer runs with no L1/L2 generation when the policy configures a path rule.
4. The anchor snapshot holds the index of shipped roots.
5. The re-walk can ask the platform about an alternative (§3). Today's step 4 callback answers only for the presented chain, or with
   a cached result, and the spec bounds the platform calls of a handshake (§5.1). Both contracts are revised first. Conscrypt is
   expected to answer with the path it was given; a test on each image must show it. If this cannot be built, no alternative is
   eligible on Android under a condition, and the hit stands.

**Decided (lead, 2026-12-27, for the maintainer to confirm).** When the reported path is not in date, an exemption of any rule
does not see its anchor, so `anchorCertIn` does not match (B181, B288): a server could otherwise choose the exempt anchor with an expired
certificate.

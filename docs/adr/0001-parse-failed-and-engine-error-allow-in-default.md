# ADR-0001: `PARSE_FAILED` and `ENGINE_ERROR` allow in `DEFAULT`

- Status: accepted, 2026-10-22; amended 2026-12-04 (B91) and 2026-12-27 (B180)
- Deciders: maintainer

## Context

Both rules are `UNEVALUABLE` (spec §4): revokt could not evaluate the chain, through its own parser or its own
engine. `STRICT` rejects both. The question was whether `DEFAULT` should too, now or on a schedule.

## Decision

`DEFAULT` keeps `ALLOW` for both. A flip to `REJECT` is a later minor through the §4 growability rule (one minor at
`ALLOW` with `RULE_FLIPPED_THIS_MINOR`, then the flip with a release note), decided on field data: `fired[PARSE_FAILED]`
and `fired[ENGINE_ERROR]` from `OBSERVE` and `shadowPolicy` deployments.

## Consequences

A leaf the platform accepts and the Kotlin parser rejects is unchecked under `DEFAULT` (spec §10 item 8; the §9.2
differential oracle is the mitigation). A revokt bug never rejects traffic under `DEFAULT`. Nothing in the spec changes now.

## Amendment (2026-12-04, B91)

A certificate that is not strict DER (test-plan.md §9.2) is no longer `PARSE_FAILED`: it fires `NOT_DER`, which
rejects in `DEFAULT` and `STRICT`, as webpki and Firefox reject it. `PARSE_FAILED`'s `DEFAULT` allow stands for what
remains of it: strict-DER bytes that are not a Certificate, oversize input and `PRODUCER_UNKEYABLE`.

## Amendment (2026-12-27, B180)

"Unchecked" above no longer covers the distrust layers. The allow is for revokt's own failure to evaluate a chain, and a
presented certificate that the denylist, OneCRL or the CRLSet lists is evidence whatever the leaf is. So on
`PARSE_FAILED` with no path, as on `NO_ISSUER`, those layers test every presented certificate the parser reads and
every anchor that issued one, and a hit rejects under `DEFAULT` (onecrl.md §4 "With no path"). A chain past the presented
limits is `PATH_BUDGET_EXCEEDED` behind such a leaf too. Neither rule's own `DEFAULT` outcome changes, and CRLite is
still not queried for such a leaf. An `Extension` not tagged SEQUENCE, or an `extnValue` not tagged OCTET STRING, is not
strict DER, so it is `NOT_DER` and no longer part of what remains.

# 0004: Treat group heuristics as review leads, not effective-access proof

- Status: Accepted
- Implementation: Current
- Date: 2026-12-13

## Context

Effective access in Active Directory depends on security descriptors, object ownership, delegation, group nesting, account state, and domain trust relationships. The current C implementation does not parse raw DACL/ACE data or resolve transitive abuse paths. It analyzes direct `memberOf` DNs, well-known group SID evidence where available, and privileged `primaryGroupID` values.

A naive substring match over group DNs can create false positives from OU names or look-alike groups. Conversely, exact built-in group names can be renamed or localized, causing false negatives when names are the only evidence.

## Decision

Permission flags and risk scores are **review leads**. The implementation may classify risk from:

- built-in privileged groups matched by well-known SID when Active Directory exposes the required evidence;
- exact case-insensitive group CN matches where no fixed SID exists or SID evidence is unavailable;
- selected privileged `primaryGroupID` RIDs;
- whole-word, case-insensitive keyword heuristics on the first RDN's group CN.

The implementation must not describe these signals as proof of effective permissions. Documentation and operator workflow must require manual validation of real ACLs, delegation, nesting, account state, and environmental constraints.

The weighted risk score orders review; it is not a probability, severity measurement, exploitability score, or complete ATT&CK coverage claim.

## Consequences

- False positives and false negatives remain possible and must be documented plainly.
- Renamed built-in groups can still be identified in AD when SID evidence is available; same-named look-alikes are rejected when the real well-known group inventory is available.
- OpenLDAP and non-AD directories fall back to weaker name matching because `objectSid` and `isCriticalSystemObject` evidence may not exist.
- Nested groups, cross-domain paths, raw ACE evaluation, effective permissions, Entra ID, and multi-forest analysis remain roadmap/target work.
- The single ATT&CK label follows implementation priority order and is not a complete list of techniques a principal may enable.

## Implementation anchors

- Group inventory, SID, look-alike, and CN classification: `privileged_groups`, `classify_group`, `load_well_known_groups`, and `resolve_group_rids` in `src/ldap.c`
- Keyword matching: `scan_group_keywords` in `src/ldap.c`
- Primary-group mapping and risk weights: `analyze_primary_group` and `analyze_user_permissions` in `src/ldap.c`
- Regression coverage: `tests/group_match_test.c`
- Operator interpretation: [USAGE.md](../USAGE.md#interpret-the-risk-score) and [OPERATOR.md](../OPERATOR.md#7-triage-results-as-leads-not-proof)

## Alternatives considered

- **Substring matching across full DNs:** rejected because OU and domain components can trigger unrelated permission flags.
- **Exact names only:** rejected as too weak for service/delegation/secret keyword roles and insufficient for renamed built-ins.
- **Claim effective access without DACL parsing:** rejected as technically inaccurate and unsafe for operators.

# 0003: Fail closed on incomplete LDAP evidence

- Status: Accepted
- Implementation: Current
- Date: 2026-12-13

## Context

An audit that silently omits users or group memberships can look cleaner than the directory really is. Active Directory commonly pages large result sets and ranges large multi-valued attributes such as `memberOf`. Referrals can also split a forest across naming contexts. A client that treats any of those conditions as success risks producing false negative security evidence.

Earlier behavior in the repository history included incomplete fallback behavior; the current implementation was deliberately hardened around paged search and complete membership retrieval.

## Decision

Live LDAP collection is fail-closed. The CLI must exit nonzero instead of reporting a partial audit when:

- the server rejects or truncates the paged user search through size, time, administrative, timeout, or malformed-result errors;
- the initial ranged `memberOf` response does not start at the expected offset;
- a ranged continuation is missing, malformed, non-advancing, or exceeds the safety limit;
- memory or parsing failures prevent complete user construction.

The client uses LDAPv3, requests 500 entries per page, disables automatic referral chasing, and warns when search references were not followed. Group SID resolution is deferred until after paged user collection completes so those lookups do not interleave with the paged search on the same connection.

## Consequences

- Operators may see more hard failures in constrained or misconfigured directories.
- A successful scan has a stronger completeness boundary: returned users and direct memberships were collected according to the implemented retrieval rules.
- Referenced domains still require separate scoped scans; the warning is not a failure because the excluded naming context is explicit.
- Fail-closed behavior does not prove that the analysis itself is correct; it only protects evidence completeness.

## Implementation anchors

- Paged search and failure handling: `fetch_real_users` in `src/ldap.c`
- Ranged retrieval parsing and continuation validation: `ldap_parse_memberof_range`, `ldap_parse_memberof_continuation`, and `fetch_remaining_memberof_ranges` in `src/ldap.c`
- Regression coverage: `tests/test_memberof.c` and `tests/ldap_insights_regression.c`
- Operator-facing behavior: [USAGE.md](../USAGE.md) and [OPERATOR.md](../OPERATOR.md)

## Alternatives considered

- **Return partial results with a warning:** rejected because a warning is easy to miss and downstream automation may treat the output as complete.
- **Automatically chase all referrals:** rejected for the current baseline because referral chasing interferes with paged results and can expand scope beyond the operator-selected naming context.
- **Best-effort ranged membership:** rejected because missing memberships directly alter permission classification and risk scores.

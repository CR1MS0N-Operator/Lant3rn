# Beginner's Guide to ACLGuard

This guide introduces ACLGuard to readers who are new to Active Directory security. It describes the current **C v2.0.0 "Purple"** baseline. For exact commands and interface details, use the [usage guide](../docs/USAGE.md).

## What ACLGuard does

ACLGuard is a read-only Active Directory permission-auditing tool. It connects to a directory over LDAP, reads user account and group-membership attributes, and highlights accounts whose group evidence suggests elevated or sensitive access.

Think of it as a review aid, not an exploit scanner. It answers: "Which accounts should a human review first?" It does **not** prove that a permission is effective, exploitable, or part of a complete attack path.

## Why permissions matter

Active Directory manages users, groups, computers, and access control. Permissions are often granted indirectly through groups. Over time, temporary or poorly understood memberships accumulate:

- A help desk group may be able to reset passwords.
- An operator group may have broad control over servers.
- A service account may have a service principal name and become Kerberoastable.
- A user may belong to a privileged group through a primary group or a renamed built-in group.

ACLGuard collects some of this evidence and assigns a weighted risk score so review can start with the highest-signal accounts.

## What ACLGuard reads

The current C implementation reads these LDAP user attributes:

- `sAMAccountName` or `uid`
- `cn`
- `mail`
- `memberOf`
- `primaryGroupID`
- `servicePrincipalName`
- `userAccountControl`
- `objectClass`

It pages through user search results and follows Active Directory's ranged `memberOf` continuations. If the directory search or membership retrieval is incomplete, the run fails closed instead of presenting a partial audit as complete.

## What the permission flags mean

ACLGuard infers flags from group evidence. It does not parse the raw DACL/ACE entries that actually enforce access control.

| Flag | Meaning as a review signal |
| --- | --- |
| `isAdmin` | Membership evidence for a privileged administrative group |
| `canResetPasswords` | Group evidence associated with account-management or password-reset capability |
| `canModifyACLs` | Group evidence associated with operator or access-control modification capability |
| `canDelegateAuth` | Group evidence associated with authentication delegation |
| `hasServiceAcct` | Group evidence associated with service or application accounts |
| `canReadSecrets` | Group evidence associated with reading sensitive data |
| `canWriteSecrets` | Group evidence associated with writing sensitive data |

The matching rules use the group's own CN, not parent OU or domain components. On Active Directory, well-known privileged groups can also be matched by SID so renamed groups are still caught and same-named look-alikes are not automatically trusted. Privileged primary-group RIDs are evaluated as well.

This evidence is useful, but it can produce false positives and false negatives. A group named like a powerful group does not necessarily grant the implied right; a poorly named group can hold real rights that the heuristic misses.

## Risk scores

The implementation adds weights once per matching group and caps the total at 100:

| Signal | Weight per matching group |
| --- | ---: |
| Admin membership | 40 |
| Write secrets | 35 |
| Authentication delegation | 30 |
| Password reset | 25 |
| Read secrets | 20 |
| ACL modification | 20 |
| Service account | 15 |

Printed severity bands are:

| Score | Level |
| --- | --- |
| 80-100 | CRITICAL |
| 60-79 | HIGH |
| 40-59 | MEDIUM |
| 20-39 | LOW |
| 0-19 | MINIMAL |

A score is a prioritization aid. It is not a measurement of exploit probability or business impact.

## MITRE ATT&CK labels

Each user receives at most one primary ATT&CK label, chosen by the implementation's permission-priority order. For example, admin membership maps to T1078.002, service-account evidence maps to T1558.003, and secret access maps to T1552 or T1098 depending on the signal. This is a labeling convenience, not a complete list of every technique the account might enable.

## Try it safely with mock data

You can explore the CLI without a directory or credentials:

```bash
git clone git@github.com:CR1MS0N-Operator/Lant3rn.git
cd Lant3rn
make clean && make
./aclguard --mock status
./aclguard --mock alerts --recent
./aclguard --mock correlate --attack kerberoasting
./aclguard --mock analyze --incident latest
./aclguard --mock metrics --throughput
```

Mock output comes from synthetic fixtures in `data/mock/`. It demonstrates the interface; it does not validate detection accuracy or performance.

## Connect to a lab directory

Use a dedicated read-only account in an authorized lab. Never use production credentials or a Domain Admin account for this quick start. The C baseline protects simple bind with LDAPS or mandatory StartTLS and requires certificate verification.

```bash
export ACLGUARD_LDAP_URI="ldaps://ad.lab.example:636"
export ACLGUARD_BIND_DN="CN=AuditReader,CN=Users,DC=lab,DC=example"
export ACLGUARD_BASE_DN="DC=lab,DC=example"
read -r -s -p "LDAP bind password: " ACLGUARD_BIND_PW
echo
export ACLGUARD_BIND_PW
./aclguard status --json
unset ACLGUARD_BIND_PW
```

For a disposable lab, follow the [GOAD lab runbook](../docs/GOAD_LAB.md).

## Reading results responsibly

Start with high scores, but inspect the underlying evidence:

1. Which exact group DN caused the flag?
2. Is it the real well-known group or a same-named look-alike?
3. Is the membership direct or the user's primary group?
4. Does the group actually grant the implied right in this domain?
5. Is the account a user, service account, or computer account?

Live Kerberoasting alerts use stronger evidence than a name guess: the account must have `servicePrincipalName` and must not be computer evidence. Even then, Kerberoastability depends on additional conditions such as encryption type, password strength, and ticket behavior.

## Common misunderstandings

- **"ACLGuard reads ACLs."** It does not parse raw ACLs or effective permissions in the current C baseline.
- **"A high score proves compromise."** It only means review-worthy group evidence exists.
- **"A zero score means safe."** Weak permissions can be hidden by names, nesting, ACLs, trusts, or delegation outside the implemented model.
- **"Nested groups are included."** They are not. Only direct `memberOf` values and primary-group RID evidence are evaluated.
- **"Mock mode tests LDAP."** It does not connect to LDAP at all.

## Next steps

- Read the [usage guide](../docs/USAGE.md) for exact CLI behavior.
- Read [ACL Concepts Explained](ACL-Concepts-Explained.md) for the underlying AD concepts.
- Read the [root architecture](../ARCHITECTURE.md) to see what is implemented now versus planned for Lantern.
- Review [SECURITY.md](../SECURITY.md) before running or publishing live results.

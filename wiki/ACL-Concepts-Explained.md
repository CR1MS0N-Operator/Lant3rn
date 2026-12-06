# ACL Concepts Explained

This guide explains the Active Directory access-control concepts behind ACLGuard's review signals. It is conceptual background, not a claim that the current C implementation reads effective ACLs.

The distinction matters:

- **Reality in AD:** access is enforced by security descriptors, DACLs, ACEs, object ownership, delegation, group nesting, trusts, and other controls.
- **Current ACLGuard evidence:** direct `memberOf` values, primary-group RIDs, selected well-known group SIDs, group CN keyword heuristics, `servicePrincipalName`, `objectClass`, and `userAccountControl`.

ACLGuard therefore produces **review leads**. It does not prove effective permissions, exploitability, nested inheritance, or a complete attack path. Raw DACL/ACE parsing is part of the planned Lantern target, not the C baseline.

## Core ACL terms

### Security principals

A security principal is an object that can be assigned access: a user, group, computer, or service account. Groups matter because permissions are commonly granted to a group once and inherited by its members.

### Security descriptors and DACLs

A securable AD object has a security descriptor. Its discretionary access control list (DACL) contains access control entries (ACEs) that allow or deny rights to principals. Rights can include reading or writing attributes, resetting passwords, changing group membership, modifying the DACL, or taking ownership.

### Effective access

Effective access is what a principal can actually do after group nesting, ACE types, inheritance, object type, ownership, and denial rules are evaluated. The current C baseline does not compute effective access.

### Delegation

Kerberos delegation lets a service act for a user elsewhere. Misconfigured constrained or unconstrained delegation can become a powerful attack primitive. ACLGuard's `canDelegateAuth` flag is only a group-name heuristic associated with this concept.

### Service principal names

A service principal name (SPN) associates a service instance with an account. User accounts with SPNs may be Kerberoastable because a service ticket can be requested and attacked offline. The live alert requires stronger evidence than a username guess: `servicePrincipalName` must be present and the account must not have computer evidence.

## Permission concepts behind the risk signals

### Administrative control

Examples include Domain Admins, Enterprise Admins, Schema Admins, Administrators, Key Admins, and domain-controller groups. These can represent broad control over the domain or forest.

ACLGuard treats these as high-weight evidence. On Active Directory it can use well-known SIDs for selected built-in or privileged groups, so renamed groups still match and same-named look-alikes are not enough by themselves when the real SID-bearing group is known.

### Password reset and account management

Password-reset or account-management rights can enable account takeover. Account Operators and help-desk-style groups are common examples. ACLGuard's `canResetPasswords` flag means the collected group evidence resembles this capability; it does not prove the group holds `Reset Password` on any object.

### ACL modification

WriteDACL, WriteOwner, GenericAll, and related rights can let a principal change who has access or take control of objects. Operator groups sometimes justify review because they hold powerful operational rights. ACLGuard's `canModifyACLs` flag is a heuristic signal, not parsed WriteDACL evidence.

### Secret access

Some groups or operational roles are named for reading or writing sensitive values such as secrets, credentials, certificates, or configuration. ACLGuard maps these names to `canReadSecrets` or `canWriteSecrets`. Real exposure depends on the actual ACEs and protected attributes.

### Service accounts

Service accounts often have SPNs, long-lived passwords, and broad application access. ACLGuard uses group-name evidence for `hasServiceAcct` and separate SPN/computer evidence for live Kerberoasting alerts. The two signals are related but not identical.

## How the current implementation evaluates groups

For each user, the C implementation:

1. Collects every direct `memberOf` value, following Active Directory ranged continuations.
2. Reads `primaryGroupID` and maps selected privileged RIDs.
3. Parses each membership as a DN and classifies only the group's own CN, not parent OU or domain components.
4. Uses well-known SID evidence when available for selected privileged groups.
5. Applies exact-name matching for selected built-ins and whole-word, case-insensitive keyword heuristics for the remaining signals.
6. Adds weights once per matching group and caps the score at 100.

If a directory search or ranged `memberOf` retrieval is incomplete, the run fails closed rather than reporting a partial membership audit.

## Risk weights

| Signal | Weight per matching group | Primary ATT&CK label when it is the highest-priority signal |
| --- | ---: | --- |
| Admin membership | 40 | T1078.002 — Valid Accounts: Domain Accounts |
| Write secrets | 35 | T1098 — Account Manipulation |
| Authentication delegation | 30 | T1484.001 — Group Policy Modification |
| Password reset | 25 | T1098 — Account Manipulation |
| Read secrets | 20 | T1552 — Unsecured Credentials |
| ACL modification | 20 | T1484 — Domain Policy Modification |
| Service account | 15 | T1558.003 — Kerberoasting |

These mappings are implementation labels. They do not mean the technique has been executed or is certainly available.

## What is not covered

The current C baseline does not resolve or score:

- Nested group membership
- Cross-domain or forest trust paths
- Raw DACLs, ACEs, object ownership, or effective rights
- GPO enforcement and delegation as actually applied
- Entra ID objects
- Automatic remediation

Those are explicitly part of the planned Lantern graph design or remain outside the tool. Review high-risk findings in the directory before acting on them.

## Defensive use

A responsible review workflow is:

1. Confirm the exact group DN and SID evidence behind each flag.
2. Check whether the membership is direct, primary, or nested through another group.
3. Inspect the group's real ACLs, delegation settings, and members.
4. Remove or reduce unnecessary privilege through change control.
5. Re-run the audit and compare normalized results over time.

ACLGuard is most useful as repeatable evidence collection for that review loop, not as a one-shot verdict.

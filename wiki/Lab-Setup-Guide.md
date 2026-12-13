# Lab Setup Guide

Use this page to choose a safe Active Directory or LDAP lab for ACLGuard. For the current step-by-step disposable AD path, use the [GOAD lab runbook](../docs/GOAD_LAB.md); it is the maintained guide. This wiki page summarizes the options and the safety boundaries.

ACLGuard live output contains directory data. Even in a lab, keep exports private, use synthetic users, and never reuse production credentials.

## Recommended option: GOAD-Light

GOAD-Light provides realistic Active Directory behavior, including ranged `memberOf`, well-known group SIDs, primary-group RIDs, referrals between domains, service accounts, and computer accounts. Those are the behaviors the current LDAP implementation is meant to exercise.

Use the [GOAD lab runbook](../docs/GOAD_LAB.md) for host requirements, installation, read-only bind-account creation, smoke tests, and validation checks. Keep the lab host-only or otherwise isolated; GOAD is intentionally vulnerable.

## Option: a manual Windows Server lab

A manual domain controller is useful when you want a smaller permanent lab. Build it only on an isolated host-only, cloud-VPC, or otherwise non-production network.

At a high level:

1. Install Windows Server and give it a static address inside the isolated network.
2. Install AD DS and promote it to a domain controller for a disposable domain such as `lab.example`.
3. Create synthetic organizational units, users, service accounts, and groups.
4. Create a dedicated read-only bind user with no privileged group memberships.
5. Add test users to groups that exercise the implemented signals: exact built-in names, renamed built-ins, same-named look-alikes, password-reset keywords, service keywords, secret keywords, delegation keywords, and large memberships.
6. Snapshot the clean lab before renaming groups or creating look-alikes so you can restore a known baseline.

Do not use `Administrator` as the ACLGuard bind account. Ordinary domain users can normally read the attributes ACLGuard needs: `memberOf`, `primaryGroupID`, `servicePrincipalName`, `userAccountControl`, `objectClass`, and group `objectSid` for built-in group evidence.

## Option: OpenLDAP

OpenLDAP is useful for basic connectivity and schema compatibility checks, but it is not a substitute for Active Directory behavior:

- `sAMAccountName` may be absent; ACLGuard falls back to `uid`.
- AD-specific `primaryGroupID`, `userAccountControl`, and `objectSid` evidence may be absent.
- Ranged `memberOf` behavior is Active Directory-specific.
- Well-known SID matching is unavailable, so selected privileged groups fall back to exact case-insensitive CN matching.

Use inetOrgPerson-style synthetic users and a read-only bind identity. Do not use the OpenLDAP administrator account as the audit identity.

## Connect ACLGuard

Build and run from the repository root:

```bash
make clean && make
export ACLGUARD_LDAP_URI="ldaps://lab-dc.example:636"
export ACLGUARD_BIND_DN="CN=AuditReader,CN=Users,DC=lab,DC=example"
export ACLGUARD_BASE_DN="DC=lab,DC=example"
read -r -s -p "LDAP bind password: " ACLGUARD_BIND_PW
echo
export ACLGUARD_BIND_PW

./tests/ldap_smoke_test.sh
./aclguard status --json
unset ACLGUARD_BIND_PW
```

The C baseline protects simple bind with LDAPS or mandatory StartTLS and requires certificate verification. If the lab directory uses a private CA, set `ACLGUARD_LDAP_TLS_CA_FILE` to its PEM certificate. Do not test credentials with a password on the `ldapsearch` command line; use `-W` if you need `ldapsearch` for troubleshooting.

## Behavior worth validating

| Behavior | Lab setup | Expected result |
| --- | --- | --- |
| Paged search | More users than a small test page size, or a normal directory larger than one server page | All users are returned across pages |
| Incomplete search handling | Server-enforced size/time/administrative limit | CLI exits non-zero instead of reporting a partial audit |
| Complete membership audit | A user in enough groups to trigger AD ranged `memberOf` | Every membership is collected; retrieval gaps or failures are hard errors |
| Primary-group evidence | A user whose primary group is a privileged RID such as Domain Admins | Privileged scoring applies even when that group is absent from `memberOf` |
| Renamed built-in group | Rename a privileged group that retains its well-known SID | The privileged signal still matches by SID evidence |
| Same-named look-alike | Create a non-built-in group named like Domain Admins | It is rejected or left unprivileged when the real SID-bearing group is known |
| OU boundary | Put a harmless group in an OU whose name contains a keyword | OU/domain components do not add risk weight |
| Kerberoasting evidence | User with an SPN, computer with an SPN, user without an SPN | Only the non-computer SPN account produces the Kerberoasting alert |

The GOAD runbook has concrete versions of the Active Directory checks, including the ranged-`memberOf` case.

## Legacy exports in a lab

The deprecated legacy export flags write per-user records. In the current C CLI they only work without filename arguments. Run them bare and move the default files; the exports are owner-only even under a permissive umask:

```bash
export_dir="$(mktemp -d)"
./aclguard --export-json --export-csv
mv aclguard_users.json "$export_dir/lab-users.json"
mv aclguard_users.csv "$export_dir/lab-users.csv"
```

Treat those files as sensitive even when they contain only lab data. Remove them or reset the lab snapshot when finished.

## Lab maintenance

- Snapshot after initial provisioning and before destructive experiments.
- Patch the host hypervisor and client systems.
- Keep the lab network isolated from production and home networks.
- Use synthetic users and passwords only.
- Reset expensive or fragile labs instead of letting test state accumulate.

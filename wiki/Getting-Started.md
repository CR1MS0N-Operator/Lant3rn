# Getting Started with ACLGuard

This page is the wiki quick-start for the current **C v2.0.0 "Purple"** baseline. The fuller reference is the [usage guide](../docs/USAGE.md); use that when instructions differ.

## Prerequisites

- Linux, or Windows through WSL
- GCC and Make
- OpenLDAP and JSON-C development headers
- Python 3 for the test suite

### Arch Linux

```bash
sudo pacman -S base-devel libldap json-c python
```

### Ubuntu/Debian

```bash
sudo apt update
sudo apt install build-essential libldap2-dev libjson-c-dev python3
```

### CentOS/RHEL

```bash
sudo yum groupinstall "Development Tools"
sudo yum install openldap-devel json-c-devel python3
```

## Build

```bash
git clone git@github.com:CR1MS0N-Operator/Lant3rn.git
cd Lant3rn
make clean && make
./aclguard --version
./aclguard --help
```

The binary is `./aclguard`. It links system OpenLDAP and JSON-C libraries; it is not the planned static Go binary.

## Try it offline first

Mock mode uses synthetic fixtures in `data/mock/` and requires no directory, credentials, or network connection:

```bash
./aclguard --mock status
./aclguard --mock alerts --recent
./aclguard --mock correlate --attack kerberoasting
./aclguard --mock analyze --incident latest
./aclguard --mock metrics --throughput
./aclguard --mock alerts --recent --json
```

The scripted demo is `./scripts/demo_mock.sh`. The offline smoke test runs `scripts/simulate_kerberoasting.py`, which can update the mock fixtures; inspect fixture changes before committing them.

## Configure a live lab connection

Use only a directory you own or are authorized to assess. Create a dedicated read-only bind account; do not use a Domain Admin account. The C baseline uses plain LDAP simple bind, so the password is exposed on the network unless the whole path is inside a trusted isolated lab or protected tunnel.

Configuration comes from environment variables. Do not write real passwords into a config file or shell history; prompt for the password instead:

```bash
export ACLGUARD_LDAP_URI="ldap://ad.lab.example:389"
export ACLGUARD_BIND_DN="CN=AuditReader,CN=Users,DC=lab,DC=example"
export ACLGUARD_BASE_DN="DC=lab,DC=example"
read -r -s -p "LDAP bind password: " ACLGUARD_BIND_PW
echo
export ACLGUARD_BIND_PW

./aclguard status --json
unset ACLGUARD_BIND_PW
```

[.env.example](../.env.example) shows variable names only; it is not a place for real credentials. For a disposable Active Directory target, use the current [GOAD lab runbook](../docs/GOAD_LAB.md).

## CLI commands

```text
aclguard status [--json]
aclguard alerts --recent [--json]
aclguard correlate --attack <name> [--json]
aclguard analyze --incident <latest|id> [--json]
aclguard metrics --throughput|--accuracy|--scale [--json]
aclguard --mock <subcommand> ...
```

What live collection means:

- User search is an LDAPv3 paged subtree search for `(objectClass=person)` under the base DN.
- Large Active Directory `memberOf` attributes are retrieved through their continuation ranges.
- Incomplete paged results or incomplete `memberOf` retrieval fail closed with a non-zero exit instead of producing a partial audit.
- Referrals to other naming contexts are not followed; audit each domain against its own domain controller.

## Legacy exports

`--export-json` and `--export-csv` are deprecated, but still query live LDAP and write per-user records. In the current C CLI they only work without filename arguments; a filename is parsed as an unknown command. Use the bare flags under a private umask and move the default outputs afterward; moving a file does not tighten permissions it already has:

```bash
export_dir="$(mktemp -d)"
(
  umask 077
  ./aclguard --export-json --export-csv
)
mv aclguard_users.json "$export_dir/users.json"
mv aclguard_users.csv "$export_dir/users.csv"
```

For automation, prefer subcommand JSON such as `./aclguard alerts --recent --json`.

## Understand the output

ACLGuard infers permission signals from direct `memberOf` group DNs, well-known privileged group SIDs when available, privileged primary-group RIDs, and whole-word group-name heuristics. It does not read effective ACLs or resolve nested group paths. The flags are review leads, not proof of exploitability.

Risk levels printed by the legacy report:

| Score | Level |
| --- | --- |
| 80-100 | CRITICAL |
| 60-79 | HIGH |
| 40-59 | MEDIUM |
| 20-39 | LOW |
| 0-19 | MINIMAL |

Live Kerberoasting alerts require directory evidence: a non-computer account with `servicePrincipalName`. The enumeration alert counts `memberOf` values rather than commas inside group DNs.

## Verify the build

```bash
make test
```

`make test` runs the CSV export, terminal-escape, `memberOf`, group-match, and LDAP-insights regression tests, then the offline and live smoke scripts. The live LDAP smoke test skips unless all four connection variables are set.

## Troubleshooting

- Build failures usually mean the OpenLDAP or JSON-C development package is missing.
- Bind failures mean the URI, bind DN, password, or LDAP signing policy is wrong for the target.
- No users usually means the base DN is wrong or the bind account cannot read the subtree.
- A warning about skipped search references means the search reached another naming context; run against that domain's own DC and base DN.
- Do not use `telnet` or a command-line password to test LDAP credentials; both expose the password. Use the ACLGuard password prompt pattern above or `ldapsearch` with `-W` in an authorized lab.

## Next steps

1. Read the [usage guide](../docs/USAGE.md) for the complete interface.
2. Use the [GOAD lab runbook](../docs/GOAD_LAB.md) for a disposable AD target.
3. Read the [root architecture](../ARCHITECTURE.md) for the current data flow and the planned Lantern rewrite.
4. Review [ACL Concepts Explained](ACL-Concepts-Explained.md) for the permission model behind the heuristics.

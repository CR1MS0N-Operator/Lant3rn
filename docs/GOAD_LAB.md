# GOAD lab runbook

How to stand up [GOAD (Game of Active Directory)](https://github.com/Orange-Cyberdefense/GOAD) as a disposable Active Directory lab and run ACLGuard against it. GOAD is an intentionally vulnerable lab from Orange Cyberdefense; this page covers only what ACLGuard needs. GOAD's own documentation is the authority for installation and changes over time; re-check it before each build.

GOAD is deliberately insecure. Keep it on a host-only or otherwise isolated network, never bridge it to a production or home network, and never reuse its credentials anywhere.

## Pick a host

| Requirement | GOAD-Light (recommended start) | Notes |
| --- | --- | --- |
| RAM | 20 GB or more on the host | GOAD's stated minimum; the three VMs request 3 + 3 + 6 GB. Full GOAD needs 24 GB or more. |
| Disk | About 115 GB free | Vagrant boxes plus the lab; snapshots add more. |
| CPU | x86-64 with VT-x or AMD-V enabled | The VMs run Windows Server 2019. |
| Hypervisor | VirtualBox or VMware Workstation on Linux or Windows; Proxmox or Ludus on a server | GOAD also supports AWS and Azure. |

Most Chromebooks do not meet the RAM and virtualization requirements to host the Windows VMs. A Chromebook with the Linux development environment can still act as the client that builds and runs ACLGuard against a lab hosted elsewhere on the same isolated network.

## Install GOAD-Light

Follow GOAD's [installation guide](https://orange-cyberdefense.github.io/GOAD/installation/) for your host OS and provider. The VirtualBox path on Ubuntu, condensed from that guide:

```bash
# Hypervisor and Vagrant (see GOAD's guide for the HashiCorp apt repository)
sudo apt install virtualbox vagrant
vagrant plugin install vagrant-reload vagrant-vbguest winrm winrm-fs winrm-elevated
sudo apt install sshpass lftp rsync openssh-client python3-venv

git clone https://github.com/Orange-Cyberdefense/GOAD.git
cd GOAD
./goad.sh -t check   -l GOAD-Light -p virtualbox
./goad.sh -t install -l GOAD-Light -p virtualbox -ip 192.168.56
```

Provisioning takes a long time and occasionally fails part way; GOAD's interactive mode (`./goad.sh`, then `?`) can resume provisioning on an existing instance. Take a VM snapshot once provisioning completes so the lab can be reset after destructive tests.

The install example uses `192.168.56`, a common VirtualBox host-only prefix. In the inventory examples below, `198.51.100` is an RFC 5737 documentation placeholder for the isolated prefix you actually chose; do not expect guests at those exact addresses unless you configured that prefix. Confirm each DC's address on the VM (`ipconfig`) and its base DN (`(Get-ADDomain).DistinguishedName`) before using them.

| VM | IP | Role | Domain | ACLGuard base DN |
| --- | --- | --- | --- | --- |
| DC01 (kingslanding) | 198.51.100.10 | Forest root DC | `sevenkingdoms.local` | `DC=sevenkingdoms,DC=local` |
| DC02 (winterfell) | 198.51.100.11 | Child domain DC | `north.sevenkingdoms.local` | `DC=north,DC=sevenkingdoms,DC=local` |
| SRV02 (castelblack) | 198.51.100.22 | Member server (MSSQL, IIS) | `north.sevenkingdoms.local` | - |

ACLGuard does not follow referrals, so audit each domain against its own DC: pointing the root-domain DC at `DC=sevenkingdoms,DC=local` does not include `north` users and prints a skipped-reference warning.

## Create a read-only bind account

Use a dedicated account rather than one of GOAD's scenario users, whose memberships and passwords are part of the exercises. On each DC, as a domain admin (GOAD's documentation lists the lab's admin credentials):

```powershell
$pw = Read-Host -AsSecureString "Password for lant3rn.reader"
New-ADUser -Name "lant3rn.reader" -SamAccountName "lant3rn.reader" `
  -AccountPassword $pw -Enabled $true -PasswordNeverExpires $true `
  -Path "CN=Users,$((Get-ADDomain).DistinguishedName)"
```

Ordinary domain users can read `memberOf`, `primaryGroupID` and group `objectSid` by default, so the account needs no group memberships.

## Run ACLGuard against the lab

Run these steps from an ACLGuard checkout on the client after installing the build dependencies from the [usage guide](USAGE.md#build). Configure the isolated lab network or the client hosts file so the `north` DC's DNS name resolves to its lab IP; certificate hostname verification makes the DNS name, not the bare IP, the correct connection identity. Export the lab enterprise CA in PEM form before connecting.

```bash
cd /path/to/Lant3rn
make clean && make
export ACLGUARD_LDAP_URI="ldaps://winterfell.north.sevenkingdoms.local:636"
export ACLGUARD_LDAP_TLS_CA_FILE="$HOME/goad-lab-ca.pem"
export ACLGUARD_BIND_DN="CN=lant3rn.reader,CN=Users,DC=north,DC=sevenkingdoms,DC=local"
export ACLGUARD_BASE_DN="DC=north,DC=sevenkingdoms,DC=local"
read -r -s -p "LDAP bind password: " ACLGUARD_BIND_PW; echo
export ACLGUARD_BIND_PW

./tests/ldap_smoke_test.sh

# Private directory for exports; one file per domain
export_dir="$(mktemp -d)"
./aclguard --export-json   # deprecated legacy export; writes ./aclguard_users.json
mv aclguard_users.json "$export_dir/north.json"
unset ACLGUARD_BIND_PW
```

The current C CLI rejects a filename after `--export-json` as an unknown command, so move the default output after each run. The export is owner-only even under a permissive umask. Repeat with the root-domain DC and DNs for `sevenkingdoms.local`, moving that default output to `"$export_dir/sevenkingdoms.json"`. TLS certificate and hostname verification are mandatory: use the DC DNS name rather than its IP address, export the lab enterprise CA in PEM form, and set `ACLGUARD_LDAP_TLS_CA_FILE` to that file before running. If the lab DC has no TLS certificate, fix the lab certificate first; do not disable verification or fall back to plaintext LDAP. Treat exports as sensitive even in a lab, and remove them when done with `rm -r "$export_dir"`.

## Checks worth running

The look-alike, renamed-group and OU checks exercise per-DN CN and well-known SID classification; builds older than that change matched DN fragments by substring and set `isAdmin` for the look-alike and `hasServiceAcct` for the OU. Expected results follow from GOAD's published scenarios; record what you observe rather than assuming them.

| Check | How | Expected |
| --- | --- | --- |
| Built-in admin by SID | In `north`, rename Domain Admins: `Get-ADGroup "Domain Admins" \| Rename-ADObject -NewName "Lab Tier Zero"`, re-run, find `eddard.stark` (a Domain Admin in GOAD-Light) | `isAdmin` is 1 and `mitre_attack_id` is `T1078.002` although no group name matches |
| Same-named look-alike | In `north`, create `OU=Lab Tests`, then `New-ADGroup -Name "Domain Admins" -SamAccountName "da-lookalike" -GroupScope Global -Path "OU=Lab Tests,DC=north,DC=sevenkingdoms,DC=local"`, add a test user, re-run | Test user's `isAdmin` is 0; the group lacks the domain's RID 512 SID |
| OU names do not score | Create `OU=Service Accounts`, a group `Staff` inside it, add a test user | `hasServiceAcct` stays 0 for that user |
| Paged search | With the `north` variables set and the password read again (the run above unsets it), rebuild with `make clean && make CFLAGS="-Wall -Wextra -pedantic -O2 -Isrc -Iinclude -I/usr/include -DACLGUARD_LDAP_PAGE_SIZE=5"`, then run `./aclguard --export-json` and move `aclguard_users.json` to `"$export_dir/north-page5.json"` (the smoke test would rebuild with defaults) | Same user count and flags as `north.json` |
| Ranged `memberOf` | Add one test user to more than 1,500 groups (AD's default `MaxValRange`) with a PowerShell loop | Export completes with every membership collected; a range gap or retrieval failure is a hard error, not partial output |

Revert to the post-provisioning snapshot after the rename, look-alike, OU and ranged tests so later runs start from GOAD's baseline.

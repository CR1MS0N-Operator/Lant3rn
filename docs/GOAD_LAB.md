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

GOAD-Light builds these machines with the `192.168.56` range:

| VM | IP | Role | Domain | ACLGuard base DN |
| --- | --- | --- | --- | --- |
| DC01 (kingslanding) | 192.168.56.10 | Forest root DC | `sevenkingdoms.local` | `DC=sevenkingdoms,DC=local` |
| DC02 (winterfell) | 192.168.56.11 | Child domain DC | `north.sevenkingdoms.local` | `DC=north,DC=sevenkingdoms,DC=local` |
| SRV02 (castelblack) | 192.168.56.22 | Member server (MSSQL, IIS) | `north.sevenkingdoms.local` | - |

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

From the client on the lab network, for the `north` domain:

```bash
make clean && make
export ACLGUARD_LDAP_URI="ldap://192.168.56.11:389"
export ACLGUARD_BIND_DN="CN=lant3rn.reader,CN=Users,DC=north,DC=sevenkingdoms,DC=local"
export ACLGUARD_BASE_DN="DC=north,DC=sevenkingdoms,DC=local"
read -r -s -p "LDAP bind password: " ACLGUARD_BIND_PW; echo
export ACLGUARD_BIND_PW

./tests/ldap_smoke_test.sh
./aclguard --export-json /tmp/north.json   # deprecated legacy export of per-user records
unset ACLGUARD_BIND_PW
```

Repeat with `192.168.56.10` and the root-domain DNs for `sevenkingdoms.local`. The C baseline uses plain `ldap://` simple binds; if a DC enforces LDAP signing, the bind fails with a strong-authentication error. Treat exports as sensitive even in a lab, and delete them when done.

## Checks worth running

Expected results follow from GOAD's published scenarios; record what you observe rather than assuming them.

| Check | How | Expected |
| --- | --- | --- |
| Built-in admin by SID | Audit `north`; find `eddard.stark` (Domain Admins in GOAD-Light) | `isAdmin` is 1, `mitre_attack_id` is `T1078.002` |
| Same-named look-alike | In `north`, `New-ADGroup -Name "Enterprise Admins" -SamAccountName "ea-lookalike" -GroupScope Global -Path "CN=Users,DC=north,DC=sevenkingdoms,DC=local"`, add a test user, re-run | Test user is not flagged admin; the real Enterprise Admins group lives in the root domain |
| OU names do not score | Create `OU=Service Accounts`, a group `Staff` inside it, add a test user | `hasServiceAcct` stays 0 for that user |
| Paged search | Rebuild with a small page size: `make clean && make CFLAGS="-Wall -Wextra -pedantic -O2 -Isrc -Iinclude -I/usr/include -DACLGUARD_LDAP_PAGE_SIZE=5"` | Same user count and flags as the default build |
| Ranged `memberOf` | Add one test user to more than 1,500 groups (AD's default `MaxValRange`) with a PowerShell loop | All memberships collected; no incomplete-retrieval error |

Revert to the post-provisioning snapshot after the look-alike, OU and ranged tests so later runs start from GOAD's baseline.

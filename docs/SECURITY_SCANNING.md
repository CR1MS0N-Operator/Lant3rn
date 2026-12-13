# Deterministic security scanning

Lant3rn is scanned by the estate `secscan` tool: a Go, standard-library-only scanner maintained in [`CR1MS0N-Operator/.github`](https://github.com/CR1MS0N-Operator/.github). The same binary runs locally, in CI, or under any model/agent harness, so the findings do not depend on the model being used.

## CI wiring

The repository scan is [`.github/workflows/security-scan.yml`](../.github/workflows/security-scan.yml). It calls the reusable workflow and pins both:

- the reusable workflow reference, and
- `secscan-ref`, the exact scanner source commit.

Update the two pins together when the estate scanner is intentionally upgraded. Do not change them to a branch name: that makes the result mutable.

The repository configuration is [`.security/secscan.json`](../.security/secscan.json). It currently fails the scan on low severity, uses the scanner defaults for documentation and test paths, and names no baseline. There are no accepted risks.

## Run the same scan locally

Run from the Lant3rn repository root. These commands build the scanner from the commit named by the workflow rather than executing a pre-existing binary:

```bash
set -eu
scan_dir="$(mktemp -d)"
secscan_ref="$(sed -n 's/^[[:space:]]*secscan-ref: *//p' .github/workflows/security-scan.yml | head -n1)"
git clone https://github.com/CR1MS0N-Operator/.github "$scan_dir/src"
git -C "$scan_dir/src" checkout "$secscan_ref"
(cd "$scan_dir/src/secscan" && GOWORK=off go build -trimpath -o "$scan_dir/secscan" ./cmd/secscan)
"$scan_dir/secscan" scan .
```

Exit status is `0` for pass, `1` for findings at or above the configured threshold, and `2` when the scan itself could not run. Treat `2` as a failure to fix, never as a pass. For machine-readable output:

```bash
"$scan_dir/secscan" scan -format json -out secscan-report.json .
```

`secscan-report.json` is scan output and may contain sensitive path or evidence metadata. Do not commit it; the repository ignores `*.json` output except the checked-in scanner configuration.

## Triage rules

For every finding, open the referenced file and classify it as:

1. **Real** — fix the code, configuration or documentation example.
2. **Real with different severity** — record the repository-specific severity in `severity_overrides` with the reason in the pull request.
3. **False positive** — suppress only that line with `secscan:ignore RULE-ID -- reason`, where the reason names the code path or property that makes it safe.

Do not use a suppression to hide a real weakness. Do not add a baseline entry unless the owner explicitly accepts that risk; the estate currently has no accepted risks. After a fix, rerun the scan and confirm the previous fingerprint is gone.

## Current suppression

`src/ldap.c` has one suppression for the plain LDAP scheme string. It is a false positive only because the transport parser uses that string to select mandatory StartTLS before any bind. If the code ever binds over plain LDAP without a successful TLS upgrade, the suppression is invalid and must be removed with the insecure behavior.

The authoritative rule catalog and scanner design notes are in the estate [security-scanning documentation](https://github.com/CR1MS0N-Operator/.github/blob/main/docs/security-scanning.md).

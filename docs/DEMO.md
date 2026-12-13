# CLI demo recording

The repository includes a reproducible terminal recording of the offline mock-mode CLI:

![ACLGuard offline mock-mode demo](../assets/demo/lant3rn-cli-demo.gif)

The recording is generated from real command output. It is not a hand-edited screenshot and it does not use a live LDAP server, credentials, network access, or production-like directory data.

## What the demo covers

The scenario executes these commands in order:

```bash
./aclguard --version
./aclguard --mock status
./aclguard --mock alerts --recent
./aclguard --mock correlate --attack kerberoasting
./aclguard --mock analyze --incident latest
./aclguard --mock metrics --throughput
./aclguard --mock correlate --attack privilege_escalation --json
```

It demonstrates:

- the C v2.0.0 “Purple” version identity;
- text and JSON output shapes;
- fixture-backed alert, incident, correlation, and metrics views;
- the offline evaluation path documented in the [usage guide](USAGE.md).

It does not demonstrate live LDAP collection, risk scoring from real `memberOf` evidence, transport security, detection accuracy, or performance. Those limitations are inherent to mock mode; see [ADR 0005](adr/0005-mock-fixtures-for-offline-demo.md).

## Regenerate the recording

Dependencies: the normal C build requirements plus a Go toolchain. The recorder uses only the Go standard library and an embedded public-domain bitmap font; it does not need Pillow, ImageMagick, ffmpeg, or a host font package.

From the repository root:

```bash
go run scripts/record_demo.go --print-sha256
```

The script runs `make -s` by default, executes the fixed mock-mode scenario, renders the terminal frames, and writes `assets/demo/lant3rn-cli-demo.gif`. To reuse an existing binary without rebuilding:

```bash
go run scripts/record_demo.go --no-build --print-sha256
```

## Reproducibility properties

`../scripts/record_demo.go` is intentionally deterministic for a matching checkout and rendering toolchain:

- fixed terminal dimensions, embedded bitmap font, colors, frame timing, and command sequence;
- real stdout captured from the local `./aclguard` binary;
- no wall-clock timestamps introduced by the renderer;
- no network access or credential use;
- no fixture mutation.

The mock fixture contents are part of the input. If a fixture changes, the recording output should change. The recorder does not run `scripts/simulate_kerberoasting.py`, so it does not rewrite the fixtures the way the offline smoke test can.

A quick reproducibility check is to render twice and compare hashes:

```bash
go run scripts/record_demo.go --print-sha256
go run scripts/record_demo.go --no-build --print-sha256
```

The printed hashes should match when nothing relevant changed. Because the font is embedded in the recorder, host font packages do not affect the bytes. A different future Go GIF encoder implementation could theoretically change exact bytes while leaving the terminal content unchanged; review the visual diff rather than treating that kind of toolchain difference as a functional failure.

## Updating the embedded demo

1. Edit the scenario or renderer in `scripts/record_demo.go` only when the CLI output or documentation goal changes.
2. Regenerate `assets/demo/lant3rn-cli-demo.gif`.
3. Inspect the GIF end-to-end for readability and truncation.
4. Run `make test` and the verification commands in [docs/README.md](README.md#verification-expectations-for-doc-changes).
5. Commit the script, asset, and documentation update together as docs/demo work.

Do not record live LDAP output for the embedded README demo. If a live lab walkthrough is later needed, make it a separate redacted artifact and follow [SECURITY.md](../SECURITY.md).

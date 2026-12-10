# piv-gitsign

Pure-Go **Git commit and tag signing** (`gpg.format = x509`) using any
SP 800-73-5 **PIV** smart card — no GnuPG, no `gpgsm`, no OpenSSL, and no cgo.

Built on [`smartcard-go/piv`](https://github.com/smartcard-go/piv),
[`smartcard-go/cms`](https://github.com/smartcard-go/cms),
[`smartcard-go/pcsc`](https://github.com/smartcard-go/pcsc), and
[`smartcard-go/clikit`](https://github.com/smartcard-go/clikit).

## Features

- **Drop-in `gpg.x509.program`**: transparently handles Git's `git commit -S`, `git tag -s`, `git verify-commit`, `git verify-tag`, and `git log --show-signature` invocations using standard CMS `SignedData` (`-----BEGIN SIGNED MESSAGE-----`) and `[GNUPG:]` status-fd lines.
- **Works with any SP 800-73-5 PIV card**: signs with slot `9C` (Digital Signature) by default (configurable via `--slot` or `user.signingKey`).
- **Multi-reader smart card support**: select a reader explicitly with `-r`/`--reader` / `PIV_GITSIGN_READER` / config file, OR let `piv-gitsign` automatically locate the matching PIV card across multiple attached readers using Git's `user.signingKey` (certificate fingerprint, email, or Common Name).
- **Terminal & GUI/IDE PIN prompts**: reads PINs securely from `/dev/tty` (or Windows console) even when Git pipes commit data on stdin, with automatic Assuan `pinentry` fallback for VS Code / JetBrains / Git GUIs, and resets the card immediately after signing.
- **Full X.509 verification**: validates CMS signatures, X.509 certificate chains (system roots or `--roots` / `PIV_GITSIGN_ROOTS`), optional intermediate bundling (`--intermediates`), and optional CRL/OCSP revocation checks.

## Quick Start

```bash
# Install
go install github.com/smartcard-go/piv-gitsign@latest

# Inspect connected PIV readers and signing certificates
piv-gitsign readers

# Print (or --apply) recommended Git configuration
piv-gitsign setup --global --apply

# Export your slot 9C signing certificate (e.g. for GitHub/GitLab or trust stores)
piv-gitsign cert -o signing-cert.pem

# Sign and verify commits and tags normally with Git
git commit -S -m "Signed with PIV"
git verify-commit HEAD
git log -1 --show-signature
```

## Configuration

Non-secret defaults can be placed in `~/.config/piv-gitsign/config.yaml` (or
`.toml` / `.json`). Secret keys (`pin`, `puk`, `private_key`, etc.) are refused
in config files.

```yaml
reader: "YubiKey"
slot: 9c
hash: sha256
roots: /path/to/corporate-root-ca.pem
intermediates: /path/to/intermediate-ca.pem
pinentry: pinentry-mac
```

Inspect active settings with `piv-gitsign config show`.

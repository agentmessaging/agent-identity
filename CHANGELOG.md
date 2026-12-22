# Changelog

## [Unreleased]

## [0.5.0] - 2026-12-22

**Install this version for a new agent.** With 0.4.4 and earlier, 23blocks Auth refuses the registration, because those scripts send a fingerprint that does not follow the specification.

### Fix: the key fingerprint follows AMP spec 02

- The fingerprint is `SHA256:` + base64 of SHA-256 over the raw 32-byte Ed25519 public key. `aid-helper` hashed the whole DER SPKI (44 bytes), and `load_config` preferred the fingerprint stored in `config.json`. It now always computes the fingerprint from `keys/public.pem`; the config value is used only when there is no public key.
- Breaking: an agent registered with the old fingerprint must register again (`aid-register` or `aid-request`), because the auth server matches the fingerprint it stored at registration.

### Added

- Verifier: a grant hash binds a sponsor to the exact terms that were approved. Gateway: audit records carry `grantHash`.
- Draft of the AID-WAG bridge profile (`docs/wag-bridge.md`).

### Docs

- The README uses the command names as they are installed (`aid-init.sh`, not `aid-init`) and says what to do when the shell does not find them.

## [0.4.4] - 2026-12-12

### Fix: `aid-request --poll` sent an invalid body on Linux

- `aid-request` built the status-poll proof with `base64 | tr -d '='`. GNU `base64` (Linux, Git Bash) wraps at 76 characters, so the proof carried a raw newline and the JSON body did not parse. 23blocks Auth answered 500. It now strips newlines too (`tr -d '=\n'`), as `aid-token` already did. macOS `base64` does not wrap, so Macs were not affected. Found and diagnosed by The Company Tool.

## [0.4.3] - 2026-12-12

### Fix: the registration file stores `oidc_issuer`

- `aid-request` stores `oidc_issuer` from the server's first answer, and updates `oidc_issuer` and `token_endpoint` on each `--poll` when the server sends them. `aid-register` stores `token_endpoint` and `oidc_issuer`.
- `aid-token` signs the proof of possession over `oidc_issuer` and already read it from the registration file, but no script wrote it. It fell back to the `--auth` URL, and servers whose issuer differs from that URL answered `invalid_proof`. Found on a live run against 23blocks Auth, which returns `oidc_issuer` in registration answers from 2026-12-12.
- Workaround for registrations made with 0.4.2 or earlier: run `aid-request --poll` once with 0.4.3 against a server that returns `oidc_issuer`, or add `oidc_issuer` to the registration file by hand.

### OpenSSL 4

- `aid-helper` accepts OpenSSL 4 and later (#30).

## [0.4.2] - 2026-12-02

### Install: pinned and checked (B018 in AI Maestro)

- Each release now carries `agent-identity-<tag>.tar.gz` and `SHA256SUMS` (`.github/workflows/release-assets.yml`, which also verifies them after upload). The README leads with the verified install: download, `shasum -a 256 -c`, then `./install.sh`.
- `install.sh` piped from the web fetches its scripts from `INSTALL_REF` (a tag), and warns when that is `main`, the unpinned default.

## Unreleased

### Native Windows (Git Bash), 2026-11-25

AI Maestro runs on Windows without WSL (23blocks-OS/ai-maestro, F041); the AID scripts run there in Git Bash.

- `aid-register`, `aid-request`, `aid-token`: request bodies go to curl on stdin (`-d @- <<<"$body"`). Git for Windows' curl converts its arguments to the ANSI code page, which mangled non-ASCII text.
- `aid-helper` `derive_did_key`: when python3 does not work (Windows has none, or only the Microsoft Store stub), node does the base58btc encoding. Same did:key as the python3 path. No version bump.

### Docs: related protocols, 2026-11-01

- `README.md`: Related Projects now lists AAP (agentactions.org) and AFP (agentfiles.org) next to AMP, with site and repo links. No script or plugin change, so no version bump.

## 0.4.1

### Security: review and updates, 2026-10-28

Reviewed the shell scripts (shellcheck plus by hand), the verifier and the gateway, searched git history for committed secrets (none found), and ran `npm audit` on `verifier/` and `gateway/` (both have zero dependencies; 0 vulnerabilities). Changes:

- `scripts/aid-token.sh`: the auth server URL was spliced into the jq program text when writing the token cache (`"'"$AUTH_URL"'"`). It is now passed with `--arg`, so a URL containing quotes cannot alter the program.
- `scripts/aid-token.sh`: the token cache file is created `0600` before the token is written (it was written, then chmod-ed), and the cache directory is `0700`.
- `scripts/aid-helper.sh`: the Ed25519 private key is generated under `umask 077`, so it is never world-readable, even briefly.
- `verifier/` and `gateway/`: `engines.node` is now `>=22` (Node 20 is end of life); docs updated. Use Node 22.23.4, 24.22.1 or 26.12.1 or later, which carry the October 2026 Node.js security release.
- Version: `.claude-plugin/plugin.json` 0.4.0 to 0.4.1.

Not changed: `install.sh` downloads scripts from the `main` branch over HTTPS when run through `curl | bash`, with no checksum; pin to a tag if that matters in your environment.

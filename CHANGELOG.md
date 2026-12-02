# Changelog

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

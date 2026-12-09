# Security Audit

- **Last audit:** 2026-12-09 (AI-assisted, Claude, iterative loop)
- **Audited commit:** 00e088b46e9b41fe29e1218bf1954b2435807bb7
- **Result:** clean with accepted risks
- **Method:** see AUDIT-PROMPT.md template (checklist + fix-until-clean loop)

## Findings fixed
| # | Severity | Area | Summary | Fix commit |
|---|----------|------|---------|------------|
| 1 | Low | Open redirect | The optional reverse-proxy `redirect_listen` HTTP port redirected to `https://<any Host header><path>`. It now redirects only the proxy's base domain, names under it and configured hosts, and answers 421 otherwise (cmd/shepherd/reverseproxy.go). Test added. | 00e088b |
| 2 | Low | AuthN | If a portal `Server` were ever built with an empty token, an empty `Bearer ` header or empty login token would have matched it. Both paths now refuse an empty token (a token is always generated on first run, so this is defence in depth). Test added. | 00e088b |
| 3 | Low | CI | All GitHub Actions (checkout, setup-go) pinned to commit SHAs. | 00e088b |

## Release signing key (checked as asked)
- The Ed25519 release private key is **not** in the repository or its history. Checked across all 392 commits on every branch: no `release.key`/key files ever added; no PEM private key blocks other than fabricated test fixtures; and every base64/hex token of key length (3053 candidates) was tested by deriving its public key and comparing against `update.ReleasePublicKeyB64` (no match). `.gitignore` does not list `release.key` (see owner action). CI reads the key only from the `SHEPHERD_SIGNING_KEY` secret in `scripts/sign-release` and never writes it to disk.
- Self-update verifies the Ed25519 signature over SHA256SUMS, then the archive checksum, before applying (internal/update).

## Checked and clean
- gitleaks over full history: 5 hits, all test fixtures (RFC 8291 Web Push vectors, a WebSocket handshake key, an unrelated variable name).
- govulncheck: no vulnerabilities. go vet and the full `go test ./...` pass. gosec reviewed: G304/G115 are internal paths/size conversions; InsecureSkipVerify is per-host opt-in (reverse proxy, UniFi) or intentional for the TLS vulnerability probe.
- Portal: constant-time token compare, strict cookies, X-Shepherd header on state changes, CSP, PIN lockout/revoke, textContent-only UI, web-push endpoint SSRF validation with DNS pinning.

## Accepted risks (do not re-raise)
- `deploy/docker/compose.yaml` root-in-container with a minimal capability set and read-only filesystem; the repo-root testbed compose publishes AdGuard (:3002) and Uptime Kuma (:3001) on all interfaces for a LAN-only NAS.
- The vulnerability signature feed (`feeds/vulnscan.json`) is fetched over HTTPS from GitHub without a signature of its own; a hostile feed can only cause false or missed vulnerability findings, not code execution.
- `scripts/firewalla-install` verifies the release tarball against SHA256SUMS fetched from the same release over TLS, but not the Ed25519 signature (Firewalla images may lack a tool that can).
- Test fixtures use RFC 1918 and `example.ts.net` placeholder addresses.

## Owner action required
- Optional: add `release.key` (and `*.key`) to `.gitignore` so the private key can never be staged by accident (not changed here because it is repo policy).
- Optional: sign `feeds/vulnscan.json` with the release key and verify it in the feed updater (a feature, not a fix).
- Commits from this audit carry `[ci skip]` so no beta release was published; the next normal push to main will publish a beta as usual.

## History
| Date | Commit | Passes | Result |
|------|--------|--------|--------|
| 2026-12-09 | 00e088b | 2 | clean with accepted risks |

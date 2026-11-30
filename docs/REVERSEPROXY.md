# Reverse proxy: other services, through Shepherd

`[reverseproxy]` lets Shepherd do the job a separate reverse-proxy manager does today: own an HTTPS
listener, terminate TLS for every configured hostname with a real certificate, and forward each request
(WebSockets included) to the backend set for that name. It is the main piece of
[ROADMAP.md](ROADMAP.md) step 18 ("Access") after [TLS.md](TLS.md), and like that step it is additive and
off by default. The package is `internal/reverseproxy`; the wiring is `cmd/shepherd/reverseproxy.go`.

This page is also meant to be read **before** a live cutover. The section
[Before you point real traffic at this](#before-you-point-real-traffic-at-this) is the checklist.

## What it does

- **One listener, many names.** A request arriving on `reverseproxy.listen` is matched by its `Host`
  header (any case, with or without a port or trailing dot) against the proxy hosts configured in the
  portal, and forwarded to that host's `target_scheme://target_host:target_port`. Path, query, method,
  body and headers are passed through untouched.
- **A name nobody configured gets a plain 404** from the proxy itself, as does a host that is switched
  off. It never falls through to the portal or anything else, so a typo or a removed host cannot expose
  Shepherd's own admin page under another name. The portal is not served on this listener at all; if you
  want it here too, add a host pointing at `portal.listen` like any other backend.
- **Backends may be `http` or `https`.** Some services terminate TLS themselves and only listen for HTTPS;
  a reverse-proxy manager supports both, so this does too.
- **WebSockets work**, and are tested end to end (see [WebSockets](#websockets-and-how-they-were-verified)).
- **Streaming is not buffered.** Server-sent events, long polls and chunked responses are flushed as they
  arrive; video ranges and large uploads stream through without size limits or timeouts.
- **Edits take effect on the next request.** Adding, changing, disabling or removing a host in the portal
  needs no restart.

### Headers a backend sees

| Header | Value | Why |
|---|---|---|
| `Host` | the public name the client asked for | what a reverse-proxy manager passes too, and what apps use to build their own links and check `Origin` |
| `X-Forwarded-For`, `X-Real-IP` | the client's own address | set, never appended to: this listener is the edge, so a client-supplied chain is not trusted |
| `X-Forwarded-Proto` | `https` | the client's connection was TLS |
| `X-Forwarded-Host` | the public name | |
| `X-Shepherd-Proxy` | a random marker for this process | detects a host pointed back at the proxy itself (answered with 508 instead of forwarding forever) |

Any `X-Forwarded-*` header the client sent is dropped before these are set.

## Configuration

```toml
[reverseproxy]
enabled = false
listen = ":8443"                # binding 443 is your call, not a default
redirect_listen = ""            # e.g. ":80" once your deployment can bind it; 301s to https:// when set
domain = ""                     # e.g. "example.com" -> certificate for *.example.com
email = ""                      # optional; Let's Encrypt expiry-notice contact
cloudflare_api_token = ""       # read-once seed: the token lives in the portal (below)
cloudflare_api_token_file = ""  # e.g. "/etc/shepherd/cloudflare-api-token"
```

- **`listen`** defaults to `:8443`, deliberately not 443. Taking port 443 over from the proxy you run
  today is a cutover you make on purpose (and binding a port below 1024 needs root or
  `CAP_NET_BIND_SERVICE` on Linux; a container port mapping such as `443:8443` is another way). If the
  address is already taken, Shepherd refuses to start with a clear `reverseproxy:` error rather than
  half-starting. It must differ from `tls.listen` when both are on.
- **`domain`** is the zone the certificate covers: `example.com` (or `*.example.com`, the same thing)
  gets a certificate for `*.example.com`. Required when enabled.
- **The Cloudflare token is not configured here any more**: it is the shared DNS provider token set in the
  Proxy tab ([below](#the-dns-provider-token)). `cloudflare_api_token`/`cloudflare_api_token_file` are
  read-once seeds for it, exactly as in `[tls]`.

**The hosts are not in this file.** They are added, edited, switched off and removed in the portal's
**Proxy** tab (or over the API below) and persisted to `<data_dir>/reverseproxy.json` (mode 0600). This
follows the `geoblock.json` precedent rather than `upstreams.json`'s: nothing is seeded from
`shepherd.toml`, and nothing is written until the first edit. The hosts are live deployment details, the
kind of thing a config file that may end up in a repository should never carry, and the portal is the
place the project wants all of this managed from. The host list can be edited whether or not the
listener is on, so every host can be lined up before `enabled` is flipped.

A `reverseproxy.json` that cannot be read or validated stops startup instead of being replaced with an
empty list, so a later edit can never silently overwrite the hosts that were there.

### The DNS provider token

Every certificate Shepherd requests — this wildcard and `[tls]`'s own — publishes its DNS-01 challenge with
**one** DNS provider credential: the API token for the zone. It used to be two config fields (one in each
section) for what is one credential on one zone; it is now a single entry set from the Proxy tab's **DNS
provider** card, kept in `<data_dir>/secrets.json` (mode 0600; `internal/secrets`, the same persistence
shape as `reverseproxy.json`, and the same honest limit: file permissions are the whole protection, no
encryption at rest).

- **Write-only.** The card and the API only ever say whether a token is set, where it came from
  (`portal` or `shepherd.toml`) and when it changed. The field is always empty; pasting a new token replaces
  the old one.
- **Checked before it is saved.** The token is tried against Cloudflare with the same read-only zone lookup
  issuance makes (`tlscert.CloudflareProvider.Verify`; nothing is created or deleted): for each name an
  enabled feature will issue for (`*.<domain>` here, `tls.hostname` for `[tls]`), it must authenticate and
  see the zone that name lives in; with neither feature on yet, it must authenticate and see at least one
  zone. A token that fails is refused with Cloudflare's own reason (HTTP 422) and the working one stays.
- **No restart.** Issuance reads the token at every attempt, and a save makes each certificate manager
  check at once, so a wildcard that was waiting on a token is requested within seconds. Turning
  `[reverseproxy]` on or off is still config and still needs a restart.
- **Room for other providers, but only Cloudflare today.** The stored record has a `provider` field
  (`"cloudflare"`) so another provider can be added without changing the file or the API; nothing else
  is implemented.
- **Upgrading.** `[tls]`/`[reverseproxy]`'s `cloudflare_api_token` and `cloudflare_api_token_file` are
  read-once seeds, the `[[lists]]` precedent applied per secret: the first start without a portal-managed
  token imports whichever is set (`[tls]`'s if both are set and differ, with a log line naming the
  conflict); after that they are ignored, with a startup line when they differ from the portal's value. A
  token file that cannot be read at that moment is retried at the next start. Clearing the token in the
  portal is remembered, so `shepherd.toml` never brings it back. With no token at all, `[reverseproxy]`
  still starts: the listener is up, handshakes fail, and the log and the Proxy tab say a token is needed.

### Portal API

All behind the portal token, every change needs `X-Shepherd: 1`:

| Route | Does |
|---|---|
| `GET /api/reverseproxy` | `{enabled, listen, wildcard, certificate: {names, not_after} \| null}` |
| `GET /api/reverseproxy/hosts` | `{hosts: [...]}`, sorted by domain |
| `POST /api/reverseproxy/hosts` | add `{domain, target_scheme, target_host, target_port, skip_tls_verify, enabled}`; `enabled` defaults to true, the id is assigned |
| `PUT /api/reverseproxy/hosts/{id}` | replace a host's fields; leaving `enabled` out keeps its current value |
| `DELETE /api/reverseproxy/hosts/{id}` | remove it; its name answers 404 from the next request on |
| `GET /api/dns-provider` | `{provider, configured, source, updated_at, used_by, providers}` — never the token |
| `PUT /api/dns-provider` | `{provider, api_token}` (provider defaults to `cloudflare`): checked, then saved and applied; 400 for a malformed token, 422 when Cloudflare refuses it (nothing saved) |
| `DELETE /api/dns-provider` | clear the token (remembered: `shepherd.toml` will not re-import it) |

400 for an invalid definition, 409 for a domain another host already uses, 404 for an unknown id, 500
when the file could not be saved (and nothing changed).

## Why one wildcard certificate

Three designs were possible:

1. **A certificate per host**, issued and renewed separately. Every new host would mean a new ACME order,
   a new DNS-01 round trip, its own renewal schedule and its own failure mode, and the listener would
   need SNI-based selection across a changing set of certificates. That is most of the moving parts a
   reverse-proxy manager has, for no benefit on a zone you control.
2. **A small set of certificates chosen by SNI.** More general (it could mix zones), but it still needs
   per-certificate lifecycle management and a UI for it.
3. **One wildcard certificate, `*.<domain>`.** One order, one renewal loop, one file, and it covers every
   current and future host under the domain with zero per-host certificate work. Let's Encrypt only
   issues wildcards over DNS-01, which is exactly the flow `internal/tlscert` already runs against
   Cloudflare for `[tls]`.

This uses (3). `tlscert.Obtainer` already handled a wildcard order; a test now proves the CSR and the
challenge for `*.example.com` (the challenge TXT record goes at `_acme-challenge.example.com`, and the
code also drops a stray `*.` if a CA ever echoes one back). The certificate, its key and its own ACME
account key live in `<data_dir>/reverseproxy/tls/`, separate from `[tls]`'s `<data_dir>/tls/`, so neither
feature can overwrite the other. Renewal, caching and the "never block startup on Let's Encrypt or
Cloudflare" behavior are `[tls]`'s, shared through `startCertManager`; see [TLS.md](TLS.md#renewal).
`[tls]` itself is unchanged.

**The certificate also covers the bare base domain itself.** A pure `*.example.com` wildcard is valid for
`jellyfin.example.com` but never for `example.com` itself — a real surprise the first live cutover hit
directly (a host pointed at the bare apex domain, a legacy service predating any subdomain convention).
Rather than live with that gap, the same order also asks for the bare base domain as a second name
(`Obtainer.ExtraHostnames`): one ACME order, two authorizations, one certificate whose SANs are
`["*.example.com", "example.com"]`. A test proves both the CSR and the issued leaf cover both forms, and
that a host pointed directly at the bare base domain actually gets served, not just a startup warning.

**What this one certificate still does not cover**, and the portal flags with a badge:

- **Exactly one label beyond the base.** `*.example.com` (plus the base domain itself, see above) is
  valid for `jellyfin.example.com` and `example.com`, but **not** for `a.b.example.com`. If your hosts are
  all `name.home.example.com`, set `domain = "home.example.com"`.
- **One zone.** Hosts under two different domains cannot share one wildcard; that would need design (2).

## Backend certificates

A request to an `https` backend verifies the backend's certificate by default, against the system roots
and the backend's address as written (`target_host`). Backends on loopback or the LAN rarely have a
certificate that passes that (self-signed, or issued for a name rather than `127.0.0.1`), so each host has
an explicit **"Accept any backend certificate"** switch (`skip_tls_verify`). A typical reverse-proxy
manager never verified backends at all; here the trade-off is per host and visible (the row is badged
"Backend not verified"). A host with verification on and an untrustworthy backend certificate fails
closed with a 502.

## WebSockets, and how they were verified

Forwarding uses `net/http/httputil.ReverseProxy`, which since Go 1.12 handles `Upgrade` requests by
completing the handshake with the backend, hijacking both connections and copying bytes in each
direction. Rather than take that on faith, `internal/reverseproxy/websocket_test.go` proves it with
nothing but the standard library (no WebSocket module added to `go.mod`): a backend that hand-implements
the RFC 6455 handshake and framing on a hijacked connection, behind the proxy served over real TLS with
HTTP/2 offered, and a raw TLS client that negotiates `http/1.1` the way a browser does for a WebSocket.
Each test checks:

- the `101 Switching Protocols` handshake, including a correct `Sec-WebSocket-Accept`;
- a message the backend pushes **first, unprompted** (backend to client with nothing to reply to, the way
  Jellyfin and Immich push live updates);
- several echoed text frames and one 70 KB binary frame each way (the 64-bit length form);
- that client frames arrive at the backend still masked (passed through untouched);
- the close handshake, and the backend hanging up reaching the client as end-of-stream;
- that the backend saw the public `Host`, `Origin`, `X-Forwarded-Proto: https` and the client address.

This runs against both an `http` and an `https` backend, and `cmd/shepherd`'s tests repeat a handshake
and echo through the real listener started by `run()`, with the host added over the portal API. Removing
the `Upgrade` header in the proxy's rewrite makes these tests fail, so they test what they claim.

Two details that matter for WebSockets: the transport to backends speaks **HTTP/1.1 only** (an HTTP/2
connection cannot carry a classic upgrade), and the listener does **not** advertise HTTP/2's extended
CONNECT, so browsers open WebSockets over HTTP/1.1 while ordinary requests still use HTTP/2. Go keeps
extended CONNECT off by default; do not run Shepherd with `GODEBUG=http2xconnect=1`.

## Per-host access: who may reach a name

Each host has an optional **allow list**, set in the Proxy tab's "Who may reach it" field or as
`allow` on the host's API body: addresses, prefixes like `192.0.2.0/24`, and the word `local`,
which stands for every network this machine has an address on plus loopback and Tailscale's own
IPv4 and IPv6 ranges, read fresh on every check so a new interface address counts at once. Entries are canonicalised on save (`192.0.2.7` becomes `192.0.2.7/32`,
prefixes are masked, duplicates dropped). An empty list means anyone who reaches the listener,
which is what a reverse-proxy manager does by default and what every existing host keeps.

A request from outside the list gets a plain **403** from Shepherd itself, before anything is
forwarded, and the server log records the host name and the client address, **at most once per
client per minute** so a scan does not flood it. The check is by the connection's own source
address, never by an `X-Forwarded-For` header, because this listener is the edge.

`hsts` on a host adds `Strict-Transport-Security: max-age=2592000` (30 days, this name only, no
`includeSubDomains`, no preload) to every response served over HTTPS, so a browser that has seen
the name once refuses plain http for it afterwards. Off by default: it is a promise the owner makes
for a month, and a name moved back to plain http before then is unreachable from those browsers.

## Limits: what this does not do yet

A straight migration from a reverse-proxy manager **may lose per-host features that manager had**. This
proxies a name to one backend, and that is all. Not built:

- **Access control is by source address only** (the per-host allow list below): no HTTP basic auth,
  client-certificate auth or single sign-on, and no denylists.
- **No custom per-host configuration**: no extra headers, no custom locations (sending one path to a
  different backend), no rewrites, no "advanced" free-form server config, no caching, no "block common
  exploits"-style filtering, no per-host body size limits or timeouts.
- **`redirect_listen` only redirects; it does not terminate anything on port 80, and it is off by
  default** — like `listen` itself, which defaults to `:8443` and never `:443`, binding a port below
  1024 needs a capability (`CAP_NET_BIND_SERVICE`, or root) a fresh install does not have, so nothing
  tries to bind one until the owner says so. When set, it answers every request with a permanent
  redirect to the same host and path over https: 301 for GET and HEAD, 308 for anything else so the
  method and body survive (no per-host matching — unknown names get redirected too, same as nginx's
  typical catch-all). HSTS is per host and off by default (below).
- **No per-host certificates, no custom (uploaded) certificates, no second zone.**
- **No TCP/UDP stream forwarding, redirection hosts or dead-host pages**: HTTP(S) proxy hosts only.
- **No access log.** Backend failures are logged by host name only (never the path or query, which can
  carry tokens); successful requests are not logged.
- **No import from an existing proxy manager.** Hosts are entered by hand in the Proxy tab (the backend
  field accepts the `http://127.0.0.1:8096` form such managers display).
- **Enabling still means editing `shepherd.toml`**: `enabled`, `domain` and `listen` are config, as for
  `[tls]`. The hosts and the DNS provider token are portal-managed.
- **No upstream proxy trust.** `X-Forwarded-For` is the direct client. If something is ever put in front
  of this listener (a tunnel, another proxy), backends will see that hop's address, not the real client.
- **Shutdown does not wait for WebSockets.** A Shepherd restart drops every open socket (clients
  reconnect) and briefly interrupts every proxied service.

## Before you point real traffic at this

Read this before moving DNS or port 443 over. It is the honest list.

1. **Inventory every host in the proxy you run today**, including anything beyond "name → scheme, host,
   port": access lists, auth, custom locations, advanced config, per-host certificates, forced-SSL or HSTS
   toggles, streams. Each of those is listed under [Limits](#limits-what-this-does-not-do-yet) and will
   **not** carry over. Decide per host whether losing it is acceptable before moving that host.
2. **Check every name fits the wildcard**: one label directly under `domain`. The Proxy tab badges any that
   do not; Shepherd also logs them at startup.
3. **Add the hosts in the Proxy tab** while the listener is off or still on `:8443`, and turn on "Accept any
   backend certificate" for `https` backends that use a self-signed certificate (the old proxy almost
   certainly never verified them; with verification on they will answer 502).
4. **Check the DNS provider token in the Proxy tab** reads "Token set" (a deployment that had
   `cloudflare_api_token_file` set before this version imported it on its first start, labelled "Imported
   from shepherd.toml").
5. **Enable `[reverseproxy]` on a spare port first** (`:8443`), restart, and confirm the certificate
   arrives: the log says `reverseproxy: certificate for *.<domain> is valid until ...` and the Proxy tab's
   listener card turns green. This is the first time a **wildcard** is requested from the real Let's
   Encrypt and Cloudflare; see [What is verified](#what-is-verified-and-what-is-not).
6. **Test every service on the spare port** without touching DNS, for example
   `curl --resolve jellyfin.example.com:8443:<shepherd-address> https://jellyfin.example.com:8443/`, or a
   hosts-file entry and a browser. For each one: sign in, use the live-updating parts (WebSockets), upload
   something large, seek in a video, and watch for 502s in the Shepherd log.
7. **Update backends that trust their proxy by address.** Apps that read `X-Forwarded-For` only from known
   proxies (Home Assistant's `trusted_proxies`, Jellyfin's known proxies, and similar) must list the
   address Shepherd connects to them from. If the old proxy ran on the same host and connected over
   loopback, that may already match; check, do not assume.
8. **Set `redirect_listen = ":80"` if you want port 80 to redirect** (off by default; needs the same
   bind capability `listen` itself needs for `:443`).
9. **Cut over with a rollback ready.** Stop the old proxy (freeing 443), set `listen = ":443"` (with the
   privilege to bind it), restart Shepherd. Leave the old proxy's configuration and certificates in place:
   rolling back is setting `listen` back, restarting Shepherd and starting the old proxy again.
10. **Remember what changes operationally.** Shepherd becomes the single point of failure for every proxied
   service, and every Shepherd restart or upgrade interrupts all of them for a moment. Watch the
   certificate's renewal (it starts 30 days before expiry; the Proxy tab warns when fewer days remain).

## Service alerts

With the proxy on and [alarms](ALARMS.md) enabled, Shepherd tells you when something it serves
breaks. There is nothing to set up.

**Services.** Once a minute Shepherd asks each enabled host's backend for `/`, connecting the way
the proxy does (the same certificate checking, the public name as `Host`). Any answer counts as up,
including a sign-in page, `404` or `500`. No answer, or `502`, `503` or `504`, counts as a failure.

| Rule | So that |
|---|---|
| Down after 5 failed checks in a row, about five minutes | a restart or an update says nothing |
| Back after 2 good checks in a row | a service restarting in a loop is one outage |
| Services that go down in the same check share one alarm | one machine stopping is one message |
| Only a service that has answered is watched | one that was already down, or was never started, says nothing |

You get `service-down` once per outage and `service-recovered` when services answer again. The
first is resolved when everything in it is back. Removing a host, switching it off or changing its
target ends its watch without a recovery message. What is watched is kept in `services.json` in the
data directory, so a restart neither repeats an alarm nor forgets one.

**Limits.** The check goes from Shepherd to the backend. It does not test your DNS record, or the
path from a device to the proxy. A backend that answers `/` while the rest of it is broken counts as
up.

**Certificates.** The proxy's wildcard and the portal's [TLS](TLS.md) certificate are renewed from
30 days before they expire. If one has under 21 days left, renewal has been failing: you get
`certificate-expiring` once, once more as critical under 7 days, and it is resolved when a renewed
certificate is in place. A first certificate that was never issued is not covered; the Proxy screen
and the log show that.

Switch any of these off, or choose their channels, in the alarm preferences.

## What is verified, and what is not

**Verified by tests (no real network beyond loopback):** host matching and normalization; routing,
404s for unknown and disabled hosts, and transport choice per host; path, query, body, `Host` and
`X-Forwarded-*` handling against a real `httptest` backend through a real TLS front door with HTTP/2
offered; https backends with verification passing, failing closed, and skipped; 502 for a dead backend;
loop detection; unbuffered streaming; WebSockets end to end as described above; wildcard CSR and
challenge naming against a fake ACME client; `cmd/shepherd` starting the listener with a fake ACME client
and DNS-01 provider, failing fast on a taken port, never blocking on an unreachable CA, and carrying a
WebSocket through `run()` with the host added over the portal API; the portal API's CRUD and error
mapping; the Proxy tab's pure logic. The shared DNS provider token: the store's atomic 0600 saves and
seed-once rules; the API's write-only answers, its refusal of a token the (fake) Cloudflare rejects, and that
a refused token leaves the working one in place; `[tls]` and `[reverseproxy]` both publishing challenges with
the portal's token (the fake Cloudflare checks the bearer); a token saved after startup being used at once;
and the upgrade path through `run()` — an existing data directory whose `shepherd.toml` names a
`cloudflare_api_token_file` gets its wildcard issued with that token, and a second run with the file changed
still uses the imported one. The Proxy tab was also exercised by hand in a browser against a
loopback-only development instance, at phone and desktop widths.

**Verified live, against a real deployment, following the checklist above:** a real wildcard certificate
(covering the base domain too, per the ExtraHostnames fix) issued against a live Cloudflare zone and a
real Let's Encrypt account; a dozen real services imported from an existing reverse-proxy manager and
checked one by one on a spare port before cutover; a real browser-equivalent WebSocket handshake
(`101 Switching Protocols`) against a live backend that genuinely depends on it; and a real cutover of
port 443 away from that manager, with several of the real services confirmed working on the actual
hostnames afterward.

**Still not verified:** the portal's token check against the real Cloudflare API (its read-only zone lookup
is the same call live issuance already makes, but the check itself has only met a fake); throughput or latency under real sustained load compared to the proxy it
replaced; a real backend's self-signed certificate with `skip_tls_verify`; the handful of services that
were already stopped at cutover time (their routes are configured and should work the same way once
they are running again, but that is a claim, not yet a check); and `redirect_listen`'s 301 against a
real browser rather than a direct HTTP client.

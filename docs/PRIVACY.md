# What Shepherd connects to

Shepherd has no accounts and no telemetry, and it sends nothing to its developer. Your devices, lookups and history stay
on the machine it runs on. A few features need something from the internet. This page lists every connection a fresh
install makes, and the setting in `shepherd.toml` that turns it off.

Every service below sees your home's public IP address, as any website does. Only your DNS upstreams see what you look up.

| What | Where | When | Turn it off |
|---|---|---|---|
| Answers for your devices | the DNS upstreams you choose | on a lookup that is not cached | it is what Shepherd does; you pick who answers |
| Blocklists | `raw.githubusercontent.com`, and the address of any list you add | once a day | remove the list, and for the built-in one also set `no_default_lists = true` |
| Map data | `download.db-ip.com` | once a month | `[map] enabled = false` |
| Your home's public address, for the map | a DNS question to Cloudflare (`1.1.1.1`), or Google or OpenDNS if that fails | every 6 hours | `[map] auto_home = false`, or set your home in the portal |
| Threat lists | `raw.githubusercontent.com`, `feodotracker.abuse.ch`, `www.spamhaus.org` | every 6 hours | `[threats] enabled = false` |
| Known vulnerabilities | `raw.githubusercontent.com` | every 6 hours | `[vulnscan] feed_url = ""` |
| Updates | `api.github.com` | once a day; a check downloads nothing | `[update] enabled = false` |
| Whether IPv6 works | a connection to Cloudflare, Google or Quad9, with nothing sent | every minute | always on; it decides whether IPv6 answers are safe to give |

These run only after you set them up: a certificate from Let's Encrypt (with Cloudflare's API), your router or
firewall (eero, UniFi, Firewalla), alarms through ntfy, web push or mail, and the speed test at
`speed.cloudflare.com`.

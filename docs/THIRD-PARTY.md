# Third-party software and data

Shepherd is AGPL-3.0-or-later. It includes or uses the following, under their own licenses.

| What | Used for | License |
|---|---|---|
| [three.js](https://threejs.org) 0.186.1 (bundled, `internal/portal/web/vendor/`) | the globe | MIT |
| [world-atlas](https://github.com/topojson/world-atlas) 2.0.2 `land-110m` with [Natural Earth](https://www.naturalearthdata.com) data | land outlines | ISC (package), public domain (data) |
| [DB-IP](https://db-ip.com) IP to City Lite database (downloaded at runtime, never bundled) | placing destinations and home on the globe | CC BY 4.0, attribution shown in the portal |
| [miekg/dns](https://github.com/miekg/dns) | the DNS server and client | BSD-3-Clause |
| [BurntSushi/toml](https://github.com/BurntSushi/toml) | configuration | MIT |
| [insomniacslk/dhcp](https://github.com/insomniacslk/dhcp) | the DHCPv4 wire format for DHCP mode ([DHCP.md](DHCP.md)); only its `dhcpv4` encoder, decoder and option accessors, never its server loop | BSD-3-Clause |
| [golang.org/x/crypto](https://pkg.go.dev/golang.org/x/crypto) | Argon2id key derivation | BSD-3-Clause |
| [cilium/ebpf](https://github.com/cilium/ebpf) | loading and talking to the eBPF programs | MIT |
| what insomniacslk/dhcp pulls in: [pierrec/lz4](https://github.com/pierrec/lz4), [u-root/uio](https://github.com/u-root/uio), [josharian/native](https://github.com/josharian/native) | byte buffers, byte order and compression helpers | BSD-3-Clause (lz4, uio), MIT (native) |
| [go4.org/netipx](https://pkg.go.dev/go4.org/netipx) | IP ranges and sets | BSD-3-Clause |
| [oschwald/maxminddb-golang](https://github.com/oschwald/maxminddb-golang) | reading the GeoIP database | ISC |
| [maxmind/mmdbwriter](https://github.com/maxmind/mmdbwriter) | building small GeoIP databases for tests only | Apache-2.0 |
| [golang.org/x/net](https://pkg.go.dev/golang.org/x/net), [golang.org/x/sys](https://pkg.go.dev/golang.org/x/sys) | multicast sockets for the passive mDNS listener | BSD-3-Clause |
| [go-webauthn/webauthn](https://github.com/go-webauthn/webauthn) 0.18.2 | the WebAuthn protocol behind passkey unlock ([PASSKEYS.md](PASSKEYS.md)) | BSD-3-Clause |
| what go-webauthn pulls in: [go-webauthn/x](https://github.com/go-webauthn/x), [fxamacker/cbor](https://github.com/fxamacker/cbor), [x448/float16](https://github.com/x448/float16), [google/go-tpm](https://github.com/google/go-tpm), [google/uuid](https://github.com/google/uuid), [golang-jwt/jwt](https://github.com/golang-jwt/jwt), [go-viper/mapstructure](https://github.com/go-viper/mapstructure), [tinylib/msgp](https://github.com/tinylib/msgp), [philhofer/fwd](https://github.com/philhofer/fwd) | CBOR and COSE decoding, attestation formats (TPM, metadata JWTs), credential encoding | BSD-3-Clause (go-webauthn/x, google/uuid), Apache-2.0 (go-tpm), MIT (the rest) |
| IEEE Registration Authority MA-L ("OUI") registry, prefixes and normalized vendor names only (bundled, `internal/devices/oui_data.gz`; see `internal/devices/README.md`) | the manufacturer of a device from its MAC address | published by the IEEE for public lookup; factual assignment data, see [IEEE terms](https://standards.ieee.org/products-programs/regauth/) |
| Blocklists in the catalog (downloaded at runtime by your own Shepherd from the publishers, never bundled; the catalog only references their URLs) | filtering | each list's own license, below and shown beside the entry in the portal |

### Catalog lists

The catalog (`internal/dnsengine/catalog.json`) names these sources. Shepherd redistributes none of their data: it downloads a list only when you
switch it on, from the publisher, and caches it on your machine.

| Source | Entries that use it | License |
|---|---|---|
| [HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists) | the `hagezi-*` lists (ads, trackers, threat intelligence, popups, gambling, piracy, native tracker lists, and more) | GPL-3.0 |
| [The Block List Project](https://github.com/blocklistproject/Lists) | the `blp-*` lists, Adobe, and the Facebook, WhatsApp, TikTok, X, YouTube and Fortnite app lists | Unlicense (public domain) |
| [AdGuard HostlistsRegistry services](https://github.com/AdguardTeam/HostlistsRegistry/tree/main/services) | most app entries (Instagram, Discord, Snapchat, Reddit, streaming, gaming, messaging and other services) | GPL-3.0 |
| [Shepherd service lists](../lists/services) | BeReal, Messenger, Zoom and Google Chat, which AdGuard does not cover; maintained in this repository | AGPL-3.0 (this project) |
| [StevenBlack/hosts](https://github.com/StevenBlack/hosts) | `stevenblack-unified` | MIT |
| [AdGuard DNS filter](https://github.com/AdguardTeam/AdGuardSDNSFilter) | `adguard-dns` | GPL-3.0 |

Each entry's `license` field in the catalog is authoritative for that entry. The names of apps and services are used only to say what a list blocks.

Exact bundled versions and checksums of the front-end libraries are in `internal/portal/web/vendor/VENDOR.md`.

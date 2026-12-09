// SPDX-License-Identifier: AGPL-3.0-or-later

// Package portal serves Shepherd's web interface and JSON API. Everything the
// underlying engines can do is controlled from here.
package portal

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"shepherd/internal/accountability"
	"shepherd/internal/alarms"
	"shepherd/internal/arp"
	"shepherd/internal/backends"
	"shepherd/internal/backends/hub"
	"shepherd/internal/decoy"
	"shepherd/internal/detect"
	"shepherd/internal/devices"
	"shepherd/internal/dhcp"
	"shepherd/internal/dnsengine"
	"shepherd/internal/geo"
	"shepherd/internal/importers"
	"shepherd/internal/namesync"
	"shepherd/internal/nethealth"
	"shepherd/internal/passkeys"
	"shepherd/internal/portscan"
	"shepherd/internal/reverseproxy"
	"shepherd/internal/routerusage"
	"shepherd/internal/secrets"
	"shepherd/internal/settings"
	"shepherd/internal/threats"
	"shepherd/internal/traffic"
	"shepherd/internal/vulnscan"
	"shepherd/internal/watch"
)

// Only what the browser needs is embedded: the page, its modules and vendored
// libraries. The unit tests under web/test stay out of the binary.
//
//go:embed web/index.html web/app.js web/style.css web/icon.png web/sw.js web/manifest.webmanifest web/js web/vendor
var webFS embed.FS

const cookieName = "shepherd_session"

// GeoStatus reports the state of the map data.
type GeoStatus interface{ Status() geo.Status }

// ARPStatus reports the passive ARP monitor's counters.
type ARPStatus interface{ Stats() arp.Stats }

type Deps struct {
	Engine *dnsengine.Engine
	Lists  *dnsengine.ListManager
	// Policy owns the blocking policy: the catalog, custom lists, and the
	// switches, allow and block rules at network, group and device scope.
	Policy *dnsengine.PolicyStore
	Token  string
	// APIKey and APIReadKey open /api/v1 and nothing else; "" is off.
	APIKey, APIReadKey string
	Version            string
	// GeoBlock owns the per-scope blocked-country lists, an additive check
	// layered outside Policy (see dnsengine.Engine.CountryBlock). Nil gets a
	// memory-only store, so the API still works but nothing persists.
	GeoBlock *dnsengine.GeoBlockStore

	// Devices is the device registry. Nil gives an empty registry that no
	// source feeds (the API still works).
	Devices *devices.Registry
	// Upstreams edits the upstream list and persists the edits. Nil edits
	// Engine.Pool in memory only.
	Upstreams *dnsengine.UpstreamStore

	// History serves past entries. Nil means the in-memory ring.
	History dnsengine.HistorySource
	// Settings stores the home location. Nil keeps it in memory only.
	Settings *settings.Store
	// AAAAConfigMode is dns.filter_aaaa from the configuration file, which
	// decides AAAA filtering until a mode is saved in the portal. Empty
	// means the default, "auto".
	AAAAConfigMode string
	// AAAANetwork reports whether the network-wide setting is withholding
	// AAAA answers right now, with no device's own switch considered. Nil
	// means AAAA filtering is not wired up and the screen says so.
	AAAANetwork func() bool
	// AAAAIPv6Usable reports the IPv6 probe's own verdict, whatever the
	// mode is, so the screen can explain what "auto" is doing. Nil means
	// unknown.
	AAAAIPv6Usable func() bool
	// Geo reports map data status. Nil means the map is disabled.
	Geo GeoStatus
	// ARP reports the passive ARP monitor's counters. Nil means ARP
	// monitoring is disabled, unsupported on this platform, or lacks the
	// capability it needs.
	ARP ARPStatus
	// DetectHome re-detects the automatic home now (nil when automatic home is off).
	DetectHome func(ctx context.Context) error
	// Heartbeat is how often the live stream sends a keep-alive (default 15s).
	Heartbeat time.Duration

	// NewEeroClient builds the eero API client for one import flow (see
	// api_import.go). Nil talks to production eero over https; tests point it
	// at a fake server with importers.NewTestClient.
	NewEeroClient func() (*importers.Client, error)

	// NewStoredEeroClient builds a client that resumes the kept sign-in
	// (api_routerusage.go), for reading bandwidth and syncing names
	// without another verification code. Nil talks to production eero;
	// tests point it at a fake server. The store it is given is the only
	// place the token lives.
	NewStoredEeroClient func(importers.TokenStore) (*importers.Client, error)

	// BackendTransport replaces the HTTP transport used to check a
	// Firewalla token or UniFi key as it is connected. Nil talks to the
	// real service; tests point it at a fake. The address is still
	// validated as usual.
	BackendTransport http.RoundTripper

	// Alarms is the alarm engine (docs/ALARMS.md). Nil gives an unwired,
	// in-memory engine that nothing raises alarms through, so the API still
	// works (and returns no alarms).
	Alarms *alarms.Engine
	// Push is Web Push's key and subscription store (docs/ALARMS.md). Nil
	// means Web Push is off; /api/alarms/push says so.
	Push PushService
	// Threats is the threat-feed matcher (docs/THREATS.md); nil means it is
	// off, and ThreatsEnabled says so to the portal.
	Threats        *threats.Engine
	ThreatsEnabled bool
	// Detect is the behaviour checks and Decoy the decoy ports
	// (docs/DETECT.md); nil means off. DetectEnabled says whether [detect]
	// is on at all.
	Detect        *detect.Engine
	Decoy         *decoy.Decoy
	DetectEnabled bool
	// Update is the self-update service (docs/UPDATE.md); nil means the
	// checker is off.
	Update Updater

	// Accountability manages accountability-partner contacts and
	// subscriptions (docs/ACCOUNTABILITY.md). Nil means the feature is not
	// wired up (see cmd/shepherd's startAccountability): the API answers 404
	// for every /api/accountability/... route instead of panicking.
	Accountability *accountability.Engine

	// Portscan runs and remembers the gentle TCP port scans of known devices
	// (docs/PORTSCAN.md). Nil gives a scanner that works (a manual scan is
	// still possible) but is never run on a schedule and persists nothing.
	Portscan *portscan.Scanner
	// PortscanEnabled reports whether cmd/shepherd started Portscan's
	// scheduled scan, for the status endpoint; it carries no behavior of its
	// own here.
	PortscanEnabled bool

	// DataDir is where locking.json (the idle-lock override, the PIN and the
	// trusted-browser registry) is persisted. Empty keeps it in memory only.
	DataDir string
	// IdleLockMinutes is the configured default idle-lock timeout (0 = never).
	// A value saved from the portal's own settings screen wins over it.
	IdleLockMinutes int

	// Vulnscan runs and remembers the gentle vulnerability-signature probes
	// of ports Portscan found open (docs/VULNSCAN.md). Nil gives a scanner
	// that works (a manual scan is still possible, though it will have
	// nothing to probe without Portscan feeding it) but is never run on a
	// schedule and persists nothing.
	Vulnscan *vulnscan.Scanner
	// VulnscanEnabled reports whether cmd/shepherd started Vulnscan's
	// scheduled scan, for the status endpoint.
	VulnscanEnabled bool
	// VulnscanFeed keeps Vulnscan supplied with the published signature
	// feed (docs/VULNSCAN.md's "Signature feed" section). Nil means the
	// feed is disabled ([vulnscan].feed_url = ""): the status endpoint says
	// so and the manual refresh endpoint refuses.
	VulnscanFeed *vulnscan.FeedUpdater

	// Nethealth probes and remembers latency/jitter/loss/reachability and
	// bufferbloat history (docs/NETHEALTH.md). Nil gives a prober that
	// works (a manual probe is still possible) but is never run on a
	// schedule and persists nothing.
	Nethealth *nethealth.Prober
	// NethealthTargets is the target list cmd/shepherd computed for
	// Nethealth at startup (the configured DNS upstreams plus the public
	// resolvers and, when available, the default gateway — see
	// cmd/shepherd/nethealth.go). It is what a manual "probe now"/"run
	// bufferbloat test now" uses when Nethealth has not completed a
	// scheduled probe yet (including when the schedule is disabled
	// entirely, the default — see docs/NETHEALTH.md). Empty when cmd/
	// shepherd did not wire this feature in at all.
	NethealthTargets []string
	// NethealthEnabled reports whether cmd/shepherd started Nethealth's
	// scheduled probe, for the status endpoint.
	NethealthEnabled bool
	// NethealthBufferbloatEnabled reports whether cmd/shepherd also started
	// the separate, less frequent bufferbloat check.
	NethealthBufferbloatEnabled bool

	// VerifyNtfy publishes one notification to an ntfy server, which is
	// both the check before a server is saved and the "send a test
	// notification" action: ntfy has no way to ask whether a token would
	// work without publishing something. Nil in a build that cannot
	// publish, and the API then says so.
	VerifyNtfy func(context.Context, secrets.Ntfy) error

	// Selftest is the built-in DNS self-test (internal/selftest,
	// docs/DNS-QA.md). Nil means it is off: the endpoint says so.
	Selftest SelftestSource

	// ReverseProxy holds the hosts the [reverseproxy] listener forwards
	// (docs/REVERSEPROXY.md). Nil gets a memory-only store, so the API
	// still works but nothing persists.
	ReverseProxy *reverseproxy.Store
	// ReverseProxyStatus describes that listener; the zero value is "off".
	ReverseProxyStatus ReverseProxyStatus

	// Secrets holds the portal-managed credentials (internal/secrets): the
	// DNS provider token [tls] and [reverseproxy] share, and the
	// accountability mail relay. Nil gets a memory-only store, so the API
	// still works but nothing persists.
	Secrets *secrets.Store
	// VerifyDNSProvider and VerifySMTP check a credential with a real,
	// side-effect-free call before it is saved (api_secrets.go); an error
	// refuses the save. cmd/shepherd always sets both; nil skips the
	// check, which only tests of unrelated routes rely on.
	VerifyDNSProvider func(context.Context, secrets.DNSProvider) error
	VerifySMTP        func(context.Context, secrets.SMTP) error
	// OnSecretsChanged is called after a secret is saved or cleared, with
	// SecretDNSProvider or SecretSMTP, so cmd/shepherd can apply it to the
	// running process without a restart. Nil does nothing.
	OnSecretsChanged func(kind string)
	// DNSProviderUsers names the enabled features ("tls", "reverseproxy")
	// that issue certificates with the DNS provider token.
	DNSProviderUsers []string

	// TLSHostname and TLSListen are [tls]'s hostname and listen address
	// when [tls] is enabled, empty otherwise. Passkeys use them as the
	// WebAuthn relying party ID and origin (docs/PASSKEYS.md); without a
	// hostname, passkeys are unavailable and the portal says why.
	TLSHostname string
	TLSListen   string
	// RouterUsage reads per-device bandwidth from the owner's router for
	// networks where Watch mode cannot run (docs/TRAFFIC.md). Nil leaves
	// the Bandwidth screen without that option, which is what a build with
	// no cmd/shepherd wiring gets.
	RouterUsage UsageReader

	// Backend is the dashboard over a router or firewall the owner has
	// connected (internal/backends, docs/BACKENDS.md). Nil in a build
	// without it; the endpoints then say so.
	Backend BackendHub

	// Names keeps one name per device across Shepherd and the connected
	// routers (internal/namesync). Nil in a build without it.
	Names NameSync
	// Groups keeps each device in the same group in Shepherd and on a
	// router that has device groups. It is the same engine as Names with
	// different rules (cmd/shepherd/groups.go). Nil in a build without it.
	Groups NameSync

	// WANRate is the whole network's throughput right now, in bytes per
	// second, where Shepherd can measure it at the WAN port (it runs on
	// the router itself; internal/wanrate). ok is false everywhere else.
	// Nil in a build without it.
	WANRate func() (down, up float64, ok bool)

	// Traffic is the bandwidth history (docs/TRAFFIC.md), fed by Watch
	// mode. Nil gets an empty, memory-only store so the API still answers.
	Traffic *traffic.Store

	// Watch is Watch mode's engine (docs/WATCH.md): the per-device steering
	// state, the live relayed rates and the kill switch. Nil means
	// cmd/shepherd did not wire it in (switched off, or a build without
	// it), in which case /api/watch answers "not enabled" and the Devices
	// screen shows no Watch column instead of failing.
	Watch WatchEngine

	// DHCP is DHCP mode (docs/DHCP.md): the leases, the reservations, the
	// addressing it would hand out and the kill switch. Nil means
	// cmd/shepherd did not wire it in, in which case /api/dhcp answers
	// "not available" and the screen says so rather than failing.
	//
	// It is wired in even when the mode is off, so the whole thing can be
	// prepared and read before it is switched on — which is the point of
	// a feature whose first wrong move takes a household off the internet.
	DHCP DHCPService
}

// DHCPService is what the portal needs from DHCP mode (*dhcp.Server). An
// interface so the API is testable without a socket, and so a build with no
// DHCP wiring is simply a nil Deps.DHCP.
type DHCPService interface {
	// Status is the whole state: the mode, whether it is serving and
	// routing, and what is stopping it when it is not.
	Status() dhcp.Status
	// SettingsView is the addressing it hands out.
	SettingsView() dhcp.SettingsView
	// RangeView is the addressing the operator chose, and what it would
	// replace; Conflicts is why it does not fit the network as it is.
	RangeView() dhcp.RangeView
	Conflicts() []dhcp.Conflict
	// SetRange stores a chosen range, or clears it when the range is not
	// set.
	SetRange(ctx context.Context, r dhcp.Range) error
	// Reservation is one device's reservation, for the per-device
	// reserved switch on the Devices screen.
	Reservation(mac string) (dhcp.Reservation, bool)
	// Leases is every lease with the routing decision attached.
	Leases() []dhcp.LeaseView
	Reservations() []dhcp.Reservation
	SetReservation(r dhcp.Reservation) error
	DeleteReservation(mac string) (bool, error)
	// Confirm records the typed confirmation that Shepherd may serve DHCP
	// here. Serving does not start without it.
	Confirm(ctx context.Context, on bool) error
	// Unroute is the kill switch: routing stops now and stays stopped
	// across restarts. Leasing carries on, with the router's own address
	// in option 3, so no device loses its address.
	Unroute(ctx context.Context, reason string) error
	Rearm(ctx context.Context) error
	// ForgetPeers clears the record of other DHCP servers seen, for after
	// the router's own DHCP has been turned off.
	ForgetPeers(ctx context.Context)
}

// UsageReader is what the portal needs from the passive bandwidth reader
// (internal/routerusage): what it is doing, and a way to restart it after
// the owner changes the connection.
type UsageReader interface {
	// Status is the current state, for the Bandwidth screen.
	Status() routerusage.Status
	// Live is every device as of the last poll, busiest first, for the
	// screen's "Right now" card while the reader is the source.
	Live() []routerusage.LiveDevice
	// Reload re-reads the stored connection and starts, stops or restarts
	// the collector to match.
	Reload()
}

// NameSync is what the portal needs from the device-name sync
// (*namesync.Engine).
type NameSync interface {
	Status() namesync.Status
	// Preview reports what a sync would write, and writes nothing.
	Preview(ctx context.Context) (namesync.Report, error)
	// Start runs a sync in the background; false when one is running.
	Start(ctx context.Context) bool
	SetAuto(on bool) error
}

// BackendHub is what the portal needs from the dashboard hub: its latest
// view, and the writes it can make. Every write is refused by the hub when
// the connection is read-only.
type BackendHub interface {
	// Reload re-reads the stored connection and starts, stops or restarts
	// the hub to match.
	Reload()
	// LastError is why the hub could not start, "" otherwise.
	LastError() string
	// Snapshot is the latest view; ok is false when no hub is running.
	Snapshot() (hub.Snapshot, bool)
	// Refresh reads everything now.
	Refresh(ctx context.Context)

	// QueryFlows asks the backend for requests directly, for a filter such
	// as one device's.
	QueryFlows(ctx context.Context, q backends.FlowQuery) (backends.FlowPage, error)
	// AddSchedule and DeleteSchedule keep a time window for a rule.
	AddSchedule(ctx context.Context, s hub.Schedule) (hub.Schedule, error)
	DeleteSchedule(id string) error

	PreviewRule(spec backends.RuleSpec) (hub.RulePreview, error)
	CreateRule(ctx context.Context, spec backends.RuleSpec) (backends.Rule, error)
	SetRulePaused(ctx context.Context, id string, paused bool) error
	DeleteRule(ctx context.Context, id string) error
	// BlockClient cuts a device off the network, or with block false
	// restores it.
	BlockClient(ctx context.Context, ref backends.DeviceRef, block bool) error
	RenameDevice(ctx context.Context, ref backends.DeviceRef, name string) error
	// SetDeviceGroup moves a device into the group with this name, making
	// it if needed; an empty name takes it out of its group.
	SetDeviceGroup(ctx context.Context, ref backends.DeviceRef, name string) error
	DismissAlarm(ctx context.Context, ref backends.AlarmRef) error
}

// WatchEngine is what the portal needs from Watch mode's engine
// (*watch.Engine). An interface so the API is testable without an engine
// attached to a real interface, and so a switched-off Watch mode is simply
// a nil Deps.Watch.
type WatchEngine interface {
	// Snapshot is the whole state: phase, relay, rates, every device and
	// the recent unsteer history.
	Snapshot() watch.Snapshot
	// DeviceStatuses is the per-device state keyed by device ID, for
	// decorating the device list.
	DeviceStatuses() map[string]watch.DeviceStatus
	// Kill unsteers everything and refuses to steer until Rearm; it
	// survives a restart.
	Kill() error
	Rearm() error
}

type Server struct {
	Deps
	started time.Time
	mux     *http.ServeMux

	// bg tracks work started by refreshAsync, which outlives its request on
	// purpose. waitBackground drains it.
	bg sync.WaitGroup

	mu      sync.Mutex
	memHome *settings.Home // used when no settings store is configured
	// memAAAA holds the AAAA-filtering mode when no settings store is
	// configured, for the same reason memHome does.
	memAAAA string

	importSessions *eeroSessions

	// localProbeAt and localProbeOK remember whether a Firewalla's local
	// API answered on this machine (api_backend.go).
	localProbeAt time.Time
	localProbeOK bool

	clock     func() time.Time
	sleep     func(time.Duration)
	sessions  *sessionStore
	lockStore *lockStore
	// pinArgonTime/pinArgonMem override the PIN's Argon2id cost; zero (the
	// production default) uses pinParams' strong default. Tests lower this.
	pinArgonTime, pinArgonMem uint32

	// Passkeys (api_passkeys.go). passkeyStore is nil only when
	// passkeys.json could not be read (passkeyBroken says why);
	// passkeySvc is nil whenever ceremonies cannot run (passkeyProblem).
	passkeyStore   *passkeys.Store
	passkeySvc     *passkeys.Service
	passkeyProblem string
	passkeyBroken  string
}

// LoadOrCreateToken returns the portal access token stored in dir, creating a
// random one on first run.
func LoadOrCreateToken(dir string) (string, error) {
	path := filepath.Join(dir, "portal-token")
	if b, err := os.ReadFile(path); err == nil {
		if t := strings.TrimSpace(string(b)); len(t) >= 32 {
			return t, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(raw)
	return tok, os.WriteFile(path, []byte(tok+"\n"), 0o600)
}

func New(d Deps) *Server {
	if d.History == nil {
		d.History = dnsengine.MemoryHistory{Log: d.Engine.Log}
	}
	if d.Devices == nil {
		d.Devices = devices.New(devices.Options{})
	}
	if d.Upstreams == nil {
		d.Upstreams = dnsengine.OpenUpstreamStore("", d.Engine.Pool)
	}
	if d.Portscan == nil {
		d.Portscan = portscan.New(portscan.Options{})
	}
	if d.GeoBlock == nil {
		d.GeoBlock, _ = dnsengine.OpenGeoBlockStore("") // empty path never errors
	}
	if d.Vulnscan == nil {
		d.Vulnscan = vulnscan.New(vulnscan.Options{})
	}
	if d.Nethealth == nil {
		d.Nethealth = nethealth.New(nethealth.Options{})
	}
	if d.Traffic == nil {
		d.Traffic = traffic.NewStore(traffic.Options{})
	}
	if d.ReverseProxy == nil {
		d.ReverseProxy, _ = reverseproxy.Open("") // empty path never errors
	}
	if d.Secrets == nil {
		d.Secrets, _ = secrets.Open("") // empty path never errors
	}
	if d.Heartbeat <= 0 {
		d.Heartbeat = 15 * time.Second
	}
	if d.Alarms == nil {
		d.Alarms, _ = alarms.New(alarms.Options{}) // in-memory; zero Options never errors
	}
	s := &Server{Deps: d, started: time.Now(), mux: http.NewServeMux(), importSessions: newEeroSessions()}
	s.clock = time.Now
	s.sleep = time.Sleep
	s.sessions = newSessionStore()
	lockPath := ""
	if d.DataDir != "" {
		lockPath = filepath.Join(d.DataDir, "locking.json")
	}
	s.lockStore = openLockStore(lockPath, tokenHash(d.Token))
	s.initPasskeys(d)
	sub, _ := fs.Sub(webFS, "web")
	s.mux.Handle("GET /", http.FileServerFS(sub))
	s.mux.HandleFunc("POST /api/login", s.login)
	s.mux.HandleFunc("POST /api/login/pin", s.loginPIN)
	s.mux.Handle("POST /api/lock", s.auth(s.lockSession))
	s.mux.Handle("POST /api/pin", s.auth(s.setPIN))
	s.mux.Handle("DELETE /api/pin", s.auth(s.clearPIN))
	s.mux.Handle("POST /api/pin/trust", s.auth(s.trustPIN))
	s.mux.Handle("GET /api/trusted-devices", s.auth(s.listTrustedDevices))
	s.mux.Handle("DELETE /api/trusted-devices/{id}", s.auth(s.revokeTrustedDevice))
	// Passkeys: the lock screen's sign-in is unauthenticated like the other
	// logins; registering and managing passkeys needs an unlocked session.
	s.mux.HandleFunc("GET /api/login/methods", s.loginMethods)
	s.mux.HandleFunc("POST /api/login/passkey/begin", s.beginPasskeyLogin)
	s.mux.HandleFunc("POST /api/login/passkey/finish", s.finishPasskeyLogin)
	s.mux.Handle("GET /api/passkeys", s.auth(s.listPasskeys))
	s.mux.Handle("POST /api/passkeys/register/begin", s.auth(s.beginPasskeyRegistration))
	s.mux.Handle("POST /api/passkeys/register/finish", s.auth(s.finishPasskeyRegistration))
	s.mux.Handle("PATCH /api/passkeys/{id}", s.auth(s.renamePasskey))
	s.mux.Handle("DELETE /api/passkeys/{id}", s.auth(s.revokePasskey))
	// status, queries and stream are polled automatically; they must not
	// themselves count as activity or idle locking would never trigger while
	// a tab merely sits open (see sessionStore.valid).
	s.mux.Handle("GET /api/status", s.authPassive(s.status))
	s.mux.Handle("GET /api/queries", s.authPassive(s.queries))
	// activity is how the page tells the server a person is using it, which
	// slides the idle-lock window (see web/js/activity.js).
	s.mux.Handle("POST /api/activity", s.auth(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	s.mux.Handle("GET /api/rules", s.auth(s.getRules))
	s.mux.Handle("POST /api/rules", s.auth(s.addRule))
	s.mux.Handle("DELETE /api/rules", s.auth(s.delRule))
	s.mux.Handle("POST /api/policies", s.auth(s.setPolicy))
	s.mux.Handle("POST /api/lists/refresh", s.auth(s.refreshLists))
	s.routes()
	s.mux.Handle("GET /api/stream", s.authPassive(s.stream))
	s.mux.Handle("GET /api/history", s.auth(s.historyQuery))
	s.mux.Handle("POST /api/history/unlock", s.auth(s.historyUnlock))
	s.mux.Handle("GET /api/settings", s.auth(s.getSettings))
	s.mux.Handle("POST /api/settings/home", s.auth(s.setHome))
	s.mux.Handle("DELETE /api/settings/home", s.auth(s.resetHome))
	s.mux.Handle("POST /api/settings/home/detect", s.auth(s.detectHome))
	s.mux.Handle("POST /api/settings/locking", s.auth(s.setLockingSettings))
	return s
}

func tokenHash(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// Handler returns the portal with security headers applied.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		s.mux.ServeHTTP(w, r)
	})
}

// authorized checks the Authorization header (a stateless comparison against
// the token, used by scripts and the command line, never affected by idle
// locking) or the session cookie (a server-side session, subject to idle
// locking). active is false for routes that are polled automatically: they
// may ride an existing session, but must not themselves extend it, or a tab
// merely left open would never go idle. See sessionStore.valid vs touch.
func (s *Server) authorized(r *http.Request, active bool) bool {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		// An unset token must never match an empty bearer value.
		return s.Token != "" && subtle.ConstantTimeCompare([]byte(h[len("Bearer "):]), []byte(s.Token)) == 1
	}
	c, err := r.Cookie(cookieName)
	if err != nil {
		return false
	}
	now := s.clock()
	if !s.sessions.valid(c.Value, s.idleLockMinutes(), now) {
		return false
	}
	if active {
		s.sessions.touch(c.Value, now)
	}
	return true
}

// auth requires a valid token or session, sliding the session's idle window
// forward. Anything that changes state must also carry the X-Shepherd
// header, which a cross-site request cannot add without a CORS preflight
// (the portal answers none).
func (s *Server) auth(next http.HandlerFunc) http.Handler { return s.authMiddleware(next, true) }

// authPassive is like auth but never extends a session's idle window; use it
// for endpoints the frontend polls automatically (see the comment in New).
func (s *Server) authPassive(next http.HandlerFunc) http.Handler {
	return s.authMiddleware(next, false)
}

func (s *Server) authMiddleware(next http.HandlerFunc, active bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.authorized(r, active) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodGet && r.Header.Get("X-Shepherd") == "" {
			http.Error(w, "missing X-Shepherd header", http.StatusForbidden)
			return
		}
		next(w, r)
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// writeJSONBody writes v as JSON after the caller has set the status.
func writeJSONBody(w http.ResponseWriter, v any) { _ = json.NewEncoder(w).Encode(v) }

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(v); err != nil {
		http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
		return false
	}
	return true
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token string `json:"token"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	if s.Token == "" || subtle.ConstantTimeCompare([]byte(strings.TrimSpace(body.Token)), []byte(s.Token)) != 1 {
		s.sleep(400 * time.Millisecond)
		http.Error(w, "wrong token", http.StatusUnauthorized)
		return
	}
	sess := s.sessions.create("", s.clock())
	s.setSessionCookie(w, r, sess.id)
	_, pinSet := s.lockStore.pin()
	writeJSON(w, map[string]any{"ok": true, "pin_set": pinSet})
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	listed, allow, block := s.Engine.Filter.Counts()
	snap := s.Policy.Snapshot()
	policies := snap.Network.Policies
	enabled := 0
	for _, on := range snap.Network.Items {
		if on {
			enabled++
		}
	}
	writeJSON(w, map[string]any{
		"version":        s.Version,
		"uptime_seconds": int64(time.Since(s.started).Seconds()),
		"stats":          s.Engine.Stats.Snapshot(),
		"upstreams":      s.Engine.Pool.Status(),
		"lists":          s.Lists.Status(),
		"listed_domains": listed,
		"allow_rules":    allow,
		"block_rules":    block,
		"policies":       policies,
		// Device and catalog counts for the overview.
		"device_count":       s.Devices.Len(),
		"group_count":        len(s.Devices.Groups()),
		"catalog_count":      len(snap.Catalog),
		"custom_list_count":  len(snap.Custom),
		"network_item_count": enabled,
	})
}

func (s *Server) queries(w http.ResponseWriter, r *http.Request) {
	after, _ := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || limit < 1 {
		limit = 200
	}
	limit = min(limit, 1000)
	entries, last := s.Engine.Log.After(after, limit)
	if entries == nil {
		entries = []dnsengine.Entry{}
	}
	writeJSON(w, map[string]any{"entries": entries, "last": last})
}

// The rule, policy and list endpoints below predate scopes; they act on the
// network scope, which is what every device falls back to.

func (s *Server) getRules(w http.ResponseWriter, r *http.Request) {
	n := s.Policy.Snapshot().Network
	policies := n.Policies
	if policies == nil {
		policies = map[string]bool{}
	}
	writeJSON(w, map[string]any{"allow": orEmpty(n.Allow), "block": orEmpty(n.Block), "policies": policies})
}

type ruleBody struct {
	Kind   string `json:"kind"`
	Domain string `json:"domain"`
}

func (s *Server) addRule(w http.ResponseWriter, r *http.Request) {
	var b ruleBody
	if !readJSON(w, r, &b) {
		return
	}
	if err := s.Policy.AddRule(dnsengine.NetworkScope(), b.Kind, b.Domain); err != nil {
		policyError(w, err)
		return
	}
	s.getRules(w, r)
}

func (s *Server) delRule(w http.ResponseWriter, r *http.Request) {
	if err := s.Policy.RemoveRule(dnsengine.NetworkScope(), r.URL.Query().Get("kind"), r.URL.Query().Get("domain")); err != nil {
		policyError(w, err)
		return
	}
	s.getRules(w, r)
}

func (s *Server) setPolicy(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Name    string `json:"name"`
		Enabled bool   `json:"enabled"`
	}
	if !readJSON(w, r, &b) {
		return
	}
	if err := s.Policy.SetPolicy(dnsengine.NetworkScope(), b.Name, b.Enabled); err != nil {
		policyError(w, err)
		return
	}
	s.getRules(w, r)
}

func (s *Server) refreshLists(w http.ResponseWriter, r *http.Request) {
	s.refreshAsync("")
	w.WriteHeader(http.StatusAccepted)
}

// routes registers the management API (devices, groups, policy, upstreams).
func (s *Server) routes() {
	h := func(pattern string, fn http.HandlerFunc) { s.mux.Handle(pattern, s.auth(fn)) }
	h("GET /api/devices", s.listDevices)
	h("POST /api/devices/bulk", s.bulkDevices)
	h("POST /api/devices/merge", s.mergeDevices)
	h("GET /api/devices/{id}", s.getDevice)
	h("PATCH /api/devices/{id}", s.patchDevice)
	h("DELETE /api/devices/{id}", s.deleteDevice)
	h("GET /api/arp/stats", s.arpStats)
	h("GET /api/watch", s.getWatch)
	h("POST /api/watch/kill", s.killWatch)
	h("POST /api/watch/rearm", s.rearmWatch)
	h("GET /api/dhcp", s.getDHCP)
	h("POST /api/dhcp/confirm", s.confirmDHCP)
	h("POST /api/dhcp/kill", s.killDHCP)
	h("POST /api/dhcp/rearm", s.rearmDHCP)
	h("POST /api/dhcp/peers/forget", s.forgetDHCPPeers)
	h("PUT /api/dhcp/range", s.putDHCPRange)
	h("PUT /api/dhcp/reservations", s.putDHCPReservation)
	h("DELETE /api/dhcp/reservations/{mac}", s.deleteDHCPReservation)
	h("GET /api/groups", s.listGroups)
	h("POST /api/groups", s.createGroup)
	h("PATCH /api/groups/{id}", s.patchGroup)
	h("DELETE /api/groups/{id}", s.deleteGroup)

	h("POST /api/import/eero/start", s.importEeroStart)
	h("POST /api/import/eero/verify", s.importEeroVerify)
	h("POST /api/import/eero/preview", s.importEeroPreview)
	h("POST /api/import/eero/apply", s.importEeroApply)
	h("POST /api/import/eero/cancel", s.importEeroCancel)
	h("GET /api/routerusage", s.getRouterUsage)
	h("POST /api/routerusage/connect", s.connectRouterUsage)
	h("POST /api/routerusage/enabled", s.setRouterUsageEnabled)
	h("DELETE /api/routerusage", s.forgetRouterUsage)
	h("POST /api/routerusage/names", s.syncRouterNames)
	h("POST /api/routerusage/unifi", s.connectUniFi)
	h("POST /api/routerusage/unifi/enabled", s.setUniFiEnabled)
	h("DELETE /api/routerusage/unifi", s.forgetUniFi)
	s.routesV1()
	h("GET /api/connections", s.getConnections)
	h("GET /api/names", s.getNames)
	h("POST /api/names/preview", s.previewNames)
	h("POST /api/names/sync", s.syncNames)
	h("POST /api/names/auto", s.setNamesAuto)
	h("GET /api/groupsync", s.getGroupSync)
	h("POST /api/groupsync/preview", s.previewGroupSync)
	h("POST /api/groupsync/sync", s.syncGroupSync)
	h("POST /api/groupsync/auto", s.setGroupSyncAuto)
	h("GET /api/backend", s.getBackend)
	h("POST /api/backend/refresh", s.refreshBackend)
	h("POST /api/backend/writes", s.setBackendWrites)
	h("POST /api/backend/rules/preview", s.previewBackendRule)
	h("POST /api/backend/rules", s.createBackendRule)
	h("POST /api/backend/rules/{id}/pause", s.pauseBackendRule)
	h("POST /api/backend/rules/{id}/resume", s.resumeBackendRule)
	h("POST /api/backend/rules/{id}/delete", s.deleteBackendRule)
	h("GET /api/backend/flows", s.backendFlows)
	h("POST /api/backend/schedules", s.addBackendSchedule)
	h("POST /api/backend/schedules/{id}/delete", s.deleteBackendSchedule)
	h("POST /api/backend/devices/rename", s.renameBackendDevice)
	h("POST /api/backend/devices/block", s.blockBackendDevice)
	h("POST /api/backend/firewalla-local", s.connectFirewallaLocal)
	h("POST /api/backend/unifi", s.connectUniFiAPI)
	h("POST /api/backend/unifi/enabled", s.setUniFiAPIEnabled)
	h("DELETE /api/backend/unifi", s.forgetUniFiAPI)
	h("POST /api/backend/alarms/dismiss", s.dismissBackendAlarm)
	h("POST /api/routerusage/firewalla", s.connectFirewalla)
	h("POST /api/routerusage/firewalla/enabled", s.setFirewallaEnabled)
	h("DELETE /api/routerusage/firewalla", s.forgetFirewalla)
	h("POST /api/import/csv/preview", s.importCSVPreview)
	h("POST /api/import/csv/apply", s.importCSVApply)

	h("GET /api/catalog", s.getCatalog)
	h("GET /api/policy", s.getPolicy)
	h("POST /api/policy/items", s.setPolicyItem)
	h("POST /api/policy/rules", s.addPolicyRule)
	h("DELETE /api/policy/rules", s.deletePolicyRule)
	h("POST /api/policy/switches", s.setPolicySwitch)
	h("POST /api/policy/mode", s.setPolicyMode)
	h("POST /api/policy/custom-lists", s.addCustomList)
	h("DELETE /api/policy/custom-lists/{id}", s.deleteCustomList)
	h("POST /api/policy/refresh", s.refreshPolicy)

	h("GET /api/accountability/contacts", s.listContacts)
	h("POST /api/accountability/contacts", s.addContact)
	h("DELETE /api/accountability/contacts/{id}", s.deleteContact)
	h("GET /api/accountability/subscriptions", s.listSubscriptions)
	h("POST /api/accountability/subscriptions", s.addSubscription)
	h("DELETE /api/accountability/subscriptions/{id}", s.deleteSubscription)
	h("GET /api/accountability/smtp", s.getSMTP)
	h("PUT /api/accountability/smtp", s.putSMTP)
	h("DELETE /api/accountability/smtp", s.deleteSMTP)

	h("GET /api/dns-provider", s.getDNSProvider)
	h("PUT /api/dns-provider", s.putDNSProvider)
	h("DELETE /api/dns-provider", s.deleteDNSProvider)

	h("GET /api/geoblock", s.getGeoBlock)
	h("POST /api/geoblock", s.setGeoBlock)

	h("GET /api/upstreams", s.getUpstreams)
	h("GET /api/dns/aaaa", s.getAAAA)
	h("PUT /api/dns/aaaa", s.putAAAA)
	h("POST /api/upstreams/test", s.testUpstream)
	h("POST /api/upstreams", s.addUpstream)
	h("DELETE /api/upstreams", s.deleteUpstream)
	h("PUT /api/upstreams", s.putUpstreams)
	h("PUT /api/upstreams/bootstrap", s.putBootstrap)

	h("GET /api/alarms", s.listAlarms)
	h("GET /api/alarms/summary", s.alarmsSummary)
	h("GET /api/alarms/types", s.alarmTypes)
	h("GET /api/alarms/preferences", s.getAlarmPrefs)
	h("PUT /api/alarms/preferences", s.putAlarmPrefs)
	h("GET /api/alarms/rules", s.listAlarmRules)
	h("POST /api/alarms/rules", s.createAlarmRule)
	h("DELETE /api/alarms/rules/{id}", s.deleteAlarmRule)
	h("GET /api/update", s.getUpdate)
	h("POST /api/update/check", s.checkUpdate)
	h("POST /api/update/apply", s.applyUpdate)
	h("GET /api/threats", s.getThreats)
	h("POST /api/threats/refresh", s.refreshThreats)
	h("GET /api/detect", s.getDetect)
	h("GET /api/alarms/ntfy", s.getNtfy)
	h("PUT /api/alarms/ntfy", s.putNtfy)
	h("PATCH /api/alarms/ntfy", s.patchNtfy)
	h("POST /api/alarms/ntfy/test", s.testNtfy)
	h("DELETE /api/alarms/ntfy", s.deleteNtfy)
	h("GET /api/alarms/push", s.getPush)
	h("POST /api/alarms/push/subscribe", s.subscribePush)
	h("POST /api/alarms/push/test", s.testPush)
	h("PATCH /api/alarms/push/{id}", s.renamePush)
	h("DELETE /api/alarms/push/{id}", s.removePush)
	h("POST /api/alarms/bulk", s.alarmsBulk)
	h("POST /api/alarms/undo", s.undoAlarms)
	h("GET /api/alarms/{id}", s.getAlarm)
	h("PATCH /api/alarms/{id}", s.patchAlarm)
	h("DELETE /api/alarms/{id}", s.deleteAlarm)
	h("POST /api/alarms/{id}/mute", s.muteAlarm)

	h("GET /api/portscan", s.getPortscan)
	h("GET /api/portscan/devices", s.listPortscanDevices)
	h("GET /api/portscan/devices/{id}", s.getPortscanDevice)
	h("POST /api/portscan/scan", s.scanNow)

	h("GET /api/vulnscan", s.getVulnscan)
	h("GET /api/vulnscan/devices", s.listVulnscanDevices)
	h("GET /api/vulnscan/devices/{id}", s.getVulnscanDevice)
	h("POST /api/vulnscan/scan", s.vulnscanNow)
	h("POST /api/vulnscan/feed/refresh", s.vulnscanFeedRefresh)

	h("GET /api/traffic", s.getTraffic)
	h("GET /api/traffic/series", s.trafficSeries)
	h("GET /api/traffic/top", s.trafficTop)

	h("GET /api/nethealth", s.getNethealth)
	h("GET /api/nethealth/series", s.nethealthSeries)
	h("GET /api/nethealth/bufferbloat", s.nethealthBufferbloat)
	h("POST /api/nethealth/probe", s.nethealthProbeNow)
	h("POST /api/nethealth/bufferbloat/run", s.nethealthBufferbloatNow)

	h("GET /api/selftest", s.getSelftest)
	h("POST /api/selftest/run", s.runSelftest)

	h("GET /api/reverseproxy", s.getReverseProxy)
	h("GET /api/reverseproxy/hosts", s.listProxyHosts)
	h("POST /api/reverseproxy/hosts", s.addProxyHost)
	h("PUT /api/reverseproxy/hosts/{id}", s.putProxyHost)
	h("DELETE /api/reverseproxy/hosts/{id}", s.deleteProxyHost)
}

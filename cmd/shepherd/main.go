// SPDX-License-Identifier: AGPL-3.0-or-later

// Command shepherd runs the Shepherd network guardian.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"shepherd/internal/alarms"
	"shepherd/internal/arp"
	"shepherd/internal/config"
	"shepherd/internal/devices"
	"shepherd/internal/dnsengine"
	"shepherd/internal/geo"
	"shepherd/internal/history"
	"shepherd/internal/portal"
	"shepherd/internal/reverseproxy"
	"shepherd/internal/settings"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	// Shepherd's own HTTP fetches must not depend on the host's resolv.conf,
	// which in a host-network container names resolvers that are not there.
	// Installed here, before anything runs, because it writes a global; run()
	// then says which servers it asks.
	dnsengine.InstallHostResolver()
	os.Exit(realMain(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func realMain(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	_ = stdin // setup is a browser flow now; nothing reads the terminal
	// "shepherd setup" serves the first-run setup page (docs/SETUP.md) and
	// exits once it has written the file. It is dispatched before the
	// flags because it is the one mode that runs before a configuration
	// file exists and takes flags of its own.
	if len(args) > 0 && args[0] == "setup" {
		return setupOnly(args[1:], stderr)
	}
	fs := flag.NewFlagSet("shepherd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "shepherd.toml", "path to the configuration file")
	showVersion := fs.Bool("version", false, "print the version and exit")
	printToken := fs.Bool("print-token", false, "print the portal access token and exit")
	rollback := fs.Bool("rollback", false, "put the binary from before the last self-update back and exit")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, "shepherd", version)
		return 0
	}
	if *rollback {
		cfg, err := config.Load(*cfgPath)
		if err == nil {
			err = rollbackNow(cfg)
		}
		if err != nil {
			fmt.Fprintf(stderr, "shepherd: %v\n", err)
			return 1
		}
		return 0
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, *cfgPath, *printToken, stdout); err != nil {
		fmt.Fprintf(stderr, "shepherd: %v\n", err)
		return 1
	}
	return 0
}

// run starts every service and blocks until ctx ends or one fails to start.
func run(ctx context.Context, cfgPath string, printToken bool, stdout io.Writer) error {
	// A new install has no configuration file, so the first thing Shepherd
	// does is offer to write one: it brings up the setup page, prints the
	// address to open and waits. Once the page is finished the file is
	// loaded below like any other, so one process start is all the owner
	// needs (docs/SETUP.md).
	setupSrv := setupIfUnconfigured(ctx, cfgPath)
	if setupSrv != nil {
		defer setupSrv.Close()
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		return err
	}
	// An update that never stayed up is undone before anything else runs
	// (docs/UPDATE.md); a rollback re-executes this process and does not
	// return.
	if err := startupRollback(cfg); err != nil {
		return err
	}
	// An install that has run before has a portal token or a rules.json. Its
	// blocking behavior is carried over exactly (see openPolicy).
	existing := fileExists(filepath.Join(cfg.DataDir, "portal-token")) || fileExists(filepath.Join(cfg.DataDir, "rules.json"))
	token, err := portal.LoadOrCreateToken(cfg.DataDir)
	if err != nil {
		return err
	}
	if printToken {
		fmt.Fprintln(stdout, token)
		return nil
	}
	// The credentials Shepherd cannot generate itself (the DNS provider
	// token, the mail relay) live in the portal-managed secrets.json;
	// shepherd.toml's old fields for them are imported here once and
	// ignored afterwards (see openSecrets).
	sec, err := openSecrets(cfg)
	if err != nil {
		return err
	}

	filter := dnsengine.NewFilter()
	policy, err := openPolicy(cfg, filter, existing)
	if err != nil {
		return err
	}
	geoBlock, err := dnsengine.OpenGeoBlockStore(filepath.Join(cfg.DataDir, "geoblock.json"))
	if err != nil {
		return err
	}
	listMgr := dnsengine.NewScopedListManager(filter, policy, cfg.DataDir, cfg.DNS.ProtectedDomains)
	pool, err := dnsengine.NewPool(cfg.DNS.Upstreams, dnsengine.WithBootstrap(cfg.DNS.Bootstrap...))
	if err != nil {
		return err
	}
	dnsengine.SetHostServers(pool.Bootstrap)
	// Runtime edits made in the portal live in upstreams.json and, once it
	// exists, win over dns.upstreams.
	ups := dnsengine.OpenUpstreamStore(filepath.Join(cfg.DataDir, "upstreams.json"), pool)
	if err := ups.LoadProblem(); err != nil {
		log.Printf("upstreams: ignoring the saved list, using the configuration: %v", err)
	}
	engine := &dnsengine.Engine{
		Filter: filter, Pool: pool, Cache: dnsengine.NewCache(cfg.DNS.CacheSize),
		Log: dnsengine.NewQueryLog(cfg.DNS.LogSize), Stats: dnsengine.NewStats(),
		BlockNXDOMAIN: cfg.DNS.BlockMode == "nxdomain",
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Not in dashboard mode: nothing is forwarded, so a resolver's health
	// matters to nobody and its comings and goings are only noise.
	if cfg.DNS.On() {
		go pool.Probe(ctx, time.Duration(cfg.DNS.ProbeIntervalSeconds)*time.Second)
	}
	go listMgr.Run(ctx, 24*time.Hour)

	registry, stopDevices, err := startDevices(ctx, cfg, engine)
	if err != nil {
		return err
	}
	defer func() { cancel(); stopDevices() }() // sources stop, then the registry is saved

	prefs, err := settings.Open(filepath.Join(cfg.DataDir, "settings.json"))
	if err != nil {
		return err
	}
	// AAAA filtering (docs/IPV6.md): a mode saved in the portal wins over
	// dns.filter_aaaa, and a device's own switch wins over both. The probe
	// runs whatever the mode is, so switching to "auto" from the portal has
	// an answer to work with at once.
	aaaa := newAAAASwitch(prefs, cfg.DNS.FilterAAAA, registry)
	engine.FilterAAAA = aaaa.filter
	go aaaa.probe.Run(ctx, time.Minute)

	apiKey, apiReadKey, err := portal.LoadAPIKeys(cfg.DataDir)
	if err != nil {
		log.Printf("router API keys: %v", err)
	}

	deps := portal.Deps{APIKey: apiKey, APIReadKey: apiReadKey, Engine: engine, Lists: listMgr, Policy: policy, Devices: registry, Upstreams: ups,
		Token: token, Version: version, Settings: prefs, GeoBlock: geoBlock,
		DataDir: cfg.DataDir, IdleLockMinutes: cfg.Portal.IdleLockMinutes,
		AAAAConfigMode: cfg.DNS.FilterAAAA, AAAANetwork: aaaa.network, AAAAIPv6Usable: aaaa.ipv6Usable}

	// alarmRouter is kept so an ntfy server saved in the portal reaches the
	// running Router (see secretsChanged); it is nil when alarms are off.
	var alarmRouter *alarms.Router
	if cfg.Alarms.Enabled {
		alarmEngine, push, router, stopAlarms, err := startAlarms(ctx, cfg, pool, sec)
		if err != nil {
			return err
		}
		defer stopAlarms()
		alarmRouter = router
		if !cfg.DNS.On() {
			retireDNSAlarms(alarmEngine)
		}
		deps.Alarms = alarmEngine
		if push != nil { // avoid a non-nil interface over a nil *pushService
			deps.Push = push
		}
	}

	var mapLocator *geo.Locator
	var asnLocator *geo.ASNLocator
	if cfg.Map.Enabled {
		mapLocator = &geo.Locator{}
		engine.Geo = mapLocator
		mgr := geo.NewManager(mapLocator, cfg.DataDir)
		mgr.BaseURL = cfg.Map.DatabaseURL
		deps.Geo = mgr
		go mgr.Run(ctx)
		if cfg.Map.AutoHome {
			auto := &geo.AutoHome{Detector: geo.NewWANDetector(), Placer: mapLocator, Store: prefs}
			deps.DetectHome = auto.Once
			go auto.Run(ctx)
		}
		asnLocator = &geo.ASNLocator{}
		asnMgr := geo.NewASNManager(asnLocator, cfg.DataDir)
		asnMgr.BaseURL = cfg.Map.DatabaseURL
		go asnMgr.Run(ctx)
	}
	// Country blocking depends on the same shared Locator: it reuses
	// whatever engine.Geo already placed on the globe, so it never opens a
	// second database and degrades to a no-op when [map] is off (see
	// startGeoBlock and docs/GEOBLOCK.md).
	startGeoBlock(engine, geoBlock, registry, mapLocator)

	if cfg.Classify.Enabled {
		if _, err := startClassify(ctx, cfg, engine, registry, asnLocator); err != nil {
			return err
		}
	}

	// ---- Watch mode (docs/WATCH.md) -------------------------------------
	// One self-contained block: the engine owns everything about steering,
	// so nothing else in run() has to know about it. It is on by default
	// and refuses cleanly (logged, visible in the portal, DNS untouched) on
	// a host that cannot run it.
	trafficStore := openTraffic(cfg)
	deps.Traffic = trafficStore
	watchEngine, err := startWatch(ctx, cfg, registry, trafficStore)
	if err != nil {
		return err
	}
	if watchEngine != nil { // avoid a non-nil interface over a nil *watch.Engine
		deps.Watch = watchEngine
	}
	// Where Watch mode cannot run, per-device bandwidth can instead be read
	// from the owner's own router (docs/TRAFFIC.md). Nothing starts until
	// they connect one in the portal.
	// The dashboard hub (docs/BACKENDS.md) reads a connected Firewalla's
	// devices, flows, alarms and rules. Its flows also feed the bandwidth
	// reader below, so it is started first.
	backend := startBackend(ctx, sec, registry, engine, deps.Alarms, cfg.DataDir)
	defer backend.Stop()
	deps.Backend = backend
	routerUsage := startRouterUsage(ctx, sec, registry, trafficStore, watchEngine, backend)
	defer routerUsage.Stop()
	deps.RouterUsage = routerUsage
	// One name per device across Shepherd and whatever is connected
	// (docs/BACKENDS.md, "Device names"). It writes nothing until the owner
	// asks it to.
	deps.Names = startNames(ctx, sec, registry, backend, cfg.DataDir)
	// On the router itself the WAN port's counters are the whole network's
	// throughput, to the second (internal/wanrate).
	deps.WANRate = startWANRate(ctx, backend)
	// And one group per device, where the router has device groups.
	deps.Groups = startGroups(ctx, registry, backend, cfg.DataDir)

	// ---- DHCP mode (docs/DHCP.md) ---------------------------------------
	// Off by default, and the one feature here that can take a household
	// off the internet, so it is its own block too: the server owns the
	// socket, the leases, the reservations and the kernel's NAT rules, and
	// nothing else in run() knows about any of it. With the mode off a
	// server is still built, with no socket, so reservations can be
	// prepared and reviewed before it is ever switched on.
	dhcpServer, err := startDHCP(ctx, cfg, registry, deps.Alarms)
	if err != nil {
		return err
	}
	if dhcpServer != nil { // avoid a non-nil interface over a nil *dhcp.Server
		deps.DHCP = dhcpServer
	}

	// Every passive ARP event is logged and, when the alarm engine is on,
	// raised as the alarm docs/ARP.md's table maps it to (arpalarms.go).
	// The gateway-mac-changed event also tells Watch mode to re-read the
	// kernel's neighbour table, since every relayed frame is addressed to
	// the gateway's MAC and a stale one would send traffic nowhere; the
	// event's own MAC is never taken on trust, the engine re-reads the
	// table itself and only acts if that moved too.
	onARPEvent := func(e arp.Event) {
		reportARPEvent(deps.Alarms, registry, e)
		if e.Type == arp.EventGatewayMACChanged && watchEngine != nil {
			watchEngine.GatewayChanged()
		}
	}
	arpMon, err := startARP(ctx, cfg, registry, onARPEvent)
	if err != nil {
		return err
	}
	if arpMon != nil { // avoid handing the portal a non-nil interface over a nil *arp.Monitor
		deps.ARP = arpMon
	}

	acctEngine, acctRelay, err := startAccountability(ctx, cfg, engine, registry, sec)
	if err != nil {
		return err
	}
	if acctEngine != nil {
		defer acctEngine.Close()
		deps.Accountability = acctEngine
	}

	// Secrets are edited in the portal and applied to the running process
	// at once: a new mail relay is swapped into acctRelay, and a new DNS
	// provider token makes every certificate manager (added below as each
	// starts) check right away.
	kicker := &certKicker{}
	deps.Secrets = sec
	deps.VerifyDNSProvider = verifyDNSProvider(cfg)
	deps.VerifySMTP = verifySMTP
	deps.DNSProviderUsers = dnsProviderUsers(cfg)
	deps.OnSecretsChanged = secretsChanged(sec, acctRelay, kicker, alarmRouter)
	deps.VerifyNtfy = verifyNtfy

	// ---- Self-update (docs/UPDATE.md) -----------------------------------
	startRetention(ctx, cfg, deps.Alarms)
	upd, err := startUpdate(ctx, cfg, deps.Alarms)
	if err != nil {
		return err
	}
	if upd != nil { // avoid a non-nil interface over a nil *updater
		deps.Update = upd
	}

	// ---- Threat feeds (docs/THREATS.md) ---------------------------------
	threatEngine, err := startThreats(ctx, cfg, engine, registry, deps.Alarms)
	if err != nil {
		return err
	}
	if threatEngine != nil { // avoid a non-nil interface over a nil *threats.Engine
		deps.Threats, deps.ThreatsEnabled = threatEngine, true
	}

	// ---- Behaviour checks and decoy ports (docs/DETECT.md) --------------
	// After the threat feeds, whose hook on the DNS engine this one chains
	// onto, and before the port scan, which must not report the decoys.
	// Not in dashboard mode: its checks are built on the lookups Shepherd
	// answers, and with none answered "this device never asks Shepherd
	// anything" would be true of every device.
	var det detectParts
	if cfg.DNS.On() {
		det = startDetect(ctx, cfg, engine, registry, trafficStore, deps.Alarms)
	}
	deps.Detect, deps.Decoy, deps.DetectEnabled = det.engine, det.decoy, cfg.Detect.Enabled && cfg.DNS.On()

	if cfg.Portscan.Enabled {
		scanner, err := startPortscan(ctx, cfg, registry, det.skipPort)
		if err != nil {
			return err
		}
		deps.Portscan, deps.PortscanEnabled = scanner, true

		if cfg.Vulnscan.Enabled {
			vulnScanner, feed, err := startVulnscan(ctx, cfg, registry, scanner, deps.Alarms)
			if err != nil {
				return err
			}
			deps.Vulnscan, deps.VulnscanEnabled, deps.VulnscanFeed = vulnScanner, true, feed
		}
	} else if cfg.Vulnscan.Enabled {
		log.Printf("vulnscan: disabled because portscan is disabled (vulnscan deepens portscan's own open-port findings and has nothing to probe without it)")
	}

	// startNethealth always builds the prober and its target list, even
	// when [nethealth] is fully disabled (the default): only the
	// background probe goroutines are gated on the config, so a manual
	// "probe now" from the portal still works on an install that never
	// turned the schedule on. See startNethealth's own doc comment.
	prober, nhTargets, err := startNethealth(ctx, cfg, deps.Alarms)
	if err != nil {
		return err
	}
	deps.Nethealth, deps.NethealthTargets = prober, nhTargets
	deps.NethealthEnabled = cfg.Nethealth.Enabled
	deps.NethealthBufferbloatEnabled = cfg.Nethealth.BufferbloatEnabled

	var skipped skipSet
	if cfg.DNS.On() {
		startLinkwatch(ctx, cfg, deps.Alarms)
		if st := startSelftest(ctx, cfg, engine, &skipped, deps.Alarms); st != nil {
			deps.Selftest = st
		}
	}

	if cfg.History.Mode == "encrypted" {
		store, err := openHistory(cfg)
		if err != nil {
			return err
		}
		defer store.Close()
		if pass := os.Getenv("SHEPHERD_HISTORY_PASSPHRASE"); pass != "" && store.Locked() {
			if err := store.Unlock(pass); err != nil {
				log.Printf("history: unlocking from SHEPHERD_HISTORY_PASSPHRASE: %v", err)
			}
		}
		if !store.Locked() { // bring the recent past back into the live view after a restart
			// This runs before DNS is served, because the live view numbers
			// its entries in order and live queries must not be numbered
			// behind the past. So it says that it is working, and says how
			// long it took when that was long enough to notice: a household
			// is waiting for its resolver on this path.
			log.Printf("history: loading the recent past into the live view")
			began := time.Now()
			past, _, _ := store.Query(dnsengine.HistoryQuery{Limit: cfg.DNS.LogSize})
			engine.Log.Preload(past)
			if took := time.Since(began); took > time.Second {
				log.Printf("history: loaded %d entries in %s", len(past), took.Round(time.Millisecond))
			}
		}
		engine.Log.SetSink(store.Append)
		go store.Run(ctx)
		deps.History = store
	}

	portalErr := make(chan error, 1)

	// The proxied hosts are always editable in the portal, so an owner can
	// line them all up before switching the listener on; the listener
	// itself (docs/REVERSEPROXY.md) only starts when [reverseproxy] is
	// enabled, which it is not by default.
	proxyHosts, err := reverseproxy.Open(filepath.Join(cfg.DataDir, "reverseproxy.json"))
	if err != nil {
		return err
	}
	deps.ReverseProxy = proxyHosts
	deps.ReverseProxyStatus = portal.ReverseProxyStatus{Listen: cfg.ReverseProxy.Listen, Wildcard: cfg.ReverseProxy.Wildcard()}
	proxySrv, err := startReverseProxy(ctx, cfg, proxyHosts, sec, stopOnFailure(portalErr, cancel))
	if err != nil {
		return err
	}
	if proxySrv != nil {
		defer proxySrv.Close()
		kicker.add(proxySrv.cert)
		deps.ReverseProxyStatus.Enabled = true
		deps.ReverseProxyStatus.Certificate = proxySrv.cert.Certificate
		log.Printf("shepherd %s: reverse proxy on https://%s (%s)", version, proxySrv.addr, cfg.ReverseProxy.Wildcard())
	}

	// Passkeys (docs/PASSKEYS.md) are bound to [tls]'s hostname: it is the
	// one HTTPS name the portal answers at, and WebAuthn needs exactly that.
	// With [tls] off they stay unavailable and the portal says why.
	if cfg.TLS.Enabled {
		deps.TLSHostname, deps.TLSListen = cfg.TLS.Hostname, cfg.TLS.Listen
	}

	srv := portal.New(deps)
	httpSrv := &http.Server{Addr: cfg.Portal.Listen, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			portalErr <- fmt.Errorf("portal: %w", err)
			cancel()
		}
	}()
	defer stopServer(httpSrv, shutdownGrace)

	// TLS (docs/TLS.md) is additive: the plain-HTTP listener above keeps
	// working exactly as it does today whether or not [tls] is configured.
	// startTLS returns a nil Manager when it is off, in which case no
	// second, HTTPS listener is started at all.
	tlsMgr, err := startTLS(ctx, cfg, sec)
	if err != nil {
		return err
	}
	if tlsMgr != nil {
		kicker.add(tlsMgr)
		httpsSrv := &http.Server{
			Addr:              cfg.TLS.Listen,
			Handler:           srv.Handler(),
			ReadHeaderTimeout: 10 * time.Second,
			TLSConfig:         &tls.Config{GetCertificate: tlsMgr.GetCertificate},
		}
		go func() {
			if err := httpsSrv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
				portalErr <- fmt.Errorf("portal (TLS): %w", err)
				cancel()
			}
		}()
		defer stopServer(httpsSrv, shutdownGrace)
		log.Printf("shepherd %s: portal also on https://%s (%s)", version, cfg.TLS.Listen, cfg.TLS.Hostname)
	}

	// Alerts for what Shepherd serves: the proxied services and its
	// certificates (services.go).
	var proxied func() []reverseproxy.Host
	var certs []servedCert
	if proxySrv != nil {
		proxied = proxyHosts.List
		certs = append(certs, servedCert{cfg.ReverseProxy.Wildcard(), proxySrv.cert})
	}
	if tlsMgr != nil {
		certs = append(certs, servedCert{cfg.TLS.Hostname, tlsMgr})
	}
	defer startServiceAlerts(ctx, cfg.DataDir, proxied, certs, deps.Alarms)()

	// The setup page is still open in the owner's browser when this is a
	// first run: hand it the Shepherd it just configured, so the rest of
	// the flow (proving DNS filters, the portal token, network-wide
	// blocking, pointing the router here) happens where they already are.
	if setupSrv != nil {
		setupSrv.Started(runningSetup(cfg, token, policy, &skipped, tlsMgr))
	}

	if !cfg.DNS.On() {
		// Dashboard mode (docs/BACKENDS.md): no resolver, only the portal
		// and whatever backend is connected. Wait for the portal to fail or
		// the process to be stopped.
		log.Printf("shepherd %s: dashboard mode (dns.enabled = false): serving no DNS; portal on http://%s", version, cfg.Portal.Listen)
		log.Printf("portal token is in %s (or run with -print-token)", filepath.Join(cfg.DataDir, "portal-token"))
		select {
		case err := <-portalErr:
			return err
		case <-ctx.Done():
			return nil
		}
	}
	log.Printf("shepherd %s: dns on %v, portal on http://%s", version, cfg.DNS.ListenAddrs(), cfg.Portal.Listen)
	log.Printf("portal token is in %s (or run with -print-token)", filepath.Join(cfg.DataDir, "portal-token"))
	// An address this host no longer has is a warning, not a reason to
	// refuse to start: a cable pulled or an interface down should not cost
	// the network a resolver that works on its other addresses. A port
	// another process holds is still fatal (see TolerateMissingAddresses),
	// and so is binding nothing at all.
	if err := dnsengine.Serve(ctx, cfg.DNS.ListenAddrs(), engine,
		dnsengine.TolerateMissingAddresses(func(addr string, err error) {
			log.Printf("dns: WARNING: not listening on %s: %v (this host does not have that address)", addr, err)
			skipped.add(addr)
		}),
		// The loopback listeners are Shepherd's own idea, not the owner's,
		// so anything at all can go wrong with one without stopping
		// startup -- including the port already being taken, which on a NAS
		// whose system resolver owns 127.0.0.1:53 is the normal case.
		dnsengine.Optional(cfg.DNS.AddedLoopbackAddrs(), func(addr string, err error) {
			log.Printf("dns: not listening on %s: %v (dns.listen_loopback; something else on this host already answers there)", addr, err)
			skipped.add(addr)
		})); err != nil {
		return err
	}
	select {
	case err := <-portalErr:
		return err
	default:
		return nil
	}
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// catalogOverride replaces the shipped catalog. It is a test seam: production
// leaves it nil.
var catalogOverride *dnsengine.CatalogSet

// openPolicy opens <data>/policy.json. On first run it is seeded from the old
// files: rules.json (allow, block and policy switches) and the config's
// [[lists]], so an install that predates the policy store keeps exactly the
// blocking it had. A brand new install also gets the catalog's recommended
// items at network scope (protection is opt-out). The recommended items are
// left off when the install already existed, when no_default_lists is set, or
// when the config defines its own [[lists]]: in all three the user chose what
// is blocked. After first run policy.json is the only source of truth.
func openPolicy(cfg config.Config, filter *dnsengine.Filter, existing bool) (*dnsengine.PolicyStore, error) {
	var lists []dnsengine.ListConfig
	for _, l := range cfg.Lists {
		lists = append(lists, dnsengine.ListConfig{Name: l.Name, URL: l.URL})
	}
	return dnsengine.OpenPolicyStore(filepath.Join(cfg.DataDir, "policy.json"), filter, dnsengine.PolicyOptions{
		Catalog: catalogOverride,
		Legacy: &dnsengine.LegacyConfig{
			RulesPath: filepath.Join(cfg.DataDir, "rules.json"), Lists: lists, BlockPrivateRelay: cfg.Privacy.BlockPrivateRelay,
		},
		ExtraProtected: cfg.DNS.ProtectedDomains,
		NoRecommended:  existing || cfg.NoDefaultLists || !cfg.ListsAreDefault(),
	})
}

// argonTime and argonMemKiB override the passphrase key's Argon2id cost.
// Production leaves them zero (the strong defaults); tests lower them.
// shutdownGrace is how long a portal listener waits for requests in flight
// before it is closed outright.
const shutdownGrace = 5 * time.Second

// stopServer stops srv: new connections are refused at once, requests in
// flight get grace to finish, and whatever is still open then is closed.
// The last step is the point. Shutdown alone waits for every connection to
// go idle, and the portal's live stream never does, so with a portal open
// in any browser the process would refuse to exit while holding its other
// ports.
func stopServer(srv *http.Server, grace time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), grace)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		_ = srv.Close()
	}
}

var argonTime, argonMemKiB uint32

// openHistory opens the encrypted history with the configured key source.
func openHistory(cfg config.Config) (*history.Store, error) {
	dir := filepath.Join(cfg.DataDir, "history")
	var keys history.KeySource
	if cfg.History.KeySource == "passphrase" {
		keys = &history.PassphraseKey{Dir: filepath.Join(dir, "keys"), Time: argonTime, MemoryKiB: argonMemKiB}
	} else {
		path := cfg.History.KeyFile
		if path == "" {
			path = filepath.Join(dir, "history.key")
		}
		keys = &history.FileKey{Path: path}
	}
	return history.Open(history.Options{
		Dir: filepath.Join(dir, "store"), Keys: keys,
		RetentionDays: cfg.History.RetentionDays, MaxBytes: capsFor(cfg).History,
	})
}

// aaaaSwitch is the engine's AAAA-filtering switch. Three things decide, most
// specific first: the device's own switch, then the mode (the portal's choice
// if one was saved, otherwise dns.filter_aaaa), and in "auto" mode the IPv6
// probe's verdict. See docs/IPV6.md.
type aaaaSwitch struct {
	prefs *settings.Store
	// configMode is dns.filter_aaaa, used until the portal saves a mode.
	configMode string
	probe      *dnsengine.IPv6Probe
	// devs supplies each client's per-device switch; nil means none have one.
	devs *devices.Registry
}

func newAAAASwitch(prefs *settings.Store, configMode string, devs *devices.Registry) *aaaaSwitch {
	a := &aaaaSwitch{prefs: prefs, configMode: configMode, devs: devs}
	a.probe = &dnsengine.IPv6Probe{OnChange: a.logIPv6Change}
	return a
}

// mode is the network's mode: the portal's saved choice, else dns.filter_aaaa.
func (a *aaaaSwitch) mode() string {
	if a.prefs != nil {
		if m := a.prefs.AAAAMode(); settings.ValidAAAAMode(m) {
			return m
		}
	}
	if settings.ValidAAAAMode(a.configMode) {
		return a.configMode
	}
	return settings.AAAAAuto
}

// network reports what the network-wide mode alone says, with no device's
// switch considered. The portal shows it.
func (a *aaaaSwitch) network() bool {
	switch a.mode() {
	case settings.AAAAOn:
		return true
	case settings.AAAAOff:
		return false
	}
	return a.probe.Filtering()
}

// ipv6Usable reports the probe's own verdict, whatever the mode is, so the
// portal can say why "auto" is filtering (or not).
func (a *aaaaSwitch) ipv6Usable() bool { return !a.probe.Filtering() }

// filter answers the engine, per query.
func (a *aaaaSwitch) filter(clientIP string) bool {
	if a.devs != nil && clientIP != "" {
		if d, ok := a.devs.FindByIP(clientIP); ok {
			switch d.AAAA {
			case devices.AAAAOn:
				return true
			case devices.AAAAOff:
				return false
			}
		}
	}
	return a.network()
}

// logIPv6Change reports a flip in the probe's verdict, but only while the
// mode is one the verdict decides: in "on" or "off" it changes nothing.
func (a *aaaaSwitch) logIPv6Change(usable bool) {
	if a.mode() != settings.AAAAAuto {
		return
	}
	if usable {
		log.Printf("dns: outbound IPv6 is reachable, so AAAA answers are given out")
		return
	}
	log.Printf("dns: outbound IPv6 is not reachable (AAAA filtering is on \"auto\"), so AAAA answers are withheld until it is")
}

// openampd is the OpenAMP policy server for Sequentia: registration,
// policy-checked co-signing of restricted-asset transfers, hosted issuance,
// fee conversion, freezes, clawback, reports, and a transparency log.
package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/ConcatenaLabs/openamp/openampd/internal/rpc"
	"github.com/ConcatenaLabs/openamp/openampd/internal/server"
	_ "github.com/ConcatenaLabs/openamp/openampd/internal/server/frostsigner" // registers -signer=frost
	"github.com/ConcatenaLabs/openamp/openampd/internal/store"
)

func main() {
	var (
		listen      = flag.String("listen", "127.0.0.1:8722", "HTTP listen address")
		datadir     = flag.String("datadir", defaultDatadir(), "state directory")
		rpcURL      = flag.String("rpc", "http://127.0.0.1:18776", "Sequentia node (sequentiad) RPC URL")
		rpcAuth     = secretFlag("rpcauth", "OPENAMPD_RPCAUTH", "user:pass or cookie:<path>")
		rpcWallet   = flag.String("rpcwallet", "", "wallet name (appended as /wallet/<name>)")
		issuerToken = secretFlag("issuertoken", "OPENAMPD_ISSUER_TOKEN", "bearer token for issuer endpoints")
		feeAsset    = flag.String("feeasset", os.Getenv("OPENAMPD_FEE_ASSET"), "display hex of the one asset the server pays fees in; the node must accept it for fees (default: none, each transaction's fee asset follows the wallet rule)")
		feeSats     = flag.Uint64("feesats", 1000, "the fee of each server-funded transaction, valued in the node's reference unit (atoms at a rate of 1e8) and paid in its fee asset at the node's rate")
		demoIssuer  = flag.Bool("demoissuer", false, "hold issuer keys server-side (testnet demo only)")
		signerName  = flag.String("signer", envOr("OPENAMPD_SIGNER", "local"), "policy-key backend: local (one key per asset) or frost (2-of-3 threshold)")
		electrsURL  = flag.String("electrs", envOr("OPENAMPD_ELECTRS_URL", "http://127.0.0.1:3003"), "explorer (electrs) base URL; prevout fallback when the node lacks -txindex")
		dampReg     = flag.String("dampregistry", os.Getenv("OPENAMPD_DAMP_REGISTRY"), "path to the OpenDAMP CMR pinning file (`opendamp registry` output, or vectors/addresses.json in the opendamp repository); unset disables network enforcement")
		follow      = flag.Duration("follow", 2*time.Second, "chain follower poll interval")
		tokenTool   = flag.String("tokentool", os.Getenv("OPENAMPD_TOKEN_TOOL"), "path to sequentia-contracts' token-covenants tool, which builds the supply cap every reissuance token is held in; unset, nothing can be issued or minted")
		capColdKey  = flag.String("capcoldkey", os.Getenv("OPENAMPD_CAP_COLD_KEY"), "default cold key (x-only hex) of a new supply cap: the key, kept off this server, that can replace its operator key")
		capOpKey    = flag.String("capoperatorkey", "", "this server's supply-cap operator key file (default <datadir>/cap-operator.key, made on first start)")
		onboarding  = flag.String("onboarding", os.Getenv("OPENAMPD_ONBOARDING"), "\"name|url\" of the page where a holder this server's issuers have not approved asks for approval, for an asset that names none of its own")
		arcaEnclave = retiredArcaEnclave(flag.CommandLine)

		// What a caller of the unauthenticated wallet surface can make this
		// server do. Zero keeps a default; a negative value turns the limit off.
		rateLimit     = flag.Int("ratelimit", 0, "wallet-surface requests one source may make per minute (default 300; negative: no limit)")
		buildLimit    = flag.Int("buildlimit", 0, "of those, registrations and hosted transfer builds per minute per source, and ten times as many for all sources together (default 30; negative: no limit)")
		pendingLimit  = flag.Int("pendinglimit", 0, "hosted transfer builds that may wait for their signatures at once; past it the oldest is dropped for each new one (default 1000; negative: no limit)")
		sponsorLimit  = flag.Int("sponsorlimit", 0, "transfers one sender may have this server pay the fee of per hour, with fee_mode sponsor (default 20; negative: no limit)")
		sponsorBudget = flag.Int("sponsorbudget", 0, "transfers this server pays the fee of per hour for all senders together (default 300; negative: no limit)")
		proxies       = flag.String("trustedproxies", envOr("OPENAMPD_TRUSTED_PROXIES", "127.0.0.0/8,::1/128"), "comma-separated addresses or CIDR ranges of the reverse proxies in front of this server: a request from one of them is counted against the address it names in X-Forwarded-For")
	)
	flag.Parse()

	if *rpcAuth == "" {
		log.Fatal("-rpcauth or OPENAMPD_RPCAUTH is required (user:pass or cookie:<path>)")
	}
	node, err := rpc.New(*rpcURL, *rpcAuth)
	if err != nil {
		log.Fatal(err)
	}
	// Scope the wallet client whenever -rpcwallet is passed at all (even ""),
	// so the demo wallet stays addressable once the blinding watch wallet
	// loads alongside it and makes unscoped wallet RPCs ambiguous. An empty
	// name scopes to the node's default wallet via /wallet/.
	walletURL := *rpcURL
	rpcWalletSet := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "rpcwallet" {
			rpcWalletSet = true
		}
	})
	if rpcWalletSet {
		walletURL = *rpcURL + "/wallet/" + *rpcWallet
	}
	wallet, err := rpc.New(walletURL, *rpcAuth)
	if err != nil {
		log.Fatal(err)
	}

	// The fee asset follows the wallet rule per transaction (feeasset.go in
	// the server package); an operator's -feeasset must be one the node
	// accepts, or nothing could ever be funded.
	rates, err := server.FeeRates(node.Call)
	if err != nil {
		log.Fatalf("read the node's fee exchange rates: %v", err)
	}
	if *feeAsset != "" {
		*feeAsset = strings.ToLower(*feeAsset)
		if rates[*feeAsset] == 0 {
			log.Fatalf("-feeasset %s is not an asset this node accepts for fees (getfeeexchangerates); name one it accepts, or leave -feeasset unset so each transaction pays in the asset the wallet rule picks", *feeAsset)
		}
	} else if len(rates) == 0 {
		log.Printf("the node accepts no asset for fees now: every server-funded transaction is refused until it does")
	}
	st, err := store.Open(*datadir)
	if err != nil {
		log.Fatal(err)
	}
	trustedProxies, err := server.ParseTrustedProxies(*proxies)
	if err != nil {
		log.Fatalf("-trustedproxies: %v", err)
	}
	srv, err := server.New(server.Config{
		Listen: *listen, IssuerToken: *issuerToken,
		FeeAsset: *feeAsset, FeeSats: *feeSats, DemoIssuer: *demoIssuer,
		ElectrsURL: *electrsURL, Signer: *signerName, DampRegistry: *dampReg,
		TokenTool: *tokenTool, CapOperatorKeyFile: *capOpKey, CapColdKey: *capColdKey,
		Onboarding: parseOnboarding(*onboarding),
		Limits: server.Limits{
			RequestsPerMinute: *rateLimit, BuildsPerMinute: *buildLimit, PendingTransfers: *pendingLimit,
			SponsoredPerHour: *sponsorLimit, SponsoredBudgetPerHour: *sponsorBudget,
			TrustedProxies: trustedProxies,
		},
	}, st, node, wallet)
	if err != nil {
		log.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.RunFollower(ctx, *follow)

	if *tokenTool != "" {
		log.Printf("supply caps through %s", *tokenTool)
	} else {
		log.Printf("supply caps not configured (-tokentool): issuance and minting are refused")
	}
	if *dampReg != "" {
		log.Printf("network enforcement configured from %s", *dampReg)
	}
	if note := arcaEnclaveNote(*arcaEnclave); note != "" {
		log.Print(note)
	}
	feeLine := "each transaction's fee asset by the wallet rule"
	if *feeAsset != "" {
		feeLine = "fee asset " + *feeAsset
	}
	log.Printf("openampd listening on %s (%s, fee worth %d reference-unit atoms)", *listen, feeLine, *feeSats)
	if err := httpServer(*listen, srv.Routes()).ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}

// httpServer is the listener with the timeouts that keep a slow or silent
// client from holding a connection open: a bound on the time to send the
// headers and the body, and on an idle keep-alive connection. There is no
// bound on the time to answer, since an answer may wait for a scan of the
// node's UTXO set or for a threshold signature.
func httpServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}
}

func defaultDatadir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ".openampd"
	}
	return home + "/.openampd"
}

// secretFlag defines a string flag that, when it is not given, takes its value
// from the environment variable env. A secret given as a flag is on the command
// line, which every user on the machine reads (ps, /proc/<pid>/cmdline); one in
// the environment is not. The value read is never the flag's printed default,
// so a usage text shows no secret.
func secretFlag(name, env, usage string) *string {
	p := flag.String(name, "", usage+" (env "+env+")")
	*p = os.Getenv(env)
	return p
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// parseOnboarding reads -onboarding "name|url"; a bad value stops the daemon
// rather than serve a dead link.
func parseOnboarding(v string) *store.Onboarding {
	if v == "" {
		return nil
	}
	name, u, ok := strings.Cut(v, "|")
	if !ok {
		name, u = "", v
	}
	pu, err := url.Parse(u)
	if err != nil || (pu.Scheme != "https" && pu.Scheme != "http") || pu.Host == "" {
		log.Fatalf("-onboarding: %q is not \"name|http(s) url\"", v)
	}
	return &store.Onboarding{Name: name, URL: u}
}

// retiredArcaEnclave registers -arcaenclave ($OPENAMPD_ARCA_ENCLAVE), which is
// accepted and ignored: the flag package exits on a flag it does not know, so
// a unit that still passes it must go on starting.
func retiredArcaEnclave(fs *flag.FlagSet) *string {
	return fs.String("arcaenclave", os.Getenv("OPENAMPD_ARCA_ENCLAVE"),
		"accepted and ignored ("+server.EnclaveRetired+")")
}

// arcaEnclaveNote is the one log line a set -arcaenclave gets, or "" when it
// is unset.
func arcaEnclaveNote(value string) string {
	if value == "" {
		return ""
	}
	return "-arcaenclave " + value + " is ignored: " + server.EnclaveRetired
}

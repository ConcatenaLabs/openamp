// Package server implements openampd's HTTP API and policy engine.
//
// Wallet surface (no auth, testnet):
//
//	POST /v1/users                      register pubkeys -> AID
//	GET  /v1/users/{aid}                registration status (categories/frozen require openamp-challenge-v1)
//	GET  /v1/users/{aid}/address        enclave address for an asset (?confidential=1 for the blinded form)
//	GET  /v1/users/{aid}/balance        confirmed enclave balance
//	POST /v1/transfers                  hosted transfer build (fee convert/sponsor)
//	POST /v1/transfers/{id}/complete    submit user signatures -> broadcast
//	POST /v1/cosign                     raw co-sign for self-built transactions
//	GET  /v1/assets, /v1/assets/{id}    contracts and terms
//	GET  /v1/supply                     chain-derived circulating supply
//	GET  /v1/snapshots                  OpenDAMP policy snapshots (latest or ?seq=n)
//	GET  /v1/log                        transparency log
//	GET  /v1/eligibility                trade eligibility (refusal details require openamp-challenge-v1)
//
// Issuer surface (Bearer token):
//
//	POST /v1/issuer/assets              issue a co-signed restricted asset
//	POST /v1/issuer/damp-assets         prepare a network-enforced (OpenDAMP) asset
//	POST /v1/issuer/damp-assets/{id}/complete  supply the covenant CMRs and mint it
//	POST /v1/issuer/damp-policy         prepare a policy update (freeze/unfreeze) for a network-enforced asset
//	POST /v1/issuer/damp-policy/{id}/complete  supply the recompiled CMR, the issuer signature and the respend
//	POST /v1/issuer/freeze              freeze/unfreeze a user
//	POST /v1/issuer/categories          set a user's categories
//	POST /v1/issuer/rules               update an asset's policy rules
//	POST /v1/issuer/pledges             lock collateral for a Pignus loan (Tier C)
//	GET  /v1/issuer/pledges             list pledges
//	POST /v1/issuer/pledges/{id}/release  debt settled, holder free again (lender-signed)
//	POST /v1/issuer/pledges/{id}/seize    default, collateral to the lender (lender-signed)
//	POST /v1/issuer/clawback            claw back a holder's UTXOs (legacy: signs+broadcasts; external issuer: builds the L_claw sweep)
//	POST /v1/issuer/clawback/{id}/complete  submit the external issuer's signatures -> broadcast
//	POST /v1/issuer/burn                build a redeem burn (OA-5), holder-signed
//	POST /v1/issuer/reissue             mint more into a target enclave, through the asset's supply cap
//	POST /v1/issuer/supply-cap          move an issued asset's reissuance token into a supply cap
//	POST /v1/issuer/supply-cap/rekey    record a rekey of an asset's supply cap by its cold key
//	POST /v1/issuer/verifier-token      move a network-enforced asset's verifier-asset token into its covenant
//	POST /v1/issuer/snapshots           publish a signed OpenDAMP policy snapshot
//	GET  /v1/issuer/holders             ownership report
//	POST /v1/issuer/anchor              anchor the transparency log on-chain
//	POST /v1/issuer/rotate-blinding     cut a new blinding-key epoch for an asset
//	POST /v1/issuer/consolidate         sweep blinded fee-asset change into an explicit coin
//
// Retired (410 Gone, naming EnclaveRetired; retired.go):
//
//	POST /v1/tree/leaves/{salt}/exited, POST /v1/issuer/tree,
//	POST /v1/issuer/tree/transfer, POST /v1/issuer/tree/transfer/{id}/drop,
//	POST /v1/issuer/tree/clawback
package server

import (
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"

	"github.com/ConcatenaLabs/openamp/openampd/internal/damp"
	"github.com/ConcatenaLabs/openamp/openampd/internal/elements"
	"github.com/ConcatenaLabs/openamp/openampd/internal/rpc"
	"github.com/ConcatenaLabs/openamp/openampd/internal/store"
)

type Config struct {
	Listen      string
	IssuerToken string
	FeeAsset    string // display hex of the ordinary fee asset the server pays fees in
	FeeSats     uint64
	DemoIssuer  bool // hold issuer keys server-side (testnet demo); production keeps them offline
	// Onboarding is the operator's page for a holder an issuer has not approved,
	// offered by GET /v1/eligibility when an asset names no page of its own.
	Onboarding *store.Onboarding
	ElectrsURL string // explorer (electrs) base; prevout fallback when the node lacks -txindex
	Signer     string // policy-key backend: "local" (default) or "frost"
	// DampRegistry is the path to the OpenDAMP CMR pinning file (`opendamp
	// registry`, or opendamp's vectors/addresses.json, which carries the same
	// fields). Empty = network enforcement is not configured, and every damp
	// endpoint answers 501. A CMR is a program identity, so this is deliberately
	// a file the operator controls rather than a compiled-in constant.
	DampRegistry string
	// TokenTool is the path to sequentia-contracts' token-covenants tool, which
	// derives and spends the supply cap every reissuance token is held in.
	// Empty: no asset can be issued or minted here (supplycap.go).
	TokenTool string
	// CovenantTool, when set, runs in place of the binary at TokenTool (tests).
	CovenantTool CovenantTool
	// CapOperatorKeyFile holds this server's operator key for supply caps, a
	// raw secret key in hex made on first use (default <datadir>/cap-operator.key).
	CapOperatorKeyFile string
	// CapColdKey is the default cold key of a new supply cap: an x-only key
	// held off this server, which can replace the operator key. An issuance
	// may name its own.
	CapColdKey string
	// Limits bounds what callers of the unauthenticated wallet surface can
	// make this server do (limits.go). The zero value is the defaults.
	Limits Limits
}

type Server struct {
	cfg    Config
	st     *store.Store
	node   *rpc.Client  // chain queries
	wallet *rpc.Client  // wallet operations (fee funding, issuance, broadcast)
	signer PolicySigner // policy-key backend (local key for testnet; FROST/MPC for mainnet)

	// dampReg pins the OpenDAMP program CMRs. nil means network enforcement is
	// not configured; it is the single gate every damp endpoint checks.
	dampReg *damp.ProgramRegistry

	mu      sync.Mutex
	pending map[string]*pendingTransfer
	// assetLocks holds one lock per asset: the decisions that record a
	// movement of an asset run one at a time (policy.go). Guarded by mu.
	assetLocks map[string]*sync.Mutex

	// gate holds the limiters of the wallet surface, made on first use.
	gatesOnce sync.Once
	gate      *gates

	// replays guards openamp-challenge-v1 signatures against replay, made on first use.
	replaysOnce sync.Once
	replays     *replayGuard

	// watchReconcile guards the watch-wallet rescan reconcile (W-5c) to at
	// most one run per process start.
	watchReconcile sync.Once

	// consolidateMu serializes blinded-fee consolidation so concurrent
	// fee-picker failures sweep once, not once each.
	consolidateMu sync.Mutex

	// placementScanMu guards placementScannedAt and placementRetryAfter, which
	// throttle UTXO-set re-scans of expired HTLC/gated-order scripts.
	placementScanMu     sync.Mutex
	placementScannedAt  map[string]int64
	placementRetryAfter time.Time

	genesis [32]byte // internal order

	// tool runs token-covenants; nil when supply caps are not configured.
	tool               CovenantTool
	capOperatorKey     string // x-only hex of the key in capOperatorKeyFile
	capOperatorKeyFile string

	// clock replaces time.Now in tests; nil in the daemon.
	clock func() time.Time
}

// pendingTTL bounds how long a hosted-transfer build waits for the caller's
// signatures. M5's single-party pending used 15 minutes in memory; an atomic
// (OA-4) settlement can involve several parties, so the persisted build lives
// for 72h and survives a restart.
const pendingTTL = 72 * time.Hour

type pendingTransfer struct {
	tx            *elements.Tx // the (possibly blinded) tx that gets signed and broadcast
	explicitTx    *elements.Tx // pre-blind tx with readable amounts/assets for the policy check
	asset         *store.Asset
	senderAID     string
	atoms         uint64
	enclave       []int // restricted input indices the enclave key co-signs
	sighashes     [][32]byte
	userPub       [32]byte
	created       time.Time
	feeMode       string
	paymentInputs []int  // ordinary payment input indices the caller's own wallet signs (OA-4)
	burnAtoms     uint64 // >0 marks a burn build (OA-5): the atoms sent to the unspendable output
}

func New(cfg Config, st *store.Store, node, wallet *rpc.Client) (*Server, error) {
	signer, err := newSigner(cfg.Signer, st)
	if err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, st: st, node: node, wallet: wallet, pending: map[string]*pendingTransfer{},
		signer: signer}
	// Fail fast on a misconfigured pinning file rather than at the first damp
	// request: a wrong CMR is a wrong covenant address, and a wrong covenant
	// address funded with a real asset is a fund-loss bug.
	if cfg.DampRegistry != "" {
		reg, err := damp.LoadProgramRegistry(cfg.DampRegistry)
		if err != nil {
			return nil, err
		}
		s.dampReg = reg
	}
	if cfg.TokenTool != "" || cfg.CovenantTool != nil {
		s.tool = cfg.CovenantTool
		if s.tool == nil {
			s.tool = execTool{path: cfg.TokenTool}
		}
		s.capOperatorKeyFile = cfg.CapOperatorKeyFile
		if s.capOperatorKeyFile == "" {
			s.capOperatorKeyFile = capOperatorKeyPath(st.Dir())
		}
		key, err := ensureCapOperatorKey(s.capOperatorKeyFile)
		if err != nil {
			return nil, fmt.Errorf("supply-cap operator key: %w", err)
		}
		s.capOperatorKey = key
		if strings.EqualFold(cfg.CapColdKey, key) {
			return nil, fmt.Errorf("-capcoldkey is this server's own supply-cap operator key: the cold key must be one this server does not hold")
		}
	}
	gh, err := node.GetBlockHash(0)
	if err != nil {
		return nil, fmt.Errorf("genesis: %w", err)
	}
	g, err := hex.DecodeString(gh)
	if err != nil {
		return nil, err
	}
	for i := 0; i < 32; i++ {
		s.genesis[i] = g[31-i]
	}
	// Reconcile the watch wallet's confidential-enclave imports in the
	// background (W-5c): re-import scripts + blinding keys idempotently and run
	// one rescan pass, without ever blocking request handling.
	s.startWatchReconcile()
	return s, nil
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	// The wallet surface is open to anyone, so every request on it is counted
	// against its source, and the two that create something (an account, a
	// hosted build) against a tighter allowance as well (limits.go).
	wallet := func(pattern string, h http.HandlerFunc) { mux.HandleFunc(pattern, s.limited(false, h)) }
	build := func(pattern string, h http.HandlerFunc) { mux.HandleFunc(pattern, s.limited(true, h)) }
	build("POST /v1/users", s.handleRegister)
	wallet("GET /v1/users/{aid}", s.handleUser)
	wallet("GET /v1/users/{aid}/address", s.handleAddress)
	wallet("GET /v1/users/{aid}/balance", s.handleBalance)
	build("POST /v1/transfers", s.handleTransferBuild)
	wallet("POST /v1/transfers/{id}/complete", s.handleTransferComplete)
	wallet("POST /v1/cosign", s.handleCosign)
	wallet("POST /v1/check", s.handleCheck)
	wallet("GET /v1/assets", s.handleAssets)
	wallet("GET /v1/assets/{id}", s.handleAsset)
	wallet("GET /v1/supply", s.handleSupply)
	wallet("GET /v1/snapshots", s.handleSnapshotGet)
	wallet("GET /v1/log", s.handleLog)
	wallet("GET /v1/eligibility", s.handleEligibility)

	mux.HandleFunc("POST /v1/issuer/assets", s.issuerAuth(s.handleIssue))
	mux.HandleFunc("POST /v1/issuer/damp-assets", s.issuerAuth(s.handleDampIssuePrepare))
	mux.HandleFunc("POST /v1/issuer/damp-assets/{id}/complete", s.issuerAuth(s.handleDampIssueComplete))
	mux.HandleFunc("POST /v1/issuer/damp-policy", s.issuerAuth(s.handleDampPolicyPrepare))
	mux.HandleFunc("POST /v1/issuer/damp-policy/{id}/complete", s.issuerAuth(s.handleDampPolicyComplete))
	mux.HandleFunc("POST /v1/issuer/freeze", s.issuerAuth(s.handleFreeze))
	mux.HandleFunc("POST /v1/issuer/categories", s.issuerAuth(s.handleCategories))
	mux.HandleFunc("POST /v1/issuer/rules", s.issuerAuth(s.handleRules))
	mux.HandleFunc("POST /v1/issuer/onboarding", s.issuerAuth(s.handleOnboarding))
	mux.HandleFunc("POST /v1/issuer/clawback", s.issuerAuth(s.handleClawback))
	mux.HandleFunc("POST /v1/issuer/pledges", s.issuerAuth(s.handlePledgeCreate))
	mux.HandleFunc("GET /v1/issuer/pledges", s.issuerAuth(s.handlePledgeList))
	mux.HandleFunc("POST /v1/issuer/pledges/{id}/release", s.issuerAuth(s.handlePledgeRelease))
	mux.HandleFunc("POST /v1/issuer/pledges/{id}/seize", s.issuerAuth(s.handlePledgeSeize))
	mux.HandleFunc("POST /v1/issuer/clawback/{id}/complete", s.issuerAuth(s.handleClawbackComplete))
	mux.HandleFunc("POST /v1/issuer/burn", s.issuerAuth(s.handleBurnBuild))
	mux.HandleFunc("POST /v1/issuer/reissue", s.issuerAuth(s.handleReissue))
	mux.HandleFunc("POST /v1/issuer/supply-cap", s.issuerAuth(s.handleSupplyCapMove))
	mux.HandleFunc("POST /v1/issuer/supply-cap/rekey", s.issuerAuth(s.handleSupplyCapRekey))
	mux.HandleFunc("POST /v1/issuer/verifier-token", s.issuerAuth(s.handleVerifierTokenMove))
	mux.HandleFunc("POST /v1/issuer/snapshots", s.issuerAuth(s.handleSnapshotPost))
	mux.HandleFunc("GET /v1/issuer/holders", s.issuerAuth(s.handleHolders))
	mux.HandleFunc("POST /v1/issuer/anchor", s.issuerAuth(s.handleAnchor))
	mux.HandleFunc("POST /v1/issuer/rotate-blinding", s.issuerAuth(s.handleRotateBlinding))
	mux.HandleFunc("POST /v1/issuer/consolidate", s.issuerAuth(s.handleConsolidate))
	for _, route := range retiredRoutes {
		mux.HandleFunc(route, handleRetired)
	}
	return mux
}

func (s *Server) issuerAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !tokenMatches(s.cfg.IssuerToken, tok) {
			httpErr(w, http.StatusUnauthorized, "issuer token required")
			return
		}
		next(w, r)
	}
}

// tokenMatches reports whether got is the configured token. The comparison
// takes the same time wherever the two first differ, so the time a refusal
// takes tells a caller nothing about the token. Both are hashed first, which
// makes them the same length whatever was sent. An unset token matches
// nothing: the issuer API stays locked.
func tokenMatches(want, got string) bool {
	if want == "" {
		return false
	}
	w, g := sha256.Sum256([]byte(want)), sha256.Sum256([]byte(got))
	return subtle.ConstantTimeCompare(w[:], g[:]) == 1
}

// httpErr answers with code and the message. An argument that carries a
// status of its own (httpError, such as a body past its limit) is answered
// with that status instead.
func httpErr(w http.ResponseWriter, code int, msg string, args ...any) {
	for _, a := range args {
		var he *httpError
		if err, ok := a.(error); ok && errors.As(err, &he) {
			code = he.status
			break
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": fmt.Sprintf(msg, args...)})
}

func httpJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// decodeBody reads a JSON request body into v, refusing unknown fields and a
// body past the limit of its surface: an issuer request may carry a holder
// list, a wallet request carries one transaction at most.
func decodeBody(w http.ResponseWriter, r *http.Request, v any) error {
	limit := int64(maxWalletBody)
	if strings.HasPrefix(r.URL.Path, "/v1/issuer/") {
		limit = maxIssuerBody
	}
	return decodeBodyLimit(w, r, v, limit)
}

// decodeBodyLimit is decodeBody with the limit given. A body past it comes
// back as a 413 (httpErr answers an httpError with its own status).
func decodeBodyLimit(w http.ResponseWriter, r *http.Request, v any, limit int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	defer r.Body.Close()
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return &httpError{http.StatusRequestEntityTooLarge, fmt.Sprintf("the request body exceeds %d bytes", tooLarge.Limit)}
	}
	return err
}

// mempoolGate is the pre-broadcast safety gate (W-1): it runs testmempoolaccept
// on a fully signed server-built transaction and refuses to broadcast one the
// node would reject, so a malformed spend can never leave the server. On
// rejection it writes a refusal-style transparency entry (reject_reason
// included) and returns an error carrying the node's reject-reason; the caller
// surfaces that as HTTP 502 and broadcasts nothing. This generalizes the gate
// the reissue path has always had to every spend site.
func (s *Server) mempoolGate(action, signedHex string, details map[string]any) error {
	ok, reason, err := s.wallet.TestMempoolAccept(signedHex)
	if err != nil {
		return fmt.Errorf("testmempoolaccept: %w", err)
	}
	if !ok {
		d := map[string]any{"reject_reason": reason}
		for k, v := range details {
			d[k] = v
		}
		logRefusal(action, s.st, d)
		return fmt.Errorf("%s rejected by the node (not broadcast): %s", action, reason)
	}
	return nil
}

// PolicyRefusal is surfaced to clients with HTTP 403 and logged. Code, when
// set, names the rule that refused in a stable word a client can switch on
// (GET /v1/eligibility returns it); Reason stays the sentence a person reads.
type PolicyRefusal struct {
	Reason string
	Code   string
}

func (e *PolicyRefusal) Error() string { return e.Reason }

func refuse(format string, args ...any) error {
	return &PolicyRefusal{Reason: fmt.Sprintf(format, args...)}
}

// refuseCode is refuse with the rule's code attached.
func refuseCode(code, format string, args ...any) error {
	return &PolicyRefusal{Reason: fmt.Sprintf(format, args...), Code: code}
}

// --- simple handlers ---------------------------------------------------------

const (
	// maxRegisterBody bounds a registration request, far above the largest
	// valid one.
	maxRegisterBody = 64 << 10
	// maxRegisterKeys bounds a multi-key registration.
	maxRegisterKeys = 16
	// tagRegister domain-separates a registration signature from every other
	// signature an enclave key makes.
	tagRegister = "openamp-register-v2"
)

// validXOnly reports whether pk is the hex of an x-only public key: 32 bytes
// that are the x coordinate of a point on the curve. About half of all 32-byte
// strings are not, and nothing can be signed for one or derived from one.
func validXOnly(pk string) bool {
	b, err := hex.DecodeString(pk)
	if err != nil || len(b) != 32 {
		return false
	}
	_, err = schnorr.ParsePubKey(b)
	return err == nil
}

// RegisterDigest is what each key of a multi-key registration signs to prove
// its holder agrees to the account: tagged_hash("openamp-register-v2", aid (20
// bytes) || the pubkeys in the order of the list (32 bytes each)).
//
// The account id commits to the key set and nothing else: it is the same
// whichever key comes first. The enclave is derived from pubkeys[0] alone, so
// a signature over the id would let any one of the keys, or anyone who saw the
// signatures, register the account with a different key in control of its
// coins. Signing the list in its order closes that: the signatures are good
// for this account with this active key and for no other.
func RegisterDigest(pubkeys []string) ([32]byte, error) {
	msg, err := hex.DecodeString(store.AID(pubkeys))
	if err != nil || len(msg) != 20 {
		return [32]byte{}, fmt.Errorf("account id must be 40 hex characters")
	}
	for _, pk := range pubkeys {
		b, err := hex.DecodeString(pk)
		if err != nil || len(b) != 32 {
			return [32]byte{}, fmt.Errorf("pubkey %s must be 64 hex characters", pk)
		}
		msg = append(msg, b...)
	}
	return taggedHash(tagRegister, msg), nil
}

// checkNewRegistration judges the key list of an account that does not exist
// yet. Every key is lowercase hex and named once. One key needs no signature.
// More than one needs a signature by each, in the order of pubkeys and over
// that order, or anyone could register somebody else's key inside a list of
// their own and lock its owner out, or put a key of their choice first.
// Signatures that are sent are always checked.
func checkNewRegistration(pubkeys, sigs []string) error {
	if len(pubkeys) > maxRegisterKeys {
		return fmt.Errorf("at most %d pubkeys per account", maxRegisterKeys)
	}
	seen := map[string]bool{}
	for _, pk := range pubkeys {
		if pk != strings.ToLower(pk) {
			return fmt.Errorf("pubkey %s must be lowercase hex", pk)
		}
		if seen[pk] {
			return fmt.Errorf("pubkey %s is repeated", pk)
		}
		seen[pk] = true
	}
	if len(pubkeys) == 1 && len(sigs) == 0 {
		return nil
	}
	if len(sigs) != len(pubkeys) {
		return fmt.Errorf("an account of several pubkeys needs sigs: one signature per pubkey, in the same order, over tagged_hash(\"%s\", aid || pubkeys in that order)", tagRegister)
	}
	digest, err := RegisterDigest(pubkeys)
	if err != nil {
		return err
	}
	for i, pk := range pubkeys {
		pub, err := schnorr.ParsePubKey(mustHexBytes(pk))
		if err != nil {
			return fmt.Errorf("pubkey %s: %v", pk, err)
		}
		sig, err := schnorr.ParseSignature(mustHexBytes(sigs[i]))
		if err != nil || !sig.Verify(digest[:], pub) {
			return fmt.Errorf("sigs[%d] is not a signature by pubkey %s over this account and key order", i, pk)
		}
	}
	return nil
}

// handleRegister accepts {"pubkeys": ["<x-only hex>"]}, the body
// sequentia-web-wallet, sequentia-extension and ambra post, and answers with
// the account id. An account of several keys also carries "sigs"
// (checkNewRegistration). Every key must be a point on the curve: a key that
// is not can sign nothing, and no covenant address can be derived for it.
// Repeating the key set of an existing account (any order) returns the same
// account id and leaves the stored record, including categories and freeze,
// untouched. A pubkey that already belongs to a different account is refused:
// the enclave script is derived from pubkeys[0] alone, and a second account
// reusing that key would spend the same coins under a new account id.
func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Pubkeys []string `json:"pubkeys"`
		Sigs    []string `json:"sigs,omitempty"`
	}
	err := decodeBodyLimit(w, r, &req, maxRegisterBody)
	var tooLarge *httpError
	if errors.As(err, &tooLarge) {
		httpErr(w, tooLarge.status, "%s", tooLarge.msg)
		return
	}
	if err != nil || len(req.Pubkeys) == 0 {
		httpErr(w, 400, "pubkeys (x-only hex) required")
		return
	}
	for _, pk := range req.Pubkeys {
		if b, err := hex.DecodeString(pk); err != nil || len(b) != 32 {
			httpErr(w, 400, "bad pubkey %s", pk)
			return
		}
	}
	for _, pk := range req.Pubkeys {
		if !validXOnly(pk) {
			httpErr(w, 400, "pubkey %s is not a valid x-only public key: it is not a point on the curve", pk)
			return
		}
	}
	aid := store.AID(req.Pubkeys)
	var exists bool
	s.st.View(func(st *store.State) { _, exists = st.Users[aid] })
	if !exists {
		if err := checkNewRegistration(req.Pubkeys, req.Sigs); err != nil {
			httpErr(w, 400, "%v", err)
			return
		}
	}
	created := false
	err = s.st.Update(func(st *store.State) error {
		if _, exists := st.Users[aid]; exists {
			return nil
		}
		if err := st.AddUser(&store.User{AID: aid, Pubkeys: req.Pubkeys}); err != nil {
			return err
		}
		created = true
		return nil
	})
	if errors.Is(err, store.KeyTakenError{}) {
		httpErr(w, 409, "%v", err)
		return
	}
	if err != nil {
		httpErr(w, 500, "%v", err)
		return
	}
	// Only a new account is logged: repeating a registration changes nothing,
	// and must not let a caller grow the public log at will.
	if created {
		s.st.AppendLog("register", map[string]any{"aid": aid})
	}
	httpJSON(w, map[string]string{"aid": aid})
}

type publicUser struct {
	AID     string   `json:"aid"`
	Pubkeys []string `json:"pubkeys"`
}

type authenticatedUser struct {
	AID        string   `json:"aid"`
	Pubkeys    []string `json:"pubkeys"`
	Categories []string `json:"categories"`
	Frozen     bool     `json:"frozen"`
}

func (s *Server) handleUser(w http.ResponseWriter, r *http.Request) {
	aid := r.PathValue("aid")
	in, authErr := parseChallengeInput(r, s.wallClock())
	if authErr != nil {
		writeAuthFailure(w, authErr)
		return
	}
	var user *store.User
	s.st.View(func(st *store.State) {
		if u, ok := st.Users[aid]; ok {
			cp := *u
			cp.Pubkeys = slices.Clone(u.Pubkeys)
			cp.Categories = slices.Clone(u.Categories)
			user = &cp
		}
	})
	if in == nil {
		if user == nil {
			httpErr(w, 404, "unknown aid")
			return
		}
		httpJSON(w, publicUser{AID: user.AID, Pubkeys: user.Pubkeys})
		return
	}
	var allowed []string
	if user != nil {
		allowed = user.Pubkeys
	} else if in.pubHex != "" && store.AID([]string{in.pubHex}) == aid {
		allowed = []string{in.pubHex}
	}
	if _, authErr := s.verifyChallenge(in, allowed); authErr != nil {
		writeAuthFailure(w, authErr)
		return
	}
	if user == nil {
		httpErr(w, 404, "unknown aid")
		return
	}
	cats := user.Categories
	if cats == nil {
		cats = []string{}
	}
	httpJSON(w, authenticatedUser{
		AID:        user.AID,
		Pubkeys:    user.Pubkeys,
		Categories: cats,
		Frozen:     user.Frozen,
	})
}

func (s *Server) handleAssets(w http.ResponseWriter, r *http.Request) {
	var assets []*store.Asset
	s.st.View(func(st *store.State) {
		for _, a := range st.Assets {
			cp := *a
			assets = append(assets, &cp)
		}
	})
	// The store is a map, so without this every call lists the assets in a
	// different order.
	slices.SortFunc(assets, func(a, b *store.Asset) int {
		return cmp.Or(cmp.Compare(a.Ticker, b.Ticker), cmp.Compare(a.ID, b.ID))
	})
	httpJSON(w, map[string]any{"assets": assets})
}

func (s *Server) handleAsset(w http.ResponseWriter, r *http.Request) {
	var asset *store.Asset
	s.st.View(func(st *store.State) {
		if a, ok := st.Assets[r.PathValue("id")]; ok {
			cp := *a
			asset = &cp
		}
	})
	if asset == nil {
		httpErr(w, 404, "unknown asset")
		return
	}
	if asset.SupplyCap == nil {
		httpJSON(w, asset)
		return
	}
	// The record, with the supply cap shown as the supply read shows it (room
	// left, whether its coin holds the whole token) rather than as stored.
	b, err := json.Marshal(asset)
	if err != nil {
		httpErr(w, 500, "%v", err)
		return
	}
	var view map[string]any
	if err := json.Unmarshal(b, &view); err != nil {
		httpErr(w, 500, "%v", err)
		return
	}
	view["supply_cap"] = supplyCapView(asset.SupplyCap)
	httpJSON(w, view)
}

func (s *Server) handleAddress(w http.ResponseWriter, r *http.Request) {
	aid := r.PathValue("aid")
	assetID := r.URL.Query().Get("asset")
	wantConf := r.URL.Query().Get("confidential") == "1" || r.URL.Query().Get("confidential") == "true"
	tree, user, asset, err := s.enclaveFor(aid, assetID)
	if err != nil {
		httpErr(w, 404, "%v", err)
		return
	}
	// A damp asset has no enclave. Rather than 409 here — which would leave a
	// wallet with no way to be paid — answer with the address that actually
	// receives it: the user covenant C_U(X) under the asset's own user program.
	// There are no leaves and no control blocks to hand out, because a C_U spend
	// carries its data in the Simplicity witness, not in a script.
	if asset.Enforcement == "damp" {
		if !validXOnly(user.Pubkeys[0]) {
			httpErr(w, 409, "%s", noCovenantForKey)
			return
		}
		spk, derr := dampHolderSPK(asset, user.Pubkeys[0])
		if derr != nil {
			httpErr(w, 500, "%v", derr)
			return
		}
		if wantConf {
			httpErr(w, 409, "a network-enforced asset has no confidential address: the covenant must read an explicit asset id on every output it scans, so a blinded receipt could not be spent")
			return
		}
		httpJSON(w, map[string]any{
			"aid": aid, "asset": asset.ID,
			"script_pubkey": hex.EncodeToString(spk),
			"address":       s.addressOfSPK(spk),
			"user_pubkey":   user.Pubkeys[0],
			"enforcement":   "damp",
			"covenant":      true,
			"note":          dampNotCosigned,
		})
		return
	}
	spk := tree.ScriptPubKey()
	var addr struct {
		Address string `json:"address"`
	}
	s.node.Call(&addr, "decodescript", hex.EncodeToString(spk))
	address := addr.Address
	// Confidentiality is per transfer, so EVERY asset has a blinded (blech32)
	// form of the enclave address: ?confidential=1 selects it as the primary
	// address, the plain request keeps the bech32m form. Both paths import the
	// script + blinding key into the watch wallet (idempotently), so a blinded
	// receipt to this script is always readable by the server later, whichever
	// form the holder handed out first.
	confAddress := ""
	priv, pub, err := s.blindingKey(asset.ID, elements.MustHex32(user.Pubkeys[0]))
	if err == nil {
		if ca, cerr := s.confidentialEnclaveAddress(hex.EncodeToString(spk), hex.EncodeToString(pub)); cerr == nil {
			confAddress = ca
			_ = s.importConfidentialEnclave(hex.EncodeToString(spk), priv, hex.EncodeToString(pub))
		}
	}
	if wantConf {
		if confAddress == "" {
			httpErr(w, 502, "confidential enclave address unavailable")
			return
		}
		address = confAddress
	}
	transferCtl, _ := tree.ControlBlock("transfer")
	resp := map[string]any{
		"aid":                  aid,
		"asset":                asset.ID,
		"script_pubkey":        hex.EncodeToString(spk),
		"address":              address,
		"address_confidential": confAddress,
		"confidential":         wantConf,
		"user_pubkey":          user.Pubkeys[0],
		"transfer_leaf":        hex.EncodeToString(tree.Leaves["transfer"].Script),
		"transfer_control":     hex.EncodeToString(transferCtl),
	}
	if asset.Clawback {
		clawCtl, _ := tree.ControlBlock("claw")
		resp["claw_leaf"] = hex.EncodeToString(tree.Leaves["claw"].Script)
		resp["claw_control"] = hex.EncodeToString(clawCtl)
	}
	httpJSON(w, resp)
}

func (s *Server) handleBalance(w http.ResponseWriter, r *http.Request) {
	aid := r.PathValue("aid")
	assetID := r.URL.Query().Get("asset")
	tree, user, asset, err := s.enclaveFor(aid, assetID)
	if err != nil {
		httpErr(w, 404, "%v", err)
		return
	}
	// A damp asset is scanned at its covenant address, never at an enclave. This
	// matters: reporting the enclave balance would report 0 for a holder who has
	// coins, which reads as "empty" rather than "wrong place to look".
	if asset.Enforcement == "damp" {
		if !validXOnly(user.Pubkeys[0]) {
			httpErr(w, 409, "%s", noCovenantForKey)
			return
		}
		spk, derr := dampHolderSPK(asset, user.Pubkeys[0])
		if derr != nil {
			httpErr(w, 500, "%v", derr)
			return
		}
		spkHex := hex.EncodeToString(spk)
		utxos, err := s.unifiedUTXOs([]string{spkHex}, asset.ID)
		if err != nil {
			httpErr(w, 502, "scan: %v", err)
			return
		}
		var atoms uint64
		for _, u := range utxos {
			atoms += u.atoms
		}
		httpJSON(w, map[string]any{
			"aid": aid, "asset": asset.ID, "atoms": atoms, "utxos": len(utxos),
			"script_pubkey": spkHex, "enforcement": "damp", "covenant": true,
		})
		return
	}
	utxos, err := s.enclaveUTXOs(tree, asset.ID)
	if err != nil {
		httpErr(w, 502, "scan: %v", err)
		return
	}
	var atoms uint64
	for _, u := range utxos {
		atoms += u.atoms
	}
	httpJSON(w, map[string]any{"aid": aid, "asset": asset.ID, "atoms": atoms, "utxos": len(utxos)})
}

func (s *Server) handleLog(w http.ResponseWriter, r *http.Request) {
	http.ServeFile(w, r, s.st.LogPath())
}

func (s *Server) handleFreeze(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AID    string `json:"aid"`
		Frozen bool   `json:"frozen"`
	}
	if err := decodeBody(w, r, &req); err != nil {
		httpErr(w, 400, "%v", err)
		return
	}
	err := s.st.Update(func(st *store.State) error {
		u, ok := st.Users[req.AID]
		if !ok {
			return fmt.Errorf("unknown aid")
		}
		u.Frozen = req.Frozen
		return nil
	})
	if err != nil {
		httpErr(w, 404, "%v", err)
		return
	}
	s.st.AppendLog("freeze", req)
	httpJSON(w, map[string]any{"aid": req.AID, "frozen": req.Frozen})
}

func (s *Server) handleCategories(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AID        string   `json:"aid"`
		Categories []string `json:"categories"`
	}
	if err := decodeBody(w, r, &req); err != nil {
		httpErr(w, 400, "%v", err)
		return
	}
	err := s.st.Update(func(st *store.State) error {
		u, ok := st.Users[req.AID]
		if !ok {
			return fmt.Errorf("unknown aid")
		}
		u.Categories = req.Categories
		return nil
	})
	if err != nil {
		httpErr(w, 404, "%v", err)
		return
	}
	// OA-LM: the public transparency log records a commitment to the category
	// set, not the raw vector, so it stops leaking each holder's exact
	// categories. The private state above keeps the raw set for policy checks.
	// Format-versioned ("v":1): older entries carry a raw "categories" list and
	// stay readable; new entries carry "categories_hash" and no raw list.
	s.st.AppendLog("categories", map[string]any{
		"v":               1,
		"aid":             req.AID,
		"categories_hash": store.CategorySetHash(req.Categories),
	})
	httpJSON(w, map[string]any{"ok": true})
}

func (s *Server) handleRules(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Asset string      `json:"asset"`
		Rules store.Rules `json:"rules"`
	}
	if err := decodeBody(w, r, &req); err != nil {
		httpErr(w, 400, "%v", err)
		return
	}
	err := s.st.Update(func(st *store.State) error {
		a, ok := st.Assets[req.Asset]
		if !ok {
			return fmt.Errorf("unknown asset")
		}
		a.Rules = req.Rules
		return nil
	})
	if err != nil {
		httpErr(w, 404, "%v", err)
		return
	}
	s.st.AppendLog("rules", req)
	httpJSON(w, map[string]any{"ok": true})
}

// noCovenantForKey answers a request for the covenant of an account whose key
// is not a point on the curve. Registration refuses such a key now; an account
// stored before it did holds nothing and can receive nothing.
const noCovenantForKey = "this account's key is not a valid x-only public key, so it has no covenant address and can hold no network-enforced asset; register a valid key"

// --- shared helpers ----------------------------------------------------------

func (s *Server) enclaveFor(aid, assetID string) (*elements.TapTree, *store.User, *store.Asset, error) {
	var user *store.User
	var asset *store.Asset
	s.st.View(func(st *store.State) {
		if u, ok := st.Users[aid]; ok {
			cp := *u
			user = &cp
		}
		if a, ok := st.Assets[assetID]; ok {
			cp := *a
			asset = &cp
		}
	})
	if user == nil {
		return nil, nil, nil, fmt.Errorf("unknown aid %s", aid)
	}
	if asset == nil {
		return nil, nil, nil, fmt.Errorf("unknown asset %s", assetID)
	}
	tree, err := s.treeFor(user, asset)
	return tree, user, asset, err
}

func (s *Server) treeFor(user *store.User, asset *store.Asset) (*elements.TapTree, error) {
	userX := elements.MustHex32(user.Pubkeys[0])
	policyX := elements.MustHex32(asset.PolicyPub)
	var issuerX *[32]byte
	if asset.Clawback {
		x := elements.MustHex32(asset.IssuerPub)
		issuerX = &x
	}
	return elements.EnclaveTree(userX, policyX, issuerX)
}

type enclaveUTXO struct {
	txid    string
	vout    uint32
	atoms   uint64
	spk     string
	blinded bool // the on-chain output is a commitment; the watch wallet unblinded it
	// unconfirmed marks an output still in the mempool, which only the watch
	// wallet lists. A build may spend it; a balance the rules read leaves it out.
	unconfirmed bool
}

// unifiedUTXOs is THE read path for enclave holdings: the deduped-by-outpoint
// union of the global UTXO set (scantxoutset — the explicit view; blinded
// outputs drop out of it because their commitment never matches the plaintext
// asset id) and the watch wallet's listunspent (which sees both explicit and
// blinded UTXOs on imported enclave scripts, unblinding the latter). Any
// enclave can hold a MIXED set — some explicit, some blinded — because
// confidentiality is chosen per transfer, so every consumer (transfer/burn/
// clawback building, balances, holders, supply) goes through here. An explicit
// UTXO on an imported script appears in BOTH sources; the outpoint dedupe
// keeps it once (scan row first). Watch-only rows are additionally verified
// against gettxout, since a watch wallet can list outputs another wallet
// already spent.
func (s *Server) unifiedUTXOs(spks []string, assetID string) ([]enclaveUTXO, error) {
	want := map[string]bool{}
	for _, k := range spks {
		want[k] = true
	}
	seen := map[string]bool{}
	var out []enclaveUTXO
	unspents, err := s.node.ScanTxOutSet(spks)
	if err != nil {
		return nil, err
	}
	for _, u := range unspents {
		if u.Asset != assetID {
			continue
		}
		key := fmt.Sprintf("%s:%d", u.TxID, u.Vout)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, enclaveUTXO{txid: u.TxID, vout: u.Vout, atoms: sats(u.Amount), spk: u.ScriptPubKey})
	}
	w, err := s.watchClient()
	if err != nil {
		return nil, err
	}
	all, err := w.ListUnspentAll()
	if err != nil {
		return nil, err
	}
	for _, u := range all {
		if !want[u.ScriptPubKey] || u.Asset != assetID {
			continue
		}
		key := fmt.Sprintf("%s:%d", u.TxID, u.Vout)
		if seen[key] {
			continue // explicit UTXO on an imported script: already counted from the scan
		}
		if !s.utxoUnspent(u.TxID, u.Vout) {
			continue // stale watch-wallet entry
		}
		seen[key] = true
		out = append(out, enclaveUTXO{txid: u.TxID, vout: u.Vout, atoms: sats(u.Amount), spk: u.ScriptPubKey,
			blinded: u.Blinded(), unconfirmed: u.Unconfirmed()})
	}
	return out, nil
}

func (s *Server) enclaveUTXOs(tree *elements.TapTree, assetID string) ([]enclaveUTXO, error) {
	return s.unifiedUTXOs([]string{hex.EncodeToString(tree.ScriptPubKey())}, assetID)
}

// selectUTXOs picks coins covering need atoms from a mixed set. An explicit
// (confidential:false) build prefers explicit coins, so it only touches
// blinded ones — forcing a blinded balancing output — when the explicit
// balance cannot cover the amount; a confidential build prefers blinded coins,
// keeping previously-private amounts in the blinded domain. Returns the chosen
// coins, their total, and whether any chosen coin is blinded.
func selectUTXOs(utxos []enclaveUTXO, need uint64, preferBlinded bool) ([]enclaveUTXO, uint64, bool) {
	ordered := make([]enclaveUTXO, 0, len(utxos))
	for _, u := range utxos {
		if u.blinded == preferBlinded {
			ordered = append(ordered, u)
		}
	}
	for _, u := range utxos {
		if u.blinded != preferBlinded {
			ordered = append(ordered, u)
		}
	}
	var chosen []enclaveUTXO
	var total uint64
	anyBlinded := false
	for _, u := range ordered {
		chosen = append(chosen, u)
		total += u.atoms
		anyBlinded = anyBlinded || u.blinded
		if total >= need {
			break
		}
	}
	return chosen, total, anyBlinded
}

func sats(v float64) uint64 {
	return uint64(v*1e8 + 0.5)
}

func newID() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func logRefusal(action string, st *store.Store, details map[string]any) {
	details["refused"] = true
	st.AppendLog(action, details)
}

var _ = log.Printf

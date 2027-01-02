package server

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/ConcatenaLabs/openamp/openampd/internal/damp"
	"github.com/ConcatenaLabs/openamp/openampd/internal/store"
)

// eligibility is GET /v1/eligibility's answer: may this party receive the asset
// now, and if not, why, and where to go to be approved.
type eligibility struct {
	Asset       string `json:"asset"`
	Enforcement string `json:"enforcement"` // "cosign" or "damp"
	AID         string `json:"aid,omitempty"`
	Key         string `json:"key,omitempty"`
	Atoms       uint64 `json:"atoms"`
	Height      int64  `json:"height"`
	Eligible    bool   `json:"eligible"`
	// Code is a stable word for the rule that refused, for a wallet to choose
	// its words by; Reason is the sentence, as the policy engine says it.
	Code       string            `json:"code,omitempty"`
	Reason     string            `json:"reason,omitempty"`
	Onboarding *store.Onboarding `json:"onboarding,omitempty"`
	// OperatorOnboarding is this server's operator's page, given beside the
	// asset's own so a wallet can try the asset's registry entry in between.
	OperatorOnboarding *store.Onboarding `json:"operator_onboarding,omitempty"`
}

// handleEligibility answers, before any money moves, whether a party may receive
// an asset now: GET /v1/eligibility?asset=<id>&(aid=<aid>|key=<x-only>)
// [&atoms=<n>][&from=<aid or key>].
//
// For a co-signed asset it runs checkRules, the code every transfer's approval
// runs, over a receipt of `atoms` (default 1) by the party, so the answer cannot
// drift from what a co-sign will decide. Without `from` the sender is nobody in
// particular: rules that bind every secondary sale (the lock-in, a category
// window) still apply, and rules that depend on one sender's history (velocity,
// vesting, pledges) do not; with `from` they do, for that sender. Holder caps
// read the chain, as a co-sign does. For a network-enforced asset it reads the
// current policy's whitelist: the party's key must be listed, its receive window
// open, and `atoms` within the transfer limit.
//
// A refusal is an answer, not an error: 200 with eligible:false. Unauthenticated
// callers receive only the bare eligible boolean for the stated trade; refusal
// codes, reasons, and onboarding hints are disclosed only when the request carries
// a valid openamp-challenge-v1 signed by the party's own account key. Nothing is
// signed or recorded, so a quote may call it freely.
func (s *Server) handleEligibility(w http.ResponseWriter, r *http.Request) {
	in, authErr := parseChallengeInput(r, s.wallClock())
	if authErr != nil {
		writeAuthFailure(w, authErr)
		return
	}
	q := r.URL.Query()
	assetID := q.Get("asset")
	if assetID == "" {
		httpErr(w, 400, "asset is required")
		return
	}
	aidParam, keyParam, fromParam := q.Get("aid"), q.Get("key"), q.Get("from")
	if aidParam == "" && keyParam == "" {
		httpErr(w, 400, "aid or key is required")
		return
	}
	atoms := uint64(1)
	if v := q.Get("atoms"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil || n == 0 {
			httpErr(w, 400, "atoms must be a positive whole number")
			return
		}
		atoms = n
	}
	var asset *store.Asset
	var height int64
	s.st.View(func(st *store.State) {
		height = st.Height
		if a, ok := st.Assets[assetID]; ok {
			cp := *a
			asset = &cp
		}
	})
	if asset == nil {
		httpErr(w, 404, "unknown asset")
		return
	}

	var authRecipient, authSender bool
	if in != nil {
		recPubs, sendPubs := s.eligibilityAuthKeys(asset, aidParam, keyParam, fromParam, in.pubHex)
		var allowed []string
		allowed = append(allowed, recPubs...)
		allowed = append(allowed, sendPubs...)
		matched, verifyErr := s.verifyChallenge(in, allowed)
		if verifyErr != nil {
			writeAuthFailure(w, verifyErr)
			return
		}
		authRecipient = containsHexKey(recPubs, matched)
		authSender = fromParam != "" && containsHexKey(sendPubs, matched)
	}

	out := &eligibility{Asset: asset.ID, Enforcement: "cosign", Atoms: atoms, Height: height}
	var err error
	if asset.Enforcement == "damp" {
		out.Enforcement = "damp"
		err = s.dampEligibility(out, asset, aidParam, keyParam, fromParam)
	} else {
		err = s.cosignEligibility(out, asset, aidParam, keyParam, fromParam)
	}
	if err != nil {
		if e, ok := err.(*httpError); ok {
			httpErr(w, e.status, "%s", e.msg)
			return
		}
		httpErr(w, 503, "eligibility: %v", err)
		return
	}
	if in == nil {
		redactEligibility(out)
		httpJSON(w, out)
		return
	}
	if !out.Eligible {
		var scopeErr error
		if asset.Enforcement == "damp" {
			scopeErr = s.scopeDampEligibilityRefusal(out, asset, aidParam, keyParam, fromParam, authRecipient, authSender)
		} else {
			scopeErr = s.scopeCosignEligibilityRefusal(out, asset, aidParam, keyParam, fromParam, authRecipient, authSender)
		}
		if scopeErr != nil {
			httpErr(w, 503, "eligibility: %v", scopeErr)
			return
		}
	}
	if !out.Eligible && out.Code != "" {
		out.Onboarding = onboardingFor(asset)
		out.OperatorOnboarding = s.cfg.Onboarding
	}
	httpJSON(w, out)
}

func redactEligibility(out *eligibility) {
	out.Code = ""
	out.Reason = ""
	out.Onboarding = nil
	out.OperatorOnboarding = nil
}

func containsHexKey(keys []string, want string) bool {
	for _, k := range keys {
		if strings.EqualFold(k, want) {
			return true
		}
	}
	return false
}

// eligibilityAuthKeys collects the account pubkeys eligible to authenticate an
// eligibility query for recipient (aid/key) and optional seller (from).
func (s *Server) eligibilityAuthKeys(asset *store.Asset, aid, key, from, claimPub string) (recPubs, sendPubs []string) {
	if asset.Enforcement == "damp" {
		if key == "" {
			s.st.View(func(st *store.State) {
				if x, ok := st.Users[aid]; ok {
					recPubs = append(recPubs, x.Pubkeys...)
				} else if claimPub != "" && store.AID([]string{claimPub}) == aid {
					recPubs = append(recPubs, claimPub)
				}
			})
		} else if k, err := xonlyParam("key", key); err == nil {
			recPubs = append(recPubs, k)
		}
		if from != "" {
			if fk, err := xonlyParam("from", from); err == nil {
				sendPubs = append(sendPubs, fk)
			}
		}
		return recPubs, sendPubs
	}

	resolvedAID := aid
	if resolvedAID == "" {
		if k, err := xonlyParam("key", key); err == nil {
			resolvedAID = store.AID([]string{k})
			recPubs = append(recPubs, k)
		}
	}
	s.st.View(func(st *store.State) {
		if resolvedAID != "" {
			if u, ok := st.Users[resolvedAID]; ok {
				recPubs = append(recPubs, u.Pubkeys...)
			} else if claimPub != "" && store.AID([]string{claimPub}) == resolvedAID {
				recPubs = append(recPubs, claimPub)
			}
		}
		if from != "" {
			if u, ok := st.Users[from]; ok {
				sendPubs = append(sendPubs, u.Pubkeys...)
			} else if fk, err := xonlyParam("from", from); err == nil {
				fromAID := store.AID([]string{fk})
				if u, ok := st.Users[fromAID]; ok {
					sendPubs = append(sendPubs, u.Pubkeys...)
				} else {
					sendPubs = append(sendPubs, fk)
				}
			} else if claimPub != "" && store.AID([]string{claimPub}) == from {
				sendPubs = append(sendPubs, claimPub)
			}
		}
	})
	return recPubs, sendPubs
}

// scopeCosignEligibilityRefusal ensures a two-party (from != "") eligibility
// query authenticated by only one side discloses only that signer's own refusal
// reasons and never acts as an oracle over the unauthenticated counterparty's
// freeze status, categories, or balance/velocity figures.
func (s *Server) scopeCosignEligibilityRefusal(out *eligibility, asset *store.Asset, aid, key, from string, authRecipient, authSender bool) error {
	if authRecipient && (from == "" || authSender) {
		return nil
	}
	var recUser, sender *store.User
	s.st.View(func(st *store.State) {
		if u, ok := st.Users[out.AID]; ok {
			cp := *u
			recUser = &cp
		}
		if from != "" {
			if u, ok := st.Users[from]; ok {
				cp := *u
				sender = &cp
			} else if k, err := xonlyParam("from", from); err == nil {
				if u, ok := st.Users[store.AID([]string{k})]; ok {
					cp := *u
					sender = &cp
				}
			}
		}
	})
	if sender != nil && recUser != nil && (sender.AID == recUser.AID || s.peersOf(recUser)[sender.AID]) {
		return nil
	}
	if authRecipient {
		recOnly := &eligibility{Asset: asset.ID, Enforcement: "cosign", Atoms: out.Atoms, Height: out.Height}
		if err := s.cosignRecipientOnlyEligibility(recOnly, asset, aid, key, sender); err != nil {
			return err
		}
		if !recOnly.Eligible {
			out.Code = recOnly.Code
			out.Reason = recOnly.Reason
		} else {
			redactEligibility(out)
		}
		return nil
	}
	if authSender && sender != nil {
		if s.senderFrozen(sender) {
			out.Code = "sender_frozen"
			out.Reason = "the seller's account is frozen by the issuer"
			return nil
		}
		onlyIssuer := out.AID != "" && (out.AID == asset.IssuerAID || (recUser != nil && asset.IssuerAID != "" && s.peersOf(recUser)[asset.IssuerAID]))
		if err := s.checkSellerRules(asset, sender, out.Atoms, onlyIssuer, out.Height); err != nil {
			pr, ok := err.(*PolicyRefusal)
			if !ok {
				return err
			}
			out.Code = pr.Code
			if out.Code == "" {
				out.Code = "rules"
			}
			out.Reason = pr.Reason
			return nil
		}
		redactEligibility(out)
		return nil
	}
	redactEligibility(out)
	return nil
}

// scopeDampEligibilityRefusal ensures a two-party (from != "") OpenDAMP
// eligibility query authenticated by only one side discloses only that signer's
// own refusal reasons (or the public per-transfer atom limit) before onboarding
// hints are attached, never leaking the unauthenticated counterparty's
// whitelist membership or height lockup window.
func (s *Server) scopeDampEligibilityRefusal(out *eligibility, asset *store.Asset, aid, key, from string, authRecipient, authSender bool) error {
	if authRecipient && (from == "" || authSender) {
		return nil
	}
	if from != "" {
		if fk, err := xonlyParam("from", from); err == nil && strings.EqualFold(fk, out.Key) {
			return nil
		}
	}
	if authRecipient {
		recOnly := &eligibility{Asset: asset.ID, Enforcement: "damp", Atoms: out.Atoms, Height: out.Height}
		if err := s.dampEligibility(recOnly, asset, aid, key, ""); err != nil {
			return err
		}
		if !recOnly.Eligible {
			out.Code = recOnly.Code
			out.Reason = recOnly.Reason
		} else {
			redactEligibility(out)
		}
		return nil
	}
	if authSender && from != "" {
		fk, err := xonlyParam("from", from)
		if err != nil {
			return err
		}
		entries := s.dampHolderList(asset)
		tip := uint32(0)
		if out.Height > 0 {
			tip = uint32(out.Height)
		}
		var se damp.PredicateEntry
		found := false
		for _, e := range entries {
			if strings.EqualFold(e.Key, fk) {
				se = e
				found = true
				break
			}
		}
		if !found {
			out.Code = "sender_not_whitelisted"
			out.Reason = "the seller's key is not on the asset's whitelist"
			return nil
		}
		if se.SendAfter > tip {
			out.Code = "sender_locked"
			out.Reason = "the seller may send the asset from height " + strconv.FormatUint(uint64(se.SendAfter), 10)
			return nil
		}
		if latest, ok := s.st.LatestSnapshot(asset.ID); ok {
			var snap damp.Snapshot
			if err := json.Unmarshal(latest.Canonical, &snap); err == nil && snap.Predicates.Limit != nil && out.Atoms > *snap.Predicates.Limit {
				out.Code = "limit"
				out.Reason = "one transfer of the asset may carry at most " + strconv.FormatUint(*snap.Predicates.Limit, 10) + " atoms"
				return nil
			}
		}
		redactEligibility(out)
		return nil
	}
	redactEligibility(out)
	return nil
}

func (s *Server) cosignRecipientOnlyEligibility(out *eligibility, asset *store.Asset, aid, key string, sender *store.User) error {
	if aid == "" {
		k, err := xonlyParam("key", key)
		if err != nil {
			return err
		}
		aid = store.AID([]string{k})
	}
	out.AID = aid
	var user *store.User
	s.st.View(func(st *store.State) {
		if u, ok := st.Users[aid]; ok {
			cp := *u
			user = &cp
		}
	})
	if user == nil {
		out.Code = "unregistered"
		out.Reason = "this account is not registered with the asset's policy server: register its key first (POST /v1/users)"
		return nil
	}
	if s.recipientFrozen(user, asset) {
		out.Code = "frozen"
		out.Reason = "this account is frozen by the issuer"
		return nil
	}
	if err := s.checkRecipientRules(asset, sender, map[string]uint64{aid: out.Atoms}, out.Height); err != nil {
		pr, ok := err.(*PolicyRefusal)
		if !ok {
			return err
		}
		out.Code = pr.Code
		if out.Code == "" {
			out.Code = "rules"
		}
		out.Reason = pr.Reason
		return nil
	}
	out.Eligible = true
	return nil
}

// httpError carries a client mistake (400, 404) out of the eligibility helpers;
// any other error is the server's (503).
type httpError struct {
	status int
	msg    string
}

func (e *httpError) Error() string { return e.msg }

func (s *Server) cosignEligibility(out *eligibility, asset *store.Asset, aid, key, from string) error {
	if aid == "" {
		k, err := xonlyParam("key", key)
		if err != nil {
			return err
		}
		aid = store.AID([]string{k})
	}
	out.AID = aid
	var user, sender *store.User
	s.st.View(func(st *store.State) {
		if u, ok := st.Users[aid]; ok {
			cp := *u
			user = &cp
		}
		if from != "" {
			if u, ok := st.Users[from]; ok {
				cp := *u
				sender = &cp
			} else if k, err := xonlyParam("from", from); err == nil {
				if u, ok := st.Users[store.AID([]string{k})]; ok {
					cp := *u
					sender = &cp
				}
			}
		}
	})
	if user == nil {
		out.Code = "unregistered"
		out.Reason = "this account is not registered with the asset's policy server: register its key first (POST /v1/users)"
		return nil
	}
	if from != "" && sender == nil {
		return &httpError{404, "unknown sender (from)"}
	}
	if s.recipientFrozen(user, asset) {
		out.Code = "frozen"
		out.Reason = "this account is frozen by the issuer"
		return nil
	}
	recipients := map[string]uint64{aid: out.Atoms}
	var err error
	if sender == nil {
		// Nobody in particular: evaluate recipient and asset-wide rules only,
		// excluding sender-specific velocity, vesting, and pledge checks.
		err = s.checkRecipientRules(asset, nil, recipients, out.Height)
	} else {
		if s.senderFrozen(sender) {
			out.Code = "sender_frozen"
			out.Reason = "the seller's account is frozen by the issuer"
			return nil
		}
		if sender.AID == aid {
			recipients = map[string]uint64{} // a holder moving its own coins receives nothing
		}
		err = s.checkRules(asset, sender, recipients, 0, out.Height)
	}
	if err != nil {
		pr, ok := err.(*PolicyRefusal)
		if !ok {
			return err
		}
		out.Code = pr.Code
		if out.Code == "" {
			out.Code = "rules"
		}
		out.Reason = pr.Reason
		return nil
	}
	out.Eligible = true
	return nil
}

func (s *Server) dampEligibility(out *eligibility, asset *store.Asset, aid, key, from string) error {
	if key == "" {
		var u *store.User
		s.st.View(func(st *store.State) {
			if x, ok := st.Users[aid]; ok {
				cp := *x
				u = &cp
			}
		})
		if u == nil || len(u.Pubkeys) == 0 {
			return &httpError{404, "unknown aid: a network-enforced asset names its holders by key, so pass key=<x-only>"}
		}
		key = u.Pubkeys[0]
	}
	k, err := xonlyParam("key", key)
	if err != nil {
		return err
	}
	var fk string
	if from != "" {
		fk, err = xonlyParam("from", from)
		if err != nil {
			return err
		}
	}
	out.Key = k
	entries := s.dampHolderList(asset)
	if len(entries) == 0 {
		return &httpError{409, "the asset has no published policy to check against"}
	}
	find := func(k string) (damp.PredicateEntry, bool) {
		for _, e := range entries {
			if strings.EqualFold(e.Key, k) {
				return e, true
			}
		}
		return damp.PredicateEntry{}, false
	}
	// A transaction can claim at most the tip's height as its lock time and is
	// mined in the next block, so a window opens once the tip has reached it.
	tip := uint32(0)
	if out.Height > 0 {
		tip = uint32(out.Height)
	}
	e, ok := find(k)
	if !ok {
		out.Code = "not_whitelisted"
		out.Reason = "this key is not on the asset's whitelist"
		return nil
	}
	if e.RecvAfter > tip {
		out.Code = "receive_window"
		out.Reason = "this key may receive the asset from height " + strconv.FormatUint(uint64(e.RecvAfter), 10)
		return nil
	}
	if from != "" {
		se, ok := find(fk)
		if !ok {
			out.Code = "sender_not_whitelisted"
			out.Reason = "the seller's key is not on the asset's whitelist"
			return nil
		}
		if se.SendAfter > tip {
			out.Code = "sender_locked"
			out.Reason = "the seller may send the asset from height " + strconv.FormatUint(uint64(se.SendAfter), 10)
			return nil
		}
		if strings.EqualFold(fk, k) {
			out.Eligible = true // the sender's own change: no limit, no window
			return nil
		}
	}
	if latest, ok := s.st.LatestSnapshot(asset.ID); ok {
		var snap damp.Snapshot
		if err := json.Unmarshal(latest.Canonical, &snap); err == nil && snap.Predicates.Limit != nil && out.Atoms > *snap.Predicates.Limit {
			out.Code = "limit"
			out.Reason = "one transfer of the asset may carry at most " + strconv.FormatUint(*snap.Predicates.Limit, 10) + " atoms"
			return nil
		}
	}
	out.Eligible = true
	return nil
}

func xonlyParam(name, v string) (string, error) {
	b, err := hex.DecodeString(v)
	if err != nil || len(b) != 32 {
		return "", &httpError{400, name + " must be a 64-hex x-only key"}
	}
	return strings.ToLower(v), nil
}

// onboardingFor is where an unapproved party goes: what the issuer set, else
// the domain the issuance contract names, else nothing.
func onboardingFor(asset *store.Asset) *store.Onboarding {
	if asset.Onboarding != nil && asset.Onboarding.URL != "" {
		cp := *asset.Onboarding
		return &cp
	}
	var c struct {
		Entity struct {
			Domain string `json:"domain"`
		} `json:"entity"`
	}
	if len(asset.Contract) > 0 && json.Unmarshal(asset.Contract, &c) == nil && validDomain(c.Entity.Domain) {
		return &store.Onboarding{Name: c.Entity.Domain, URL: "https://" + c.Entity.Domain}
	}
	return nil
}

func validDomain(d string) bool {
	if d == "" || len(d) > 253 || !strings.Contains(d, ".") {
		return false
	}
	for _, r := range d {
		if !(r == '.' || r == '-' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
}

// handleOnboarding sets or clears an asset's onboarding page:
// POST /v1/issuer/onboarding {"asset", "name", "url"}; an empty url clears it.
func (s *Server) handleOnboarding(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Asset string `json:"asset"`
		Name  string `json:"name"`
		URL   string `json:"url"`
	}
	if err := decodeBody(w, r, &req); err != nil {
		httpErr(w, 400, "%v", err)
		return
	}
	if req.URL != "" {
		u, err := url.Parse(req.URL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || len(req.URL) > 512 {
			httpErr(w, 400, "url must be an http(s) address of at most 512 characters")
			return
		}
	}
	if !utf8.ValidString(req.Name) || utf8.RuneCountInString(req.Name) > 100 {
		httpErr(w, 400, "name must be at most 100 characters")
		return
	}
	err := s.st.Update(func(st *store.State) error {
		a, ok := st.Assets[req.Asset]
		if !ok {
			return &httpError{404, "unknown asset"}
		}
		if req.URL == "" {
			a.Onboarding = nil
		} else {
			a.Onboarding = &store.Onboarding{Name: req.Name, URL: req.URL}
		}
		return nil
	})
	if err != nil {
		if e, ok := err.(*httpError); ok {
			httpErr(w, e.status, "%s", e.msg)
			return
		}
		httpErr(w, 500, "%v", err)
		return
	}
	s.st.AppendLog("onboarding", req)
	httpJSON(w, map[string]any{"asset": req.Asset, "onboarding": req.URL != ""})
}

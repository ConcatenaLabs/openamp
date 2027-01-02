package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ConcatenaLabs/openamp/openampd/internal/damp"
	"github.com/ConcatenaLabs/openamp/openampd/internal/elements"
	"github.com/ConcatenaLabs/openamp/openampd/internal/store"
)

func signChallengeBytes(t *testing.T, priv []byte, challenge string) string {
	t.Helper()
	sig, err := elements.SignSchnorr(priv, ChallengeDigest(challenge))
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(sig)
}

func privOf(t *testing.T, xHex string) []byte {
	t.Helper()
	testKeysMu.Lock()
	priv := testKeys[strings.ToLower(xHex)]
	testKeysMu.Unlock()
	if priv == nil {
		t.Fatalf("missing test privkey for %s", xHex)
	}
	return priv
}

// ChallengeDigest must match the BIP340 tagged-hash definition in spec 0.4(2):
// sha256(sha256("openamp-challenge-v1") || sha256("openamp-challenge-v1") || utf8(challenge)).
func TestChallengeDigest_TaggedHashVector(t *testing.T) {
	chal := "openamp-challenge-v1|GET|/v1/users/0123456789abcdef0123456789abcdef01234567|1798800000|a1b2c3d4e5f60718"
	tagSum := sha256.Sum256([]byte("openamp-challenge-v1"))
	h := sha256.New()
	h.Write(tagSum[:])
	h.Write(tagSum[:])
	h.Write([]byte(chal))
	var want [32]byte
	copy(want[:], h.Sum(nil))
	if got := ChallengeDigest(chal); got != want {
		t.Fatalf("ChallengeDigest = %x, want %x", got, want)
	}
}

// Unauthenticated GET /v1/users/{aid} never leaks categories or frozen, while a
// valid account-key-signed openamp-challenge-v1 returns the full stored record.
func TestUserEndpoint_PrivacyGating(t *testing.T) {
	s, st, _ := newOA3Server(t)
	now := time.Unix(1_798_800_000, 0)
	s.clock = func() time.Time { return now }

	plain := regUser(t, st, nil)
	catOnly := regUser(t, st, []string{"kyc:eu"})
	frozenOnly := regUser(t, st, nil)
	setFrozen(t, st, frozenOnly, true)
	sensitive := regUser(t, st, []string{"kyc:eu", "j:US:acc"})
	setFrozen(t, st, sensitive, true)

	// Multi-key account where either registered key may authenticate.
	k1, k2 := oa3Xonly(t), oa3Xonly(t)
	multi := insertUser(t, st, []string{k1, k2})
	setCategories(t, st, multi, "j:CH:pro")
	setFrozen(t, st, multi, true)

	h := s.Routes()

	// 1. Unknown AID without auth returns 404.
	unknownKey := oa3Xonly(t)
	unknownAID := store.AID([]string{unknownKey})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/users/"+unknownAID, nil))
	if rec.Code != 404 {
		t.Fatalf("unknown aid unauthenticated: want 404, got %d %s", rec.Code, rec.Body.String())
	}

	// 2. Unauthenticated GET /v1/users/{aid} omits categories and frozen across clean and populated accounts.
	for _, u := range []*store.User{plain, catOnly, frozenOnly, sensitive, multi} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/v1/users/"+u.AID, nil)
		// Reverse-proxy basic auth (used by custom node proxies) must not be misread as an OpenAMP challenge.
		req.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
		h.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("unauthenticated GET /v1/users/%s: %d %s", u.AID, rec.Code, rec.Body.String())
		}
		raw := rec.Body.String()
		for _, forbidden := range []string{"categories", "frozen", "kyc:eu", "j:US:acc", "j:CH:pro"} {
			if strings.Contains(raw, forbidden) {
				t.Fatalf("unauthenticated GET /v1/users/%s leaked %q: %s", u.AID, forbidden, raw)
			}
		}
		var m map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		if len(m) != 2 || m["aid"] != u.AID {
			t.Fatalf("unexpected public fields for %s: %v", u.AID, m)
		}
	}

	// 2b. Authenticated GET /v1/users/{aid} on a clean account explicitly emits
	// "categories":[] and "frozen":false (and likewise emits the explicit zero
	// field when only categories or only frozen is set).
	for _, tc := range []struct {
		name     string
		user     *store.User
		wantCats string
		wantFrz  string
	}{
		{"clean", plain, `"categories":[]`, `"frozen":false`},
		{"categories_only", catOnly, `"categories":["kyc:eu"]`, `"frozen":false`},
		{"frozen_only", frozenOnly, `"categories":[]`, `"frozen":true`},
	} {
		req := httptest.NewRequest("GET", "/v1/users/"+tc.user.AID, nil)
		signTestChallenge(t, s, req, tc.user.Pubkeys[0], false)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("authenticated %s: %d %s", tc.name, rec.Code, rec.Body.String())
		}
		raw := rec.Body.String()
		if !strings.Contains(raw, tc.wantCats) || !strings.Contains(raw, tc.wantFrz) {
			t.Fatalf("authenticated %s missing explicit fields (%s, %s): %s", tc.name, tc.wantCats, tc.wantFrz, raw)
		}
		var m map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		if len(m) != 4 {
			t.Fatalf("authenticated %s expected 4 keys, got %v", tc.name, m)
		}
	}

	// 3. Valid openamp-challenge-v1 via headers returns full categories and frozen.
	req := httptest.NewRequest("GET", "/v1/users/"+sensitive.AID, nil)
	signTestChallenge(t, s, req, sensitive.Pubkeys[0], false)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("authenticated GET /v1/users/%s: %d %s", sensitive.AID, rec.Code, rec.Body.String())
	}
	var got store.User
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Frozen || len(got.Categories) != 2 || got.Categories[0] != "kyc:eu" || got.Categories[1] != "j:US:acc" {
		t.Fatalf("authenticated user record incomplete: %+v", got)
	}

	// 4. Valid openamp-challenge-v1 via query parameters also returns full details,
	// including with the second key of a multi-key account.
	target := "/v1/users/" + multi.AID
	chal := FormatChallenge("GET", target, now.Unix(), "querynonce12345678")
	sig := signChallengeBytes(t, privOf(t, k2), chal)
	q := url.Values{"challenge": {chal}, "sig": {sig}, "pubkey": {k2}}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", target+"?"+q.Encode(), nil))
	if rec.Code != 200 {
		t.Fatalf("query-authenticated multi-key user: %d %s", rec.Code, rec.Body.String())
	}
	got = store.User{}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Frozen || len(got.Categories) != 1 || got.Categories[0] != "j:CH:pro" {
		t.Fatalf("query-authenticated multi-key record incomplete: %+v", got)
	}

	// 5. Unknown AID with valid self-proving pubkey challenge passes auth and returns 404;
	// unknown AID with wrong pubkey challenge is rejected with 401.
	req = httptest.NewRequest("GET", "/v1/users/"+unknownAID, nil)
	signTestChallenge(t, s, req, unknownKey, true)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 404 {
		t.Fatalf("unknown aid with self-proving key: want 404, got %d %s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest("GET", "/v1/users/"+unknownAID, nil)
	signTestChallenge(t, s, req, plain.Pubkeys[0], true)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Fatalf("unknown aid with wrong key: want 401, got %d %s", rec.Code, rec.Body.String())
	}
}

// Unauthenticated GET /v1/eligibility answers only with the bare eligible
// boolean envelope and never leaks refusal code, reason, onboarding, categories,
// or frozen status. Authenticated requests receive the full refusal details.
func TestEligibility_PrivacyGating(t *testing.T) {
	s, st, scan := newOA3Server(t)
	now := time.Unix(1_798_800_000, 0)
	s.clock = func() time.Time { return now }
	s.cfg.Onboarding = &store.Onboarding{Name: "Operator", URL: "https://operator.example/apply"}

	issuer := regUser(t, st, nil)
	approved := regUser(t, st, []string{"kyc:eu"})
	noCat := regUser(t, st, nil)
	deniedCat := regUser(t, st, []string{"kyc:eu", "j:US:acc"})
	frozen := regUser(t, st, []string{"kyc:eu"})
	setFrozen(t, st, frozen, true)
	unregKey := oa3Xonly(t)
	unregAID := store.AID([]string{unregKey})

	setHeight(t, st, 500)
	asset := oa3Asset(t, issuer.AID, store.Rules{
		AllowedCategories: []string{"kyc:eu"},
		CategoryDenies:    []store.CategoryDeny{{Prefix: "j:US", UntilHeight: 900}},
		VelocityMaxAtoms:  100, VelocityWindowBlocks: 10,
	})
	asset.Contract = json.RawMessage(`{"entity":{"domain":"bonds.example"},"ticker":"OA3T"}`)
	putAsset(t, st, asset)
	*scan = []map[string]any{balanceUTXO(enclaveSpk(t, s, approved, asset), asset.ID)}
	if err := st.Update(func(x *store.State) error {
		x.Transfers = append(x.Transfers, store.TransferRecord{
			Asset: asset.ID, SenderAID: approved.AID, Atoms: 90, Height: 499,
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	h := s.Routes()

	// Unauthenticated eligible check: returns eligible:true and nothing sensitive.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/eligibility?asset="+asset.ID+"&aid="+approved.AID+"&atoms=10", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"eligible":true`) {
		t.Fatalf("unauthenticated eligible: %d %s", rec.Code, rec.Body.String())
	}

	// Unauthenticated refused checks across every sensitive refusal reason must omit
	// code, reason, onboarding, operator_onboarding, categories, and frozen.
	cases := []struct {
		name     string
		query    string
		authPub  string
		pubHdr   bool
		wantCode string
	}{
		{"missing_category", "asset=" + asset.ID + "&aid=" + noCat.AID + "&atoms=10", noCat.Pubkeys[0], false, "category"},
		{"category_denied", "asset=" + asset.ID + "&aid=" + deniedCat.AID + "&atoms=10", deniedCat.Pubkeys[0], false, "category_denied"},
		{"frozen", "asset=" + asset.ID + "&aid=" + frozen.AID + "&atoms=10", frozen.Pubkeys[0], false, "frozen"},
		{"unregistered", "asset=" + asset.ID + "&aid=" + unregAID + "&atoms=10", unregKey, true, "unregistered"},
		{"velocity", "asset=" + asset.ID + "&aid=" + noCat.AID + "&atoms=20&from=" + approved.AID, approved.Pubkeys[0], false, "velocity"},
		{"sender_frozen", "asset=" + asset.ID + "&aid=" + approved.AID + "&atoms=10&from=" + frozen.AID, frozen.Pubkeys[0], false, "sender_frozen"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/eligibility?"+tc.query, nil))
			if rec.Code != 200 {
				t.Fatalf("unauthenticated %s: %d %s", tc.name, rec.Code, rec.Body.String())
			}
			raw := rec.Body.String()
			for _, forbidden := range []string{
				`"code"`, `"reason"`, `"onboarding"`, `"operator_onboarding"`,
				"frozen", "category", "unregistered", "velocity", "kyc:eu", "j:US", "90 atoms",
			} {
				if strings.Contains(raw, forbidden) {
					t.Fatalf("unauthenticated %s leaked %q in %s", tc.name, forbidden, raw)
				}
			}
			var out eligibility
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
			if out.Eligible || out.Code != "" || out.Reason != "" || out.Onboarding != nil || out.OperatorOnboarding != nil {
				t.Fatalf("unauthenticated %s not redacted: %+v", tc.name, out)
			}

			// Authenticated with the owning key returns full details.
			req := httptest.NewRequest("GET", "/v1/eligibility?"+tc.query, nil)
			signTestChallenge(t, s, req, tc.authPub, tc.pubHdr)
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != 200 {
				t.Fatalf("authenticated %s: %d %s", tc.name, rec.Code, rec.Body.String())
			}
			out = eligibility{}
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
			if out.Eligible || out.Code != tc.wantCode || out.Reason == "" || out.Onboarding == nil || out.OperatorOnboarding == nil {
				t.Fatalf("authenticated %s: want code=%q with reason and onboarding, got %+v", tc.name, tc.wantCode, out)
			}
		})
	}

	// OpenDAMP unauthenticated refusals are also redacted to bare eligible:false.
	outsider := oa3Xonly(t)
	dampAsset := oa3Asset(t, issuer.AID, store.Rules{})
	dampAsset.ID = strings.Repeat("42", 32)
	dampAsset.Enforcement = "damp"
	dampAsset.Damp = &store.DampBinding{Whitelist: []damp.PredicateEntry{{Key: approved.Pubkeys[0]}}}
	putAsset(t, st, dampAsset)

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/eligibility?asset="+dampAsset.ID+"&key="+outsider, nil))
	if rec.Code != 200 || strings.Contains(rec.Body.String(), `"code"`) || strings.Contains(rec.Body.String(), "not_whitelisted") {
		t.Fatalf("unauthenticated damp refusal leaked code: %d %s", rec.Code, rec.Body.String())
	}
	// Query-param authenticated OpenDAMP check with non-alphabetical query order works.
	dampTarget := "/v1/eligibility?asset=" + dampAsset.ID + "&key=" + outsider
	chal := FormatChallenge("GET", dampTarget, now.Unix(), "dampquery12345678")
	sig := signChallengeBytes(t, privOf(t, outsider), chal)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", dampTarget+"&challenge="+url.QueryEscape(chal)+"&sig="+sig, nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"not_whitelisted"`) {
		t.Fatalf("query-authenticated damp refusal: %d %s", rec.Code, rec.Body.String())
	}
}

// In a two-party query (from != ""), neither party can use its own authenticated
// eligibility request as an oracle over the unauthenticated counterparty's freeze
// status, categories, or velocity/pledge figures.
func TestEligibility_CrossPartyNoOracle(t *testing.T) {
	s, st, _ := newOA3Server(t)
	now := time.Unix(1_798_800_000, 0)
	s.clock = func() time.Time { return now }

	issuer := regUser(t, st, nil)
	approvedBuyer := regUser(t, st, []string{"kyc:eu"})
	unapprovedBuyer := regUser(t, st, nil)
	cleanSeller := regUser(t, st, []string{"kyc:eu"})
	frozenSeller := regUser(t, st, []string{"kyc:eu"})
	setFrozen(t, st, frozenSeller, true)

	setHeight(t, st, 500)
	asset := oa3Asset(t, issuer.AID, store.Rules{
		AllowedCategories: []string{"kyc:eu"},
		VelocityMaxAtoms:  50, VelocityWindowBlocks: 10,
	})
	putAsset(t, st, asset)
	if err := st.Update(func(x *store.State) error {
		x.Transfers = append(x.Transfers, store.TransferRecord{
			Asset: asset.ID, SenderAID: cleanSeller.AID, Atoms: 50, Height: 499,
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Approved buyer asking with from=frozenSeller or from=cleanSeller (over velocity):
	// buyer gets bare eligible:false and cannot learn whether the seller is frozen or over velocity.
	for _, seller := range []*store.User{frozenSeller, cleanSeller} {
		code, out, body := getEligibilitySigned(t, s, map[string]string{
			"asset": asset.ID, "aid": approvedBuyer.AID, "atoms": "10", "from": seller.AID,
		}, approvedBuyer.Pubkeys[0], false)
		if code != 200 || out.Eligible || out.Code != "" || out.Reason != "" {
			t.Fatalf("buyer learned seller refusal for %s: %d %s", seller.AID, code, body)
		}
	}

	// 2. Unapproved buyer asking with from=frozenSeller vs from=cleanSeller:
	// buyer always gets its own "category" refusal, never a redacted gap revealing seller_frozen!
	for _, seller := range []*store.User{frozenSeller, cleanSeller} {
		code, out, body := getEligibilitySigned(t, s, map[string]string{
			"asset": asset.ID, "aid": unapprovedBuyer.AID, "atoms": "10", "from": seller.AID,
		}, unapprovedBuyer.Pubkeys[0], false)
		if code != 200 || out.Code != "category" {
			t.Fatalf("unapproved buyer response varied with seller %s: %d %s", seller.AID, code, body)
		}
	}

	// 3. Seller over velocity asking with aid=unapprovedBuyer vs aid=frozenSeller:
	// seller always gets its own "velocity" refusal, never revealing buyer freeze/category!
	for _, buyer := range []*store.User{unapprovedBuyer, frozenSeller} {
		code, out, body := getEligibilitySigned(t, s, map[string]string{
			"asset": asset.ID, "aid": buyer.AID, "atoms": "10", "from": cleanSeller.AID,
		}, cleanSeller.Pubkeys[0], false)
		if code != 200 || out.Code != "velocity" {
			t.Fatalf("seller response varied with buyer %s: %d %s", buyer.AID, code, body)
		}
	}

	// 4. Healthy seller asking with aid=unapprovedBuyer or aid=frozenSeller:
	// seller gets bare eligible:false and cannot learn buyer's category or freeze status.
	healthySeller := regUser(t, st, []string{"kyc:eu"})
	for _, buyer := range []*store.User{unapprovedBuyer, frozenSeller} {
		code, out, body := getEligibilitySigned(t, s, map[string]string{
			"asset": asset.ID, "aid": buyer.AID, "atoms": "10", "from": healthySeller.AID,
		}, healthySeller.Pubkeys[0], false)
		if code != 200 || out.Eligible || out.Code != "" || out.Reason != "" {
			t.Fatalf("healthy seller learned buyer refusal for %s: %d %s", buyer.AID, code, body)
		}
	}
}

// Wrong key, cross-target tampering, third-party login challenges, timestamp bounds,
// replay protection (including concurrent races and future-skew retention), and
// malformed inputs are all rejected with 401 and disclose nothing.
func TestChallengeAuth_RejectionsAndReplayProtection(t *testing.T) {
	s, st, _ := newOA3Server(t)
	now := time.Unix(1_798_800_000, 0)
	var clockMu sync.Mutex
	s.clock = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	setClock := func(t time.Time) {
		clockMu.Lock()
		now = t
		clockMu.Unlock()
	}

	issuer := regUser(t, st, nil)
	victim := regUser(t, st, []string{"kyc:eu"})
	setFrozen(t, st, victim, true)
	attacker := regUser(t, st, nil)
	third := regUser(t, st, nil)

	asset := oa3Asset(t, issuer.AID, store.Rules{AllowedCategories: []string{"kyc:eu"}})
	putAsset(t, st, asset)
	h := s.Routes()

	assertRejected := func(name string, req *http.Request) {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s: want 401, got %d %s", name, rec.Code, rec.Body.String())
		}
		raw := rec.Body.String()
		for _, secret := range []string{"kyc:eu", `"frozen"`, `"categories"`, `"code"`} {
			if strings.Contains(raw, secret) {
				t.Fatalf("%s leaked %s in 401 response: %s", name, secret, raw)
			}
		}
	}

	// --- 1. Wrong key ---
	req := httptest.NewRequest("GET", "/v1/users/"+victim.AID, nil)
	signTestChallenge(t, s, req, attacker.Pubkeys[0], false)
	assertRejected("wrong key on /v1/users without pubkey header", req)

	req = httptest.NewRequest("GET", "/v1/users/"+victim.AID, nil)
	signTestChallenge(t, s, req, attacker.Pubkeys[0], true)
	assertRejected("wrong key on /v1/users with pubkey header", req)

	req = httptest.NewRequest("GET", "/v1/eligibility?asset="+asset.ID+"&aid="+victim.AID, nil)
	signTestChallenge(t, s, req, attacker.Pubkeys[0], false)
	assertRejected("wrong key on /v1/eligibility", req)

	req = httptest.NewRequest("GET", "/v1/eligibility?asset="+asset.ID+"&aid="+victim.AID+"&from="+attacker.AID, nil)
	signTestChallenge(t, s, req, third.Pubkeys[0], false)
	assertRejected("third-party key on two-party /v1/eligibility", req)

	// --- 2. Cross-endpoint / cross-parameter / site-challenge replay ---
	chalForUsers := FormatChallenge("GET", "/v1/users/"+victim.AID, now.Unix(), "crossendpt123456")
	sigForUsers := signChallengeBytes(t, privOf(t, victim.Pubkeys[0]), chalForUsers)
	req = httptest.NewRequest("GET", "/v1/eligibility?asset="+asset.ID+"&aid="+victim.AID, nil)
	req.Header.Set(HeaderChallenge, chalForUsers)
	req.Header.Set(HeaderSignature, sigForUsers)
	assertRejected("users challenge sent to eligibility", req)

	chalTampered := FormatChallenge("GET", "/v1/eligibility?asset="+asset.ID+"&aid="+victim.AID+"&atoms=10", now.Unix(), "tamperatoms12345")
	sigTampered := signChallengeBytes(t, privOf(t, victim.Pubkeys[0]), chalTampered)
	req = httptest.NewRequest("GET", "/v1/eligibility?asset="+asset.ID+"&aid="+victim.AID+"&atoms=999", nil)
	req.Header.Set(HeaderChallenge, chalTampered)
	req.Header.Set(HeaderSignature, sigTampered)
	assertRejected("tampered atoms parameter", req)

	siteChal := "Sign in to venue.example as " + victim.AID + " at 1798800000"
	siteSig := signChallengeBytes(t, privOf(t, victim.Pubkeys[0]), siteChal)
	req = httptest.NewRequest("GET", "/v1/users/"+victim.AID, nil)
	req.Header.Set(HeaderChallenge, siteChal)
	req.Header.Set(HeaderSignature, siteSig)
	assertRejected("third-party site login challenge", req)

	// --- 3. Expired, future, and skewed timestamps (plus exact window boundaries) ---
	baseTime := now
	for _, tc := range []struct {
		name  string
		delta time.Duration
		ok    bool
	}{
		{"expired_by_1h", -time.Hour, false},
		{"expired_by_1s", -ChallengeMaxAge - time.Second, false},
		{"oldest_valid_boundary", -ChallengeMaxAge, true},
		{"slight_future_drift_30s", 30 * time.Second, true},
		{"newest_valid_boundary", ChallengeMaxSkew, true},
		{"skewed_future_by_1s", ChallengeMaxSkew + time.Second, false},
		{"future_by_1h", time.Hour, false},
	} {
		ts := baseTime.Add(tc.delta).Unix()
		c := FormatChallenge("GET", "/v1/users/"+victim.AID, ts, "tsbound_"+tc.name)
		sig := signChallengeBytes(t, privOf(t, victim.Pubkeys[0]), c)
		r := httptest.NewRequest("GET", "/v1/users/"+victim.AID, nil)
		r.Header.Set(HeaderChallenge, c)
		r.Header.Set(HeaderSignature, sig)
		if !tc.ok {
			assertRejected(tc.name, r)
		} else {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"frozen":true`) {
				t.Fatalf("%s: want 200 with full user details, got %d %s", tc.name, rec.Code, rec.Body.String())
			}
		}
	}

	// --- 4. Replay protection (sequential, cross-transport, future-skew retention, concurrent) ---
	replayChal := FormatChallenge("GET", "/v1/users/"+victim.AID, baseTime.Unix(), "replayonce123456")
	replaySig := signChallengeBytes(t, privOf(t, victim.Pubkeys[0]), replayChal)

	req1 := httptest.NewRequest("GET", "/v1/users/"+victim.AID, nil)
	req1.Header.Set(HeaderChallenge, replayChal)
	req1.Header.Set(HeaderSignature, replaySig)
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	if rec1.Code != 200 {
		t.Fatalf("first use of challenge failed: %d %s", rec1.Code, rec1.Body.String())
	}

	// Immediate replay via headers -> 401.
	req2 := httptest.NewRequest("GET", "/v1/users/"+victim.AID, nil)
	req2.Header.Set(HeaderChallenge, replayChal)
	req2.Header.Set(HeaderSignature, replaySig)
	assertRejected("replayed challenge via headers", req2)

	// Replay of the same challenge via query parameters -> 401.
	qReplay := url.Values{"challenge": {replayChal}, "sig": {replaySig}}
	assertRejected("replayed challenge via query", httptest.NewRequest("GET", "/v1/users/"+victim.AID+"?"+qReplay.Encode(), nil))

	// Future-skewed challenge consumed at T must remain blocked at T + ChallengeMaxAge + 30s
	// (when T_chal = T + ChallengeMaxSkew is still within ChallengeMaxAge of the advanced clock!).
	skewTS := baseTime.Add(ChallengeMaxSkew).Unix()
	skewChal := FormatChallenge("GET", "/v1/users/"+victim.AID, skewTS, "skewreplay123456")
	skewSig := signChallengeBytes(t, privOf(t, victim.Pubkeys[0]), skewChal)
	reqSkew := httptest.NewRequest("GET", "/v1/users/"+victim.AID, nil)
	reqSkew.Header.Set(HeaderChallenge, skewChal)
	reqSkew.Header.Set(HeaderSignature, skewSig)
	recSkew := httptest.NewRecorder()
	h.ServeHTTP(recSkew, reqSkew)
	if recSkew.Code != 200 {
		t.Fatalf("initial future-skewed challenge failed: %d %s", recSkew.Code, recSkew.Body.String())
	}
	setClock(baseTime.Add(ChallengeMaxAge + 30*time.Second))
	reqSkewReplay := httptest.NewRequest("GET", "/v1/users/"+victim.AID, nil)
	reqSkewReplay.Header.Set(HeaderChallenge, skewChal)
	reqSkewReplay.Header.Set(HeaderSignature, skewSig)
	assertRejected("future-skewed challenge replayed near end of ts+ChallengeMaxAge", reqSkewReplay)
	setClock(baseTime)

	// Concurrent replay race: 16 goroutines submit the same valid challenge at once; exactly 1 wins.
	raceChal := FormatChallenge("GET", "/v1/users/"+victim.AID, baseTime.Unix(), "concurrentrace16")
	raceSig := signChallengeBytes(t, privOf(t, victim.Pubkeys[0]), raceChal)
	const workers = 16
	start := make(chan struct{})
	codes := make(chan int, workers)
	for i := 0; i < workers; i++ {
		go func() {
			<-start
			r := httptest.NewRequest("GET", "/v1/users/"+victim.AID, nil)
			r.Header.Set(HeaderChallenge, raceChal)
			r.Header.Set(HeaderSignature, raceSig)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			codes <- w.Code
		}()
	}
	close(start)
	ok200, rej401 := 0, 0
	for i := 0; i < workers; i++ {
		switch c := <-codes; c {
		case 200:
			ok200++
		case 401:
			rej401++
		default:
			t.Fatalf("unexpected concurrent status %d", c)
		}
	}
	if ok200 != 1 || rej401 != workers-1 {
		t.Fatalf("concurrent replay: got %d 200s and %d 401s, want 1 and %d", ok200, rej401, workers-1)
	}

	// --- 5. Malformed signatures and missing / malformed fields ---
	validChal := FormatChallenge("GET", "/v1/users/"+victim.AID, baseTime.Unix(), "malformedtests12")
	validSig := signChallengeBytes(t, privOf(t, victim.Pubkeys[0]), validChal)

	// Signed under the wrong tag ("openamp-document-v1") must fail verification.
	wrongTagDigest := taggedHash("openamp-document-v1", []byte(validChal))
	wrongTagSigBytes, err := elements.SignSchnorr(privOf(t, victim.Pubkeys[0]), wrongTagDigest)
	if err != nil {
		t.Fatal(err)
	}
	wrongTagSig := hex.EncodeToString(wrongTagSigBytes)

	badReqs := []struct {
		name  string
		build func() *http.Request
	}{
		{"missing_signature_header", func() *http.Request {
			r := httptest.NewRequest("GET", "/v1/users/"+victim.AID, nil)
			r.Header.Set(HeaderChallenge, validChal)
			return r
		}},
		{"missing_challenge_header", func() *http.Request {
			r := httptest.NewRequest("GET", "/v1/users/"+victim.AID, nil)
			r.Header.Set(HeaderSignature, validSig)
			return r
		}},
		{"pubkey_header_only", func() *http.Request {
			r := httptest.NewRequest("GET", "/v1/users/"+victim.AID, nil)
			r.Header.Set(HeaderPubkey, victim.Pubkeys[0])
			return r
		}},
		{"empty_signature_header", func() *http.Request {
			r := httptest.NewRequest("GET", "/v1/users/"+victim.AID, nil)
			r.Header.Set(HeaderChallenge, validChal)
			r.Header.Set(HeaderSignature, "")
			return r
		}},
		{"empty_pubkey_header", func() *http.Request {
			r := httptest.NewRequest("GET", "/v1/users/"+victim.AID, nil)
			r.Header.Set(HeaderChallenge, validChal)
			r.Header.Set(HeaderSignature, validSig)
			r.Header.Set(HeaderPubkey, "")
			return r
		}},
		{"mixed_header_and_query_auth", func() *http.Request {
			r := httptest.NewRequest("GET", "/v1/users/"+victim.AID+"?sig="+validSig, nil)
			r.Header.Set(HeaderChallenge, validChal)
			return r
		}},
		{"duplicate_signature_header", func() *http.Request {
			r := httptest.NewRequest("GET", "/v1/users/"+victim.AID, nil)
			r.Header.Set(HeaderChallenge, validChal)
			r.Header.Add(HeaderSignature, validSig)
			r.Header.Add(HeaderSignature, validSig)
			return r
		}},
		{"non_hex_signature", func() *http.Request {
			r := httptest.NewRequest("GET", "/v1/users/"+victim.AID, nil)
			r.Header.Set(HeaderChallenge, validChal)
			r.Header.Set(HeaderSignature, strings.Repeat("zz", 64))
			return r
		}},
		{"short_signature", func() *http.Request {
			r := httptest.NewRequest("GET", "/v1/users/"+victim.AID, nil)
			r.Header.Set(HeaderChallenge, validChal)
			r.Header.Set(HeaderSignature, validSig[:126])
			return r
		}},
		{"off_curve_signature_r", func() *http.Request {
			r := httptest.NewRequest("GET", "/v1/users/"+victim.AID, nil)
			r.Header.Set(HeaderChallenge, validChal)
			r.Header.Set(HeaderSignature, strings.Repeat("ff", 64))
			return r
		}},
		{"wrong_tag_signature", func() *http.Request {
			r := httptest.NewRequest("GET", "/v1/users/"+victim.AID, nil)
			r.Header.Set(HeaderChallenge, validChal)
			r.Header.Set(HeaderSignature, wrongTagSig)
			return r
		}},
		{"uppercase_pubkey_header", func() *http.Request {
			r := httptest.NewRequest("GET", "/v1/users/"+victim.AID, nil)
			r.Header.Set(HeaderChallenge, validChal)
			r.Header.Set(HeaderSignature, validSig)
			r.Header.Set(HeaderPubkey, strings.ToUpper(victim.Pubkeys[0]))
			return r
		}},
		{"wrong_challenge_version", func() *http.Request {
			c := fmt.Sprintf("openamp-challenge-v0|GET|/v1/users/%s|%d|nonce12345678", victim.AID, baseTime.Unix())
			r := httptest.NewRequest("GET", "/v1/users/"+victim.AID, nil)
			r.Header.Set(HeaderChallenge, c)
			r.Header.Set(HeaderSignature, signChallengeBytes(t, privOf(t, victim.Pubkeys[0]), c))
			return r
		}},
		{"wrong_http_method_in_challenge", func() *http.Request {
			c := FormatChallenge("POST", "/v1/users/"+victim.AID, baseTime.Unix(), "nonce12345678")
			r := httptest.NewRequest("GET", "/v1/users/"+victim.AID, nil)
			r.Header.Set(HeaderChallenge, c)
			r.Header.Set(HeaderSignature, signChallengeBytes(t, privOf(t, victim.Pubkeys[0]), c))
			return r
		}},
		{"too_few_pipe_fields", func() *http.Request {
			c := fmt.Sprintf("openamp-challenge-v1|GET|/v1/users/%s|%d", victim.AID, baseTime.Unix())
			r := httptest.NewRequest("GET", "/v1/users/"+victim.AID, nil)
			r.Header.Set(HeaderChallenge, c)
			r.Header.Set(HeaderSignature, signChallengeBytes(t, privOf(t, victim.Pubkeys[0]), c))
			return r
		}},
		{"too_many_pipe_fields", func() *http.Request {
			c := validChal + "|extra"
			r := httptest.NewRequest("GET", "/v1/users/"+victim.AID, nil)
			r.Header.Set(HeaderChallenge, c)
			r.Header.Set(HeaderSignature, signChallengeBytes(t, privOf(t, victim.Pubkeys[0]), c))
			return r
		}},
		{"leading_zero_timestamp", func() *http.Request {
			c := fmt.Sprintf("openamp-challenge-v1|GET|/v1/users/%s|0%d|nonce12345678", victim.AID, baseTime.Unix())
			r := httptest.NewRequest("GET", "/v1/users/"+victim.AID, nil)
			r.Header.Set(HeaderChallenge, c)
			r.Header.Set(HeaderSignature, signChallengeBytes(t, privOf(t, victim.Pubkeys[0]), c))
			return r
		}},
		{"zero_timestamp", func() *http.Request {
			c := fmt.Sprintf("openamp-challenge-v1|GET|/v1/users/%s|0|nonce12345678", victim.AID)
			r := httptest.NewRequest("GET", "/v1/users/"+victim.AID, nil)
			r.Header.Set(HeaderChallenge, c)
			r.Header.Set(HeaderSignature, signChallengeBytes(t, privOf(t, victim.Pubkeys[0]), c))
			return r
		}},
		{"short_nonce", func() *http.Request {
			c := FormatChallenge("GET", "/v1/users/"+victim.AID, baseTime.Unix(), "short")
			r := httptest.NewRequest("GET", "/v1/users/"+victim.AID, nil)
			r.Header.Set(HeaderChallenge, c)
			r.Header.Set(HeaderSignature, signChallengeBytes(t, privOf(t, victim.Pubkeys[0]), c))
			return r
		}},
		{"invalid_nonce_chars", func() *http.Request {
			c := FormatChallenge("GET", "/v1/users/"+victim.AID, baseTime.Unix(), "bad$nonce1234")
			r := httptest.NewRequest("GET", "/v1/users/"+victim.AID, nil)
			r.Header.Set(HeaderChallenge, c)
			r.Header.Set(HeaderSignature, signChallengeBytes(t, privOf(t, victim.Pubkeys[0]), c))
			return r
		}},
		{"whitespace_in_challenge", func() *http.Request {
			c := "openamp-challenge-v1|GET|/v1/users/" + victim.AID + " |" + fmt.Sprint(baseTime.Unix()) + "|nonce12345678"
			r := httptest.NewRequest("GET", "/v1/users/"+victim.AID, nil)
			r.Header.Set(HeaderChallenge, c)
			r.Header.Set(HeaderSignature, signChallengeBytes(t, privOf(t, victim.Pubkeys[0]), c))
			return r
		}},
		{"missing_sig_in_query", func() *http.Request {
			return httptest.NewRequest("GET", "/v1/users/"+victim.AID+"?challenge="+url.QueryEscape(validChal), nil)
		}},
		{"duplicate_query_parameter_smuggling", func() *http.Request {
			target := "/v1/eligibility?asset=" + asset.ID + "&aid=" + victim.AID
			c := FormatChallenge("GET", target, baseTime.Unix(), "smuggle12345678")
			sig := signChallengeBytes(t, privOf(t, victim.Pubkeys[0]), c)
			r := httptest.NewRequest("GET", target+"&aid="+attacker.AID, nil)
			r.Header.Set(HeaderChallenge, c)
			r.Header.Set(HeaderSignature, sig)
			return r
		}},
	}
	for _, tc := range badReqs {
		assertRejected(tc.name, tc.build())
	}

	// None of the malformed requests above may have consumed validChal in the replay guard.
	reqClean := httptest.NewRequest("GET", "/v1/users/"+victim.AID, nil)
	reqClean.Header.Set(HeaderChallenge, validChal)
	reqClean.Header.Set(HeaderSignature, validSig)
	recClean := httptest.NewRecorder()
	h.ServeHTTP(recClean, reqClean)
	if recClean.Code != 200 {
		t.Fatalf("validChal was prematurely burned by a failed attempt: %d %s", recClean.Code, recClean.Body.String())
	}
}

// The replay guard samples clock inside its mutex lock, never evicts an
// unexpired entry under capacity pressure (failing closed with 429 and
// Retry-After while throttling full-map rescans), and reclaims slots once
// entries pass ts + ChallengeMaxAge.
func TestReplayGuard_SweepAndFailClosedCapacity(t *testing.T) {
	now := time.Unix(1_798_800_000, 0)
	clock := func() time.Time { return now }
	g := &replayGuard{maxKeys: 2, seen: map[[32]byte]time.Time{}}
	t0 := now

	if err := g.consume("c1", t0, clock); err != nil {
		t.Fatalf("c1: %v", err)
	}
	if err := g.consume("c2", t0, clock); err != nil {
		t.Fatalf("c2: %v", err)
	}
	// Capacity reached while c1 and c2 are still within ChallengeMaxAge: fail closed.
	if err := g.consume("c3", t0, clock); err == nil || err.status != http.StatusTooManyRequests || err.retry <= 0 {
		t.Fatalf("c3 at full capacity: want 429 with positive retry, got %+v", err)
	}
	// Neither c1 nor c2 was evicted.
	if err := g.consume("c1", t0, clock); err == nil || err.status != http.StatusUnauthorized {
		t.Fatalf("c1 replay at full capacity: want 401, got %v", err)
	}
	// Once past t0 + ChallengeMaxAge, expired entries are swept and c3 succeeds.
	now = t0.Add(ChallengeMaxAge + time.Second)
	if err := g.consume("c3", now, clock); err != nil {
		t.Fatalf("c3 after sweep: %v", err)
	}
}

// Replay guard samples clock inside g.mu (preventing pre-lock stale-clock
// replay after another goroutine sweeps g.seen), emits Retry-After on HTTP 429,
// and throttles full-map rescans under staggered expiries at full capacity.
func TestReplayGuard_LockClockRetryAfterAndRescanThrottle(t *testing.T) {
	s, st, _ := newOA3Server(t)
	now := time.Unix(1_798_800_000, 0)
	var clockMu sync.Mutex
	s.clock = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	setClock := func(next time.Time) {
		clockMu.Lock()
		now = next
		clockMu.Unlock()
	}

	user := regUser(t, st, []string{"kyc:eu"})
	h := s.Routes()

	// 1. Pre-lock stale-clock replay prevention:
	// Parse cStale when clock == t0 (valid), consume it once, advance clock past
	// ChallengeMaxAge so a sweep removes cStale from g.seen, then verify that
	// verifyChallenge/consume re-samples s.wallClock() under g.mu and rejects the
	// already-parsed challengeInput as expired (401) rather than re-admitting it.
	t0 := now
	staleChal := FormatChallenge("GET", "/v1/users/"+user.AID, t0.Unix(), "stalelock1234567")
	staleSig := signChallengeBytes(t, privOf(t, user.Pubkeys[0]), staleChal)
	staleReq := httptest.NewRequest("GET", "/v1/users/"+user.AID, nil)
	staleReq.Header.Set(HeaderChallenge, staleChal)
	staleReq.Header.Set(HeaderSignature, staleSig)
	parsedBeforeExpiry, authErr := parseChallengeInput(staleReq, t0.Add(ChallengeMaxAge-time.Second))
	if authErr != nil || parsedBeforeExpiry == nil {
		t.Fatalf("parseChallengeInput before expiry: %v", authErr)
	}
	if _, err := s.verifyChallenge(parsedBeforeExpiry, user.Pubkeys); err != nil {
		t.Fatalf("initial consume of staleChal: %v", err)
	}
	// Advance clock by 6 minutes and consume a fresh challenge so sweepLocked deletes staleChal.
	setClock(t0.Add(6 * time.Minute))
	freshReq := httptest.NewRequest("GET", "/v1/users/"+user.AID, nil)
	signTestChallenge(t, s, freshReq, user.Pubkeys[0], false)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, freshReq)
	if rec.Code != 200 {
		t.Fatalf("fresh challenge after 6m: %d %s", rec.Code, rec.Body.String())
	}
	if len(s.challengeReplays().seen) != 1 {
		t.Fatalf("expected staleChal to have been swept from seen, got %d entries", len(s.challengeReplays().seen))
	}
	// Now simulate the stalled goroutine resuming inside verifyChallenge after sweep:
	if _, err := s.verifyChallenge(parsedBeforeExpiry, user.Pubkeys); err == nil || err.status != http.StatusUnauthorized {
		t.Fatalf("stalled pre-parsed challenge after sweep: want 401, got %+v", err)
	}

	// 2. HTTP 429 Retry-After header and rescan throttling under staggered expiries.
	s2, st2, _ := newOA3Server(t)
	tBase := time.Unix(1_798_900_000, 0)
	now2 := tBase
	s2.clock = func() time.Time { return now2 }
	s2.challengeReplays().maxKeys = 2
	u2 := regUser(t, st2, []string{"kyc:eu"})
	h2 := s2.Routes()

	sendWithTS := func(ts int64, nonce string) *httptest.ResponseRecorder {
		c := FormatChallenge("GET", "/v1/users/"+u2.AID, ts, nonce)
		sig := signChallengeBytes(t, privOf(t, u2.Pubkeys[0]), c)
		r := httptest.NewRequest("GET", "/v1/users/"+u2.AID, nil)
		r.Header.Set(HeaderChallenge, c)
		r.Header.Set(HeaderSignature, sig)
		w := httptest.NewRecorder()
		h2.ServeHTTP(w, r)
		return w
	}

	// Fill capacity with two staggered challenges expiring at tBase+1s and tBase+2s.
	ts1 := tBase.Add(-ChallengeMaxAge + time.Second).Unix()
	ts2 := tBase.Add(-ChallengeMaxAge + 2*time.Second).Unix()
	if w := sendWithTS(ts1, "stagger_slot_001"); w.Code != 200 {
		t.Fatalf("slot 1: %d %s", w.Code, w.Body.String())
	}
	if w := sendWithTS(ts2, "stagger_slot_002"); w.Code != 200 {
		t.Fatalf("slot 2: %d %s", w.Code, w.Body.String())
	}

	// Before tBase+1s, capacity is full and nothing has expired: 429 with Retry-After, 0 sweeps.
	for i := 0; i < 10; i++ {
		now2 = tBase.Add(time.Duration(i*50) * time.Millisecond)
		w := sendWithTS(tBase.Unix(), fmt.Sprintf("flood_pre_exp_%02d", i))
		if w.Code != http.StatusTooManyRequests {
			t.Fatalf("pre-expiry %d: want 429, got %d %s", i, w.Code, w.Body.String())
		}
		ra, err := strconv.Atoi(w.Header().Get("Retry-After"))
		if err != nil || ra < 1 {
			t.Fatalf("pre-expiry %d missing/invalid Retry-After %q", i, w.Header().Get("Retry-After"))
		}
	}
	if got := s2.challengeReplays().sweeps; got != 0 {
		t.Fatalf("expected 0 sweeps before earliest expiry, got %d", got)
	}

	// At tBase + 1500ms, slot 1 has expired: exactly 1 sweep runs and reclaims slot 1.
	now2 = tBase.Add(1500 * time.Millisecond)
	if w := sendWithTS(now2.Unix(), "reclaim_slot_001"); w.Code != 200 {
		t.Fatalf("reclaim slot 1: %d %s", w.Code, w.Body.String())
	}
	if got := s2.challengeReplays().sweeps; got != 1 {
		t.Fatalf("expected 1 sweep after reclaiming slot 1, got %d", got)
	}

	// At tBase + 2100ms, slot 2 has ALSO expired (2.1s > 2s), but only 600ms have
	// elapsed since the 1.5s rescan (< replayRescanInterval = 1s): repeated
	// capacity hits must be throttled with 429 + Retry-After: 1 and NO new sweep.
	now2 = tBase.Add(2100 * time.Millisecond)
	for i := 0; i < 10; i++ {
		w := sendWithTS(now2.Unix(), fmt.Sprintf("throttled_hit_%02d", i))
		if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "1" {
			t.Fatalf("throttled hit %d: got %d Retry-After=%q %s", i, w.Code, w.Header().Get("Retry-After"), w.Body.String())
		}
	}
	if got := s2.challengeReplays().sweeps; got != 1 {
		t.Fatalf("rescan throttle failed: sweeps rose to %d during throttle window", got)
	}

	// Once replayRescanInterval has elapsed (tBase + 2600ms >= 1500ms + 1s),
	// one rescan runs, evicts slot 2, and admits the new challenge.
	now2 = tBase.Add(2600 * time.Millisecond)
	if w := sendWithTS(now2.Unix(), "reclaim_slot_002"); w.Code != 200 {
		t.Fatalf("reclaim slot 2 after throttle: %d %s", w.Code, w.Body.String())
	}
	if got := s2.challengeReplays().sweeps; got != 2 {
		t.Fatalf("expected 2 sweeps total, got %d", got)
	}
}

// Route-level HTTP method enforcement: authenticated challenges require
// http.MethodGet and reject HEAD (whether signed for HEAD or GET) without
// burning a valid GET challenge.
func TestChallengeAuth_RouteLevelHEADRejected(t *testing.T) {
	s, st, _ := newOA3Server(t)
	now := time.Unix(1_798_800_000, 0)
	s.clock = func() time.Time { return now }

	issuer := regUser(t, st, nil)
	victim := regUser(t, st, []string{"kyc:eu"})
	setFrozen(t, st, victim, true)
	asset := oa3Asset(t, issuer.AID, store.Rules{AllowedCategories: []string{"kyc:eu"}})
	putAsset(t, st, asset)

	h := s.Routes()
	userTarget := "/v1/users/" + victim.AID
	eligTarget := "/v1/eligibility?asset=" + asset.ID + "&aid=" + victim.AID

	// Unauthenticated HEAD on public GET routes still answers 200 with no leak.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodHead, userTarget, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("unauthenticated HEAD %s: want 200, got %d", userTarget, rec.Code)
	}

	// HEAD with a HEAD-signed challenge (headers and query) -> 401 on both endpoints.
	for _, target := range []string{userTarget, eligTarget} {
		headChal := FormatChallenge(http.MethodHead, target, now.Unix(), "headmethod123456")
		headSig := signChallengeBytes(t, privOf(t, victim.Pubkeys[0]), headChal)

		rHdr := httptest.NewRequest(http.MethodHead, target, nil)
		rHdr.Header.Set(HeaderChallenge, headChal)
		rHdr.Header.Set(HeaderSignature, headSig)
		wHdr := httptest.NewRecorder()
		h.ServeHTTP(wHdr, rHdr)
		if wHdr.Code != http.StatusUnauthorized {
			t.Fatalf("HEAD header-auth %s: want 401, got %d %s", target, wHdr.Code, wHdr.Body.String())
		}

		sep := "?"
		if strings.Contains(target, "?") {
			sep = "&"
		}
		qURL := target + sep + "challenge=" + url.QueryEscape(headChal) + "&sig=" + headSig
		wQ := httptest.NewRecorder()
		h.ServeHTTP(wQ, httptest.NewRequest(http.MethodHead, qURL, nil))
		if wQ.Code != http.StatusUnauthorized {
			t.Fatalf("HEAD query-auth %s: want 401, got %d %s", target, wQ.Code, wQ.Body.String())
		}

		// GET carrying a HEAD-signed challenge -> 401.
		rGet := httptest.NewRequest(http.MethodGet, target, nil)
		rGet.Header.Set(HeaderChallenge, headChal)
		rGet.Header.Set(HeaderSignature, headSig)
		wGet := httptest.NewRecorder()
		h.ServeHTTP(wGet, rGet)
		if wGet.Code != http.StatusUnauthorized {
			t.Fatalf("GET with HEAD challenge %s: want 401, got %d %s", target, wGet.Code, wGet.Body.String())
		}
	}

	// HEAD carrying a valid GET-signed challenge is rejected with 401 and does
	// NOT consume the GET challenge in the replay guard.
	getChal := FormatChallenge(http.MethodGet, userTarget, now.Unix(), "unburnedget12345")
	getSig := signChallengeBytes(t, privOf(t, victim.Pubkeys[0]), getChal)

	rHeadWithGet := httptest.NewRequest(http.MethodHead, userTarget, nil)
	rHeadWithGet.Header.Set(HeaderChallenge, getChal)
	rHeadWithGet.Header.Set(HeaderSignature, getSig)
	wHead := httptest.NewRecorder()
	h.ServeHTTP(wHead, rHeadWithGet)
	if wHead.Code != http.StatusUnauthorized {
		t.Fatalf("HEAD with GET challenge: want 401, got %d %s", wHead.Code, wHead.Body.String())
	}

	rRealGet := httptest.NewRequest(http.MethodGet, userTarget, nil)
	rRealGet.Header.Set(HeaderChallenge, getChal)
	rRealGet.Header.Set(HeaderSignature, getSig)
	wRealGet := httptest.NewRecorder()
	h.ServeHTTP(wRealGet, rRealGet)
	if wRealGet.Code != http.StatusOK || !strings.Contains(wRealGet.Body.String(), `"frozen":true`) {
		t.Fatalf("subsequent GET with unburned challenge: want 200, got %d %s", wRealGet.Code, wRealGet.Body.String())
	}
}

// OpenDAMP two-party (from != "") eligibility queries filter refusals by
// signing direction before attaching onboarding hints, so neither party can
// probe the counterparty's whitelist status or lockup window.
func TestEligibility_DampTwoPartyPrivacy(t *testing.T) {
	s, st, _ := newOA3Server(t)
	now := time.Unix(1_798_800_000, 0)
	s.clock = func() time.Time { return now }
	s.cfg.Onboarding = &store.Onboarding{Name: "Operator", URL: "https://operator.example/apply"}

	issuer := regUser(t, st, nil)
	cleanBuyer := oa3Xonly(t)
	windowBuyer := oa3Xonly(t)
	unlistedBuyer := oa3Xonly(t)
	cleanSeller := oa3Xonly(t)
	lockedSeller := oa3Xonly(t)
	unlistedSeller := oa3Xonly(t)

	setHeight(t, st, 500)
	dampAsset := oa3Asset(t, issuer.AID, store.Rules{})
	dampAsset.ID = strings.Repeat("54", 32)
	dampAsset.Enforcement = "damp"
	dampAsset.Onboarding = &store.Onboarding{Name: "Damp Issuer", URL: "https://damp.example/apply"}
	dampAsset.Damp = &store.DampBinding{Whitelist: []damp.PredicateEntry{
		{Key: cleanBuyer},
		{Key: windowBuyer, RecvAfter: 800},
		{Key: cleanSeller},
		{Key: lockedSeller, SendAfter: 900},
	}}
	putAsset(t, st, dampAsset)
	if err := st.Update(func(x *store.State) error {
		x.Snapshots = map[string][]*store.StoredSnapshot{
			dampAsset.ID: {{Seq: 0, Canonical: json.RawMessage(`{"predicates":{"limit":100}}`)}},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Direction 1: Recipient-signed queries.
	// 1a. Eligible recipient asking against locked or unlisted seller gets bare
	// eligible:false with NO code, reason, or onboarding.
	for _, seller := range []string{lockedSeller, unlistedSeller} {
		code, out, body := getEligibilitySigned(t, s, map[string]string{
			"asset": dampAsset.ID, "key": cleanBuyer, "atoms": "10", "from": seller,
		}, cleanBuyer, false)
		if code != 200 || out.Eligible || out.Code != "" || out.Reason != "" || out.Onboarding != nil || out.OperatorOnboarding != nil {
			t.Fatalf("cleanBuyer learned seller refusal (%s): %d %s", seller, code, body)
		}
		for _, forbidden := range []string{"sender_locked", "sender_not_whitelisted", "900", "onboarding"} {
			if strings.Contains(body, forbidden) {
				t.Fatalf("cleanBuyer response leaked %q: %s", forbidden, body)
			}
		}
	}

	// 1b. Ineligible recipients (receive_window or not_whitelisted) always get
	// their own refusal + onboarding regardless of seller state.
	for _, tc := range []struct {
		buyer    string
		wantCode string
	}{
		{windowBuyer, "receive_window"},
		{unlistedBuyer, "not_whitelisted"},
	} {
		for _, seller := range []string{cleanSeller, lockedSeller, unlistedSeller} {
			code, out, body := getEligibilitySigned(t, s, map[string]string{
				"asset": dampAsset.ID, "key": tc.buyer, "atoms": "10", "from": seller,
			}, tc.buyer, false)
			if code != 200 || out.Eligible || out.Code != tc.wantCode || out.Onboarding == nil || out.OperatorOnboarding == nil {
				t.Fatalf("buyer %s with seller %s: want %s + onboarding, got %d %s", tc.buyer, seller, tc.wantCode, code, body)
			}
		}
	}

	// 1c. Public per-transfer atom limit is disclosed with onboarding when recipient is otherwise eligible.
	code, out, body := getEligibilitySigned(t, s, map[string]string{
		"asset": dampAsset.ID, "key": cleanBuyer, "atoms": "150", "from": lockedSeller,
	}, cleanBuyer, false)
	if code != 200 || out.Code != "limit" || out.Onboarding == nil || out.OperatorOnboarding == nil {
		t.Fatalf("cleanBuyer over limit with lockedSeller: want limit + onboarding, got %d %s", code, body)
	}

	// Direction 2: Sender-signed queries.
	// 2a. Eligible seller asking against windowBuyer or unlistedBuyer gets bare
	// eligible:false with NO code, reason, or onboarding.
	for _, buyer := range []string{windowBuyer, unlistedBuyer} {
		code, out, body := getEligibilitySigned(t, s, map[string]string{
			"asset": dampAsset.ID, "key": buyer, "atoms": "10", "from": cleanSeller,
		}, cleanSeller, false)
		if code != 200 || out.Eligible || out.Code != "" || out.Reason != "" || out.Onboarding != nil || out.OperatorOnboarding != nil {
			t.Fatalf("cleanSeller learned buyer refusal (%s): %d %s", buyer, code, body)
		}
		for _, forbidden := range []string{"receive_window", "not_whitelisted", "800", "onboarding"} {
			if strings.Contains(body, forbidden) {
				t.Fatalf("cleanSeller response leaked %q: %s", forbidden, body)
			}
		}
	}

	// 2b. Ineligible sellers (sender_locked or sender_not_whitelisted) always get
	// their own refusal + onboarding regardless of buyer state.
	for _, tc := range []struct {
		seller   string
		wantCode string
	}{
		{lockedSeller, "sender_locked"},
		{unlistedSeller, "sender_not_whitelisted"},
	} {
		for _, buyer := range []string{cleanBuyer, windowBuyer, unlistedBuyer} {
			code, out, body := getEligibilitySigned(t, s, map[string]string{
				"asset": dampAsset.ID, "key": buyer, "atoms": "10", "from": tc.seller,
			}, tc.seller, false)
			if code != 200 || out.Eligible || out.Code != tc.wantCode || out.Onboarding == nil || out.OperatorOnboarding == nil {
				t.Fatalf("seller %s with buyer %s: want %s + onboarding, got %d %s", tc.seller, buyer, tc.wantCode, code, body)
			}
		}
	}

	// 2c. Public per-transfer atom limit is disclosed with onboarding to cleanSeller even when buyer is unlisted.
	code, out, body = getEligibilitySigned(t, s, map[string]string{
		"asset": dampAsset.ID, "key": unlistedBuyer, "atoms": "150", "from": cleanSeller,
	}, cleanSeller, false)
	if code != 200 || out.Code != "limit" || out.Onboarding == nil || out.OperatorOnboarding == nil {
		t.Fatalf("cleanSeller over limit with unlistedBuyer: want limit + onboarding, got %d %s", code, body)
	}
}

// Recipient-only evaluation mode excludes sender-specific velocity checks (even
// when the sender exceeds VelocityMaxAtoms via prior transfers or atoms > max),
// and resolves PrimaryAIDs against the live store rules snapshot inside judge.
func TestEligibility_RecipientOnlyVelocityAndAtomicPrimaryRules(t *testing.T) {
	s, st, _ := newOA3Server(t)
	now := time.Unix(1_798_800_000, 0)
	s.clock = func() time.Time { return now }
	s.cfg.Onboarding = &store.Onboarding{Name: "Operator", URL: "https://operator.example/apply"}

	issuer := regUser(t, st, nil)
	primarySeller := regUser(t, st, []string{"kyc:eu"})
	usBuyer := regUser(t, st, []string{"kyc:eu", "j:US:acc"})

	setHeight(t, st, 500)
	asset := oa3Asset(t, issuer.AID, store.Rules{
		AllowedCategories:    []string{"kyc:eu"},
		CategoryDenies:       []store.CategoryDeny{{Prefix: "j:US", UntilHeight: 1000}},
		LockinUntilHeight:    1000,
		PrimaryAIDs:          []string{primarySeller.AID},
		VelocityMaxAtoms:     50,
		VelocityWindowBlocks: 10,
	})
	asset.Onboarding = &store.Onboarding{Name: "Issuer", URL: "https://issuer.example/apply"}
	putAsset(t, st, asset)

	// primarySeller already moved 45 atoms at height 499 (5 remaining in window).
	if err := st.Update(func(x *store.State) error {
		x.Transfers = append(x.Transfers, store.TransferRecord{
			Asset: asset.ID, SenderAID: primarySeller.AID, Atoms: 45, Height: 499,
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Direct recipient-only check with primarySeller exceeding velocity (both
	// 10 atoms where 45+10 > 50 and 75 atoms where 75 > 50) succeeds without
	// triggering sender velocity while honoring PrimaryAIDs lockin/Reg-S exemption.
	for _, atoms := range []uint64{10, 75} {
		if err := s.checkRecipientRules(asset, primarySeller, map[string]uint64{usBuyer.AID: atoms}, 500); err != nil {
			t.Fatalf("checkRecipientRules(atoms=%d) unexpectedly failed: %v", atoms, err)
		}
	}

	// 2. Single-party GET /v1/eligibility without from= also uses recipient-only
	// mode and does not fail on atoms > VelocityMaxAtoms when no lockin/deny applies.
	velOnly := oa3Asset(t, issuer.AID, store.Rules{
		AllowedCategories:    []string{"kyc:eu"},
		VelocityMaxAtoms:     50,
		VelocityWindowBlocks: 10,
	})
	velOnly.ID = strings.Repeat("67", 32)
	putAsset(t, st, velOnly)
	mustEligible(t, s, map[string]string{"asset": velOnly.ID, "aid": usBuyer.AID, "atoms": "75"})

	// 3. Two-party GET /v1/eligibility where primarySeller exceeds velocity:
	// - Seller-authenticated query sees code="velocity".
	// - Recipient-authenticated query sees bare eligible:false (no velocity leak,
	//   no false lockin/category_denied, no onboarding) for both atoms=10 and atoms=75.
	for _, atoms := range []string{"10", "75"} {
		code, sellerOut, sellerBody := getEligibilitySigned(t, s, map[string]string{
			"asset": asset.ID, "aid": usBuyer.AID, "atoms": atoms, "from": primarySeller.AID,
		}, primarySeller.Pubkeys[0], false)
		if code != 200 || sellerOut.Eligible || sellerOut.Code != "velocity" {
			t.Fatalf("seller-signed atoms=%s: want velocity refusal, got %d %s", atoms, code, sellerBody)
		}

		code, buyerOut, buyerBody := getEligibilitySigned(t, s, map[string]string{
			"asset": asset.ID, "aid": usBuyer.AID, "atoms": atoms, "from": primarySeller.AID,
		}, usBuyer.Pubkeys[0], false)
		if code != 200 || buyerOut.Eligible || buyerOut.Code != "" || buyerOut.Reason != "" || buyerOut.Onboarding != nil || buyerOut.OperatorOnboarding != nil {
			t.Fatalf("buyer-signed atoms=%s leaked or misattributed refusal: %d %s", atoms, code, buyerBody)
		}
	}

	// 4. Atomic rules snapshot for PrimaryAIDs:
	// Pass a stale *store.Asset snapshot whose Rules disagree with st.Assets[asset.ID].Rules
	// on PrimaryAIDs, and verify judge resolves PrimaryAIDs from the live store rules snapshot.
	staleNoPrimary := *asset
	staleNoPrimary.Rules.PrimaryAIDs = nil // live store STILL has primarySeller.AID in PrimaryAIDs
	recOut := &eligibility{Asset: asset.ID, Enforcement: "cosign", Atoms: 10, Height: 500}
	if err := s.cosignRecipientOnlyEligibility(recOut, &staleNoPrimary, usBuyer.AID, "", primarySeller); err != nil {
		t.Fatal(err)
	}
	if !recOut.Eligible {
		t.Fatalf("expected live store PrimaryAIDs to exempt lockin/category_denied, got %+v", recOut)
	}

	// Now remove primarySeller from the live store Rules while passing a stale copy that still lists it:
	staleWithPrimary := *asset
	staleWithPrimary.Rules.PrimaryAIDs = []string{primarySeller.AID}
	if err := st.Update(func(x *store.State) error {
		x.Assets[asset.ID].Rules.PrimaryAIDs = nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	recOut2 := &eligibility{Asset: asset.ID, Enforcement: "cosign", Atoms: 10, Height: 500}
	if err := s.cosignRecipientOnlyEligibility(recOut2, &staleWithPrimary, usBuyer.AID, "", primarySeller); err != nil {
		t.Fatal(err)
	}
	if recOut2.Eligible || recOut2.Code != "category_denied" {
		t.Fatalf("expected live store PrimaryAIDs removal to enforce category_denied, got %+v", recOut2)
	}
}

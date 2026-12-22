package server

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ConcatenaLabs/openamp/openampd/internal/elements"
	"github.com/ConcatenaLabs/openamp/openampd/internal/store"
)

func callRegister(t *testing.T, s *Server, pubkeys []string) (int, string) {
	t.Helper()
	return postRegister(t, s, map[string]any{"pubkeys": pubkeys})
}

func callRegisterSigned(t *testing.T, s *Server, pubkeys, sigs []string) (int, string) {
	t.Helper()
	return postRegister(t, s, map[string]any{"pubkeys": pubkeys, "sigs": sigs})
}

// registerSigs is each key's signature over the account of all of them, with
// the private keys oa3Xonly remembered.
func registerSigs(t *testing.T, pubkeys ...string) []string {
	t.Helper()
	digest, err := RegisterDigest(store.AID(pubkeys))
	if err != nil {
		t.Fatal(err)
	}
	var sigs []string
	for _, pk := range pubkeys {
		testKeysMu.Lock()
		priv := testKeys[strings.ToLower(pk)]
		testKeysMu.Unlock()
		sig, err := elements.SignSchnorr(priv, digest)
		if err != nil {
			t.Fatal(err)
		}
		sigs = append(sigs, hex.EncodeToString(sig))
	}
	return sigs
}

func postRegister(t *testing.T, s *Server, req map[string]any) (int, string) {
	t.Helper()
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.handleRegister(rec, httptest.NewRequest("POST", "/v1/users", bytes.NewReader(b)))
	return rec.Code, rec.Body.String()
}

func registeredAID(t *testing.T, body string) string {
	t.Helper()
	var out struct {
		AID string `json:"aid"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil || out.AID == "" {
		t.Fatalf("account id: %s", body)
	}
	return out.AID
}

func assertRefusal(t *testing.T, err error, code string) {
	t.Helper()
	pr, ok := err.(*PolicyRefusal)
	if !ok || pr.Code != code {
		t.Fatalf("expected refusal %s, got %v", code, err)
	}
}

func insertUser(t *testing.T, st *store.Store, pubkeys []string) *store.User {
	t.Helper()
	u := &store.User{AID: store.AID(pubkeys), Pubkeys: append([]string(nil), pubkeys...)}
	if err := st.Update(func(s *store.State) error {
		s.Users[u.AID] = u
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return u
}

func TestRegister_RejectsKeyAlreadyOnAnotherAccount(t *testing.T) {
	s, st, _ := newOA3Server(t)
	key := oa3Xonly(t)
	code, body := callRegister(t, s, []string{key})
	if code != 200 {
		t.Fatalf("register: %d %s", code, body)
	}
	aid := registeredAID(t, body)
	if aid != store.AID([]string{key}) {
		t.Fatalf("aid %s, want %s", aid, store.AID([]string{key}))
	}

	if err := st.Update(func(state *store.State) error {
		state.Users[aid].Categories = []string{"kyc:eu"}
		state.Users[aid].Frozen = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	code, body = callRegister(t, s, []string{key})
	if code != 200 || registeredAID(t, body) != aid {
		t.Fatalf("repeat register: %d %s", code, body)
	}
	st.View(func(state *store.State) {
		u := state.Users[aid]
		if !u.Frozen || len(u.Categories) != 1 || u.Categories[0] != "kyc:eu" {
			t.Fatalf("repeat register rewrote the record: %+v", u)
		}
	})

	a, b := oa3Xonly(t), oa3Xonly(t)
	code, body = callRegisterSigned(t, s, []string{a, b}, registerSigs(t, a, b))
	if code != 200 {
		t.Fatalf("two-key register: %d %s", code, body)
	}
	pair := registeredAID(t, body)
	code, body = callRegister(t, s, []string{b, a})
	if code != 200 || registeredAID(t, body) != pair {
		t.Fatalf("same set, other order: %d %s", code, body)
	}

	dummy := oa3Xonly(t)
	code, body = callRegisterSigned(t, s, []string{key, dummy}, registerSigs(t, key, dummy))
	if code != 409 || !strings.Contains(body, "pubkey already registered to another account") {
		t.Fatalf("alias register: %d %s", code, body)
	}
	aliasAID := store.AID([]string{key, dummy})
	st.View(func(state *store.State) {
		if _, ok := state.Users[aliasAID]; ok {
			t.Fatal("rejected alias was stored")
		}
	})

	code, body = callRegisterSigned(t, s, []string{dummy, key}, registerSigs(t, dummy, key))
	if code != 409 || !strings.Contains(body, "pubkey already registered to another account") {
		t.Fatalf("alias with the key second: %d %s", code, body)
	}

	code, body = callRegister(t, s, []string{strings.ToUpper(key)})
	if code != 400 || !strings.Contains(body, "lowercase") {
		t.Fatalf("same key, different hex case: %d %s", code, body)
	}

	fresh := oa3Xonly(t)
	code, body = callRegister(t, s, []string{fresh})
	if code != 200 || registeredAID(t, body) == aid {
		t.Fatalf("unrelated key: %d %s", code, body)
	}

	// A repeat of the original set still resolves to that account when a
	// legacy alias of its key is already stored.
	legacyDummy := oa3Xonly(t)
	legacy := insertUser(t, st, []string{key, legacyDummy})
	code, body = callRegister(t, s, []string{key})
	if code != 200 || registeredAID(t, body) != aid {
		t.Fatalf("re-register original beside a legacy alias: %d %s", code, body)
	}
	st.View(func(state *store.State) {
		if _, ok := state.Users[legacy.AID]; !ok {
			t.Fatal("legacy alias was dropped")
		}
	})
}

// Nobody can register a key they do not hold: every list that names the
// victim's key without its signature is refused, and the victim's own plain
// registration then succeeds.
func TestRegister_UnprovenKeyCannotLockOutItsOwner(t *testing.T) {
	s, st, _ := newOA3Server(t)
	x, other := oa3Xonly(t), oa3Xonly(t)
	// A key whose hex has letters, so its uppercase form differs.
	v := oa3Xonly(t)
	for strings.ToUpper(v) == v {
		v = oa3Xonly(t)
	}
	upper := strings.ToUpper(v)
	xSig := func(pubkeys ...string) string {
		digest, err := RegisterDigest(store.AID(pubkeys))
		if err != nil {
			t.Fatal(err)
		}
		sig, err := elements.SignSchnorr(testKeys[x], digest)
		if err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(sig)
	}
	for _, c := range []struct {
		name    string
		pubkeys []string
		sigs    []string
	}{
		{"uppercase", []string{upper}, nil},
		{"uppercase, signed", []string{upper}, registerSigs(t, upper)},
		{"repeated", []string{v, v}, nil},
		{"repeated, signed", []string{v, v}, registerSigs(t, v, v)},
		{"repeated in another case", []string{v, upper}, nil},
		{"first of two", []string{v, x}, nil},
		{"second of two", []string{x, v}, nil},
		{"only the other key signs", []string{x, v}, []string{xSig(x, v)}},
		{"the other key signs for both", []string{x, v}, []string{xSig(x, v), xSig(x, v)}},
		{"empty signature", []string{x, v}, []string{xSig(x, v), ""}},
		{"signatures in the wrong order", []string{x, v}, registerSigs(t, v, x)},
		{"signatures over another account", []string{x, v}, registerSigs(t, x, v, other)[:2]},
		{"one key with a wrong signature", []string{v}, []string{xSig(v)}},
	} {
		if code, body := callRegisterSigned(t, s, c.pubkeys, c.sigs); code != 400 {
			t.Fatalf("%s: want 400, got %d %s", c.name, code, body)
		}
	}
	st.View(func(state *store.State) {
		if len(state.Users) != 0 {
			t.Fatalf("a refused registration was stored: %d accounts", len(state.Users))
		}
	})

	// The body live wallets send, byte for byte.
	rec := httptest.NewRecorder()
	s.handleRegister(rec, httptest.NewRequest("POST", "/v1/users", strings.NewReader(`{"pubkeys":["`+v+`"]}`)))
	if want := `{"aid":"` + store.AID([]string{v}) + `"}`; rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != want {
		t.Fatalf("the owner's registration: %d %s, want %s", rec.Code, rec.Body.String(), want)
	}
}

func TestRegister_SignedMultiKeyAccount(t *testing.T) {
	s, st, _ := newOA3Server(t)
	a, b := oa3Xonly(t), oa3Xonly(t)
	code, body := callRegisterSigned(t, s, []string{a, b}, registerSigs(t, a, b))
	if code != 200 || registeredAID(t, body) != store.AID([]string{a, b}) {
		t.Fatalf("signed registration: %d %s", code, body)
	}
	st.View(func(state *store.State) {
		u := state.Users[store.AID([]string{a, b})]
		if u == nil || len(u.Pubkeys) != 2 || u.Pubkeys[0] != a {
			t.Fatalf("stored %+v, want %s active", u, a)
		}
	})
	if code, body := callRegister(t, s, []string{a, b}); code != 200 {
		t.Fatalf("repeating it needs no signatures: %d %s", code, body)
	}

	var many []string
	for i := 0; i < maxRegisterKeys+1; i++ {
		many = append(many, oa3Xonly(t))
	}
	if code, body := callRegisterSigned(t, s, many, registerSigs(t, many...)); code != 400 {
		t.Fatalf("%d keys: want 400, got %d %s", len(many), code, body)
	}
	many = many[:maxRegisterKeys]
	if code, body := callRegisterSigned(t, s, many, registerSigs(t, many...)); code != 200 {
		t.Fatalf("%d keys: want 200, got %d %s", len(many), code, body)
	}
}

// An account stored before keys had to be lowercase still answers to its own
// key list, and to nothing else.
func TestRegister_ExistingUppercaseAccountStaysIdempotent(t *testing.T) {
	s, st, _ := newOA3Server(t)
	upper := strings.ToUpper(oa3Xonly(t))
	old := insertUser(t, st, []string{upper})
	if code, body := callRegister(t, s, []string{upper}); code != 200 || registeredAID(t, body) != old.AID {
		t.Fatalf("existing account: %d %s", code, body)
	}
	if code, body := callRegister(t, s, []string{strings.ToLower(upper)}); code != 409 {
		t.Fatalf("the same key as a second account: %d %s", code, body)
	}
}

func TestRegister_BodyIsBounded(t *testing.T) {
	s, _, _ := newOA3Server(t)
	keys := make([]string, 2000)
	for i := range keys {
		keys[i] = strings.Repeat("ab", 32)
	}
	if code, body := callRegister(t, s, keys); code != 413 {
		t.Fatalf("want 413, got %d %s", code, body)
	}
}

func TestAlias_FreezeVelocityVestingPledgeFollowTheEnclaveKey(t *testing.T) {
	s, st, scan := newOA3Server(t)
	key := oa3Xonly(t)
	orig := insertUser(t, st, []string{key})
	alias := insertUser(t, st, []string{key, oa3Xonly(t)})
	if orig.AID == alias.AID {
		t.Fatal("alias derived the same account id")
	}
	other := regUser(t, st, nil)
	issuer := regUser(t, st, nil)
	asset := oa3Asset(t, issuer.AID, store.Rules{})
	if enclaveSpk(t, s, orig, asset) != enclaveSpk(t, s, alias, asset) {
		t.Fatal("alias does not spend the original enclave")
	}
	setHeight(t, st, 500)

	if err := s.checkTransfer(txTo(t, s, asset, 1, other), asset, alias, map[string]uint64{}); err != nil {
		t.Fatalf("alias send before a freeze: %v", err)
	}
	if err := st.Update(func(state *store.State) error {
		state.Users[orig.AID].Frozen = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	assertRefusal(t, s.checkTransfer(txTo(t, s, asset, 1, other), asset, alias, map[string]uint64{}), "sender_frozen")
	for i := 0; i < 32; i++ {
		assertRefusal(t, s.checkTransfer(txTo(t, s, asset, 1, orig), asset, other, map[string]uint64{}), "frozen")
	}

	putAsset(t, st, asset)
	mustRefuse(t, s, map[string]string{"asset": asset.ID, "aid": alias.AID}, "frozen")
	mustRefuse(t, s, map[string]string{"asset": asset.ID, "aid": other.AID, "from": alias.AID}, "sender_frozen")

	if err := st.Update(func(state *store.State) error {
		state.Users[orig.AID].Frozen = false
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	vel := oa3Asset(t, issuer.AID, store.Rules{VelocityWindowBlocks: 10, VelocityMaxAtoms: 100})
	vel.ID = strings.Repeat("13", 32)
	if err := s.checkTransfer(txTo(t, s, vel, 1, other), vel, alias, map[string]uint64{}); err != nil {
		t.Fatalf("alias send before velocity history: %v", err)
	}
	if err := st.Update(func(state *store.State) error {
		state.Transfers = append(state.Transfers, store.TransferRecord{
			Txid: strings.Repeat("44", 32), Asset: vel.ID, SenderAID: orig.AID, Atoms: 100, Height: 500,
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	assertRefusal(t, s.checkTransfer(txTo(t, s, vel, 1, other), vel, alias, map[string]uint64{}), "velocity")

	vest := oa3Asset(t, issuer.AID, store.Rules{Vesting: []store.VestingEntry{{
		AID: orig.AID, Atoms: 1e8 - 10, UntilHeight: 1000,
	}}})
	vest.ID = strings.Repeat("14", 32)
	spk := enclaveSpk(t, s, orig, vest)
	*scan = []map[string]any{balanceUTXO(spk, vest.ID)}
	if err := s.checkTransfer(txTo(t, s, vest, 5, other), vest, alias, map[string]uint64{}); err != nil {
		t.Fatalf("alias send inside the vest: %v", err)
	}
	assertRefusal(t, s.checkTransfer(txTo(t, s, vest, 20, other), vest, alias, map[string]uint64{}), "vesting")

	pledged := oa3Asset(t, issuer.AID, store.Rules{})
	pledged.ID = strings.Repeat("15", 32)
	*scan = []map[string]any{balanceUTXO(enclaveSpk(t, s, orig, pledged), pledged.ID)}
	if err := st.Update(func(state *store.State) error {
		if state.Pledges == nil {
			state.Pledges = map[string]*store.Pledge{}
		}
		state.Pledges["p1"] = &store.Pledge{
			ID: "p1", AssetID: pledged.ID, Holder: orig.AID, Lender: issuer.AID,
			Atoms: 1e8 - 10, State: store.PledgeOpen,
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.checkTransfer(txTo(t, s, pledged, 5, other), pledged, alias, map[string]uint64{}); err != nil {
		t.Fatalf("alias send above the pledge: %v", err)
	}
	assertRefusal(t, s.checkTransfer(txTo(t, s, pledged, 20, other), pledged, alias, map[string]uint64{}), "pledged")
}

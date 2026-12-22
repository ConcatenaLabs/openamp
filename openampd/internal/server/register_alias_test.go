package server

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ConcatenaLabs/openamp/openampd/internal/store"
)

func callRegister(t *testing.T, s *Server, pubkeys []string) (int, string) {
	t.Helper()
	b, err := json.Marshal(map[string]any{"pubkeys": pubkeys})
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
	code, body = callRegister(t, s, []string{a, b})
	if code != 200 {
		t.Fatalf("two-key register: %d %s", code, body)
	}
	pair := registeredAID(t, body)
	code, body = callRegister(t, s, []string{b, a})
	if code != 200 || registeredAID(t, body) != pair {
		t.Fatalf("same set, other order: %d %s", code, body)
	}

	dummy := oa3Xonly(t)
	code, body = callRegister(t, s, []string{key, dummy})
	if code != 409 || !strings.Contains(body, "pubkey already registered to another account") {
		t.Fatalf("alias register: %d %s", code, body)
	}
	aliasAID := store.AID([]string{key, dummy})
	st.View(func(state *store.State) {
		if _, ok := state.Users[aliasAID]; ok {
			t.Fatal("rejected alias was stored")
		}
	})

	code, body = callRegister(t, s, []string{dummy, key})
	if code != 409 || !strings.Contains(body, "pubkey already registered to another account") {
		t.Fatalf("alias with the key second: %d %s", code, body)
	}

	code, body = callRegister(t, s, []string{strings.ToUpper(key)})
	if code != 409 || !strings.Contains(body, "pubkey already registered to another account") {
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

package server

import (
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ConcatenaLabs/openamp/openampd/internal/store"
)

// Two stored accounts on one active key are one holder. Each check here runs
// many times over: a result that depended on map order would not repeat.
const repeats = 64

// sharedEnclave stores an account of one key and a second account that spends
// from the same key.
func sharedEnclave(t *testing.T, st *store.Store) (single, alias *store.User) {
	t.Helper()
	key := oa3Xonly(t)
	return insertUser(t, st, []string{key}), insertUser(t, st, []string{key, oa3Xonly(t)})
}

func setCategories(t *testing.T, st *store.Store, u *store.User, cats ...string) {
	t.Helper()
	if err := st.Update(func(x *store.State) error { x.Users[u.AID].Categories = cats; return nil }); err != nil {
		t.Fatal(err)
	}
}

func setFrozen(t *testing.T, st *store.Store, u *store.User, frozen bool) {
	t.Helper()
	if err := st.Update(func(x *store.State) error { x.Users[u.AID].Frozen = frozen; return nil }); err != nil {
		t.Fatal(err)
	}
}

// A denied category on either account denies the enclave they share.
func TestSharedEnclave_CategoryDenyCannotBeSidestepped(t *testing.T) {
	s, st, _ := newOA3Server(t)
	sender, issuer := regUser(t, st, nil), regUser(t, st, nil)
	setHeight(t, st, 500)
	asset := oa3Asset(t, issuer.AID, store.Rules{
		CategoryDenies: []store.CategoryDeny{{Prefix: "j:US", UntilHeight: 1000}},
	})
	putAsset(t, st, asset)
	single, alias := sharedEnclave(t, st)
	for _, c := range []struct{ denied, clean *store.User }{{single, alias}, {alias, single}} {
		setCategories(t, st, c.denied, "j:US:acc")
		setCategories(t, st, c.clean, "j:DE:ret")
		for i := 0; i < repeats; i++ {
			assertRefusal(t, s.checkTransfer(txTo(t, s, asset, 1, c.clean), asset, sender, map[string]uint64{}), "category_denied")
			mustRefuse(t, s, map[string]string{"asset": asset.ID, "aid": c.clean.AID}, "category_denied")
		}
	}
}

// An allowed category on either account admits the enclave, every time.
func TestSharedEnclave_AllowedCategoryIsStable(t *testing.T) {
	s, st, _ := newOA3Server(t)
	sender, issuer := regUser(t, st, nil), regUser(t, st, nil)
	asset := oa3Asset(t, issuer.AID, store.Rules{AllowedCategories: []string{"kyc:eu"}})
	single, alias := sharedEnclave(t, st)
	assertRefusal(t, s.checkTransfer(txTo(t, s, asset, 1, single), asset, sender, map[string]uint64{}), "category")
	setCategories(t, st, alias, "kyc:eu")
	for i := 0; i < repeats; i++ {
		out := map[string]uint64{}
		if err := s.checkTransfer(txTo(t, s, asset, 1, single), asset, sender, out); err != nil {
			t.Fatal(err)
		}
		if len(out) != 1 || out[single.AID] != 1 {
			t.Fatalf("received by %v, want %s", out, single.AID)
		}
	}
}

// The enclave counts once against a holder cap, and against the cap of a
// category either account carries.
func TestSharedEnclave_HolderCaps(t *testing.T) {
	s, st, scan := newOA3Server(t)
	sender, issuer := regUser(t, st, nil), regUser(t, st, nil)
	single, alias := sharedEnclave(t, st)
	setCategories(t, st, alias, "j:DE:ret")
	third := regUser(t, st, []string{"j:DE:ret"})
	asset := oa3Asset(t, issuer.AID, store.Rules{HolderCap: 1})
	perCategory := *asset
	perCategory.Rules = store.Rules{HolderCapsByCategory: map[string]int{"j:DE:ret": 1}}
	*scan = []map[string]any{balanceUTXO(enclaveSpk(t, s, single, asset), asset.ID)}
	for i := 0; i < repeats; i++ {
		for _, a := range []*store.Asset{asset, &perCategory} {
			if err := s.checkTransfer(txTo(t, s, a, 1, alias), a, sender, map[string]uint64{}); err != nil {
				t.Fatalf("a receipt by the only holder: %v", err)
			}
			assertRefusal(t, s.checkTransfer(txTo(t, s, a, 1, third), a, sender, map[string]uint64{}), "holder_cap")
		}
	}
}

// Change back to the sender's own enclave is not a receipt, whichever account
// the sender names.
func TestSharedEnclave_OwnChangeIsNotATransfer(t *testing.T) {
	s, st, _ := newOA3Server(t)
	issuer, other := regUser(t, st, nil), regUser(t, st, nil)
	single, alias := sharedEnclave(t, st)
	asset := oa3Asset(t, issuer.AID, store.Rules{VelocityWindowBlocks: 10, VelocityMaxAtoms: 5})
	tx := txTo(t, s, asset, 5, other)
	tx.Out = append(tx.Out, txTo(t, s, asset, 100, single).Out...)
	for _, sender := range []*store.User{single, alias} {
		for i := 0; i < repeats; i++ {
			out := map[string]uint64{}
			if err := s.checkTransfer(tx, asset, sender, out); err != nil {
				t.Fatal(err)
			}
			if len(out) != 1 || out[other.AID] != 5 {
				t.Fatalf("moved %v, want 5 to %s", out, other.AID)
			}
		}
	}
}

// One coin backs one pledge, whichever account the pledge names, and a freeze
// on either account refuses it.
func TestSharedEnclave_CoinCannotBePledgedTwice(t *testing.T) {
	for _, first := range []string{"single", "alias"} {
		t.Run(first+" first", func(t *testing.T) {
			s, st, scan, _ := newPledgeServer(t)
			lender, _ := keyedUser(t, st)
			issuer, _ := keyedUser(t, st)
			asset := clawbackAsset(t, issuer.AID)
			putAsset(t, st, asset)
			a, b := sharedEnclave(t, st)
			if first == "alias" {
				a, b = b, a
			}
			*scan = []map[string]any{balanceUTXO(enclaveSpk(t, s, a, asset), asset.ID)}
			pledge := func(holder, lender *store.User, atoms uint64) (int, map[string]any) {
				return postPledge(t, s.handlePledgeCreate, "/v1/issuer/pledges", "", map[string]any{
					"asset": asset.ID, "holder_aid": holder.AID, "lender_aid": lender.AID,
					"atoms": atoms, "maturity_height": 900,
				})
			}

			for _, frozen := range []*store.User{a, b} {
				setFrozen(t, st, frozen, true)
				for _, holder := range []*store.User{a, b} {
					if code, body := pledge(holder, lender, unit); code != 409 || !strings.Contains(body["error"].(string), "frozen") {
						t.Fatalf("a pledge on a frozen enclave: %d %v", code, body)
					}
				}
				setFrozen(t, st, frozen, false)
			}
			if code, body := pledge(a, b, unit); code != 400 {
				t.Fatalf("a pledge to the holder's own enclave: %d %v", code, body)
			}

			if code, body := pledge(a, lender, unit); code != 200 {
				t.Fatalf("the first pledge: %d %v", code, body)
			}
			for i := 0; i < repeats; i++ {
				for _, holder := range []*store.User{a, b} {
					if code, body := pledge(holder, lender, 1); code != 409 || !strings.Contains(body["error"].(string), "already pledged") {
						t.Fatalf("a second pledge of the same coin: %d %v", code, body)
					}
				}
			}
		})
	}
}

// Requests that arrive together cannot pledge the same coin either.
func TestPledge_ConcurrentPledgesShareOneBalance(t *testing.T) {
	s, st, scan, _ := newPledgeServer(t)
	lender, _ := keyedUser(t, st)
	issuer, _ := keyedUser(t, st)
	asset := clawbackAsset(t, issuer.AID)
	putAsset(t, st, asset)
	a, b := sharedEnclave(t, st)
	*scan = []map[string]any{balanceUTXO(enclaveSpk(t, s, a, asset), asset.ID)}
	codes := make(chan int)
	for i := 0; i < 16; i++ {
		holder := []*store.User{a, b}[i%2]
		go func() {
			body, _ := json.Marshal(map[string]any{"asset": asset.ID, "holder_aid": holder.AID,
				"lender_aid": lender.AID, "atoms": unit, "maturity_height": 900})
			w := httptest.NewRecorder()
			s.handlePledgeCreate(w, httptest.NewRequest("POST", "/v1/issuer/pledges", strings.NewReader(string(body))))
			codes <- w.Code
		}()
	}
	accepted := 0
	for i := 0; i < 16; i++ {
		if <-codes == 200 {
			accepted++
		}
	}
	if accepted != 1 {
		t.Fatalf("%d pledges of one coin accepted, want 1", accepted)
	}
}

// An HTLC's buyer is refused coarsely when another account on its key is
// frozen, and refused when that key is the seller's.
func TestSharedEnclave_HTLCBuyer(t *testing.T) {
	f := newHTLCFixture(t, store.Rules{})
	lock := func(buyer *store.User) error {
		tx := f.lockTxFor(t, buyer, f.hash, f.tSeq, 1000)
		_, _, err := f.s.admitHTLCOutputs(tx, f.asset, f.seller, []htlcOutput{{
			Output:   0,
			BuyerAID: buyer.AID,
			Hash:     hex.EncodeToString(f.hash[:]),
			TSeq:     f.tSeq,
			FeePot:   &feePotOutput{Output: intPtr(1), SellerProgram: hex.EncodeToString(f.sellerPayout)},
		}}, false)
		return err
	}
	single, alias := sharedEnclave(t, f.st)
	if err := lock(alias); err != nil {
		t.Fatal(err)
	}
	setFrozen(t, f.st, single, true)
	err := lock(alias)
	assertRefusal(t, err, "htlc")
	if strings.Contains(strings.ToLower(err.Error()), "frozen") {
		t.Fatalf("shared-enclave buyer refusal leaked freeze status: %v", err)
	}
	assertRefusal(t, lock(insertUser(t, f.st, []string{f.seller.Pubkeys[0], oa3Xonly(t)})), "htlc")
}

// The ownership report names the same account every time: the one registered
// with the key alone, or the smallest account id when there is none. A coin
// locked in an HTLC goes to that account too.
func TestSharedEnclave_HolderReport(t *testing.T) {
	s, st, scan := newOA3Server(t)
	issuer := regUser(t, st, nil)
	asset := oa3Asset(t, issuer.AID, store.Rules{})
	putAsset(t, st, asset)
	single, alias := sharedEnclave(t, st)
	key := oa3Xonly(t)
	p, q := insertUser(t, st, []string{key, oa3Xonly(t)}), insertUser(t, st, []string{key, oa3Xonly(t)})
	smallest := min(p.AID, q.AID)
	htlcSpk := "5120" + strings.Repeat("ee", 32)
	if err := st.Update(func(x *store.State) error {
		x.HTLCs[htlcSpk] = &store.HTLC{SPK: htlcSpk, Asset: asset.ID, SellerAID: alias.AID}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	*scan = []map[string]any{
		balanceUTXO(enclaveSpk(t, s, single, asset), asset.ID),
		balanceUTXO(htlcSpk, asset.ID),
		balanceUTXO(enclaveSpk(t, s, p, asset), asset.ID),
	}
	for i := 0; i < repeats; i++ {
		rec := httptest.NewRecorder()
		s.handleHolders(rec, httptest.NewRequest("GET", "/v1/issuer/holders?asset="+asset.ID, nil))
		var out struct {
			Holders map[string]uint64 `json:"holders"`
			Total   uint64            `json:"total_atoms"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != 200 {
			t.Fatalf("%d %s", rec.Code, rec.Body.String())
		}
		if len(out.Holders) != 2 || out.Holders[single.AID] != 2*unit || out.Holders[smallest] != unit || out.Total != 3*unit {
			t.Fatalf("holders %v, want 2 coins at %s and 1 at %s", out.Holders, single.AID, smallest)
		}
	}
}

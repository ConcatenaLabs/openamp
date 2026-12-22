package server

import (
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"

	"github.com/ConcatenaLabs/openamp/openampd/internal/store"
)

// A registered key must be a point on the curve, and the signatures of a
// multi-key account must cover the order of its keys. An account stored before
// either was checked must not break a read of every holder.

// offCurveKeys returns 32-byte hex strings that are not x-only public keys:
// one past the field prime, and one inside the field with no point above it.
func offCurveKeys(t *testing.T) []string {
	t.Helper()
	keys := []string{strings.Repeat("ff", 32)}
	for i := byte(1); ; i++ {
		x := make([]byte, 32)
		x[31] = i
		if _, err := schnorr.ParsePubKey(x); err != nil {
			return append(keys, hex.EncodeToString(x))
		}
		if i == 255 {
			t.Fatal("no small x off the curve")
		}
	}
}

func registerCount(t *testing.T, st *store.Store) int {
	t.Helper()
	entries, err := readLog(st)
	if err != nil {
		return 0 // nothing logged yet
	}
	n := 0
	for _, e := range entries {
		if e.Action == "register" {
			n++
		}
	}
	return n
}

func TestRegister_RefusesAKeyThatIsNoCurvePoint(t *testing.T) {
	s, st, _ := newOA3Server(t)
	good := oa3Xonly(t)
	for _, bad := range offCurveKeys(t) {
		if validXOnly(bad) {
			t.Fatalf("%s is a valid key after all", bad)
		}
		code, body := callRegister(t, s, []string{bad})
		if code != 400 || !strings.Contains(body, "not a valid x-only public key") {
			t.Fatalf("%s alone: %d %s", bad, code, body)
		}
		// Beside a good key, first or second, signed or not.
		for _, keys := range [][]string{{good, bad}, {bad, good}} {
			if code, body := callRegister(t, s, keys); code != 400 || !strings.Contains(body, "not a valid x-only public key") {
				t.Fatalf("%v: %d %s", keys, code, body)
			}
		}
	}
	st.View(func(state *store.State) {
		if len(state.Users) != 0 {
			t.Fatalf("a refused key was stored: %d accounts", len(state.Users))
		}
	})
	if n := registerCount(t, st); n != 0 {
		t.Fatalf("%d refused registrations were logged", n)
	}
	// The same check is what every reader of a stored key uses.
	if !validXOnly(good) || !validXOnly(strings.ToUpper(good)) || validXOnly(good[:62]) || validXOnly("zz"+good[2:]) {
		t.Fatal("validXOnly disagrees with the keys it was given")
	}
	if code, body := callRegister(t, s, []string{good}); code != 200 {
		t.Fatalf("a valid key: %d %s", code, body)
	}
}

// The account id is the same whichever key comes first, and the first key is
// the one that controls the enclave. Signatures made for one order must not
// register the other.
func TestRegister_SignaturesBindTheKeyOrder(t *testing.T) {
	s, st, _ := newOA3Server(t)
	a, b := oa3Xonly(t), oa3Xonly(t)
	if store.AID([]string{a, b}) != store.AID([]string{b, a}) {
		t.Fatal("the account id depends on the key order")
	}
	ab, err := RegisterDigest([]string{a, b})
	if err != nil {
		t.Fatal(err)
	}
	ba, err := RegisterDigest([]string{b, a})
	if err != nil {
		t.Fatal(err)
	}
	if ab == ba {
		t.Fatal("the digest signed for [a, b] is the digest for [b, a]")
	}
	if _, err := RegisterDigest([]string{a, "00"}); err == nil {
		t.Fatal("a digest over a malformed key")
	}

	// Both holders agree to the account with a in control.
	sigs := registerSigs(t, a, b)
	// b's holder (or anyone who saw the request) sends it with b first.
	for name, swapped := range map[string][]string{
		"signatures swapped with the keys": {sigs[1], sigs[0]},
		"signatures as they were":          sigs,
	} {
		if code, body := callRegisterSigned(t, s, []string{b, a}, swapped); code != 400 {
			t.Fatalf("[b, a] with %s: %d %s", name, code, body)
		}
	}
	st.View(func(state *store.State) {
		if len(state.Users) != 0 {
			t.Fatal("the reordered account was stored")
		}
	})
	code, body := callRegisterSigned(t, s, []string{a, b}, sigs)
	if code != 200 {
		t.Fatalf("the order that was signed: %d %s", code, body)
	}
	st.View(func(state *store.State) {
		u := state.Users[registeredAID(t, body)]
		if u == nil || u.Pubkeys[0] != a {
			t.Fatalf("stored %+v, want %s in control", u, a)
		}
	})
	// The stored order stands: the other order names the same account and
	// changes nothing.
	if code, body := callRegisterSigned(t, s, []string{b, a}, registerSigs(t, b, a)); code != 200 {
		t.Fatalf("repeating the set in the other order: %d %s", code, body)
	}
	st.View(func(state *store.State) {
		if u := state.Users[store.AID([]string{a, b})]; u.Pubkeys[0] != a {
			t.Fatalf("a repeat changed the key in control to %s", u.Pubkeys[0])
		}
	})
}

// Repeating a registration changes nothing, so it adds nothing to the public
// log either.
func TestRegister_ARepeatIsNotLoggedAgain(t *testing.T) {
	s, st, _ := newOA3Server(t)
	key := oa3Xonly(t)
	for i := 0; i < 5; i++ {
		if code, body := callRegister(t, s, []string{key}); code != 200 {
			t.Fatalf("registration %d: %d %s", i+1, code, body)
		}
	}
	if n := registerCount(t, st); n != 1 {
		t.Fatalf("one account was logged %d times", n)
	}
}

// An account registered before keys were checked, under a key that is no
// curve point, has no covenant. It holds nothing, and the supply and the
// ownership report of a network-enforced asset go on answering.
func TestSupplyToleratesAStoredKeyThatIsNoCurvePoint(t *testing.T) {
	v := loadDampVectors(t)
	s, st, node := newDampServer(t, v)
	asset, holder := seedDampAsset(t, s, st, v)
	covenant := v.UserCovenants[0].ScriptPubKey
	node.scanUnspents[covenant] = map[string]any{
		"txid": strings.Repeat("11", 32), "vout": 0, "amount": 1234.0 / 1e8,
		"asset": asset.ID, "scriptPubKey": covenant,
	}
	var legacy []*store.User
	for _, bad := range offCurveKeys(t) {
		legacy = append(legacy, insertUser(t, st, []string{bad}))
	}

	code, out := callSupply(t, s, asset.ID)
	if code != 200 || out["circulating_atoms"] != float64(1234) {
		t.Fatalf("supply beside a stored invalid key: %d %v", code, out)
	}
	req := httptest.NewRequest("GET", "/v1/issuer/holders?asset="+asset.ID, nil)
	rec := httptest.NewRecorder()
	s.handleHolders(rec, req)
	var report struct {
		Holders map[string]uint64 `json:"holders"`
		Total   uint64            `json:"total_atoms"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &report); err != nil || rec.Code != 200 {
		t.Fatalf("holders: %d %s", rec.Code, rec.Body.String())
	}
	if report.Total != 1234 || report.Holders[holder.AID] != 1234 || len(report.Holders) != 1 {
		t.Fatalf("holders: %+v", report)
	}

	// Asked about itself, the account is told why it has no address.
	for _, u := range legacy {
		for _, path := range []string{"address", "balance"} {
			req := httptest.NewRequest("GET", "/v1/users/"+u.AID+"/"+path+"?asset="+asset.ID, nil)
			req.SetPathValue("aid", u.AID)
			rec := httptest.NewRecorder()
			if path == "address" {
				s.handleAddress(rec, req)
			} else {
				s.handleBalance(rec, req)
			}
			if rec.Code != 409 || !strings.Contains(rec.Body.String(), "not a valid x-only public key") {
				t.Fatalf("%s of an account with no covenant: %d %s", path, rec.Code, rec.Body.String())
			}
		}
	}
	// The eligibility answer for it is a refusal, not a failure.
	code, _, body := getEligibility(t, s, map[string]string{"asset": asset.ID, "aid": legacy[0].AID})
	if code >= 500 {
		t.Fatalf("eligibility of an account with no covenant: %d %s", code, body)
	}
}

// A co-signed asset derives its enclaves from a hash of the key, so a stored
// key that is no curve point does not disturb its reads either.
func TestCosignedReadsTolerateAStoredKeyThatIsNoCurvePoint(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{HolderCap: 5})
	holder, other := regUser(t, f.st, nil), regUser(t, f.st, nil)
	for _, bad := range offCurveKeys(t) {
		insertUser(t, f.st, []string{bad})
	}
	coins := f.fund(t, holder, 100)
	code, out := callSupply(t, f.s, f.asset.ID)
	if code != 200 || out["circulating_atoms"] != float64(100) {
		t.Fatalf("supply: %d %v", code, out)
	}
	code, body := callCosign(t, f.s, f.pay(t, coins[0], 100, holder, 10, other), f.asset, holder.AID, []int{0})
	wantCode(t, "a transfer under a holder cap", code, body, 200, "policy_sig")
}

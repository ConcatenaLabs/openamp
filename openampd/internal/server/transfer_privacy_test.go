package server

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ConcatenaLabs/openamp/openampd/internal/store"
)

func TestTransferRefusalPrivacy(t *testing.T) {
	const generic = `{"error":"transfer refused by policy"}`
	const category = "j:US:ret"
	for _, tc := range []struct {
		code  string
		rules store.Rules
	}{
		{"frozen", store.Rules{}},
		{"sender_frozen", store.Rules{}},
		{"category", store.Rules{AllowedCategories: []string{"kyc:eu"}}},
		{"category_denied", store.Rules{CategoryDenies: []store.CategoryDeny{{Prefix: "j:US", UntilHeight: 1000}}}},
		{"holder_cap", store.Rules{HolderCapsByCategory: map[string]int{category: 1}}},
	} {
		t.Run(tc.code, func(t *testing.T) {
			f := newPolicyFixture(t, tc.rules)
			sender := regUser(t, f.st, []string{category})
			recipient := regUser(t, f.st, []string{category})
			coin := f.fund(t, sender, 100)[0]
			wantSigned := generic
			switch tc.code {
			case "frozen":
				setFrozen(t, f.st, recipient, true)
			case "sender_frozen":
				setFrozen(t, f.st, sender, true)
				wantSigned = `{"error":"sender frozen"}`
			}
			tx := f.pay(t, coin, 100, sender, 10, recipient)
			req := checkBody(tx, f.asset, sender.AID, "")
			before := logLineCount(t, f.st)
			audit := captureServerLog(t)
			for _, signed := range []bool{false, true} {
				want := generic
				if signed {
					req["sender_sig"] = testSenderSig(t, f.s, tx, sender.AID)
					want = wantSigned
				}
				audit.Reset()
				status, body := callCheckWith(t, f.s, req)
				if status != 403 || strings.TrimSpace(body) != want {
					t.Errorf("check signed=%t: got %d %s, want 403 %s", signed, status, body, want)
				}
				if !strings.Contains(audit.String(), `code="`+tc.code+`"`) {
					t.Fatalf("check hit the wrong rule: %s", audit)
				}
			}
			if logLineCount(t, f.st) != before {
				t.Fatal("check wrote to the transparency log")
			}
			status, body := callCosignWith(t, f.s, req)
			if status != 403 || strings.TrimSpace(body) != wantSigned {
				t.Errorf("cosign: got %d %s, want 403 %s", status, body, wantSigned)
			}
			if tc.code == "sender_frozen" {
				return
			}
			checkPublicRefusal(t, f.st, before, "cosign", "sender", sender.AID, f.asset.ID)
		})
	}
}

func checkPublicRefusal(t *testing.T, st *store.Store, before int, action, role, aid, assetID string) {
	t.Helper()
	entries, err := readLog(st)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != before+1 || entries[before].Action != action {
		t.Fatalf("expected one new %s log entry, got %+v", action, entries)
	}
	wantData, err := json.Marshal(map[string]any{
		role: aid, "asset": assetID, "refused": true, "reason": "transfer refused by policy",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(entries[before].Data); got != string(wantData) {
		t.Errorf("public refusal: got %s, want %s", got, wantData)
	}
}

func checkLiveRefusal(t *testing.T, s *Server, sender *store.User, asset *store.Asset, action, role, detail string, call func() (int, string)) {
	t.Helper()
	rec := &recordingSigner{inner: stubPolicySigner{}}
	s.signer = rec
	transfers := func() int {
		var n int
		s.st.View(func(st *store.State) { n = len(st.Transfers) })
		return n
	}
	before, logBefore := transfers(), logLineCount(t, s.st)
	audit := captureServerLog(t)
	status, body := call()
	if status != 403 || strings.TrimSpace(body) != `{"error":"transfer refused by policy"}` {
		t.Errorf("live refusal: got %d %s", status, body)
	}
	if !strings.Contains(audit.String(), detail) {
		t.Errorf("server log missing %q: %s", detail, audit)
	}
	if got := transfers(); got != before {
		t.Errorf("transfer count changed from %d to %d", before, got)
	}
	if len(rec.ctxs) != 0 {
		t.Errorf("refusal called signer: %+v", rec.ctxs)
	}
	checkPublicRefusal(t, s.st, logBefore, action, role, sender.AID, asset.ID)
}

func TestLiveOrderFillRefusalPrivacy(t *testing.T) {
	f := newHTLCFixture(t, store.Rules{CategoryDenies: []store.CategoryDeny{{Prefix: "kyc", UntilHeight: 1000}}})
	tx, req := f.spendRequest(t, "order-fill")
	exp := f.now.Add(5 * time.Minute).Unix()
	testKeysMu.Lock()
	priv := testKeys[f.buyer.Pubkeys[0]]
	testKeysMu.Unlock()
	req["broadcast"] = true
	req["expires_at"] = exp
	req["expiry_sig"] = signFillExpiry(t, priv, tx, exp)
	checkLiveRefusal(t, f.s, f.seller, f.asset, "order-fill", "maker", "holds category kyc:eu denied", func() (int, string) {
		return callCosignWith(t, f.s, req)
	})
}

func TestLiveHTLCClaimRefusalPrivacy(t *testing.T) {
	f := newHTLCFixture(t, store.Rules{})
	_, req := f.spendRequest(t, "htlc-claim")
	setFrozen(t, f.st, f.buyer, true)
	checkLiveRefusal(t, f.s, f.seller, f.asset, "htlc-claim", "seller", "recipient "+f.buyer.AID+" frozen", func() (int, string) {
		return callCosignWith(t, f.s, req)
	})
}

func TestHostedCompletionRefusalPrivacy(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{})
	sender, recipient := regUser(t, f.st, nil), regUser(t, f.st, nil)
	f.fund(t, sender, 100)
	id, done := f.hosted(t, sender, recipient, 60)
	f.setRules(t, store.Rules{HolderCap: 1})
	checkLiveRefusal(t, f.s, sender, f.asset, "cosign", "sender", "holder cap 1 would be exceeded (2 holders)", func() (int, string) {
		return callComplete(t, f.s, id, done)
	})
}

package server

import (
	"encoding/json"
	"strings"
	"testing"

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
			entries, err := readLog(f.st)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != before+1 || entries[before].Action != "cosign" {
				t.Fatalf("expected one new cosign log entry, got %+v", entries)
			}
			wantData, err := json.Marshal(map[string]any{
				"sender": sender.AID, "asset": f.asset.ID, "refused": true, "reason": "transfer refused by policy",
			})
			if err != nil {
				t.Fatal(err)
			}
			if got := string(entries[before].Data); got != string(wantData) {
				t.Errorf("public refusal: got %s, want %s", got, wantData)
			}
		})
	}
}

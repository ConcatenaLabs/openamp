package server

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/ConcatenaLabs/openamp/openampd/internal/elements"
	"github.com/ConcatenaLabs/openamp/openampd/internal/rpc"
	"github.com/ConcatenaLabs/openamp/openampd/internal/store"
)

// captureServerLog sends the server log to a buffer for the rest of the test.
func captureServerLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	orig := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(orig) })
	return &buf
}

// checkBody is a /v1/check request for tx, signed by the sender when sig is set.
func checkBody(tx *elements.Tx, asset *store.Asset, senderAID, sig string) map[string]any {
	body := map[string]any{
		"tx": hex.EncodeToString(tx.Serialize()), "asset": asset.ID,
		"sender_aid": senderAID, "inputs": []int{0},
	}
	if sig != "" {
		body["sender_sig"] = sig
	}
	return body
}

func errorOf(t *testing.T, body string) string {
	t.Helper()
	var resp struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		t.Fatalf("refusal body %q: %v", body, err)
	}
	return resp.Error
}

func TestCheckVelocityRefusalIsCoarseForAnyoneButTheSender(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{VelocityMaxAtoms: 100, VelocityWindowBlocks: 10})
	holder, other := regUser(t, f.st, nil), regUser(t, f.st, nil)
	coins := f.fund(t, holder, 100, 100, 100)

	// 60 of the holder's 100 go out: the window now holds 60.
	code, body := callCosign(t, f.s, f.pay(t, coins[0], 100, holder, 60, other), f.asset, holder.AID, []int{0})
	wantCode(t, "the first 60", code, body, 200, "policy_sig")

	rec := &recordingSigner{inner: f.s.signer}
	f.s.signer = rec
	logBefore := logLineCount(t, f.st)
	serverLog := captureServerLog(t)

	// Anyone's check of another 60: refused with the code and no figures.
	probe := f.pay(t, coins[1], 100, holder, 60, other)
	code, body = callCheckWith(t, f.s, checkBody(probe, f.asset, holder.AID, ""))
	msg := errorOf(t, body)
	if code != 403 || !strings.HasPrefix(msg, "velocity limit") {
		t.Fatalf("anyone's check: got %d %s, want 403 velocity limit", code, body)
	}
	if strings.ContainsAny(msg, "0123456789") || strings.Contains(msg, "in window") {
		t.Fatalf("anyone's check stated the sender's figures: %q", msg)
	}
	// With 60 already in the window, probes of 60 and 90 get identical refusals.
	code, body2 := callCheckWith(t, f.s, checkBody(f.pay(t, coins[1], 100, holder, 90, other), f.asset, holder.AID, ""))
	if code != 403 || body2 != body {
		t.Fatalf("anyone's check of 90: got %d %s, want the same answer as for 60: %s", code, body2, body)
	}

	// The probe is in the server log, quoted field by field, with the source.
	logged := serverLog.String()
	for _, want := range []string{
		`check refused: action="cosign" code="velocity"`,
		`sender="` + holder.AID + `"`, `asset="` + f.asset.ID + `"`,
		`txid="` + probe.TxID() + `"`, `source="192.0.2.1"`, `holder=false`,
	} {
		if !strings.Contains(logged, want) {
			t.Fatalf("server log lacks %s: %q", want, logged)
		}
	}
	if n := strings.Count(logged, "check refused:"); n != 2 {
		t.Fatalf("server log has %d check refusals, want 2: %q", n, logged)
	}

	// The sender's own check, with sender_sig, states the figures.
	serverLog.Reset()
	code, body = callCheckWith(t, f.s, checkBody(probe, f.asset, holder.AID, testSenderSig(t, f.s, probe, holder.AID)))
	wantCode(t, "the sender's check", code, body, 403, "velocity limit: 60 atoms in window plus 60 exceeds 100")
	if !strings.Contains(serverLog.String(), `holder=true`) {
		t.Fatalf("the sender's check is not in the server log: %q", serverLog.String())
	}

	// A sender_sig that is not the sender's proves nothing and is refused.
	serverLog.Reset()
	code, body = callCheckWith(t, f.s, checkBody(probe, f.asset, holder.AID, testSenderSig(t, f.s, probe, other.AID)))
	wantCode(t, "another's sender_sig", code, body, 403, "sender_sig")
	if logged := serverLog.String(); strings.Count(logged, "check refused:") != 1 || !strings.Contains(logged, `code="sender_sig"`) || !strings.Contains(logged, "holder=false") {
		t.Fatalf("invalid signature audit: %q", logged)
	}
	if errorOf(t, body) != "transfer refused by policy (sender_sig)" {
		t.Fatalf("unexpected response to another's sender_sig: %s", body)
	}

	// No check signed, recorded or wrote to the transparency log.
	if len(rec.ctxs) != 0 {
		t.Fatalf("a check signed: %+v", rec.ctxs)
	}
	if recs := f.records(t); len(recs) != 1 || recs[0].Atoms != 60 {
		t.Fatalf("a check changed the records: %+v", recs)
	}
	if n := logLineCount(t, f.st); n != logBefore {
		t.Fatalf("a check wrote %d transparency log entries", n-logBefore)
	}

	// The sender's own co-sign is refused with the figures, and logged.
	code, body = callCosign(t, f.s, probe, f.asset, holder.AID, []int{0})
	wantCode(t, "the sender's co-sign", code, body, 403, "velocity limit: 60 atoms in window plus 60 exceeds 100")
	if n := logLineCount(t, f.st); n != logBefore+1 {
		t.Fatalf("the refused co-sign wrote %d transparency log entries, want 1", n-logBefore)
	}
	if len(rec.ctxs) != 0 {
		t.Fatalf("a refused co-sign signed: %+v", rec.ctxs)
	}
}

// A check that approves signs nothing and takes none of the velocity room: the
// whole limit is still there for the co-sign after it.
func TestCheckApprovalSignsNothingAndConsumesNoVelocity(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{VelocityMaxAtoms: 100, VelocityWindowBlocks: 10})
	holder, other := regUser(t, f.st, nil), regUser(t, f.st, nil)
	coins := f.fund(t, holder, 100)
	tx := f.pay(t, coins[0], 100, holder, 100, other)

	rec := &recordingSigner{inner: f.s.signer}
	f.s.signer = rec
	serverLog := captureServerLog(t)
	for _, sig := range []string{"", testSenderSig(t, f.s, tx, holder.AID)} {
		code, body := callCheckWith(t, f.s, checkBody(tx, f.asset, holder.AID, sig))
		if code != 200 || strings.TrimSpace(body) != `{"atoms":100,"ok":true}` {
			t.Fatalf("check of the whole limit (sender_sig %t): got %d %s", sig != "", code, body)
		}
	}
	if len(rec.ctxs) != 0 || len(f.records(t)) != 0 || logLineCount(t, f.st) != 0 {
		t.Fatalf("an approving check left signatures %d, records %d, log entries %d",
			len(rec.ctxs), len(f.records(t)), logLineCount(t, f.st))
	}
	if strings.Contains(serverLog.String(), "check refused:") {
		t.Fatalf("an approving check was logged as refused: %q", serverLog.String())
	}
	code, body := callCosign(t, f.s, tx, f.asset, holder.AID, []int{0})
	wantCode(t, "the co-sign after the checks", code, body, 200, "policy_sig")
}

// Pledged and vested atoms are the sender's figures too.
func TestCheckPledgeAndVestRefusalsAreCoarseForAnyoneButTheSender(t *testing.T) {
	for _, tc := range []struct {
		name, code, full string
		setup            func(f *policyFixture, holder *store.User)
	}{
		{"vesting", "vesting", "vesting: 150 atoms locked", func(f *policyFixture, holder *store.User) {
			f.setRules(t, store.Rules{Vesting: []store.VestingEntry{{AID: holder.AID, Atoms: 150, UntilHeight: 1000}}})
		}},
		{"pledged", "pledged", "150 atoms are pledged", func(f *policyFixture, holder *store.User) {
			f.pledge(t, holder, 150)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPolicyFixture(t, store.Rules{})
			holder, other := regUser(t, f.st, nil), regUser(t, f.st, nil)
			coins := f.fund(t, holder, 100, 100)
			tc.setup(f, holder)
			rec := &recordingSigner{inner: f.s.signer}
			f.s.signer = rec
			before := logLineCount(t, f.st)
			tx := f.pay(t, coins[0], 100, holder, 100, other)
			serverLog := captureServerLog(t)

			code, body := callCheckWith(t, f.s, checkBody(tx, f.asset, holder.AID, ""))
			msg := errorOf(t, body)
			if code != 403 || !strings.HasPrefix(msg, tc.code) || strings.ContainsAny(msg, "0123456789") {
				t.Fatalf("anyone's check: got %d %s, want 403 %s with no figures", code, body, tc.code)
			}
			if !strings.Contains(serverLog.String(), `code="`+tc.code+`"`) {
				t.Fatalf("anyone's check is not in the server log: %q", serverLog.String())
			}
			code, body = callCheckWith(t, f.s, checkBody(tx, f.asset, holder.AID, testSenderSig(t, f.s, tx, holder.AID)))
			wantCode(t, "the sender's check", code, body, 403, tc.full)
			if len(rec.ctxs) != 0 || len(f.records(t)) != 0 || logLineCount(t, f.st) != before {
				t.Fatalf("checks left %d signatures, %d records and %d new transparency entries", len(rec.ctxs), len(f.records(t)), logLineCount(t, f.st)-before)
			}
		})
	}
}

func TestCheckRefusalDefaultsToCodeOnly(t *testing.T) {
	s := &Server{}
	serverLog := captureServerLog(t)
	for code, want := range map[string]string{
		"custom": "transfer refused by policy (custom)",
		"":       "transfer refused by policy",
	} {
		w := httptest.NewRecorder()
		pr := &PolicyRefusal{Code: code, Reason: "private balance of 123 atoms"}
		s.answerRefusal(w, &checkCaller{}, "cosign", &store.User{}, &store.Asset{}, "tx", pr)
		if w.Code != 403 || errorOf(t, w.Body.String()) != want || strings.Contains(w.Body.String(), pr.Reason) {
			t.Fatalf("public refusal: %d %s", w.Code, w.Body)
		}
		if !strings.Contains(serverLog.String(), "code="+strconv.Quote(code)) {
			t.Fatalf("missing audit for %q: %q", code, serverLog.String())
		}
	}
}

func TestCheckRefusalLogEscapesFields(t *testing.T) {
	serverLog := captureServerLog(t)
	const input = "x\nforged\r\t\x00\x1b\""
	s := &Server{}
	s.answerRefusal(httptest.NewRecorder(), &checkCaller{source: input}, input,
		&store.User{AID: input}, &store.Asset{ID: input}, input, &PolicyRefusal{Code: input, Reason: input})
	line := serverLog.String()
	if strings.Count(line, "\n") != 1 || !strings.HasSuffix(line, "\n") {
		t.Fatalf("expected one audit line, got %q", line)
	}
	for _, field := range []string{"action", "code", "sender", "asset", "txid", "source", "reason"} {
		if !strings.Contains(line, field+"="+strconv.Quote(input)) {
			t.Fatalf("unescaped %s in %q", field, line)
		}
	}
}

func (f *htlcFixture) spendRequest(t *testing.T, flow string) (*elements.Tx, map[string]any) {
	t.Helper()
	// Serve the actual previous output to the check or co-sign handler.
	node := newOA4Node()
	ts := httptest.NewServer(http.HandlerFunc(node.handler))
	t.Cleanup(ts.Close)
	var err error
	f.s.node, err = rpc.New(ts.URL, "u:p")
	if err != nil {
		t.Fatal(err)
	}
	prev := &elements.Tx{Version: 2}
	tx := &elements.Tx{Version: 2, Out: []*elements.TxOut{enclaveOut(t, f.s, f.buyer, f.asset, 100)}}
	req := map[string]any{"asset": f.asset.ID, "sender_aid": f.seller.AID}
	switch flow {
	case "htlc-lock":
		prev.Out = []*elements.TxOut{enclaveOut(t, f.s, f.seller, f.asset, 100)}
		tx = f.lockTx(t, 100)
		req["inputs"] = []int{0}
		req["htlc_outputs"] = f.req()
	case "htlc-claim":
		prev = f.lockTx(t, 100)
		_, locks, err := f.s.admitHTLCOutputs(prev, f.asset, f.seller, f.req(), false)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.st.Update(func(st *store.State) error {
			st.HTLCs[locks[0].SPK] = locks[0]
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		req["htlc_inputs"] = []htlcInput{{Input: 0}}
	case "order-fill":
		spk := f.orderSpk(t, f.seller, f.tSeq)
		prev.Out = []*elements.TxOut{f.out(spk, 100)}
		order := &store.GatedOrder{SPK: hex.EncodeToString(spk), Asset: f.asset.ID, MakerAID: f.seller.AID, Fill: hex.EncodeToString(testFill), Expiry: f.tSeq}
		if err := f.st.Update(func(st *store.State) error {
			st.GatedOrders[order.SPK] = order
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		req["order_inputs"] = []orderInput{{Input: 0}}
	}
	prev.NormalizeWitness()
	node.rawTxs[prev.TxID()] = hex.EncodeToString(prev.Serialize())
	tx.In = []*elements.TxIn{{Prevout: elements.OutPoint{Hash: internalHash(prev.TxID())}, Sequence: 0xffffffff}}
	tx.NormalizeWitness()
	req["tx"] = hex.EncodeToString(tx.Serialize())
	return tx, req
}

func TestCheckVelocityRefusalForLocksClaimsAndFills(t *testing.T) {
	for _, flow := range []string{"htlc-lock", "htlc-claim", "order-fill"} {
		t.Run(flow, func(t *testing.T) {
			f := newHTLCFixture(t, store.Rules{})
			tx, req := f.spendRequest(t, flow)
			action := flow
			if flow == "htlc-lock" {
				action = "cosign"
			}
			// Apply the limit after creating any existing lock or order.
			if err := f.st.Update(func(st *store.State) error {
				st.Assets[f.asset.ID].Rules = store.Rules{VelocityMaxAtoms: 50, VelocityWindowBlocks: 10}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			rec := &recordingSigner{inner: f.s.signer}
			f.s.signer = rec
			var transfersBefore int
			f.st.View(func(st *store.State) { transfersBefore = len(st.Transfers) })
			logBefore := logLineCount(t, f.st)
			serverLog := captureServerLog(t)
			for _, holder := range []bool{false, true} {
				want := "velocity limit: refused by the asset's velocity rule (the sender's own check, with sender_sig, states the figures)"
				if holder {
					req["sender_sig"] = testSenderSig(t, f.s, tx, f.seller.AID)
					want = "velocity limit: 0 atoms in window plus 100 exceeds 50"
				}
				serverLog.Reset()
				status, body := callCheckWith(t, f.s, req)
				if status != 403 || errorOf(t, body) != want {
					t.Fatalf("holder=%t: got %d %s, want 403 %q", holder, status, body, want)
				}
				line := serverLog.String()
				if strings.Count(line, "check refused:") != 1 || !strings.Contains(line, `action="`+action+`" code="velocity"`) || !strings.Contains(line, "holder="+strconv.FormatBool(holder)) {
					t.Fatalf("holder=%t audit: %q", holder, line)
				}
			}
			if len(rec.ctxs) != 0 {
				t.Fatalf("a check signed: %+v", rec.ctxs)
			}
			var transfersAfter int
			f.st.View(func(st *store.State) { transfersAfter = len(st.Transfers) })
			if transfersAfter != transfersBefore {
				t.Fatalf("a check added %d velocity records", transfersAfter-transfersBefore)
			}
			if n := logLineCount(t, f.st); n != logBefore {
				t.Fatalf("a check wrote %d transparency log entries", n-logBefore)
			}
		})
	}
}

func TestCheckAuditsEarlyRefusals(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{})
	holder, other := regUser(t, f.st, nil), regUser(t, f.st, nil)
	coins := f.fund(t, holder, 100, 100)
	serverLog := captureServerLog(t)
	for _, tc := range []struct {
		name, code string
	}{
		{"missing prevout", ""},
		{"wrong sender", "enclave_input"},
		{"unclaimed input", "enclave_input"},
		{"invalid order output", "order"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := f.pay(t, coins[0], 100, holder, 100, other)
			sender := holder
			switch tc.name {
			case "missing prevout":
				tx.In[0].Prevout.N = 1
			case "wrong sender":
				sender = other
			case "unclaimed input":
				tx.In = append(tx.In, &elements.TxIn{Prevout: coins[1]})
				tx.NormalizeWitness()
			}
			req := checkBody(tx, f.asset, sender.AID, "")
			if tc.name == "invalid order output" {
				req["order_outputs"] = []orderOutput{{Output: 1}}
			}
			serverLog.Reset()
			status, body := callCheckWith(t, f.s, req)
			want := "transfer refused by policy"
			if tc.code != "" {
				want += " (" + tc.code + ")"
			}
			if status != 403 || errorOf(t, body) != want {
				t.Fatalf("got %d %s, want 403 %q", status, body, want)
			}
			line := serverLog.String()
			if strings.Count(line, "check refused:") != 1 || !strings.Contains(line, "code="+strconv.Quote(tc.code)) || !strings.Contains(line, "holder=false") {
				t.Fatalf("unexpected audit: %q", line)
			}
		})
	}
}

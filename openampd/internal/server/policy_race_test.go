package server

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/ConcatenaLabs/openamp/openampd/internal/elements"
	"github.com/ConcatenaLabs/openamp/openampd/internal/store"
)

// Requests that arrive together are judged one after another, each with the
// ones before it on record. However many are sent at once, a rule lets through
// exactly what it would have let through had they come in turn. Run with
// -race: the handlers share the store, the pending builds and the limiters.

const racers = 16

// cosignRequest is the body of a plain co-sign of tx, signed by the sender.
func cosignRequest(t *testing.T, s *Server, tx *elements.Tx, asset *store.Asset, senderAID string) []byte {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"tx": hex.EncodeToString(tx.Serialize()), "asset": asset.ID, "sender_aid": senderAID,
		"inputs": []int{0}, "sender_sig": testSenderSig(t, s, tx, senderAID),
	})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// together runs every call at the same moment and returns their status codes.
func together(calls []func() int) []int {
	codes := make([]int, len(calls))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, call := range calls {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			codes[i] = call()
		}()
	}
	close(start)
	wg.Wait()
	return codes
}

func count(codes []int, want int) int {
	n := 0
	for _, c := range codes {
		if c == want {
			n++
		}
	}
	return n
}

func post(h http.HandlerFunc, path string, body []byte) func() int {
	return func() int {
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest("POST", path, bytes.NewReader(body)))
		return rec.Code
	}
}

// cosigns is one co-sign per coin: each of them a transfer of atoms from
// holder to the recipient of the same index (or to the first, when there is
// only one).
func (f *policyFixture) cosigns(t *testing.T, holder *store.User, coins []elements.OutPoint, in, atoms uint64, to ...*store.User) []func() int {
	t.Helper()
	calls := make([]func() int, len(coins))
	for i, coin := range coins {
		tx := f.pay(t, coin, in, holder, atoms, to[i%len(to)])
		calls[i] = post(f.s.handleCosign, "/v1/cosign", cosignRequest(t, f.s, tx, f.asset, holder.AID))
	}
	return calls
}

func coinsOf(n int, atoms uint64) []uint64 {
	out := make([]uint64, n)
	for i := range out {
		out[i] = atoms
	}
	return out
}

func wantOneWinner(t *testing.T, f *policyFixture, codes []int, refusal int) {
	t.Helper()
	if count(codes, 200) != 1 || count(codes, refusal) != len(codes)-1 {
		t.Fatalf("want one approval and %d refusals (%d), got %v", len(codes)-1, refusal, codes)
	}
	if recs := f.records(t); len(recs) != 1 {
		t.Fatalf("one approval left %d records: %+v", len(recs), recs)
	}
}

func TestConcurrentCosignsCannotPassTheVelocityLimit(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{VelocityMaxAtoms: 100, VelocityWindowBlocks: 10})
	holder, other := regUser(t, f.st, nil), regUser(t, f.st, nil)
	coins := f.fund(t, holder, coinsOf(racers, 100)...)
	// 60 each against a limit of 100: one fits.
	codes := together(f.cosigns(t, holder, coins, 100, 60, other))
	wantOneWinner(t, f, codes, 403)
	if recs := f.records(t); recs[0].Atoms != 60 {
		t.Fatalf("the record: %+v", recs[0])
	}
}

func TestConcurrentCosignsCannotPassTheHolderCap(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{HolderCap: 2})
	holder := regUser(t, f.st, nil)
	recipients := make([]*store.User, racers)
	for i := range recipients {
		recipients[i] = regUser(t, f.st, nil)
	}
	coins := f.fund(t, holder, coinsOf(racers, 100)...)
	// The sender holds; one place is left, and every request names a new holder.
	codes := together(f.cosigns(t, holder, coins, 100, 10, recipients...))
	wantOneWinner(t, f, codes, 403)
}

func TestConcurrentCosignsCannotPassTheCategoryHolderCap(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{HolderCapsByCategory: map[string]int{"j:DE:ret": 1}})
	holder := regUser(t, f.st, nil)
	recipients := make([]*store.User, racers)
	for i := range recipients {
		recipients[i] = regUser(t, f.st, []string{"j:DE:ret"})
	}
	coins := f.fund(t, holder, coinsOf(racers, 100)...)
	codes := together(f.cosigns(t, holder, coins, 100, 10, recipients...))
	wantOneWinner(t, f, codes, 403)
}

func TestConcurrentCosignsCannotGoBelowTheVest(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{})
	holder, other := regUser(t, f.st, nil), regUser(t, f.st, nil)
	f.setRules(t, store.Rules{Vesting: []store.VestingEntry{{AID: holder.AID, Atoms: racers*100 - 100, UntilHeight: 1000}}})
	coins := f.fund(t, holder, coinsOf(racers, 100)...)
	// 100 free; 60 each: one fits.
	codes := together(f.cosigns(t, holder, coins, 100, 60, other))
	wantOneWinner(t, f, codes, 403)
}

func TestConcurrentCosignsCannotGoBelowThePledge(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{})
	holder, other := regUser(t, f.st, nil), regUser(t, f.st, nil)
	coins := f.fund(t, holder, coinsOf(racers, 100)...)
	f.pledge(t, holder, racers*100-100)
	codes := together(f.cosigns(t, holder, coins, 100, 60, other))
	wantOneWinner(t, f, codes, 403)
}

// Requests for the co-sign of one transaction, sent together, are still one
// movement: all are answered and one record is kept.
func TestConcurrentCosignsOfOneTransactionKeepOneRecord(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{VelocityMaxAtoms: 100, VelocityWindowBlocks: 10})
	holder, other := regUser(t, f.st, nil), regUser(t, f.st, nil)
	coins := f.fund(t, holder, 100)
	body := cosignRequest(t, f.s, f.pay(t, coins[0], 100, holder, 60, other), f.asset, holder.AID)
	calls := make([]func() int, racers)
	for i := range calls {
		calls[i] = post(f.s.handleCosign, "/v1/cosign", body)
	}
	codes := together(calls)
	if count(codes, 200) != racers {
		t.Fatalf("retries of one transaction were refused: %v", codes)
	}
	if recs := f.records(t); len(recs) != 1 || recs[0].Atoms != 60 {
		t.Fatalf("one transaction left %d records: %+v", len(recs), recs)
	}
}

// Hosted builds completed together: the node is asked to broadcast only what
// the rules let through.
func TestConcurrentCompletionsCannotGoBelowTheVest(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{})
	f.s.cfg.Limits = Limits{SponsoredPerHour: -1, SponsoredBudgetPerHour: -1}
	holder, other := regUser(t, f.st, nil), regUser(t, f.st, nil)
	f.setRules(t, store.Rules{Vesting: []store.VestingEntry{{AID: holder.AID, Atoms: 900, UntilHeight: 1000}}})
	f.fund(t, holder, 1000) // 100 free
	calls := make([]func() int, racers)
	for i := range calls {
		id, done := f.hosted(t, holder, other, 60)
		body, _ := json.Marshal(done)
		calls[i] = func() int {
			req := httptest.NewRequest("POST", "/v1/transfers/"+id+"/complete", bytes.NewReader(body))
			req.SetPathValue("id", id)
			rec := httptest.NewRecorder()
			f.s.handleTransferComplete(rec, req)
			return rec.Code
		}
	}
	codes := together(calls)
	wantOneWinner(t, f, codes, 403)
	f.mu.Lock()
	sends := f.node.sends
	f.mu.Unlock()
	if sends != 1 {
		t.Fatalf("%d transactions were broadcast, want 1", sends)
	}
}

// A pledge and a transfer out of the same balance, asked for together: the
// one recorded second is judged with the first, whichever that is.
func TestAConcurrentPledgeAndTransferCannotBothTakeTheSameAtoms(t *testing.T) {
	for round := 0; round < 8; round++ {
		f := newPolicyFixture(t, store.Rules{})
		if err := f.st.Update(func(st *store.State) error {
			a := st.Assets[f.asset.ID]
			a.Clawback, a.IssuerPub = true, oa3Xonly(t)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		holder, other := regUser(t, f.st, nil), regUser(t, f.st, nil)
		coins := f.fund(t, holder, 100, 100)
		pledge, _ := json.Marshal(map[string]any{
			"asset": f.asset.ID, "holder_aid": holder.AID, "lender_aid": f.issuer.AID,
			"atoms": 150, "maturity_height": 900,
		})
		transfer := cosignRequest(t, f.s, f.pay(t, coins[0], 100, holder, 100, other), f.asset, holder.AID)
		codes := together([]func() int{
			post(f.s.handlePledgeCreate, "/v1/issuer/pledges", pledge),
			post(f.s.handleCosign, "/v1/cosign", transfer),
		})
		// 200 held: a pledge of 150 and a transfer of 100 cannot both stand.
		pledged, sent := codes[0] == 200, codes[1] == 200
		if pledged == sent {
			t.Fatalf("round %d: pledge %d, transfer %d: exactly one may succeed", round, codes[0], codes[1])
		}
		var open uint64
		f.st.View(func(st *store.State) { open = store.PledgedAtoms(st, f.asset.ID, holder.AID) })
		if pledged != (open == 150) || sent != (len(f.records(t)) == 1) {
			t.Fatalf("round %d: the store disagrees with the answers: pledged %d atoms, %d records", round, open, len(f.records(t)))
		}
	}
}

// Builds asked for together stay within the bound on waiting builds, in the
// store and in the server's own map of them.
func TestConcurrentBuildsStayWithinThePendingLimit(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{})
	f.s.cfg.Limits = Limits{PendingTransfers: 5}
	holder, other := regUser(t, f.st, nil), regUser(t, f.st, nil)
	f.fund(t, holder, 1000)
	body, _ := json.Marshal(map[string]any{
		"asset": f.asset.ID, "sender_aid": holder.AID, "recipient_aid": other.AID, "atoms": 10, "fee_mode": "convert",
	})
	calls := make([]func() int, racers)
	for i := range calls {
		calls[i] = post(f.s.handleTransferBuild, "/v1/transfers", body)
	}
	if codes := together(calls); count(codes, 200) != racers {
		t.Fatalf("builds: %v", codes)
	}
	var stored int
	f.st.View(func(st *store.State) { stored = len(st.PendingTransfers) })
	f.s.mu.Lock()
	cached := len(f.s.pending)
	f.s.mu.Unlock()
	if stored != 5 || cached != 5 {
		t.Fatalf("%d builds stored and %d cached, want 5 of each", stored, cached)
	}
}

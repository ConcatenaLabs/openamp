package server

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/ConcatenaLabs/openamp/openampd/internal/elements"
	"github.com/ConcatenaLabs/openamp/openampd/internal/rpc"
	"github.com/ConcatenaLabs/openamp/openampd/internal/store"
)

// A movement that was approved and is not on the chain yet counts against the
// sender's balance and for its recipients, and a decision and its record are
// one store update. These tests drive the real handlers against a mock node
// whose chain view stays stale until a test moves it, which is what the chain
// looks like between a co-sign and its confirmation.

// policyFixture is a Server over the hosted-flow mock node, with the node's
// handler behind a lock so that requests may run at the same time.
type policyFixture struct {
	s      *Server
	st     *store.Store
	node   *oa4Node
	mu     *sync.Mutex // guards node
	asset  *store.Asset
	issuer *store.User
	seq    uint32
	// dropSend makes the node hang up on sendrawtransaction without answering.
	dropSend bool
}

func newPolicyFixture(t *testing.T, rules store.Rules) *policyFixture {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := &policyFixture{st: st, node: newOA4Node(), mu: new(sync.Mutex)}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.dropSend && bytes.Contains(body, []byte(`"sendrawtransaction"`)) {
			if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
				conn.Close()
			}
			return
		}
		f.node.handler(w, r)
	}))
	t.Cleanup(ts.Close)
	cl, err := rpc.New(ts.URL, "u:p")
	if err != nil {
		t.Fatal(err)
	}
	f.s = &Server{
		cfg: Config{FeeAsset: oa4FeeID, FeeSats: 100},
		st:  st, node: cl, wallet: cl,
		pending: map[string]*pendingTransfer{}, signer: NewLocalKeySigner(st),
	}
	for i := range f.s.genesis {
		f.s.genesis[i] = byte(i + 1)
	}
	f.issuer = regUser(t, st, nil)
	f.asset = oa7Asset(t, st, f.issuer.AID)
	f.setRules(t, rules)
	setHeight(t, st, 500)

	feePrev := &elements.Tx{Version: 2}
	feePrev.Out = append(feePrev.Out, explicitOut(oa4FeeID, 100000, oa4FeeSpk))
	feePrev.NormalizeWitness()
	f.node.rawTxs[feePrev.TxID()] = hex.EncodeToString(feePrev.Serialize())
	f.node.feeUnspent = []rpc.Unspent{{TxID: feePrev.TxID(), Vout: 0, Amount: 100000.0 / 1e8, Asset: oa4FeeID, ScriptPubKey: oa4FeeSpk, Spendable: true}}
	f.node.addrSpk[f.node.newAddr] = oa4ChgSpk
	f.node.broadcast = strings.Repeat("77", 32)
	return f
}

func (f *policyFixture) setRules(t *testing.T, rules store.Rules) {
	t.Helper()
	if err := f.st.Update(func(st *store.State) error {
		st.Assets[f.asset.ID].Rules = rules
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// fund gives u one confirmed enclave coin per amount and returns them.
func (f *policyFixture) fund(t *testing.T, u *store.User, atoms ...uint64) []elements.OutPoint {
	t.Helper()
	spk := enclaveSpk(t, f.s, u, f.asset)
	f.mu.Lock()
	defer f.mu.Unlock()
	var coins []elements.OutPoint
	for _, a := range atoms {
		f.seq++
		prev := &elements.Tx{Version: 2, LockTime: f.seq}
		prev.Out = append(prev.Out, enclaveOut(t, f.s, u, f.asset, a))
		prev.NormalizeWitness()
		id := prev.TxID()
		f.node.rawTxs[id] = hex.EncodeToString(prev.Serialize())
		f.node.scan[spk] = append(f.node.scan[spk], rpc.ScanUnspent{
			TxID: id, Vout: 0, Asset: f.asset.ID, Amount: float64(a) / 1e8, ScriptPubKey: spk, Height: 1,
		})
		coins = append(coins, elements.OutPoint{Hash: internalHash(id), N: 0})
	}
	return coins
}

// pay builds from's transfer of atoms to each of to, out of one coin of size
// in, with the rest back to from.
func (f *policyFixture) pay(t *testing.T, coin elements.OutPoint, in uint64, from *store.User, atoms uint64, to ...*store.User) *elements.Tx {
	t.Helper()
	tx := &elements.Tx{Version: 2, In: []*elements.TxIn{{Prevout: coin, Sequence: 0xffffffff}}}
	left := in
	for _, u := range to {
		tx.Out = append(tx.Out, enclaveOut(t, f.s, u, f.asset, atoms))
		left -= atoms
	}
	if left > 0 {
		tx.Out = append(tx.Out, enclaveOut(t, f.s, from, f.asset, left))
	}
	tx.NormalizeWitness()
	return tx
}

// confirm puts tx on the mock chain: its inputs leave the UTXO set and its
// enclave outputs enter it. With follow, the follower has seen the block too.
func (f *policyFixture) confirm(t *testing.T, tx *elements.Tx, follow bool) {
	t.Helper()
	txid := tx.TxID()
	spent := map[string]bool{}
	for _, in := range tx.In {
		spent[outpointString(in.Prevout)] = true
	}
	f.mu.Lock()
	for spk, rows := range f.node.scan {
		kept := rows[:0]
		for _, r := range rows {
			if !spent[r.TxID+":"+intToStr(int(r.Vout))] {
				kept = append(kept, r)
			}
		}
		f.node.scan[spk] = kept
	}
	for i, out := range tx.Out {
		amt, ok := elements.ExplicitValueAmount(out.Value)
		if !ok || len(out.ScriptPubKey) < 2 {
			continue
		}
		spk := hex.EncodeToString(out.ScriptPubKey)
		f.node.scan[spk] = append(f.node.scan[spk], rpc.ScanUnspent{
			TxID: txid, Vout: uint32(i), Asset: f.asset.ID, Amount: float64(amt) / 1e8, ScriptPubKey: spk, Height: 501,
		})
	}
	f.node.rawTxs[txid] = hex.EncodeToString(tx.Serialize())
	f.mu.Unlock()
	if !follow {
		return
	}
	if err := f.st.Update(func(st *store.State) error {
		for i := range st.Transfers {
			if st.Transfers[i].Txid == txid {
				st.Transfers[i].Height = 501
			}
		}
		st.Height = 501
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func (f *policyFixture) records(t *testing.T) []store.TransferRecord {
	t.Helper()
	var recs []store.TransferRecord
	f.st.View(func(st *store.State) { recs = append(recs, st.Transfers...) })
	return recs
}

func (f *policyFixture) pledge(t *testing.T, holder *store.User, atoms uint64) {
	t.Helper()
	if err := f.st.Update(func(st *store.State) error {
		if st.Pledges == nil {
			st.Pledges = map[string]*store.Pledge{}
		}
		id := "pl" + intToStr(len(st.Pledges))
		st.Pledges[id] = &store.Pledge{ID: id, AssetID: f.asset.ID, Holder: holder.AID, Lender: f.issuer.AID,
			Atoms: atoms, State: store.PledgeOpen, Maturity: 10_000}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func wantCode(t *testing.T, what string, code int, body string, want int, contains string) {
	t.Helper()
	if code != want || !strings.Contains(body, contains) {
		t.Fatalf("%s: got %d %s, want %d containing %q", what, code, body, want, contains)
	}
}

// The chain still shows the whole balance after the first transfer is
// co-signed. A second transfer out of another coin must be judged against what
// is left once the first confirms, not against the chain alone.
func TestVestingHoldsAcrossTransfersTheChainDoesNotShowYet(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{})
	holder, other := regUser(t, f.st, nil), regUser(t, f.st, nil)
	f.setRules(t, store.Rules{Vesting: []store.VestingEntry{{AID: holder.AID, Atoms: 150, UntilHeight: 1000}}})
	coins := f.fund(t, holder, 100, 100) // 200 held, 150 locked, 50 free

	first := f.pay(t, coins[0], 100, holder, 50, other)
	code, body := callCosign(t, f.s, first, f.asset, holder.AID, []int{0})
	wantCode(t, "the free 50", code, body, 200, "policy_sig")
	recs := f.records(t)
	if len(recs) != 1 || recs[0].Out != 50 || recs[0].Height != -1 || recs[0].Recipients[other.AID] != 50 {
		t.Fatalf("the approval was not recorded as in flight: %+v", recs)
	}

	// Back to back, out of the other coin, before the first confirms.
	second := f.pay(t, coins[1], 100, holder, 50, other)
	code, body = callCosign(t, f.s, second, f.asset, holder.AID, []int{0})
	wantCode(t, "a second 50 below the vest", code, body, 403, "vesting")
	if !strings.Contains(body, "not confirmed yet") {
		t.Fatalf("the refusal does not say why the balance is lower than the chain's: %s", body)
	}
	// The dry run answers as the co-sign does.
	if err := f.s.checkTransfer(second, f.asset, holder, map[string]uint64{}); err == nil {
		t.Fatal("the dry run approved what the co-sign refuses")
	}
	if len(f.records(t)) != 1 {
		t.Fatal("a refused transfer left a record")
	}
	// A move of the sender's own coins takes nothing out and still passes.
	own := f.pay(t, coins[1], 100, holder, 0)
	code, body = callCosign(t, f.s, own, f.asset, holder.AID, []int{0})
	wantCode(t, "the holder's own move", code, body, 200, "policy_sig")
}

// The block that confirms a transfer changes the chain's view at once and the
// record a follower pass later. In between the transfer must count once: the
// view already shows it.
func TestAConfirmedTransferIsNotCountedTwiceBeforeTheFollowerSeesIt(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{})
	holder, other := regUser(t, f.st, nil), regUser(t, f.st, nil)
	f.setRules(t, store.Rules{Vesting: []store.VestingEntry{{AID: holder.AID, Atoms: 100, UntilHeight: 1000}}})
	coins := f.fund(t, holder, 100, 100) // 200 held, 100 locked, 100 free

	first := f.pay(t, coins[0], 100, holder, 50, other)
	if code, body := callCosign(t, f.s, first, f.asset, holder.AID, []int{0}); code != 200 {
		t.Fatalf("first: %d %s", code, body)
	}
	f.confirm(t, first, false) // mined; the record still says in flight
	if recs := f.records(t); recs[0].Height != -1 {
		t.Fatalf("the follower was not meant to have run: %+v", recs[0])
	}
	// 150 on the chain, 100 locked: the other free 50 may go, and no more.
	second := f.pay(t, coins[1], 100, holder, 50, other)
	code, body := callCosign(t, f.s, second, f.asset, holder.AID, []int{0})
	wantCode(t, "the second free 50", code, body, 200, "policy_sig")
	f.confirm(t, first, true)
	third := f.pay(t, elements.OutPoint{Hash: internalHash(first.TxID()), N: 1}, 50, holder, 1, other)
	code, body = callCosign(t, f.s, third, f.asset, holder.AID, []int{0})
	wantCode(t, "one atom into the vest", code, body, 403, "vesting")
}

func TestPledgeHoldsAcrossTransfersTheChainDoesNotShowYet(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{})
	holder, other := regUser(t, f.st, nil), regUser(t, f.st, nil)
	coins := f.fund(t, holder, 100, 100)
	f.pledge(t, holder, 150) // 50 free

	first := f.pay(t, coins[0], 100, holder, 50, other)
	code, body := callCosign(t, f.s, first, f.asset, holder.AID, []int{0})
	wantCode(t, "the free 50", code, body, 200, "policy_sig")
	second := f.pay(t, coins[1], 100, holder, 1, other)
	code, body = callCosign(t, f.s, second, f.asset, holder.AID, []int{0})
	wantCode(t, "one atom of the collateral", code, body, 403, "pledged as loan collateral")

	// Once the first is mined and followed, the balance is the chain's again.
	f.confirm(t, first, true)
	code, body = callCosign(t, f.s, second, f.asset, holder.AID, []int{0})
	wantCode(t, "one atom of the collateral, after confirmation", code, body, 403, "pledged as loan collateral")
}

// A burn takes atoms out of the enclave as a transfer does: it cannot go
// below a vest either, and it is in flight until mined.
func TestABurnCountsAgainstTheVest(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{})
	holder := regUser(t, f.st, nil)
	makeBurnable(t, f.st, f.asset.ID)
	f.setRules(t, store.Rules{Vesting: []store.VestingEntry{{AID: holder.AID, Atoms: 150, UntilHeight: 1000}}})
	coins := f.fund(t, holder, 100, 100)
	burn := func(coin elements.OutPoint, atoms uint64) *elements.Tx {
		tx := &elements.Tx{Version: 2, In: []*elements.TxIn{{Prevout: coin, Sequence: 0xffffffff}}}
		tx.Out = append(tx.Out,
			&elements.TxOut{Asset: elements.ExplicitAsset(elements.MustHex32(f.asset.ID)), Value: elements.ExplicitValue(atoms),
				Nonce: elements.NullNonce(), ScriptPubKey: []byte{0x6a}},
			enclaveOut(t, f.s, holder, f.asset, 100-atoms))
		tx.NormalizeWitness()
		return tx
	}
	code, body := callCosign(t, f.s, burn(coins[0], 60), f.asset, holder.AID, []int{0})
	wantCode(t, "a burn below the vest", code, body, 403, "vesting")
	code, body = callCosign(t, f.s, burn(coins[0], 50), f.asset, holder.AID, []int{0})
	wantCode(t, "a burn of the free 50", code, body, 200, "policy_sig")
	if recs := f.records(t); len(recs) != 1 || recs[0].Out != 50 || recs[0].Atoms != 0 {
		t.Fatalf("the burn's record: %+v", recs)
	}
	code, body = callCosign(t, f.s, burn(coins[1], 1), f.asset, holder.AID, []int{0})
	wantCode(t, "a burn after the free balance is spoken for", code, body, 403, "vesting")
}

// A recipient of a transfer in flight holds nothing on the chain yet and
// still takes its place under the cap.
func TestHolderCapCountsRecipientsInFlight(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{HolderCap: 2})
	holder := regUser(t, f.st, nil)
	first, second := regUser(t, f.st, nil), regUser(t, f.st, nil)
	coins := f.fund(t, holder, 100, 100, 100)

	code, body := callCosign(t, f.s, f.pay(t, coins[0], 100, holder, 10, first), f.asset, holder.AID, []int{0})
	wantCode(t, "the one place left", code, body, 200, "policy_sig")
	audit := captureServerLog(t)
	code, body = callCosign(t, f.s, f.pay(t, coins[1], 100, holder, 10, second), f.asset, holder.AID, []int{0})
	if code != 403 || strings.TrimSpace(body) != `{"error":"transfer refused by policy"}` {
		t.Fatalf("a third holder: %d %s", code, body)
	}
	if !strings.Contains(audit.String(), "holder cap 2 would be exceeded") {
		t.Fatalf("wrong holder cap refusal: %s", audit)
	}
	if got := len(f.records(t)); got != 1 {
		t.Fatalf("got %d transfers after refusal, want only the first", got)
	}
	// The same recipient again is no new holder.
	code, body = callCosign(t, f.s, f.pay(t, coins[2], 100, holder, 10, first), f.asset, holder.AID, []int{0})
	wantCode(t, "the same recipient again", code, body, 200, "policy_sig")
	// GET /v1/eligibility answers from the same rules.
	mustRefuse(t, f.s, map[string]string{"asset": f.asset.ID, "aid": second.AID}, "holder_cap")
	mustEligible(t, f.s, map[string]string{"asset": f.asset.ID, "aid": first.AID})
}

func TestCategoryHolderCapCountsRecipientsInFlight(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{HolderCapsByCategory: map[string]int{"j:DE:ret": 1}})
	holder := regUser(t, f.st, nil)
	first, second := regUser(t, f.st, []string{"j:DE:ret"}), regUser(t, f.st, []string{"j:DE:ret"})
	elsewhere := regUser(t, f.st, []string{"j:FR:ret"})
	coins := f.fund(t, holder, 100, 100, 100)

	code, body := callCosign(t, f.s, f.pay(t, coins[0], 100, holder, 10, first), f.asset, holder.AID, []int{0})
	wantCode(t, "the one place in the category", code, body, 200, "policy_sig")
	audit := captureServerLog(t)
	code, body = callCosign(t, f.s, f.pay(t, coins[1], 100, holder, 10, second), f.asset, holder.AID, []int{0})
	if code != 403 || strings.TrimSpace(body) != `{"error":"transfer refused by policy"}` {
		t.Fatalf("a second holder in the category: %d %s", code, body)
	}
	if !strings.Contains(audit.String(), "holder cap for category j:DE:ret") {
		t.Fatalf("wrong holder cap refusal: %s", audit)
	}
	if got := len(f.records(t)); got != 1 {
		t.Fatalf("got %d transfers after refusal, want only the first", got)
	}
	code, body = callCosign(t, f.s, f.pay(t, coins[2], 100, holder, 10, elsewhere), f.asset, holder.AID, []int{0})
	wantCode(t, "a holder of another category", code, body, 200, "policy_sig")
}

// Asking twice for the co-sign of one transaction (a lost answer, a retry) is
// one movement: one record, counted once.
func TestTheSameTransactionIsOneMovementHoweverOftenItIsCosigned(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{VelocityMaxAtoms: 100, VelocityWindowBlocks: 10})
	holder, other := regUser(t, f.st, nil), regUser(t, f.st, nil)
	f.setRules(t, store.Rules{VelocityMaxAtoms: 100, VelocityWindowBlocks: 10,
		Vesting: []store.VestingEntry{{AID: holder.AID, Atoms: 140, UntilHeight: 1000}}})
	coins := f.fund(t, holder, 100, 100)
	tx := f.pay(t, coins[0], 100, holder, 60, other)
	for i := 0; i < 3; i++ {
		code, body := callCosign(t, f.s, tx, f.asset, holder.AID, []int{0})
		wantCode(t, "the same transaction", code, body, 200, "policy_sig")
	}
	if recs := f.records(t); len(recs) != 1 || recs[0].Atoms != 60 {
		t.Fatalf("one transaction left %d records: %+v", len(recs), recs)
	}
	// It still counts once: another 60 is past the velocity limit.
	code, body := callCosign(t, f.s, f.pay(t, coins[1], 100, holder, 60, other), f.asset, holder.AID, []int{0})
	wantCode(t, "another 60", code, body, 403, "velocity limit")
	// Mined and followed, a late retry of it neither counts again nor adds a
	// record.
	f.setRules(t, store.Rules{VelocityMaxAtoms: 100, VelocityWindowBlocks: 10})
	f.confirm(t, tx, true)
	code, body = callCosign(t, f.s, tx, f.asset, holder.AID, []int{0})
	wantCode(t, "a retry after it was mined", code, body, 200, "policy_sig")
	if recs := f.records(t); len(recs) != 1 || recs[0].Height != 501 {
		t.Fatalf("the retry disturbed the record: %+v", recs)
	}
}

// A pledge cannot be taken on atoms that are already on their way out.
func TestAPledgeCannotBeTakenOnAtomsInFlight(t *testing.T) {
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
	code, body := callCosign(t, f.s, f.pay(t, coins[0], 100, holder, 100, other), f.asset, holder.AID, []int{0})
	wantCode(t, "half the balance", code, body, 200, "policy_sig")

	ask := func(atoms uint64) (int, map[string]any) {
		return postPledge(t, f.s.handlePledgeCreate, "/v1/issuer/pledges", "", map[string]any{
			"asset": f.asset.ID, "holder_aid": holder.AID, "lender_aid": f.issuer.AID,
			"atoms": atoms, "maturity_height": 900,
		})
	}
	code, out := ask(150)
	if code != 409 || !strings.Contains(out["error"].(string), "100 leaving in transfers not confirmed yet") {
		t.Fatalf("a pledge on atoms in flight: %d %v", code, out)
	}
	if code, out := ask(100); code != 200 {
		t.Fatalf("a pledge on what stays: %d %v", code, out)
	}
	if code, out := ask(1); code != 409 {
		t.Fatalf("a pledge past what stays: %d %v", code, out)
	}
}

// A seizure closes its pledge when it is broadcast, and the chain shows the
// collateral at the holder until it confirms. The sweep is in flight for that
// long, so the holder cannot move what was seized.
func TestASeizedPledgeStaysOutOfReachUntilTheSweepConfirms(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{})
	holder, other := regUser(t, f.st, nil), regUser(t, f.st, nil)
	coins := f.fund(t, holder, 100, 100)
	f.pledge(t, holder, 150)
	f.pledge(t, holder, 40) // a second loan, still open after the first is seized

	sweep := strings.Repeat("5e", 32)
	if err := f.s.markPledgeSeized("pl0", sweep, "default", []string{outpointString(coins[0]), outpointString(coins[1])}); err != nil {
		t.Fatal(err)
	}
	recs := f.records(t)
	if len(recs) != 1 || recs[0].Kind != "pledge-seize" || recs[0].Out != 150 || recs[0].Atoms != 0 || recs[0].Recipients[f.issuer.AID] != 150 {
		t.Fatalf("the sweep was not recorded as in flight: %+v", recs)
	}
	// 200 on the chain, 150 leaving in the sweep, 40 pledged: 10 free.
	code, body := callCosign(t, f.s, f.pay(t, coins[0], 100, holder, 11, other), f.asset, holder.AID, []int{0})
	wantCode(t, "eleven atoms", code, body, 403, "pledged as loan collateral")
	code, body = callCosign(t, f.s, f.pay(t, coins[0], 100, holder, 10, other), f.asset, holder.AID, []int{0})
	wantCode(t, "the ten that are free", code, body, 200, "policy_sig")
}

// failingSigner refuses every policy signature.
type failingSigner struct{ PolicySigner }

func (failingSigner) SignPolicy(string, [32]byte, PolicyContext) ([]byte, error) {
	return nil, errors.New("the signer is unavailable")
}

// An approval whose signature never left the server is taken back: it counts
// against nobody.
func TestAnApprovalThatIsNeverSignedIsTakenBack(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{VelocityMaxAtoms: 100, VelocityWindowBlocks: 10})
	holder, other := regUser(t, f.st, nil), regUser(t, f.st, nil)
	coins := f.fund(t, holder, 100, 100)
	tx := f.pay(t, coins[0], 100, holder, 60, other)

	working := f.s.signer
	f.s.signer = failingSigner{working}
	code, body := callCosign(t, f.s, tx, f.asset, holder.AID, []int{0})
	wantCode(t, "a co-sign the signer fails", code, body, 500, "unavailable")
	if recs := f.records(t); len(recs) != 0 {
		t.Fatalf("a failed signature left a record: %+v", recs)
	}
	f.s.signer = working
	code, body = callCosign(t, f.s, tx, f.asset, holder.AID, []int{0})
	wantCode(t, "the same transfer once the signer is back", code, body, 200, "policy_sig")
}

// hosted builds a sponsored transfer of atoms from holder and returns the
// completion request for it.
func (f *policyFixture) hosted(t *testing.T, holder *store.User, to *store.User, atoms uint64) (string, map[string]any) {
	t.Helper()
	return f.hostedMode(t, holder, to, atoms, "sponsor")
}

func (f *policyFixture) hostedMode(t *testing.T, holder *store.User, to *store.User, atoms uint64, feeMode string) (string, map[string]any) {
	t.Helper()
	code, resp, body := callBuild(t, f.s, map[string]any{
		"asset": f.asset.ID, "sender_aid": holder.AID, "recipient_aid": to.AID, "atoms": atoms, "fee_mode": feeMode,
	})
	if code != 200 {
		t.Fatalf("build (%s): %d %s", feeMode, code, body)
	}
	testKeysMu.Lock()
	priv := testKeys[holder.Pubkeys[0]]
	testKeysMu.Unlock()
	sigs := map[string]string{}
	for _, in := range resp.ToSign {
		sigs[intToStr(in.Input)] = signHex(t, priv, in.Sighash)
	}
	return resp.ID, map[string]any{"sigs": sigs}
}

// signHex signs a sighash (hex) and returns the signature in hex.
func signHex(t *testing.T, priv []byte, sighash string) string {
	t.Helper()
	var sh [32]byte
	copy(sh[:], mustHexBytes(sighash))
	sig, err := elements.SignSchnorr(priv, sh)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(sig)
}

// A hosted transfer the node refuses moved nothing: its record and its
// sponsored fee are given back. One the node never answered for may be in the
// mempool, so its record stays.
func TestAHostedTransferThatIsNotBroadcastIsTakenBack(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{VelocityMaxAtoms: 100, VelocityWindowBlocks: 10})
	f.s.cfg.Limits = Limits{SponsoredPerHour: 1}
	holder, other := regUser(t, f.st, nil), regUser(t, f.st, nil)
	f.fund(t, holder, 100)

	id, done := f.hosted(t, holder, other, 60)
	f.mu.Lock()
	f.node.mempoolReject = "bad-txns-in-ne-out"
	f.mu.Unlock()
	code, body := callComplete(t, f.s, id, done)
	wantCode(t, "a transfer the node refuses", code, body, 502, "bad-txns-in-ne-out")
	if recs := f.records(t); len(recs) != 0 {
		t.Fatalf("a refused broadcast left a record: %+v", recs)
	}
	f.mu.Lock()
	f.node.mempoolReject = ""
	f.mu.Unlock()

	// The velocity room and the one sponsored fee are both still there.
	id, done = f.hosted(t, holder, other, 60)
	f.mu.Lock()
	f.dropSend = true
	f.mu.Unlock()
	code, body = callComplete(t, f.s, id, done)
	if code != 502 {
		t.Fatalf("a broadcast the node never answered: %d %s", code, body)
	}
	recs := f.records(t)
	if len(recs) != 1 || recs[0].Atoms != 60 || recs[0].Height != -1 {
		t.Fatalf("a broadcast that may have gone through must stay in flight: %+v", recs)
	}
	f.mu.Lock()
	f.dropSend = false
	f.mu.Unlock()
	// Its fee may have been spent, so it stays counted too.
	code, _, body = callBuild(t, f.s, map[string]any{
		"asset": f.asset.ID, "sender_aid": holder.AID, "recipient_aid": other.AID, "atoms": 1, "fee_mode": "sponsor",
	})
	wantCode(t, "another sponsored build", code, body, 429, "transfer fees paid for it")
}

// The inputs of a decision are read outside the store. A record the follower
// confirmed while the chain was being read counts unless the view shows it.
func TestARecordConfirmedDuringTheReadStillCounts(t *testing.T) {
	asset := &store.Asset{ID: strings.Repeat("ab", 32)}
	sender := &store.User{AID: "sender"}
	st := &store.State{Users: map[string]*store.User{}, Transfers: []store.TransferRecord{
		{Txid: "t1", Asset: asset.ID, SenderAID: "sender", Atoms: 40, Out: 40, Height: 501, Recipients: map[string]uint64{"r1": 40}},
		{Txid: "t2", Asset: asset.ID, SenderAID: "sender", Atoms: 7, Height: -1, Inputs: []string{"aa:0"}},
		{Txid: "t3", Asset: asset.ID, SenderAID: "someone", Out: 9, Height: -1, Inputs: []string{"bb:0"}, Recipients: map[string]uint64{"r2": 9}},
		{Txid: "t4", Asset: asset.ID, SenderAID: "sender", Out: 5, Height: -1, Inputs: []string{"cc:0"}, Released: 499},
		{Txid: "t5", Asset: strings.Repeat("cd", 32), SenderAID: "sender", Out: 3, Height: -1, Inputs: []string{"dd:0"}},
	}}
	peers := map[string]bool{"sender": true}
	groups := groupEnclaves(st)
	m := &movement{asset: asset, sender: sender}

	in := &policyInputs{view: &holderView{mined: map[string]bool{}}}
	fl := in.flight(st, m, peers, groups)
	// t2 by its Atoms (a record from before Out was kept); t3 is another sender's.
	if fl.leaving != 7 || fl.arriving["r2"] != 9 || len(fl.arriving) != 1 {
		t.Fatalf("in flight: %+v", fl)
	}
	in.pending = map[string]bool{"t1": true}
	if fl = in.flight(st, m, peers, groups); fl.leaving != 47 || fl.arriving["r1"] != 40 {
		t.Fatalf("a record confirmed during the read was dropped: %+v", fl)
	}
	in.view.mined["t1"] = true
	if fl = in.flight(st, m, peers, groups); fl.leaving != 7 || fl.arriving["r1"] != 0 {
		t.Fatalf("a record the view shows was counted again: %+v", fl)
	}
	m.txid = "t2"
	if fl = in.flight(st, m, peers, groups); fl.leaving != 0 {
		t.Fatalf("the movement being judged was held against itself: %+v", fl)
	}
}

// The balance the rules read is the confirmed one: an output still in the
// mempool is the change or the receipt of a movement its record accounts for.
func TestHolderBalancesLeaveOutUnconfirmedOutputs(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{})
	holder := regUser(t, f.st, nil)
	f.fund(t, holder, 100)
	spk := enclaveSpk(t, f.s, holder, f.asset)
	zero, three := int64(0), int64(3)
	f.mu.Lock()
	f.node.confUnspent = append(f.node.confUnspent,
		rpc.ConfUnspent{TxID: strings.Repeat("c1", 32), Vout: 1, ScriptPubKey: spk, Amount: 40.0 / 1e8, Asset: f.asset.ID, Confirmations: &zero},
		rpc.ConfUnspent{TxID: strings.Repeat("c2", 32), Vout: 0, ScriptPubKey: spk, Amount: 7.0 / 1e8, Asset: f.asset.ID, Confirmations: &three})
	f.mu.Unlock()
	view, err := f.s.holderView(f.asset)
	if err != nil {
		t.Fatal(err)
	}
	if got := view.balances[holder.AID]; got != 107 {
		t.Fatalf("confirmed balance %d, want 107 (the unconfirmed 40 left out)", got)
	}
	if view.mined[strings.Repeat("c1", 32)] || !view.mined[strings.Repeat("c2", 32)] {
		t.Fatalf("mined: %v", view.mined)
	}
	// A build may still spend the unconfirmed coin.
	tree, _ := f.s.treeFor(holder, f.asset)
	utxos, err := f.s.enclaveUTXOs(tree, f.asset.ID)
	if err != nil || len(utxos) != 3 {
		t.Fatalf("spendable coins: %v %v", utxos, err)
	}
}

// The rules are the asset's as stored when the transfer is judged, not as
// they were when it was built.
func TestAHostedBuildIsJudgedByTheRulesAtCompletion(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{})
	holder, other := regUser(t, f.st, nil), regUser(t, f.st, nil)
	f.fund(t, holder, 100)
	id, done := f.hosted(t, holder, other, 60)
	f.setRules(t, store.Rules{LockinUntilHeight: 900})
	code, body := callComplete(t, f.s, id, done)
	wantCode(t, "a build completed after a lock-in was set", code, body, 403, "locked in until height 900")
}

// The issuer's fee-conversion slice (or an existing issuer balance) does not
// consume a slot of the global holder cap: a convert-mode transfer at the cap
// succeeds, while a third distinct investor is refused.
func TestHolderCapExemptsIssuerOnConvertTransfer(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{HolderCap: 2, AllowedCategories: []string{"kyc:eu"}})
	alice := regUser(t, f.st, []string{"kyc:eu"})
	bob := regUser(t, f.st, []string{"kyc:eu"})
	carol := regUser(t, f.st, []string{"kyc:eu"})
	f.fund(t, alice, 1000)

	// Hosted convert-mode transfer pays bob AND a fee-conversion slice to the
	// issuer enclave. With holder_cap=2, only alice and bob count as investors.
	id, done := f.hostedMode(t, alice, bob, 100, "convert")
	code, body := callComplete(t, f.s, id, done)
	wantCode(t, "convert-mode transfer filling holder_cap=2", code, body, 200, "txid")
	recs := f.records(t)
	if len(recs) != 1 || recs[0].Recipients[f.issuer.AID] == 0 {
		t.Fatalf("expected positive issuer fee-conversion slice in transfer record: %+v", recs)
	}

	// The issuer holding confirmed coins on-chain still does not take a cap slot,
	// while a third investor (carol) exceeds the cap of 2.
	f.fund(t, f.issuer, 50)
	mustEligible(t, f.s, map[string]string{"asset": f.asset.ID, "aid": bob.AID})
	mustEligible(t, f.s, map[string]string{"asset": f.asset.ID, "aid": f.issuer.AID})
	mustRefuse(t, f.s, map[string]string{"asset": f.asset.ID, "aid": carol.AID}, "holder_cap")

	// Direct cosign paying a new investor plus the issuer still refuses carol.
	coins := f.fund(t, alice, 100)
	audit := captureServerLog(t)
	code, body = callCosign(t, f.s, f.pay(t, coins[0], 100, alice, 10, carol, f.issuer), f.asset, alice.AID, []int{0})
	if code != 403 || strings.TrimSpace(body) != `{"error":"transfer refused by policy"}` {
		t.Fatalf("third investor exceeds holder_cap=2: %d %s", code, body)
	}
	if !strings.Contains(audit.String(), "holder cap 2 would be exceeded") {
		t.Fatalf("wrong holder cap refusal: %s", audit)
	}
	if got := len(f.records(t)); got != 1 {
		t.Fatalf("got %d transfers after refusal, want only the first", got)
	}
}

// Per-category holder caps also exempt the issuer even when the issuer carries
// the capped category and holds confirmed, in-flight, or incoming coins.
func TestCategoryHolderCapExemptsIssuer(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{HolderCapsByCategory: map[string]int{"j:DE:ret": 2}})
	if err := f.st.Update(func(st *store.State) error {
		st.Users[f.issuer.AID].Categories = []string{"j:DE:ret"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	alice := regUser(t, f.st, []string{"j:DE:ret"})
	bob := regUser(t, f.st, []string{"j:DE:ret"})
	carol := regUser(t, f.st, []string{"j:DE:ret"})
	f.fund(t, f.issuer, 50)
	f.fund(t, alice, 1000)

	// Convert-mode transfer to bob pays bob and the issuer (both carrying j:DE:ret).
	// Alice + bob = 2 investors; the issuer does not count toward the category cap.
	id, done := f.hostedMode(t, alice, bob, 100, "convert")
	code, body := callComplete(t, f.s, id, done)
	wantCode(t, "convert-mode transfer filling category cap=2", code, body, 200, "txid")
	recs := f.records(t)
	if len(recs) != 1 || recs[0].Recipients[f.issuer.AID] == 0 {
		t.Fatalf("expected positive issuer fee-conversion slice in transfer record: %+v", recs)
	}

	// Existing bob and exempt issuer remain eligible; carol is refused via
	// eligibility and direct cosign.
	mustEligible(t, f.s, map[string]string{"asset": f.asset.ID, "aid": bob.AID})
	mustEligible(t, f.s, map[string]string{"asset": f.asset.ID, "aid": f.issuer.AID})
	mustRefuse(t, f.s, map[string]string{"asset": f.asset.ID, "aid": carol.AID}, "holder_cap")
	coins := f.fund(t, alice, 100)
	audit := captureServerLog(t)
	code, body = callCosign(t, f.s, f.pay(t, coins[0], 100, alice, 10, carol, f.issuer), f.asset, alice.AID, []int{0})
	if code != 403 || strings.TrimSpace(body) != `{"error":"transfer refused by policy"}` {
		t.Fatalf("third j:DE:ret investor exceeds category cap=2: %d %s", code, body)
	}
	if !strings.Contains(audit.String(), "holder cap for category j:DE:ret") {
		t.Fatalf("wrong holder cap refusal: %s", audit)
	}
	if got := len(f.records(t)); got != 1 {
		t.Fatalf("got %d transfers after refusal, want only the first", got)
	}
}

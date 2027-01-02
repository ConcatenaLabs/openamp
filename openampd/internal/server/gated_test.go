package server

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"

	"github.com/ConcatenaLabs/openamp/openampd/internal/elements"
	"github.com/ConcatenaLabs/openamp/openampd/internal/rpc"
	"github.com/ConcatenaLabs/openamp/openampd/internal/store"
)

var testFill = []byte{0x51} // any covenant: openampd judges the transaction, not the price

func (f *htlcFixture) orderSpk(t *testing.T, maker *store.User, expiry uint32) []byte {
	t.Helper()
	tree, err := f.s.orderTree(f.asset, maker, testFill, expiry)
	if err != nil {
		t.Fatal(err)
	}
	return tree.ScriptPubKey()
}

// Placement: the order its terms describe, the maker's own coin.
func TestGatedOrderPlacement(t *testing.T) {
	f := newHTLCFixture(t, store.Rules{})
	expiry := uint32(f.now.Add(24 * time.Hour).Unix())
	tx := &elements.Tx{Version: 2, Out: []*elements.TxOut{f.out(f.orderSpk(t, f.seller, expiry), 500)}}
	req := []orderOutput{{Output: 0, Fill: hex.EncodeToString(testFill), Expiry: expiry}}
	admitted, recs, err := f.s.admitOrderOutputs(tx, f.asset, f.seller, req)
	if err != nil || len(recs) != 1 || admitted[recs[0].SPK].AID != f.seller.AID {
		t.Fatalf("placement: %v %+v", err, recs)
	}
	atoms := map[string]uint64{}
	if err := f.s.checkTransferAdmitting(tx, f.asset, f.seller, atoms, admitted); err != nil || len(atoms) != 0 {
		t.Fatalf("placement judged as a transfer: %v %v", err, atoms)
	}
	for _, edit := range map[string]func(r []orderOutput){
		"another fill":          func(r []orderOutput) { r[0].Fill = "52" },
		"another expiry":        func(r []orderOutput) { r[0].Expiry++ },
		"a height expiry":       func(r []orderOutput) { r[0].Expiry = 800_000 },
		"too soon":              func(r []orderOutput) { r[0].Expiry = uint32(f.now.Add(30 * time.Minute).Unix()) },
		"too far":               func(r []orderOutput) { r[0].Expiry = uint32(f.now.Add(31 * 24 * time.Hour).Unix()) },
		"no fill":               func(r []orderOutput) { r[0].Fill = "" },
		"output out of range":   func(r []orderOutput) { r[0].Output = 2 },
		"a fill that isn't hex": func(r []orderOutput) { r[0].Fill = "zz" },
	} {
		r := []orderOutput{req[0]}
		edit(r)
		_, _, err := f.s.admitOrderOutputs(tx, f.asset, f.seller, r)
		wantRefusal(t, err, "order")
	}

	// A placement using the pre-upgrade unguarded refund leaf is refused.
	makerTree, err := f.s.treeFor(f.seller, f.asset)
	if err != nil {
		t.Fatal(err)
	}
	var assetID [32]byte
	copy(assetID[:], explicitAssetCommit(f.asset.ID)[1:])
	legacyTerms := elements.GatedOrderTerms{
		PolicyX:      elements.MustHex32(f.asset.PolicyPub),
		Fill:         testFill,
		Expiry:       expiry,
		MakerProgram: makerTree.OutputKey,
		Asset:        assetID,
	}
	if f.asset.Clawback {
		x := elements.MustHex32(f.asset.IssuerPub)
		legacyTerms.IssuerX = &x
	}
	legacyTree, err := elements.GatedOrderTreeLegacy(legacyTerms)
	if err != nil {
		t.Fatal(err)
	}
	legacyTx := &elements.Tx{Version: 2, Out: []*elements.TxOut{f.out(legacyTree.ScriptPubKey(), 500)}}
	_, _, err = f.s.admitOrderOutputs(legacyTx, f.asset, f.seller, req)
	wantRefusal(t, err, "order")
}

func attachStubMempoolNode(t *testing.T, f *htlcFixture) {
	t.Helper()
	nodeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		var res any
		switch req.Method {
		case "testmempoolaccept":
			res = []map[string]any{{"allowed": true}}
		case "sendrawtransaction":
			res = "broadcast-ok"
		case "getblockchaininfo":
			res = map[string]any{"mediantime": f.now.Unix()}
		default:
			res = map[string]any{}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": res})
	}))
	t.Cleanup(nodeSrv.Close)
	cli, err := rpc.New(nodeSrv.URL, "u:p")
	if err != nil {
		t.Fatal(err)
	}
	f.s.node = cli
	f.s.wallet = cli
}

// A fill: only with the broadcast, only the maker's order, never at or after
// the expiry, and judged by every rule with the maker as sender.
func TestGatedOrderFill(t *testing.T) {
	f := newHTLCFixture(t, store.Rules{AllowedCategories: []string{"kyc:eu"}})
	f.s.signer = stubPolicySigner{}
	attachStubMempoolNode(t, f)
	expiry := uint32(f.now.Add(24 * time.Hour).Unix())
	orderSpk := f.orderSpk(t, f.seller, expiry)
	rec := &store.GatedOrder{SPK: hex.EncodeToString(orderSpk), Asset: f.asset.ID, MakerAID: f.seller.AID,
		Fill: hex.EncodeToString(testFill), Expiry: expiry}
	if err := f.st.Update(func(x *store.State) error { x.GatedOrders[rec.SPK] = rec; return nil }); err != nil {
		t.Fatal(err)
	}
	buyerSpk, _ := hex.DecodeString(enclaveSpk(t, f.s, f.buyer, f.asset))
	spent := []*elements.SpentOutput{
		{Asset: elements.ExplicitAsset(elements.MustHex32(f.asset.ID)), Value: elements.ExplicitValue(500), ScriptPubKey: orderSpk},
		{Asset: elements.ExplicitAsset(elements.MustHex32(strings.Repeat("44", 32))), Value: elements.ExplicitValue(9000), ScriptPubKey: []byte{0x51}},
	}
	fillTx := func(to []byte) *elements.Tx {
		return &elements.Tx{Version: 2, In: []*elements.TxIn{{}, {}}, Out: []*elements.TxOut{
			f.out(to, 100), f.out(orderSpk, 400)}}
	}
	call := func(tx *elements.Tx, sender *store.User, dry, broadcast bool) (int, string) {
		w := httptest.NewRecorder()
		var chk *checkCaller
		if dry {
			chk = &checkCaller{}
		}
		f.s.handleOrderFill(w, tx, spent, f.asset, sender, []orderInput{{Input: 0}}, chk, broadcast, 0, "")
		return w.Code, w.Body.String()
	}
	if code, body := call(fillTx(buyerSpk), f.seller, true, false); code != 200 || !strings.Contains(body, `"atoms":100`) {
		t.Fatalf("a dry fill: %d %s", code, body)
	}
	if code, _ := call(fillTx(buyerSpk), f.seller, false, false); code != 400 {
		t.Fatalf("a fill without the broadcast: %d", code)
	}
	if code, body := call(fillTx(buyerSpk), f.buyer, true, false); code != 403 || !strings.Contains(body, "transfer refused by policy (order)") {
		t.Fatalf("someone else's order: %d %s", code, body)
	}
	noCat := regUser(t, f.st, nil)
	noCatSpk, _ := hex.DecodeString(enclaveSpk(t, f.s, noCat, f.asset))
	audit := captureServerLog(t)
	if code, body := call(fillTx(noCatSpk), f.seller, true, false); code != 403 || strings.TrimSpace(body) != `{"error":"transfer refused by policy"}` {
		t.Fatalf("a buyer without the category: %d %s", code, body)
	}
	if !strings.Contains(audit.String(), `code="category"`) {
		t.Fatalf("wrong refusal for a buyer without the category: %s", audit)
	}
	f.now = time.Unix(int64(expiry), 0)
	if code, body := call(fillTx(buyerSpk), f.seller, true, false); code != 403 || !strings.Contains(body, "expired") {
		t.Fatalf("a fill at the expiry: %d %s", code, body)
	}
}

func signFillExpiry(t *testing.T, priv []byte, tx *elements.Tx, exp int64) string {
	t.Helper()
	d, err := ExpiryDigest(tx.TxID(), exp)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := btcec.PrivKeyFromBytes(priv)
	sig, err := schnorr.Sign(key, d[:])
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(sig.Serialize())
}

// A broadcast gated-order fill records its inputs with no wall-clock Expires so
// it keeps counting toward velocity until confirmed or released by another
// spend of one of its inputs.
func TestGatedOrderFillRecordsInputsWithoutExpiry(t *testing.T) {
	f := newHTLCFixture(t, store.Rules{AllowedCategories: []string{"kyc:eu"}})
	f.s.signer = stubPolicySigner{}
	attachStubMempoolNode(t, f)
	buyer, buyerPriv := regUserWithKey(t, f.st)
	if err := f.st.Update(func(x *store.State) error {
		x.Users[buyer.AID].Categories = []string{"kyc:eu"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	expiry := uint32(f.now.Add(24 * time.Hour).Unix())
	orderSpk := f.orderSpk(t, f.seller, expiry)
	rec := &store.GatedOrder{SPK: hex.EncodeToString(orderSpk), Asset: f.asset.ID, MakerAID: f.seller.AID,
		Fill: hex.EncodeToString(testFill), Expiry: expiry}
	if err := f.st.Update(func(x *store.State) error { x.GatedOrders[rec.SPK] = rec; return nil }); err != nil {
		t.Fatal(err)
	}
	buyerSpk, _ := hex.DecodeString(enclaveSpk(t, f.s, buyer, f.asset))
	spent := []*elements.SpentOutput{
		{Asset: elements.ExplicitAsset(elements.MustHex32(f.asset.ID)), Value: elements.ExplicitValue(500), ScriptPubKey: orderSpk},
		{Asset: elements.ExplicitAsset(elements.MustHex32(strings.Repeat("44", 32))), Value: elements.ExplicitValue(9000), ScriptPubKey: []byte{0x51}},
	}
	var h0, h1 [32]byte
	h0[0], h1[0] = 0xaa, 0xbb
	tx := &elements.Tx{
		Version: 2,
		In: []*elements.TxIn{
			{Prevout: elements.OutPoint{Hash: h0, N: 0}, Sequence: 0xffffffff},
			{Prevout: elements.OutPoint{Hash: h1, N: 1}, Sequence: 0xffffffff},
		},
		Out: []*elements.TxOut{f.out(buyerSpk, 100), f.out(orderSpk, 400)},
	}
	takerExp := f.now.Add(5 * time.Minute).Unix()
	takerSig := signFillExpiry(t, buyerPriv, tx, takerExp)
	w := httptest.NewRecorder()
	f.s.handleOrderFill(w, tx, spent, f.asset, f.seller, []orderInput{{Input: 0}}, nil, true, takerExp, takerSig)
	if w.Code != 200 {
		t.Fatalf("broadcast fill failed: %d %s", w.Code, w.Body.String())
	}
	var got *store.TransferRecord
	f.st.View(func(x *store.State) {
		for i := range x.Transfers {
			if x.Transfers[i].Txid == tx.TxID() {
				cp := x.Transfers[i]
				got = &cp
				break
			}
		}
	})
	if got == nil {
		t.Fatalf("missing TransferRecord for tx %s", tx.TxID())
	}
	if got.Kind != "order-fill" {
		t.Fatalf("Kind = %q, want order-fill", got.Kind)
	}
	if got.Expires != 0 {
		t.Fatalf("Expires = %d, want 0", got.Expires)
	}
	wantInputs := txInputs(tx)
	if len(got.Inputs) != len(wantInputs) || got.Inputs[0] != wantInputs[0] || got.Inputs[1] != wantInputs[1] {
		t.Fatalf("Inputs = %v, want %v", got.Inputs, wantInputs)
	}
	farFuture := f.now.Add(365 * 24 * time.Hour).Unix()
	if !got.Pending(farFuture) || !velocityCounts(*got, 500, 100, farFuture) {
		t.Fatalf("order-fill record stopped counting over time: %+v", got)
	}
	// Spending one of its recorded inputs in another transaction releases it.
	followRecord(got, -1, nil, map[string]blockSpend{wantInputs[0]: {txid: "other", height: 501}})
	if got.Released != 501 || got.Pending(farFuture) || velocityCounts(*got, 501, 100, farFuture) {
		t.Fatalf("order-fill record not released by conflicting input spend: %+v", got)
	}
}

// A gated order fill broadcast must carry a valid, unexpired taker-signed
// expires_at + expiry_sig (bound to the taker's enclave pubkey) and must be
// refused before signing/broadcast if missing, mis-signed, expired, or if
// the taker's expiry passes before broadcast.
func TestGatedOrderFillTakerSignedExpiry(t *testing.T) {
	f := newHTLCFixture(t, store.Rules{AllowedCategories: []string{"kyc:eu"}})
	attachStubMempoolNode(t, f)
	maker, makerPriv := regUserWithKey(t, f.st)
	buyer, buyerPriv := regUserWithKey(t, f.st)
	buyer2, buyer2Priv := regUserWithKey(t, f.st)
	if err := f.st.Update(func(x *store.State) error {
		x.Users[buyer.AID].Categories = []string{"kyc:eu"}
		x.Users[buyer2.AID].Categories = []string{"kyc:eu"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	expiry := uint32(f.now.Add(24 * time.Hour).Unix())
	orderSpk := f.orderSpk(t, maker, expiry)
	rec := &store.GatedOrder{SPK: hex.EncodeToString(orderSpk), Asset: f.asset.ID, MakerAID: maker.AID,
		Fill: hex.EncodeToString(testFill), Expiry: expiry}
	if err := f.st.Update(func(x *store.State) error { x.GatedOrders[rec.SPK] = rec; return nil }); err != nil {
		t.Fatal(err)
	}
	buyerSpk, _ := hex.DecodeString(enclaveSpk(t, f.s, buyer, f.asset))
	buyer2Spk, _ := hex.DecodeString(enclaveSpk(t, f.s, buyer2, f.asset))
	spent := []*elements.SpentOutput{
		{Asset: elements.ExplicitAsset(elements.MustHex32(f.asset.ID)), Value: elements.ExplicitValue(500), ScriptPubKey: orderSpk},
		{Asset: elements.ExplicitAsset(elements.MustHex32(strings.Repeat("44", 32))), Value: elements.ExplicitValue(9000), ScriptPubKey: []byte{0x51}},
	}
	var h0, h1 [32]byte
	h0[0], h1[0] = 0x11, 0x22
	tx := &elements.Tx{
		Version: 2,
		In: []*elements.TxIn{
			{Prevout: elements.OutPoint{Hash: h0, N: 0}, Sequence: 0xffffffff},
			{Prevout: elements.OutPoint{Hash: h1, N: 1}, Sequence: 0xffffffff},
		},
		Out: []*elements.TxOut{f.out(buyerSpk, 100), f.out(orderSpk, 400)},
	}
	validExp := f.now.Add(5 * time.Minute).Unix()
	pastExp := f.now.Add(-time.Second).Unix()
	recSigner := &recordingSigner{inner: stubPolicySigner{}}
	f.s.signer = recSigner

	call := func(targetTx *elements.Tx, exp int64, sig string) (int, string) {
		w := httptest.NewRecorder()
		f.s.handleOrderFill(w, targetTx, spent, f.asset, maker, []orderInput{{Input: 0}}, nil, true, exp, sig)
		return w.Code, w.Body.String()
	}

	// 1. Missing expires_at / expiry_sig -> 400, no signing.
	if code, body := call(tx, 0, ""); code != 400 || !strings.Contains(body, "expiry_sig") {
		t.Fatalf("missing expiry: %d %s", code, body)
	}
	// 2. Signed by maker instead of taker -> 400, no signing.
	if code, body := call(tx, validExp, signFillExpiry(t, makerPriv, tx, validExp)); code != 400 || !strings.Contains(body, "taker") {
		t.Fatalf("maker-signed expiry: %d %s", code, body)
	}
	// 3. Expired timestamp with INVALID/garbage signature -> 400 (signature checked before 403 expired).
	if code, body := call(tx, pastExp, "deadbeef"); code != 400 || !strings.Contains(body, "taker") {
		t.Fatalf("expired with garbage sig: %d %s, want 400", code, body)
	}
	// 4. Malformed hex expiry_sig -> 400.
	if code, body := call(tx, validExp, "not-hex!!"); code != 400 || !strings.Contains(body, "expiry_sig") {
		t.Fatalf("malformed hex sig: %d %s", code, body)
	}
	// 5. Tampered expires_at (different from signed value) -> 400, no signing.
	if code, body := call(tx, validExp+1, signFillExpiry(t, buyerPriv, tx, validExp)); code != 400 || !strings.Contains(body, "taker") {
		t.Fatalf("tampered expires_at: %d %s", code, body)
	}
	// 6. Tampered transaction body (signature computed over original tx) -> 400.
	tamperedTx := &elements.Tx{
		Version: 2,
		In:      tx.In,
		Out:     []*elements.TxOut{f.out(buyerSpk, 101), f.out(orderSpk, 399)},
	}
	if code, body := call(tamperedTx, validExp, signFillExpiry(t, buyerPriv, tx, validExp)); code != 400 || !strings.Contains(body, "taker") {
		t.Fatalf("tampered tx body: %d %s", code, body)
	}
	// 7. Valid taker signature that is already expired -> 403 expired, no signing.
	if code, body := call(tx, pastExp, signFillExpiry(t, buyerPriv, tx, pastExp)); code != 403 || !strings.Contains(body, "expired") {
		t.Fatalf("expired taker offer: %d %s", code, body)
	}
	// 8. Multi-recipient fill is refused 400 (cannot bypass one recipient's deadline with another's key).
	multiTx := &elements.Tx{
		Version: 2,
		In:      tx.In,
		Out:     []*elements.TxOut{f.out(buyerSpk, 50), f.out(buyer2Spk, 50), f.out(orderSpk, 400)},
	}
	if code, body := call(multiTx, validExp, signFillExpiry(t, buyerPriv, multiTx, validExp)); code != 400 || !strings.Contains(body, "single recipient") {
		t.Fatalf("multi-recipient fill: %d %s", code, body)
	}
	// 9. Out-of-enclave destination (both positive and zero value) -> 403 before signing.
	outOfEnclaveTx := &elements.Tx{
		Version: 2,
		In:      tx.In,
		Out:     []*elements.TxOut{f.out(append([]byte{0x51, 0x20}, make([]byte, 32)...), 100), f.out(orderSpk, 400)},
	}
	if code, body := call(outOfEnclaveTx, validExp, signFillExpiry(t, buyerPriv, outOfEnclaveTx, validExp)); code != 403 || !strings.Contains(body, "out-of-enclave") {
		t.Fatalf("out-of-enclave fill: %d %s", code, body)
	}
	zeroOutOfEnclaveTx := &elements.Tx{
		Version: 2,
		In:      tx.In,
		Out:     []*elements.TxOut{f.out(buyerSpk, 100), f.out(append([]byte{0x51, 0x20}, make([]byte, 32)...), 0), f.out(orderSpk, 400)},
	}
	if code, body := call(zeroOutOfEnclaveTx, validExp, signFillExpiry(t, buyerPriv, zeroOutOfEnclaveTx, validExp)); code != 403 || !strings.Contains(body, "out-of-enclave") {
		t.Fatalf("zero-value out-of-enclave fill: %d %s", code, body)
	}
	// 10. Remainder-only and burn-only (no enclave recipient) -> 400, never silently falls back to maker.
	remOnlyTx := &elements.Tx{
		Version: 2,
		In:      tx.In,
		Out:     []*elements.TxOut{f.out(orderSpk, 500)},
	}
	if code, body := call(remOnlyTx, validExp, signFillExpiry(t, makerPriv, remOnlyTx, validExp)); code != 400 || !strings.Contains(body, "deliver the restricted asset to an enclave") {
		t.Fatalf("remainder-only fill: %d %s", code, body)
	}
	burnOnlyTx := &elements.Tx{
		Version: 2,
		In:      tx.In,
		Out:     []*elements.TxOut{f.out([]byte{0x6a}, 100), f.out(orderSpk, 400)},
	}
	if code, body := call(burnOnlyTx, validExp, signFillExpiry(t, makerPriv, burnOnlyTx, validExp)); code != 400 || !strings.Contains(body, "deliver the restricted asset to an enclave") {
		t.Fatalf("burn-only fill: %d %s", code, body)
	}
	// 10b. Zero-value maker output + remainder-only must NOT establish a false self-fill -> 400!
	makerSpk, _ := hex.DecodeString(enclaveSpk(t, f.s, maker, f.asset))
	zeroMakerTx := &elements.Tx{
		Version: 2,
		In:      tx.In,
		Out:     []*elements.TxOut{f.out(makerSpk, 0), f.out(orderSpk, 500)},
	}
	if code, body := call(zeroMakerTx, validExp, signFillExpiry(t, makerPriv, zeroMakerTx, validExp)); code != 400 || !strings.Contains(body, "deliver the restricted asset to an enclave") {
		t.Fatalf("zero-value maker self-fill: %d %s", code, body)
	}
	// 10c. Zero-value second recipient does not falsely establish a taker or trigger multi-recipient.
	zeroSecondTx := &elements.Tx{
		Version: 2,
		In:      tx.In,
		Out:     []*elements.TxOut{f.out(buyerSpk, 100), f.out(buyer2Spk, 0), f.out(orderSpk, 400)},
	}
	if code, body := call(zeroSecondTx, validExp, signFillExpiry(t, makerPriv, zeroSecondTx, validExp)); code != 400 || !strings.Contains(body, "taker") {
		t.Fatalf("zero-value second recipient signed by maker: %d %s", code, body)
	}
	if code, body := call(zeroSecondTx, validExp, signFillExpiry(t, buyer2Priv, zeroSecondTx, validExp)); code != 400 || !strings.Contains(body, "taker") {
		t.Fatalf("zero-value second recipient signed by buyer2: %d %s", code, body)
	}
	// 10d. Dry-run (/v1/check) parity: multi-recipient and remainder-only are refused 400 on dry-run too.
	for _, tc := range []struct {
		name string
		tx   *elements.Tx
		want string
	}{
		{"dry multi-recipient", multiTx, "single recipient"},
		{"dry remainder-only", remOnlyTx, "deliver the restricted asset to an enclave"},
	} {
		w := httptest.NewRecorder()
		f.s.handleOrderFill(w, tc.tx, spent, f.asset, maker, []orderInput{{Input: 0}}, &checkCaller{}, false, 0, "")
		if w.Code != 400 || !strings.Contains(w.Body.String(), tc.want) {
			t.Fatalf("%s: got %d %s, want 400 %q", tc.name, w.Code, w.Body.String(), tc.want)
		}
	}
	if len(recSigner.ctxs) != 0 {
		t.Fatalf("SignPolicy called %d times on rejected fills", len(recSigner.ctxs))
	}

	// 11. Duplicate AIDs sharing the same pubkey with mixed hex case collapse via groupEnclaves as a single taker.
	dupBuyer := &store.User{
		AID:        "dup-buyer-upper",
		Pubkeys:    []string{strings.ToUpper(buyer.Pubkeys[0])},
		Categories: []string{"kyc:eu"},
	}
	if err := f.st.Update(func(x *store.State) error {
		x.Users[dupBuyer.AID] = dupBuyer
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.s.signer = stubPolicySigner{}
	if code, body := call(tx, validExp, signFillExpiry(t, buyerPriv, tx, validExp)); code != 200 {
		t.Fatalf("mixed-case duplicate key taker: %d %s", code, body)
	}
	// Verify zero-value second recipient succeeds when signed by the actual positive-value buyer.
	var hz [32]byte
	hz[0] = 0x55
	zeroSecondOkTx := &elements.Tx{
		Version: 2,
		In: []*elements.TxIn{
			{Prevout: elements.OutPoint{Hash: hz, N: 0}, Sequence: 0xffffffff},
			{Prevout: elements.OutPoint{Hash: h1, N: 1}, Sequence: 0xffffffff},
		},
		Out: []*elements.TxOut{f.out(buyerSpk, 100), f.out(buyer2Spk, 0), f.out(orderSpk, 400)},
	}
	if code, body := call(zeroSecondOkTx, validExp, signFillExpiry(t, buyerPriv, zeroSecondOkTx, validExp)); code != 200 {
		t.Fatalf("zero-value second recipient signed by buyer: %d %s", code, body)
	}

	// 12. Genuine maker self-fill (including registered maker peer AID sharing maker's key) requires maker's signature and succeeds.
	makerPeer := &store.User{
		AID:     "maker-peer-upper",
		Pubkeys: []string{strings.ToUpper(maker.Pubkeys[0])},
	}
	if err := f.st.Update(func(x *store.State) error {
		x.Users[makerPeer.AID] = makerPeer
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	makerPeerSpk, _ := hex.DecodeString(enclaveSpk(t, f.s, makerPeer, f.asset))
	selfTx := &elements.Tx{
		Version: 2,
		In:      tx.In,
		Out:     []*elements.TxOut{f.out(makerPeerSpk, 100), f.out(orderSpk, 400)},
	}
	if code, body := call(selfTx, validExp, signFillExpiry(t, buyerPriv, selfTx, validExp)); code != 400 || !strings.Contains(body, "taker") {
		t.Fatalf("maker self-fill signed by buyer: %d %s", code, body)
	}
	if code, body := call(selfTx, validExp, signFillExpiry(t, makerPriv, selfTx, validExp)); code != 200 {
		t.Fatalf("maker self-fill signed by maker: %d %s", code, body)
	}

	// 13. Taker expiry crossing during approve (before SignPolicy) -> 403 expired, SignPolicy NOT called, held record released!
	var h2 [32]byte
	h2[0] = 0x33
	txApproveRace := &elements.Tx{
		Version: 2,
		In: []*elements.TxIn{
			{Prevout: elements.OutPoint{Hash: h2, N: 0}, Sequence: 0xffffffff},
			{Prevout: elements.OutPoint{Hash: h1, N: 1}, Sequence: 0xffffffff},
		},
		Out: []*elements.TxOut{f.out(buyerSpk, 100), f.out(orderSpk, 400)},
	}
	recSigner2 := &recordingSigner{inner: stubPolicySigner{}}
	f.s.signer = recSigner2
	baseNow := f.now
	sawHeldAfterApprove := false
	f.s.clock = func() time.Time {
		var heldNow bool
		f.st.View(func(x *store.State) {
			for _, tr := range x.Transfers {
				if tr.Txid == txApproveRace.TxID() {
					heldNow = true
					break
				}
			}
		})
		if heldNow {
			sawHeldAfterApprove = true
			return time.Unix(validExp, 0)
		}
		return baseNow
	}
	if code, body := call(txApproveRace, validExp, signFillExpiry(t, buyerPriv, txApproveRace, validExp)); code != 403 || !strings.Contains(body, "expired") {
		t.Fatalf("expiry crossing during approve: %d %s", code, body)
	}
	if !sawHeldAfterApprove {
		t.Fatal("test setup bug: clock never observed held TransferRecord after approve")
	}
	if len(recSigner2.ctxs) != 0 {
		t.Fatalf("SignPolicy called %d times when expiry crossed during approve", len(recSigner2.ctxs))
	}
	f.st.View(func(x *store.State) {
		for _, tr := range x.Transfers {
			if tr.Txid == txApproveRace.TxID() {
				t.Fatalf("expiry crossing during approve left transfer record: %+v", tr)
			}
		}
	})

	// 14. Taker expiry crossing between SignPolicy and broadcast -> 403 expired and held record released!
	var h3 [32]byte
	h3[0] = 0x44
	txSignRace := &elements.Tx{
		Version: 2,
		In: []*elements.TxIn{
			{Prevout: elements.OutPoint{Hash: h3, N: 0}, Sequence: 0xffffffff},
			{Prevout: elements.OutPoint{Hash: h1, N: 1}, Sequence: 0xffffffff},
		},
		Out: []*elements.TxOut{f.out(buyerSpk, 100), f.out(orderSpk, 400)},
	}
	cur := baseNow
	f.s.clock = func() time.Time { return cur }
	f.s.signer = &hookSigner{
		inner: stubPolicySigner{},
		onSign: func(PolicyContext) {
			cur = time.Unix(validExp, 0)
		},
	}
	if code, body := call(txSignRace, validExp, signFillExpiry(t, buyerPriv, txSignRace, validExp)); code != 403 || !strings.Contains(body, "expired") {
		t.Fatalf("expiry crossing before broadcast: %d %s", code, body)
	}
	f.st.View(func(x *store.State) {
		for _, tr := range x.Transfers {
			if tr.Txid == txSignRace.TxID() {
				t.Fatalf("expiry crossing before broadcast left transfer record: %+v", tr)
			}
		}
	})
}

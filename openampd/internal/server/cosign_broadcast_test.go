package server

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"

	"github.com/ConcatenaLabs/openamp/openampd/internal/elements"
	"github.com/ConcatenaLabs/openamp/openampd/internal/store"
)

func callCheckWith(t *testing.T, s *Server, body map[string]any) (int, string) {
	t.Helper()
	b, _ := json.Marshal(body)
	rec := httptest.NewRecorder()
	s.handleCheck(rec, httptest.NewRequest("POST", "/v1/check", bytes.NewReader(b)))
	return rec.Code, rec.Body.String()
}

type hookSigner struct {
	inner  PolicySigner
	onSign func(PolicyContext)
}

func (h *hookSigner) GeneratePolicyKey() ([32]byte, string, error) {
	return h.inner.GeneratePolicyKey()
}
func (h *hookSigner) Adopt(ref, assetID string) error { return h.inner.Adopt(ref, assetID) }
func (h *hookSigner) PolicyPubKey(assetID string) ([32]byte, bool) {
	return h.inner.PolicyPubKey(assetID)
}
func (h *hookSigner) SignPolicy(assetID string, sighash [32]byte, ctx PolicyContext) ([]byte, error) {
	sig, err := h.inner.SignPolicy(assetID, sighash, ctx)
	if err == nil && h.onSign != nil {
		h.onSign(ctx)
	}
	return sig, err
}

func logLineCount(t *testing.T, st *store.Store) int {
	t.Helper()
	b, err := os.ReadFile(st.LogPath())
	if os.IsNotExist(err) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return 0
	}
	return len(strings.Split(s, "\n"))
}

func keyPair(t *testing.T) ([]byte, string) {
	t.Helper()
	priv := make([]byte, 32)
	if _, err := rand.Read(priv); err != nil {
		t.Fatal(err)
	}
	x := elements.XOnlyFromPriv(priv)
	xh := hex.EncodeToString(x[:])
	rememberTestKey(xh, priv)
	return priv, xh
}

var (
	testKeysMu sync.Mutex
	testKeys   = map[string][]byte{}
)

// rememberTestKey keeps a test user's private key by its x-only key, so a
// test can sign as that user (testSenderSig).
func rememberTestKey(xHex string, priv []byte) {
	testKeysMu.Lock()
	defer testKeysMu.Unlock()
	testKeys[xHex] = append([]byte(nil), priv...)
}

// testSenderSig is the sender's sender_sig for a plain co-sign of tx, or ""
// when the test holds no key for it.
func testSenderSig(t *testing.T, s *Server, tx *elements.Tx, aid string) string {
	t.Helper()
	var x string
	s.st.View(func(st *store.State) {
		if u, ok := st.Users[aid]; ok {
			x = u.Pubkeys[0]
		}
	})
	testKeysMu.Lock()
	priv := testKeys[x]
	testKeysMu.Unlock()
	if priv == nil {
		return ""
	}
	d, err := CosignDigest(tx.TxID())
	if err != nil {
		t.Fatal(err)
	}
	sig, err := elements.SignSchnorr(priv, d)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(sig)
}

// The expiry binds the sender: only the sender's key, over this transaction
// and this time, and only before the time.
func TestCheckExpiry(t *testing.T) {
	s, _, _ := newOA3Server(t)
	now := time.Unix(1_800_000_000, 0)
	s.clock = func() time.Time { return now }
	sellerPriv, sellerX := keyPair(t)
	otherPriv, _ := keyPair(t)
	seller := &store.User{AID: "seller", Pubkeys: []string{sellerX}}
	tx := &elements.Tx{Version: 2, Out: []*elements.TxOut{{Asset: elements.ExplicitAsset(elements.MustHex32(strings.Repeat("11", 32))),
		Value: elements.ExplicitValue(1), Nonce: elements.NullNonce(), ScriptPubKey: []byte{0x51}}}}
	sign := func(priv []byte, at int64) string {
		d, err := ExpiryDigest(tx.TxID(), at)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := elements.SignSchnorr(priv, d)
		if err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(sig)
	}
	later := now.Add(10 * time.Minute).Unix()
	if err := s.checkExpiry(tx, seller, later, sign(sellerPriv, later)); err != nil {
		t.Fatalf("the seller's own expiry: %v", err)
	}
	if err := s.checkExpiry(tx, seller, later, sign(otherPriv, later)); err == nil {
		t.Fatal("an expiry signed by another key was accepted")
	}
	if err := s.checkExpiry(tx, seller, later+1, sign(sellerPriv, later)); err == nil {
		t.Fatal("an expiry signed for another time was accepted")
	}
	past := now.Add(-time.Minute).Unix()
	wantRefusal(t, s.checkExpiry(tx, seller, past, sign(sellerPriv, past)), "expired")
	if err := s.checkExpiry(tx, seller, 0, ""); err == nil {
		t.Fatal("a broadcast without an expiry was accepted")
	}
}

// A plain co-sign is the sender's own request: without the sender's signature
// over the transaction, or with anyone else's, it is refused before anything
// is judged. A counterparty holding the sender's input signature and signed
// expiry (a trade past its expiry) cannot get the policy signature this way
// (proof review PV4, D1).
func TestPlainCosignNeedsTheSender(t *testing.T) {
	s, st, _ := newOA3Server(t)
	issuer := regUser(t, st, nil)
	seller, sellerKey := regUserWithKey(t, st)
	buyer, buyerKey := regUserWithKey(t, st)
	asset := oa3Asset(t, issuer.AID, store.Rules{})
	putAsset(t, st, asset)
	tx := &elements.Tx{Version: 2, In: []*elements.TxIn{{}}, Out: []*elements.TxOut{
		explicitOut(asset.ID, 10, enclaveSpk(t, s, buyer, asset))}}
	tx.NormalizeWitness()
	sign := func(priv []byte) string {
		d, _ := CosignDigest(tx.TxID())
		sig, err := elements.SignSchnorr(priv, d)
		if err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(sig)
	}
	other := &elements.Tx{Version: 2, Out: []*elements.TxOut{explicitOut(asset.ID, 11, enclaveSpk(t, s, buyer, asset))}}
	otherSig := func() string {
		d, _ := CosignDigest(other.TxID())
		sig, _ := elements.SignSchnorr(sellerKey, d)
		return hex.EncodeToString(sig)
	}
	// No signature, the buyer's, the seller's over another transaction, and
	// bytes that are not a signature.
	for _, sig := range []string{"", sign(buyerKey), otherSig(), "zz"} {
		wantRefusal(t, checkSenderSig(tx, seller, sig), "sender_sig")
	}
	if err := checkSenderSig(tx, seller, sign(sellerKey)); err != nil {
		t.Fatalf("the seller's own signature: %v", err)
	}
	// Through the handler: refused before the policy engine runs.
	code, body := callCosignWith(t, s, map[string]any{"tx": hex.EncodeToString(tx.Serialize()), "asset": asset.ID,
		"sender_aid": seller.AID, "inputs": []int{0}, "sender_sig": sign(buyerKey)})
	if code != 403 || !strings.Contains(body, "sender_sig") {
		t.Fatalf("a co-sign signed by the buyer: %d %s", code, body)
	}
}

func dvpTradeFixture(t *testing.T, rules store.Rules) (*policyFixture, *recordingSigner, *store.User, []byte, *store.User, []byte, *elements.Tx, string, func([]byte, int64) string, func([]byte) string) {
	t.Helper()
	f := newPolicyFixture(t, rules)
	recSigner := &recordingSigner{inner: f.s.signer}
	f.s.signer = recSigner

	seller, sellerKey := regUserWithKey(t, f.st)
	buyer, buyerKey := regUserWithKey(t, f.st)
	sellerCoin := f.fund(t, seller, 100)[0]

	// Buyer's payment coin in a foreign explicit asset (oa4USDX).
	payPrev := &elements.Tx{Version: 2, LockTime: 9001}
	payPrev.Out = append(payPrev.Out, explicitOut(oa4USDX, 50000, oa4FromSpk))
	payPrev.NormalizeWitness()
	payPrevID := payPrev.TxID()
	f.node.rawTxs[payPrevID] = hex.EncodeToString(payPrev.Serialize())

	tx := &elements.Tx{Version: 2}
	tx.In = append(tx.In,
		&elements.TxIn{Prevout: sellerCoin, Sequence: 0xffffffff},
		&elements.TxIn{Prevout: elements.OutPoint{Hash: internalHash(payPrevID), N: 0}, Sequence: 0xffffffff},
	)
	tx.Out = append(tx.Out,
		enclaveOut(t, f.s, buyer, f.asset, 40),
		enclaveOut(t, f.s, seller, f.asset, 60),
		explicitOut(oa4USDX, 50000, oa4ToSpk),
	)
	tx.NormalizeWitness()
	buyerPayWit := [][]byte{{0xde, 0xad, 0xbe, 0xef}, {0xca, 0xfe}}
	tx.InWit[1].ScriptWitness = buyerPayWit

	spent := []*elements.SpentOutput{
		{
			Asset:        elements.ExplicitAsset(elements.MustHex32(f.asset.ID)),
			Value:        elements.ExplicitValue(100),
			ScriptPubKey: mustHexBytes(enclaveSpk(t, f.s, seller, f.asset)),
		},
		{
			Asset:        elements.ExplicitAsset(elements.MustHex32(oa4USDX)),
			Value:        elements.ExplicitValue(50000),
			ScriptPubKey: mustHexBytes(oa4FromSpk),
		},
	}
	tree, err := f.s.treeFor(seller, f.asset)
	if err != nil {
		t.Fatal(err)
	}
	leaf := tree.Leaves["transfer"].Script
	sh, err := elements.TaprootSighash(tx, spent, elements.SighashDefault, f.s.genesis, 0, leaf)
	if err != nil {
		t.Fatal(err)
	}
	userSigRaw, err := elements.SignSchnorr(sellerKey, sh)
	if err != nil {
		t.Fatal(err)
	}
	userSig := hex.EncodeToString(userSigRaw)

	signExpiry := func(priv []byte, at int64) string {
		d, err := ExpiryDigest(tx.TxID(), at)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := elements.SignSchnorr(priv, d)
		if err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(sig)
	}
	signCosign := func(priv []byte) string {
		d, err := CosignDigest(tx.TxID())
		if err != nil {
			t.Fatal(err)
		}
		sig, err := elements.SignSchnorr(priv, d)
		if err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(sig)
	}
	return f, recSigner, seller, sellerKey, buyer, buyerKey, tx, userSig, signExpiry, signCosign
}

func TestCosignDvP_PlainCosignCannotBypassBroadcastExpiry(t *testing.T) {
	f, recSigner, seller, sellerKey, buyer, buyerKey, tx, userSig, signExpiry, signCosign := dvpTradeFixture(t, store.Rules{})
	now := time.Unix(1_800_000_000, 0)
	f.s.clock = func() time.Time { return now }
	txHex := hex.EncodeToString(tx.Serialize())
	expiresAt := now.Add(5 * time.Minute).Unix()
	sellerExpirySig := signExpiry(sellerKey, expiresAt)

	assertPlainAttemptsRejected := func(stage string) {
		t.Helper()
		beforeSigs := len(recSigner.ctxs)
		attempts := []struct {
			name   string
			req    map[string]any
			want   int
			substr string
		}{
			{"omitted broadcast and no sender_sig", map[string]any{
				"tx": txHex, "asset": f.asset.ID, "sender_aid": seller.AID, "inputs": []int{0},
			}, 403, "sender_sig"},
			{"broadcast false and no sender_sig", map[string]any{
				"tx": txHex, "asset": f.asset.ID, "sender_aid": seller.AID, "inputs": []int{0}, "broadcast": false,
			}, 403, "sender_sig"},
			{"broadcast false with expiry fields", map[string]any{
				"tx": txHex, "asset": f.asset.ID, "sender_aid": seller.AID, "inputs": []int{0}, "broadcast": false,
				"user_sigs": map[string]string{"0": userSig}, "expires_at": expiresAt, "expiry_sig": sellerExpirySig,
			}, 403, "sender_sig"},
			{"buyer sender_sig", map[string]any{
				"tx": txHex, "asset": f.asset.ID, "sender_aid": seller.AID, "inputs": []int{0},
				"sender_sig": signCosign(buyerKey),
			}, 403, "sender_sig"},
			{"seller expiry_sig replayed as sender_sig", map[string]any{
				"tx": txHex, "asset": f.asset.ID, "sender_aid": seller.AID, "inputs": []int{0},
				"sender_sig": sellerExpirySig,
			}, 403, "sender_sig"},
			{"seller input user_sig replayed as sender_sig", map[string]any{
				"tx": txHex, "asset": f.asset.ID, "sender_aid": seller.AID, "inputs": []int{0},
				"sender_sig": userSig,
			}, 403, "sender_sig"},
			{"htlc_inputs smuggled for enclave input", map[string]any{
				"tx": txHex, "asset": f.asset.ID, "sender_aid": seller.AID, "htlc_inputs": []map[string]any{{"input": 0}},
			}, 403, "unclaimed enclave"},
			{"order_inputs smuggled without broadcast", map[string]any{
				"tx": txHex, "asset": f.asset.ID, "sender_aid": seller.AID, "order_inputs": []map[string]any{{"input": 0}},
			}, 400, "broadcast"},
			{"order_inputs smuggled with broadcast", map[string]any{
				"tx": txHex, "asset": f.asset.ID, "sender_aid": seller.AID, "order_inputs": []map[string]any{{"input": 0}}, "broadcast": true,
			}, 403, "unclaimed enclave"},
		}
		for _, a := range attempts {
			code, body := callCosignWith(t, f.s, a.req)
			if code != a.want || !strings.Contains(body, a.substr) {
				t.Fatalf("%s (%s): got %d %s, want %d containing %q", stage, a.name, code, body, a.want, a.substr)
			}
			if strings.Contains(body, "policy_sig") {
				t.Fatalf("%s (%s): leaked policy_sig in %s", stage, a.name, body)
			}
		}
		if len(recSigner.ctxs) != beforeSigs {
			t.Fatalf("%s: SignPolicy called %d times on rejected requests", stage, len(recSigner.ctxs)-beforeSigs)
		}
	}

	// Before expiry: every plain/cross-endpoint bypass attempt is rejected.
	assertPlainAttemptsRejected("before expiry")

	// Before expiry: legitimate broadcast co-sign succeeds, never returns policy_sig,
	// assembles valid witnesses for the seller's input, and preserves the buyer's witness.
	code, body := callCosignWith(t, f.s, map[string]any{
		"tx": txHex, "asset": f.asset.ID, "sender_aid": seller.AID, "inputs": []int{0},
		"broadcast": true, "user_sigs": map[string]string{"0": userSig},
		"expires_at": expiresAt, "expiry_sig": sellerExpirySig,
	})
	if code != 200 {
		t.Fatalf("valid broadcast before expiry: %d %s", code, body)
	}
	var bresp map[string]any
	if err := json.Unmarshal([]byte(body), &bresp); err != nil {
		t.Fatalf("decode broadcast response: %v", err)
	}
	if bresp["txid"] != f.node.broadcast || bresp["sigs"] != nil {
		t.Fatalf("unexpected broadcast response: %s", body)
	}
	if f.node.mempoolChecks != 1 || f.node.sends != 1 || len(recSigner.ctxs) != 1 {
		t.Fatalf("broadcast counts: mempool=%d sends=%d signs=%d, want 1/1/1", f.node.mempoolChecks, f.node.sends, len(recSigner.ctxs))
	}
	sentTx, err := elements.DeserializeTx(mustHexBytes(f.node.lastBroadcast))
	if err != nil {
		t.Fatalf("deserialize broadcast tx: %v", err)
	}
	if sentTx.TxID() != tx.TxID() {
		t.Fatalf("broadcast txid %s != original %s", sentTx.TxID(), tx.TxID())
	}
	tree, err := f.s.treeFor(seller, f.asset)
	if err != nil {
		t.Fatal(err)
	}
	wantLeaf := tree.Leaves["transfer"].Script
	wantControl, _ := tree.ControlBlock("transfer")
	if len(sentTx.InWit) != 2 || len(sentTx.InWit[0].ScriptWitness) != 4 {
		t.Fatalf("unexpected seller witness stack: %+v", sentTx.InWit)
	}
	w0 := sentTx.InWit[0].ScriptWitness
	if !bytes.Equal(w0[2], wantLeaf) || !bytes.Equal(w0[3], wantControl) {
		t.Fatalf("seller witness leaf/control mismatch")
	}
	spent := []*elements.SpentOutput{
		{Asset: elements.ExplicitAsset(elements.MustHex32(f.asset.ID)), Value: elements.ExplicitValue(100), ScriptPubKey: mustHexBytes(enclaveSpk(t, f.s, seller, f.asset))},
		{Asset: elements.ExplicitAsset(elements.MustHex32(oa4USDX)), Value: elements.ExplicitValue(50000), ScriptPubKey: mustHexBytes(oa4FromSpk)},
	}
	sh0, err := elements.TaprootSighash(sentTx, spent, elements.SighashDefault, f.s.genesis, 0, wantLeaf)
	if err != nil {
		t.Fatal(err)
	}
	polPK, err := schnorr.ParsePubKey(mustHexBytes(f.asset.PolicyPub))
	if err != nil {
		t.Fatal(err)
	}
	polSig, err := schnorr.ParseSignature(w0[0])
	if err != nil || !polSig.Verify(sh0[:], polPK) {
		t.Fatalf("broadcast policy signature failed verification")
	}
	sellerPK, err := schnorr.ParsePubKey(mustHexBytes(seller.Pubkeys[0]))
	if err != nil {
		t.Fatal(err)
	}
	uSig, err := schnorr.ParseSignature(w0[1])
	if err != nil || !uSig.Verify(sh0[:], sellerPK) {
		t.Fatalf("broadcast user signature failed verification")
	}
	w1 := sentTx.InWit[1].ScriptWitness
	if len(w1) != 2 || !bytes.Equal(w1[0], []byte{0xde, 0xad, 0xbe, 0xef}) || !bytes.Equal(w1[1], []byte{0xca, 0xfe}) {
		t.Fatalf("buyer payment witness was not preserved: %x", w1)
	}

	// Advance past expiry (while seller is NOT frozen): broadcast and every plain attempt fail.
	f.s.clock = func() time.Time { return now.Add(10 * time.Minute) }
	beforeSigs := len(recSigner.ctxs)

	code, body = callCosignWith(t, f.s, map[string]any{
		"tx": txHex, "asset": f.asset.ID, "sender_aid": seller.AID, "inputs": []int{0},
		"broadcast": true, "user_sigs": map[string]string{"0": userSig},
		"expires_at": expiresAt, "expiry_sig": sellerExpirySig,
	})
	if code != 403 || !strings.Contains(body, "expired") {
		t.Fatalf("broadcast after expiry (unfrozen): got %d %s, want 403 expired", code, body)
	}
	assertPlainAttemptsRejected("after expiry (unfrozen)")

	// Freeze the seller too: broadcast still returns expired, plain attempts still rejected.
	setFrozen(t, f.st, seller, true)
	code, body = callCosignWith(t, f.s, map[string]any{
		"tx": txHex, "asset": f.asset.ID, "sender_aid": seller.AID, "inputs": []int{0},
		"broadcast": true, "user_sigs": map[string]string{"0": userSig},
		"expires_at": expiresAt, "expiry_sig": sellerExpirySig,
	})
	if code != 403 || !strings.Contains(body, "expired") {
		t.Fatalf("broadcast after expiry+freeze: got %d %s, want 403 expired", code, body)
	}
	assertPlainAttemptsRejected("after expiry and freeze")

	// Even with the seller's own sender_sig, a frozen seller is refused on plain /v1/cosign.
	code, body = callCosignWith(t, f.s, map[string]any{
		"tx": txHex, "asset": f.asset.ID, "sender_aid": seller.AID, "inputs": []int{0},
		"sender_sig": signCosign(sellerKey),
	})
	if code != 403 || !strings.Contains(body, "frozen") {
		t.Fatalf("plain cosign while frozen: got %d %s, want 403 frozen", code, body)
	}
	if len(recSigner.ctxs) != beforeSigs {
		t.Fatalf("SignPolicy called %d times after expiry/freeze", len(recSigner.ctxs)-beforeSigs)
	}

	// Unfreeze seller: a legitimate self-initiated plain co-sign with seller's sender_sig succeeds.
	setFrozen(t, f.st, seller, false)
	_ = buyer
	code, body = callCosignWith(t, f.s, map[string]any{
		"tx": txHex, "asset": f.asset.ID, "sender_aid": seller.AID, "inputs": []int{0},
		"sender_sig": signCosign(sellerKey),
	})
	if code != 200 || !strings.Contains(body, "policy_sig") {
		t.Fatalf("legitimate plain cosign: got %d %s, want 200 with policy_sig", code, body)
	}
}

func TestCosignBroadcast_MultiInputWitnessAndPartialBadUserSig(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{})
	recSigner := &recordingSigner{inner: f.s.signer}
	f.s.signer = recSigner
	now := time.Unix(1_800_000_000, 0)
	f.s.clock = func() time.Time { return now }

	seller, sellerKey := regUserWithKey(t, f.st)
	buyer, buyerKey := regUserWithKey(t, f.st)
	coins := f.fund(t, seller, 60, 40)

	payPrev := &elements.Tx{Version: 2, LockTime: 9002}
	payPrev.Out = append(payPrev.Out, explicitOut(oa4USDX, 50000, oa4FromSpk))
	payPrev.NormalizeWitness()
	payPrevID := payPrev.TxID()
	f.node.rawTxs[payPrevID] = hex.EncodeToString(payPrev.Serialize())

	tx := &elements.Tx{Version: 2}
	tx.In = append(tx.In,
		&elements.TxIn{Prevout: coins[0], Sequence: 0xffffffff},
		&elements.TxIn{Prevout: coins[1], Sequence: 0xffffffff},
		&elements.TxIn{Prevout: elements.OutPoint{Hash: internalHash(payPrevID), N: 0}, Sequence: 0xffffffff},
	)
	tx.Out = append(tx.Out,
		enclaveOut(t, f.s, buyer, f.asset, 100),
		explicitOut(oa4USDX, 50000, oa4ToSpk),
	)
	tx.NormalizeWitness()
	tx.InWit[2].ScriptWitness = [][]byte{{0x11, 0x22}}

	spent := []*elements.SpentOutput{
		{Asset: elements.ExplicitAsset(elements.MustHex32(f.asset.ID)), Value: elements.ExplicitValue(60), ScriptPubKey: mustHexBytes(enclaveSpk(t, f.s, seller, f.asset))},
		{Asset: elements.ExplicitAsset(elements.MustHex32(f.asset.ID)), Value: elements.ExplicitValue(40), ScriptPubKey: mustHexBytes(enclaveSpk(t, f.s, seller, f.asset))},
		{Asset: elements.ExplicitAsset(elements.MustHex32(oa4USDX)), Value: elements.ExplicitValue(50000), ScriptPubKey: mustHexBytes(oa4FromSpk)},
	}
	tree, err := f.s.treeFor(seller, f.asset)
	if err != nil {
		t.Fatal(err)
	}
	leaf := tree.Leaves["transfer"].Script
	sh0, _ := elements.TaprootSighash(tx, spent, elements.SighashDefault, f.s.genesis, 0, leaf)
	sh1, _ := elements.TaprootSighash(tx, spent, elements.SighashDefault, f.s.genesis, 1, leaf)
	sig0, _ := elements.SignSchnorr(sellerKey, sh0)
	sig1, _ := elements.SignSchnorr(sellerKey, sh1)
	bad1, _ := elements.SignSchnorr(buyerKey, sh1)

	later := now.Add(5 * time.Minute).Unix()
	d, _ := ExpiryDigest(tx.TxID(), later)
	expSig, _ := elements.SignSchnorr(sellerKey, d)
	txHex := hex.EncodeToString(tx.Serialize())

	// One valid input sig + one invalid input sig: refused 409 with zero policy signing.
	code, body := callCosignWith(t, f.s, map[string]any{
		"tx": txHex, "asset": f.asset.ID, "sender_aid": seller.AID, "inputs": []int{0, 1}, "broadcast": true,
		"user_sigs":  map[string]string{"0": hex.EncodeToString(sig0), "1": hex.EncodeToString(bad1)},
		"expires_at": later, "expiry_sig": hex.EncodeToString(expSig),
	})
	if code != 409 || !strings.Contains(body, "user_sigs[1]") {
		t.Fatalf("partial bad user_sigs: got %d %s, want 409 user_sigs[1]", code, body)
	}
	if len(recSigner.ctxs) != 0 {
		t.Fatalf("SignPolicy called %d times on partial bad user_sigs", len(recSigner.ctxs))
	}

	// Both valid: broadcast succeeds with both seller witnesses verified and buyer witness preserved.
	code, body = callCosignWith(t, f.s, map[string]any{
		"tx": txHex, "asset": f.asset.ID, "sender_aid": seller.AID, "inputs": []int{0, 1}, "broadcast": true,
		"user_sigs":  map[string]string{"0": hex.EncodeToString(sig0), "1": hex.EncodeToString(sig1)},
		"expires_at": later, "expiry_sig": hex.EncodeToString(expSig),
	})
	if code != 200 {
		t.Fatalf("multi-input broadcast: got %d %s", code, body)
	}
	if len(recSigner.ctxs) != 2 || f.node.sends != 1 {
		t.Fatalf("multi-input counts: signs=%d sends=%d, want 2/1", len(recSigner.ctxs), f.node.sends)
	}
	sentTx, err := elements.DeserializeTx(mustHexBytes(f.node.lastBroadcast))
	if err != nil {
		t.Fatal(err)
	}
	if sentTx.TxID() != tx.TxID() {
		t.Fatalf("multi-input broadcast txid %s != %s", sentTx.TxID(), tx.TxID())
	}
	wantControl, _ := tree.ControlBlock("transfer")
	polPK, _ := schnorr.ParsePubKey(mustHexBytes(f.asset.PolicyPub))
	sellerPK, _ := schnorr.ParsePubKey(mustHexBytes(seller.Pubkeys[0]))
	for i := 0; i < 2; i++ {
		w := sentTx.InWit[i].ScriptWitness
		if len(w) != 4 {
			t.Fatalf("input %d witness len=%d, want 4", i, len(w))
		}
		if !bytes.Equal(w[2], leaf) || !bytes.Equal(w[3], wantControl) {
			t.Fatalf("input %d leaf/control mismatch", i)
		}
		sh, err := elements.TaprootSighash(sentTx, spent, elements.SighashDefault, f.s.genesis, i, leaf)
		if err != nil {
			t.Fatal(err)
		}
		ps, err := schnorr.ParseSignature(w[0])
		if err != nil || !ps.Verify(sh[:], polPK) {
			t.Fatalf("input %d policy sig failed verification", i)
		}
		us, err := schnorr.ParseSignature(w[1])
		if err != nil || !us.Verify(sh[:], sellerPK) {
			t.Fatalf("input %d user sig failed verification", i)
		}
	}
	if len(sentTx.InWit[2].ScriptWitness) != 1 || !bytes.Equal(sentTx.InWit[2].ScriptWitness[0], []byte{0x11, 0x22}) {
		t.Fatalf("buyer witness lost: %x", sentTx.InWit[2].ScriptWitness)
	}
}

func TestCosignBroadcast_ChecksAuthAndExpiryBeforePolicyAndLog(t *testing.T) {
	f, recSigner, seller, sellerKey, _, buyerKey, tx, userSig, signExpiry, _ := dvpTradeFixture(t, store.Rules{})
	now := time.Unix(1_800_000_000, 0)
	f.s.clock = func() time.Time { return now }
	txHex := hex.EncodeToString(tx.Serialize())
	later := now.Add(5 * time.Minute).Unix()
	past := now.Add(-time.Minute).Unix()

	// Freeze the seller so any request that erroneously reaches s.approve would
	// leak "sender frozen" and append a refusal to the transparency log.
	setFrozen(t, f.st, seller, true)
	logBefore := logLineCount(t, f.st)

	// Missing or forged expiry_sig must fail with 400 BEFORE policy/log/signing.
	for _, tc := range []struct {
		name string
		req  map[string]any
	}{
		{"missing expiry_sig", map[string]any{
			"tx": txHex, "asset": f.asset.ID, "sender_aid": seller.AID, "inputs": []int{0}, "broadcast": true,
		}},
		{"buyer expiry_sig", map[string]any{
			"tx": txHex, "asset": f.asset.ID, "sender_aid": seller.AID, "inputs": []int{0}, "broadcast": true,
			"user_sigs": map[string]string{"0": userSig}, "expires_at": later, "expiry_sig": signExpiry(buyerKey, later),
		}},
	} {
		code, body := callCosignWith(t, f.s, tc.req)
		if code != 400 {
			t.Fatalf("%s: got %d %s, want 400 before policy check", tc.name, code, body)
		}
	}
	if got := logLineCount(t, f.st); got != logBefore {
		t.Fatalf("unauthenticated broadcast requests wrote %d log entries", got-logBefore)
	}
	if len(recSigner.ctxs) != 0 {
		t.Fatalf("SignPolicy called %d times on unauthenticated broadcast", len(recSigner.ctxs))
	}

	// A genuine seller-signed expired broadcast must return 403 expired (not sender frozen),
	// write no transparency log entries at the early check, and never call SignPolicy.
	code, body := callCosignWith(t, f.s, map[string]any{
		"tx": txHex, "asset": f.asset.ID, "sender_aid": seller.AID, "inputs": []int{0}, "broadcast": true,
		"user_sigs": map[string]string{"0": userSig}, "expires_at": past, "expiry_sig": signExpiry(sellerKey, past),
	})
	if code != 403 || !strings.Contains(body, "expired") {
		t.Fatalf("expired broadcast on frozen seller: got %d %s, want 403 expired", code, body)
	}
	if got := logLineCount(t, f.st); got != logBefore {
		t.Fatalf("early expired broadcast wrote %d log entries", got-logBefore)
	}
	if len(recSigner.ctxs) != 0 {
		t.Fatalf("SignPolicy called %d times on expired broadcast", len(recSigner.ctxs))
	}

	// If the clock crosses expires_at while policy approval is in flight, the
	// re-check inside the asset lock must still refuse with 403 expired,
	// release the transfer record, and never invoke SignPolicy.
	setFrozen(t, f.st, seller, false)
	nowCalls := 0
	f.s.clock = func() time.Time {
		nowCalls++
		// First s.now() samples wallClock before and after getblockchaininfo (calls 1..2).
		if nowCalls <= 2 {
			return now
		}
		return time.Unix(later, 0)
	}
	code, body = callCosignWith(t, f.s, map[string]any{
		"tx": txHex, "asset": f.asset.ID, "sender_aid": seller.AID, "inputs": []int{0}, "broadcast": true,
		"user_sigs": map[string]string{"0": userSig}, "expires_at": later, "expiry_sig": signExpiry(sellerKey, later),
	})
	if code != 403 || !strings.Contains(body, "expired") {
		t.Fatalf("broadcast crossing expiry before signing: got %d %s, want 403 expired", code, body)
	}
	if nowCalls < 3 {
		t.Fatalf("expected post-approve expiry recheck, got %d clock reads", nowCalls)
	}
	if len(recSigner.ctxs) != 0 || f.node.sends != 0 {
		t.Fatalf("post-approve expiry: signs=%d sends=%d, want 0/0", len(recSigner.ctxs), f.node.sends)
	}
	var recs int
	f.st.View(func(st *store.State) { recs = len(st.Transfers) })
	if recs != 0 {
		t.Fatalf("expired broadcast left %d transfer records", recs)
	}

	// If the clock crosses expires_at during signing / mempool check (immediately
	// before broadcast), completeAndBroadcast must still refuse with 403 expired,
	// release the transfer record, and never call sendrawtransaction.
	cur := now
	f.s.clock = func() time.Time { return cur }
	f.s.signer = &hookSigner{
		inner: recSigner,
		onSign: func(PolicyContext) {
			cur = time.Unix(later, 0)
		},
	}
	code, body = callCosignWith(t, f.s, map[string]any{
		"tx": txHex, "asset": f.asset.ID, "sender_aid": seller.AID, "inputs": []int{0}, "broadcast": true,
		"user_sigs": map[string]string{"0": userSig}, "expires_at": later, "expiry_sig": signExpiry(sellerKey, later),
	})
	if code != 403 || !strings.Contains(body, "expired") {
		t.Fatalf("broadcast crossing expiry before submit: got %d %s, want 403 expired", code, body)
	}
	if f.node.mempoolChecks != 1 || f.node.sends != 0 {
		t.Fatalf("pre-submit expiry: mempool=%d sends=%d, want 1/0", f.node.mempoolChecks, f.node.sends)
	}
	f.st.View(func(st *store.State) { recs = len(st.Transfers) })
	if recs != 0 {
		t.Fatalf("pre-submit expired broadcast left %d transfer records", recs)
	}
}

func TestCosignBroadcast_VerifiesUserSigsBeforePolicySigning(t *testing.T) {
	f, recSigner, seller, sellerKey, _, buyerKey, tx, _, signExpiry, _ := dvpTradeFixture(t, store.Rules{})
	now := time.Unix(1_800_000_000, 0)
	f.s.clock = func() time.Time { return now }
	txHex := hex.EncodeToString(tx.Serialize())
	later := now.Add(5 * time.Minute).Unix()

	// Valid expiry_sig, invalid user_sigs (buyer's signature over a dummy hash, and missing).
	dummySig, err := elements.SignSchnorr(buyerKey, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	for _, userSigs := range []map[string]string{nil, {}, {"0": hex.EncodeToString(dummySig)}} {
		code, body := callCosignWith(t, f.s, map[string]any{
			"tx": txHex, "asset": f.asset.ID, "sender_aid": seller.AID, "inputs": []int{0}, "broadcast": true,
			"user_sigs": userSigs, "expires_at": later, "expiry_sig": signExpiry(sellerKey, later),
		})
		if code != 409 || !strings.Contains(body, "not the sender's signature") {
			t.Fatalf("bad user_sigs %v: got %d %s, want 409", userSigs, code, body)
		}
	}
	if len(recSigner.ctxs) != 0 {
		t.Fatalf("SignPolicy called %d times despite invalid user_sigs", len(recSigner.ctxs))
	}
	var recs int
	f.st.View(func(st *store.State) { recs = len(st.Transfers) })
	if recs != 0 {
		t.Fatalf("invalid user_sigs left %d transfer records", recs)
	}
}

func TestCosign_RejectsMalformedRequestCombinations(t *testing.T) {
	f, recSigner, seller, sellerKey, _, _, tx, userSig, signExpiry, signCosign := dvpTradeFixture(t, store.Rules{})
	now := time.Unix(1_800_000_000, 0)
	f.s.clock = func() time.Time { return now }
	txHex := hex.EncodeToString(tx.Serialize())
	later := now.Add(5 * time.Minute).Unix()
	logBefore := logLineCount(t, f.st)

	// 1. htlc_inputs + order_outputs must be rejected 400 without reaching admitOrderOutputs or logging.
	code, body := callCosignWith(t, f.s, map[string]any{
		"tx": txHex, "asset": f.asset.ID, "sender_aid": seller.AID,
		"htlc_inputs":   []map[string]any{{"input": 0}},
		"order_outputs": []map[string]any{{"output": 0, "fill": "51", "expiry": uint32(later)}},
	})
	if code != 400 {
		t.Fatalf("htlc_inputs + order_outputs: got %d %s, want 400", code, body)
	}
	if got := logLineCount(t, f.st); got != logBefore {
		t.Fatalf("htlc_inputs + order_outputs wrote %d log entries", got-logBefore)
	}

	// 2. Duplicate inputs must be rejected 400 on plain, broadcast, and /v1/check without calling SignPolicy.
	code, body = callCosignWith(t, f.s, map[string]any{
		"tx": txHex, "asset": f.asset.ID, "sender_aid": seller.AID,
		"inputs": []int{0, 0}, "sender_sig": signCosign(sellerKey),
	})
	if code != 400 || !strings.Contains(body, "duplicate") {
		t.Fatalf("duplicate inputs (plain): got %d %s, want 400 duplicate", code, body)
	}
	code, body = callCosignWith(t, f.s, map[string]any{
		"tx": txHex, "asset": f.asset.ID, "sender_aid": seller.AID,
		"inputs": []int{0, 0}, "broadcast": true,
		"user_sigs": map[string]string{"0": userSig}, "expires_at": later, "expiry_sig": signExpiry(sellerKey, later),
	})
	if code != 400 || !strings.Contains(body, "duplicate") {
		t.Fatalf("duplicate inputs (broadcast): got %d %s, want 400 duplicate", code, body)
	}
	code, body = callCheckWith(t, f.s, map[string]any{
		"tx": txHex, "asset": f.asset.ID, "sender_aid": seller.AID,
		"inputs": []int{0, 0},
	})
	if code != 400 || !strings.Contains(body, "duplicate") {
		t.Fatalf("duplicate inputs (/v1/check): got %d %s, want 400 duplicate", code, body)
	}

	// 3. Empty inputs (and no htlc_inputs/order_inputs) must be rejected 400 on
	// plain /v1/cosign, broadcast /v1/cosign, and /v1/check, leaving no records or logs.
	code, body = callCosignWith(t, f.s, map[string]any{
		"tx": txHex, "asset": f.asset.ID, "sender_aid": seller.AID,
		"inputs": []int{}, "broadcast": true,
		"expires_at": later, "expiry_sig": signExpiry(sellerKey, later),
	})
	if code != 400 || !strings.Contains(body, "claimed input") {
		t.Fatalf("broadcast with empty inputs: got %d %s, want 400", code, body)
	}
	code, body = callCosignWith(t, f.s, map[string]any{
		"tx": txHex, "asset": f.asset.ID, "sender_aid": seller.AID,
		"inputs": []int{}, "sender_sig": signCosign(sellerKey),
	})
	if code != 400 || !strings.Contains(body, "claimed input") {
		t.Fatalf("plain with empty inputs: got %d %s, want 400", code, body)
	}
	code, body = callCheckWith(t, f.s, map[string]any{
		"tx": txHex, "asset": f.asset.ID, "sender_aid": seller.AID,
		"inputs": []int{},
	})
	if code != 400 || !strings.Contains(body, "claimed input") {
		t.Fatalf("/v1/check with empty inputs: got %d %s, want 400", code, body)
	}

	// 4. Unbalanced asset inputs vs outputs (e.g. 100 in, 200 out) must be
	// refused 400 before approval so unfunded outputs cannot poison holder caps.
	unbal := &elements.Tx{Version: 2}
	unbal.In = []*elements.TxIn{{Prevout: tx.In[0].Prevout, Sequence: 0xffffffff}}
	unbal.Out = []*elements.TxOut{enclaveOut(t, f.s, seller, f.asset, 200)}
	unbal.NormalizeWitness()
	unbalHex := hex.EncodeToString(unbal.Serialize())
	unbalDigest, _ := CosignDigest(unbal.TxID())
	unbalSig, _ := elements.SignSchnorr(sellerKey, unbalDigest)
	code, body = callCosignWith(t, f.s, map[string]any{
		"tx": unbalHex, "asset": f.asset.ID, "sender_aid": seller.AID,
		"inputs": []int{0}, "sender_sig": hex.EncodeToString(unbalSig),
	})
	if code != 400 || !strings.Contains(body, "do not match output atoms") {
		t.Fatalf("unbalanced asset atoms (plain): got %d %s, want 400", code, body)
	}
	code, body = callCheckWith(t, f.s, map[string]any{
		"tx": unbalHex, "asset": f.asset.ID, "sender_aid": seller.AID,
		"inputs": []int{0},
	})
	if code != 400 || !strings.Contains(body, "do not match output atoms") {
		t.Fatalf("unbalanced asset atoms (/v1/check): got %d %s, want 400", code, body)
	}

	if got := logLineCount(t, f.st); got != logBefore {
		t.Fatalf("malformed requests wrote %d log entries", got-logBefore)
	}
	var recs int
	f.st.View(func(st *store.State) { recs = len(st.Transfers) })
	if recs != 0 {
		t.Fatalf("malformed requests left %d transfer records", recs)
	}
	if len(recSigner.ctxs) != 0 {
		t.Fatalf("SignPolicy called %d times on malformed requests", len(recSigner.ctxs))
	}
}

func TestCosignBroadcast_UnansweredPreservesHTLCAndDeadlinesRechecked(t *testing.T) {
	// 1. Unanswered broadcast with htlc_outputs retains the HTLC record alongside the transfer record.
	t.Run("unanswered broadcast preserves htlc", func(t *testing.T) {
		f := newPolicyFixture(t, store.Rules{})
		now := time.Unix(1_800_000_000, 0)
		f.s.clock = func() time.Time { return now }
		seller, sellerKey := regUserWithKey(t, f.st)
		buyer, _ := regUserWithKey(t, f.st)
		coin := f.fund(t, seller, 100)[0]

		h := sha256.Sum256([]byte("secret-for-unanswered-htlc-lock!"))
		tSeq := uint32(now.Add(4 * time.Hour).Unix())
		htree, err := f.s.htlcTree(f.asset, seller, buyer, h, tSeq, 100)
		if err != nil {
			t.Fatal(err)
		}
		htlcSpk := hex.EncodeToString(htree.ScriptPubKey())
		potOut, potProgHex := buildPotOut(t, buyer, h, tSeq, mustHexBytes(oa3Xonly(t)), oa4FeeID, 500)

		lockTx := &elements.Tx{Version: 2}
		lockTx.In = []*elements.TxIn{{Prevout: coin, Sequence: 0xffffffff}}
		lockTx.Out = []*elements.TxOut{
			{
				Asset: elements.ExplicitAsset(elements.MustHex32(f.asset.ID)), Value: elements.ExplicitValue(100),
				Nonce: elements.NullNonce(), ScriptPubKey: htree.ScriptPubKey(),
			},
			potOut,
		}
		lockTx.NormalizeWitness()

		spent := []*elements.SpentOutput{{
			Asset: elements.ExplicitAsset(elements.MustHex32(f.asset.ID)), Value: elements.ExplicitValue(100),
			ScriptPubKey: mustHexBytes(enclaveSpk(t, f.s, seller, f.asset)),
		}}
		encTree, _ := f.s.treeFor(seller, f.asset)
		sh, _ := elements.TaprootSighash(lockTx, spent, elements.SighashDefault, f.s.genesis, 0, encTree.Leaves["transfer"].Script)
		uSig, _ := elements.SignSchnorr(sellerKey, sh)
		later := now.Add(5 * time.Minute).Unix()
		ed, _ := ExpiryDigest(lockTx.TxID(), later)
		eSig, _ := elements.SignSchnorr(sellerKey, ed)

		f.mu.Lock()
		f.dropSend = true
		f.mu.Unlock()
		code, body := callCosignWith(t, f.s, map[string]any{
			"tx": hex.EncodeToString(lockTx.Serialize()), "asset": f.asset.ID, "sender_aid": seller.AID,
			"inputs": []int{0}, "broadcast": true,
			"user_sigs":  map[string]string{"0": hex.EncodeToString(uSig)},
			"expires_at": later, "expiry_sig": hex.EncodeToString(eSig),
			"htlc_outputs": []map[string]any{{
				"output": 0, "buyer_aid": buyer.AID, "hash": hex.EncodeToString(h[:]), "t_seq": tSeq,
				"fee_pot": map[string]any{"output": 1, "seller_program": potProgHex},
			}},
		})
		if code != 409 {
			t.Fatalf("unanswered broadcast: got %d %s, want 409", code, body)
		}
		var haveTransfer, haveHTLC bool
		f.st.View(func(st *store.State) {
			haveTransfer = len(st.Transfers) == 1
			_, haveHTLC = st.HTLCs[htlcSpk]
		})
		if !haveTransfer || !haveHTLC {
			t.Fatalf("unanswered broadcast state: transfer=%v htlc=%v, want true/true", haveTransfer, haveHTLC)
		}
	})

	// 1b. Definite mempool rejection rolls back both HTLC and gated order placements atomically.
	t.Run("definite rejection rolls back combined placements", func(t *testing.T) {
		f := newPolicyFixture(t, store.Rules{})
		now := time.Unix(1_800_000_000, 0)
		f.s.clock = func() time.Time { return now }
		seller, sellerKey := regUserWithKey(t, f.st)
		buyer, _ := regUserWithKey(t, f.st)
		coin := f.fund(t, seller, 100)[0]

		h := sha256.Sum256([]byte("secret-for-rollback-combined-htlc"))
		tSeq := uint32(now.Add(4 * time.Hour).Unix())
		htree, err := f.s.htlcTree(f.asset, seller, buyer, h, tSeq, 60)
		if err != nil {
			t.Fatal(err)
		}
		fillScript := []byte{0x51}
		expiry := uint32(now.Add(4 * time.Hour).Unix())
		otree, err := f.s.orderTree(f.asset, seller, fillScript, expiry)
		if err != nil {
			t.Fatal(err)
		}
		htlcSpk := hex.EncodeToString(htree.ScriptPubKey())
		ordSpk := hex.EncodeToString(otree.ScriptPubKey())
		potOut, potProgHex := buildPotOut(t, buyer, h, tSeq, mustHexBytes(oa3Xonly(t)), oa4FeeID, 500)

		placeTx := &elements.Tx{Version: 2}
		placeTx.In = []*elements.TxIn{{Prevout: coin, Sequence: 0xffffffff}}
		placeTx.Out = []*elements.TxOut{
			{Asset: elements.ExplicitAsset(elements.MustHex32(f.asset.ID)), Value: elements.ExplicitValue(60), Nonce: elements.NullNonce(), ScriptPubKey: htree.ScriptPubKey()},
			{Asset: elements.ExplicitAsset(elements.MustHex32(f.asset.ID)), Value: elements.ExplicitValue(40), Nonce: elements.NullNonce(), ScriptPubKey: otree.ScriptPubKey()},
			potOut,
		}
		placeTx.NormalizeWitness()

		spent := []*elements.SpentOutput{{
			Asset: elements.ExplicitAsset(elements.MustHex32(f.asset.ID)), Value: elements.ExplicitValue(100),
			ScriptPubKey: mustHexBytes(enclaveSpk(t, f.s, seller, f.asset)),
		}}
		encTree, _ := f.s.treeFor(seller, f.asset)
		sh, _ := elements.TaprootSighash(placeTx, spent, elements.SighashDefault, f.s.genesis, 0, encTree.Leaves["transfer"].Script)
		uSig, _ := elements.SignSchnorr(sellerKey, sh)
		later := now.Add(5 * time.Minute).Unix()
		ed, _ := ExpiryDigest(placeTx.TxID(), later)
		eSig, _ := elements.SignSchnorr(sellerKey, ed)

		f.mu.Lock()
		f.node.mempoolReject = "bad-txns-inputs-missingorspent"
		f.mu.Unlock()
		code, body := callCosignWith(t, f.s, map[string]any{
			"tx": hex.EncodeToString(placeTx.Serialize()), "asset": f.asset.ID, "sender_aid": seller.AID,
			"inputs": []int{0}, "broadcast": true,
			"user_sigs":  map[string]string{"0": hex.EncodeToString(uSig)},
			"expires_at": later, "expiry_sig": hex.EncodeToString(eSig),
			"htlc_outputs": []map[string]any{{
				"output": 0, "buyer_aid": buyer.AID, "hash": hex.EncodeToString(h[:]), "t_seq": tSeq,
				"fee_pot": map[string]any{"output": 2, "seller_program": potProgHex},
			}},
			"order_outputs": []map[string]any{{"output": 1, "fill": hex.EncodeToString(fillScript), "expiry": expiry}},
		})
		if code != 409 {
			t.Fatalf("mempool rejection: got %d %s, want 409", code, body)
		}
		var nTransfers, nHTLCs, nOrders int
		f.st.View(func(st *store.State) {
			nTransfers = len(st.Transfers)
			if _, ok := st.HTLCs[htlcSpk]; ok {
				nHTLCs++
			}
			if _, ok := st.GatedOrders[ordSpk]; ok {
				nOrders++
			}
		})
		if nTransfers != 0 || nHTLCs != 0 || nOrders != 0 {
			t.Fatalf("definite rejection leaked state: transfers=%d htlcs=%d orders=%d", nTransfers, nHTLCs, nOrders)
		}
	})

	// 2. HTLC claim cutoff re-checked after approval before SignPolicy.
	t.Run("htlc claim cutoff rechecked before signing", func(t *testing.T) {
		f := newPolicyFixture(t, store.Rules{})
		recSigner := &recordingSigner{inner: f.s.signer}
		f.s.signer = recSigner
		now := time.Unix(1_800_000_000, 0)
		seller, _ := regUserWithKey(t, f.st)
		buyer, _ := regUserWithKey(t, f.st)

		h := sha256.Sum256([]byte("secret-for-htlc-cutoff-recheck!!"))
		tSeq := uint32(now.Add(2 * time.Hour).Unix())
		cutoff := time.Unix(int64(tSeq), 0).Add(-claimCutoff)
		htree, err := f.s.htlcTree(f.asset, seller, buyer, h, tSeq, 100)
		if err != nil {
			t.Fatal(err)
		}
		htlcSpk := hex.EncodeToString(htree.ScriptPubKey())
		if err := f.st.Update(func(st *store.State) error {
			st.HTLCs[htlcSpk] = &store.HTLC{
				SPK: htlcSpk, Asset: f.asset.ID, SellerAID: seller.AID, BuyerAID: buyer.AID,
				Hash: hex.EncodeToString(h[:]), TSeq: tSeq, Value: 100,
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		lockPrev := &elements.Tx{Version: 2, LockTime: 9100}
		lockPrev.Out = []*elements.TxOut{{
			Asset: elements.ExplicitAsset(elements.MustHex32(f.asset.ID)), Value: elements.ExplicitValue(100),
			Nonce: elements.NullNonce(), ScriptPubKey: htree.ScriptPubKey(),
		}}
		lockPrev.NormalizeWitness()
		lockPrevID := lockPrev.TxID()
		f.node.rawTxs[lockPrevID] = hex.EncodeToString(lockPrev.Serialize())

		claimTx := &elements.Tx{Version: 2}
		claimTx.In = []*elements.TxIn{{Prevout: elements.OutPoint{Hash: internalHash(lockPrevID), N: 0}, Sequence: 0xffffffff}}
		claimTx.Out = []*elements.TxOut{enclaveOut(t, f.s, buyer, f.asset, 100)}
		claimTx.NormalizeWitness()

		nowCalls := 0
		f.s.clock = func() time.Time {
			nowCalls++
			if nowCalls <= 2 {
				return cutoff.Add(-time.Second)
			}
			return cutoff
		}
		code, body := callCosignWith(t, f.s, map[string]any{
			"tx": hex.EncodeToString(claimTx.Serialize()), "asset": f.asset.ID, "sender_aid": seller.AID,
			"htlc_inputs": []map[string]any{{"input": 0}},
		})
		if code != 403 || !strings.Contains(body, "cut-off") {
			t.Fatalf("htlc claim crossing cutoff: got %d %s, want 403 cut-off", code, body)
		}
		if nowCalls < 3 || len(recSigner.ctxs) != 0 {
			t.Fatalf("htlc claim crossing cutoff: calls=%d signs=%d, want >=3/0", nowCalls, len(recSigner.ctxs))
		}
		var recs int
		f.st.View(func(st *store.State) { recs = len(st.Transfers) })
		if recs != 0 {
			t.Fatalf("htlc claim crossing cutoff left %d transfer records", recs)
		}

		// Also verify cutoff crossed DURING SignPolicy discards the signature and releases the record.
		cur := cutoff.Add(-time.Second)
		f.s.clock = func() time.Time { return cur }
		f.s.signer = &hookSigner{
			inner: recSigner,
			onSign: func(PolicyContext) {
				cur = cutoff
			},
		}
		code, body = callCosignWith(t, f.s, map[string]any{
			"tx": hex.EncodeToString(claimTx.Serialize()), "asset": f.asset.ID, "sender_aid": seller.AID,
			"htlc_inputs": []map[string]any{{"input": 0}},
		})
		if code != 403 || !strings.Contains(body, "cut-off") || strings.Contains(body, "policy_sig") {
			t.Fatalf("htlc claim crossing cutoff during signing: got %d %s, want 403 cut-off without policy_sig", code, body)
		}
		f.st.View(func(st *store.State) { recs = len(st.Transfers) })
		if recs != 0 {
			t.Fatalf("htlc claim crossing cutoff during signing left %d transfer records", recs)
		}
	})

	// 3. Gated order fill expiry re-checked immediately before broadcast.
	t.Run("gated order fill expiry rechecked before broadcast", func(t *testing.T) {
		f := newPolicyFixture(t, store.Rules{})
		now := time.Unix(1_800_000_000, 0)
		cur := now
		f.s.clock = func() time.Time { return cur }
		maker, _ := regUserWithKey(t, f.st)
		buyer, buyerKey := regUserWithKey(t, f.st)

		fillScript := []byte{0x51}
		expiry := uint32(now.Add(2 * time.Hour).Unix())
		otree, err := f.s.orderTree(f.asset, maker, fillScript, expiry)
		if err != nil {
			t.Fatal(err)
		}
		ordSpk := hex.EncodeToString(otree.ScriptPubKey())
		if err := f.st.Update(func(st *store.State) error {
			st.GatedOrders[ordSpk] = &store.GatedOrder{
				SPK: ordSpk, Asset: f.asset.ID, MakerAID: maker.AID, Fill: hex.EncodeToString(fillScript), Expiry: expiry,
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		ordPrev := &elements.Tx{Version: 2, LockTime: 9200}
		ordPrev.Out = []*elements.TxOut{{
			Asset: elements.ExplicitAsset(elements.MustHex32(f.asset.ID)), Value: elements.ExplicitValue(100),
			Nonce: elements.NullNonce(), ScriptPubKey: otree.ScriptPubKey(),
		}}
		ordPrev.NormalizeWitness()
		ordPrevID := ordPrev.TxID()
		f.node.rawTxs[ordPrevID] = hex.EncodeToString(ordPrev.Serialize())

		fillTx := &elements.Tx{Version: 2}
		fillTx.In = []*elements.TxIn{{Prevout: elements.OutPoint{Hash: internalHash(ordPrevID), N: 0}, Sequence: 0xffffffff}}
		fillTx.Out = []*elements.TxOut{enclaveOut(t, f.s, buyer, f.asset, 100)}
		fillTx.NormalizeWitness()

		f.s.signer = &hookSigner{
			inner: f.s.signer,
			onSign: func(PolicyContext) {
				cur = time.Unix(int64(expiry), 0)
			},
		}
		takerExp := time.Unix(int64(expiry), 0).Add(10 * time.Minute).Unix()
		takerSig := signFillExpiry(t, buyerKey, fillTx, takerExp)
		code, body := callCosignWith(t, f.s, map[string]any{
			"tx": hex.EncodeToString(fillTx.Serialize()), "asset": f.asset.ID, "sender_aid": maker.AID,
			"order_inputs": []map[string]any{{"input": 0}}, "broadcast": true,
			"expires_at": takerExp, "expiry_sig": takerSig,
		})
		if code != 403 || !strings.Contains(body, "expired") {
			t.Fatalf("order fill crossing expiry before broadcast: got %d %s, want 403 expired", code, body)
		}
		if f.node.mempoolChecks != 1 || f.node.sends != 0 {
			t.Fatalf("order fill crossing expiry: mempool=%d sends=%d, want 1/0", f.node.mempoolChecks, f.node.sends)
		}
		var recs int
		f.st.View(func(st *store.State) { recs = len(st.Transfers) })
		if recs != 0 {
			t.Fatalf("order fill crossing expiry left %d transfer records", recs)
		}
	})
}

func TestCosign_HardeningInvariants(t *testing.T) {
	// 1. Duplicate transaction outpoints across distinct input indices are refused 400.
	t.Run("duplicate outpoints rejected", func(t *testing.T) {
		f := newPolicyFixture(t, store.Rules{})
		recSigner := &recordingSigner{inner: f.s.signer}
		f.s.signer = recSigner
		seller, sellerKey := regUserWithKey(t, f.st)
		buyer, _ := regUserWithKey(t, f.st)
		coin := f.fund(t, seller, 100)[0]

		dupTx := &elements.Tx{Version: 2}
		dupTx.In = []*elements.TxIn{
			{Prevout: coin, Sequence: 0xffffffff},
			{Prevout: coin, Sequence: 0xffffffff},
		}
		dupTx.Out = []*elements.TxOut{enclaveOut(t, f.s, buyer, f.asset, 200)}
		dupTx.NormalizeWitness()
		dupHex := hex.EncodeToString(dupTx.Serialize())
		d, _ := CosignDigest(dupTx.TxID())
		sig, _ := elements.SignSchnorr(sellerKey, d)

		code, body := callCosignWith(t, f.s, map[string]any{
			"tx": dupHex, "asset": f.asset.ID, "sender_aid": seller.AID,
			"inputs": []int{0, 1}, "sender_sig": hex.EncodeToString(sig),
		})
		if code != 400 || !strings.Contains(body, "duplicates an earlier outpoint") {
			t.Fatalf("duplicate outpoints (plain): got %d %s, want 400", code, body)
		}
		code, body = callCheckWith(t, f.s, map[string]any{
			"tx": dupHex, "asset": f.asset.ID, "sender_aid": seller.AID,
			"inputs": []int{0, 1},
		})
		if code != 400 || !strings.Contains(body, "duplicates an earlier outpoint") {
			t.Fatalf("duplicate outpoints (/v1/check): got %d %s, want 400", code, body)
		}
		if len(recSigner.ctxs) != 0 {
			t.Fatalf("SignPolicy called %d times on duplicate outpoints", len(recSigner.ctxs))
		}
	})

	// 2. Stray other-asset coins sent to an enclave address remain recoverable via plain /v1/cosign.
	t.Run("stray non-restricted enclave coin recoverable", func(t *testing.T) {
		f := newPolicyFixture(t, store.Rules{})
		seller, sellerKey := regUserWithKey(t, f.st)
		strayPrev := &elements.Tx{Version: 2, LockTime: 9300}
		strayPrev.Out = []*elements.TxOut{explicitOut(oa4USDX, 5000, enclaveSpk(t, f.s, seller, f.asset))}
		strayPrev.NormalizeWitness()
		strayID := strayPrev.TxID()
		f.node.rawTxs[strayID] = hex.EncodeToString(strayPrev.Serialize())

		recoverTx := &elements.Tx{Version: 2}
		recoverTx.In = []*elements.TxIn{{Prevout: elements.OutPoint{Hash: internalHash(strayID), N: 0}, Sequence: 0xffffffff}}
		recoverTx.Out = []*elements.TxOut{explicitOut(oa4USDX, 5000, oa4ToSpk)}
		recoverTx.NormalizeWitness()
		d, _ := CosignDigest(recoverTx.TxID())
		sig, _ := elements.SignSchnorr(sellerKey, d)

		code, body := callCosignWith(t, f.s, map[string]any{
			"tx": hex.EncodeToString(recoverTx.Serialize()), "asset": f.asset.ID, "sender_aid": seller.AID,
			"inputs": []int{0}, "sender_sig": hex.EncodeToString(sig),
		})
		if code != 200 || !strings.Contains(body, "policy_sig") {
			t.Fatalf("recover stray coin: got %d %s, want 200 with policy_sig", code, body)
		}
	})

	// 3. HTLC claim rejects wrong-asset or wrong-value dust coins at the HTLC script.
	t.Run("htlc claim rejects dust prevout asset and amount", func(t *testing.T) {
		f := newPolicyFixture(t, store.Rules{})
		recSigner := &recordingSigner{inner: f.s.signer}
		f.s.signer = recSigner
		now := time.Unix(1_800_000_000, 0)
		f.s.clock = func() time.Time { return now }
		seller, _ := regUserWithKey(t, f.st)
		buyer, _ := regUserWithKey(t, f.st)

		h := sha256.Sum256([]byte("secret-for-htlc-dust-grief-test!"))
		tSeq := uint32(now.Add(4 * time.Hour).Unix())
		htree, err := f.s.htlcTree(f.asset, seller, buyer, h, tSeq, 100)
		if err != nil {
			t.Fatal(err)
		}
		htlcSpk := hex.EncodeToString(htree.ScriptPubKey())
		if err := f.st.Update(func(st *store.State) error {
			st.HTLCs[htlcSpk] = &store.HTLC{
				SPK: htlcSpk, Asset: f.asset.ID, SellerAID: seller.AID, BuyerAID: buyer.AID,
				Hash: hex.EncodeToString(h[:]), TSeq: tSeq, Value: 100,
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		// Dust of a different asset sent to the HTLC script.
		wrongAssetPrev := &elements.Tx{Version: 2, LockTime: 9400}
		wrongAssetPrev.Out = []*elements.TxOut{explicitOut(oa4USDX, 1, htlcSpk)}
		wrongAssetPrev.NormalizeWitness()
		f.node.rawTxs[wrongAssetPrev.TxID()] = hex.EncodeToString(wrongAssetPrev.Serialize())

		// Wrong amount of the restricted asset sent to the HTLC script.
		wrongValPrev := &elements.Tx{Version: 2, LockTime: 9401}
		wrongValPrev.Out = []*elements.TxOut{{
			Asset: elements.ExplicitAsset(elements.MustHex32(f.asset.ID)), Value: elements.ExplicitValue(1),
			Nonce: elements.NullNonce(), ScriptPubKey: htree.ScriptPubKey(),
		}}
		wrongValPrev.NormalizeWitness()
		f.node.rawTxs[wrongValPrev.TxID()] = hex.EncodeToString(wrongValPrev.Serialize())

		for _, tc := range []struct {
			name   string
			prevID string
			substr string
		}{
			{"wrong asset dust", wrongAssetPrev.TxID(), "does not carry this asset"},
			{"wrong value dust", wrongValPrev.TxID(), "exact amount"},
		} {
			claimTx := &elements.Tx{Version: 2}
			claimTx.In = []*elements.TxIn{{Prevout: elements.OutPoint{Hash: internalHash(tc.prevID), N: 0}, Sequence: 0xffffffff}}
			claimTx.Out = []*elements.TxOut{enclaveOut(t, f.s, buyer, f.asset, 100)}
			claimTx.NormalizeWitness()
			code, body := callCosignWith(t, f.s, map[string]any{
				"tx": hex.EncodeToString(claimTx.Serialize()), "asset": f.asset.ID, "sender_aid": seller.AID,
				"htlc_inputs": []map[string]any{{"input": 0}},
			})
			if code != 403 || !strings.Contains(body, tc.substr) {
				t.Fatalf("%s: got %d %s, want 403 %q", tc.name, code, body, tc.substr)
			}
		}
		var recs int
		f.st.View(func(st *store.State) { recs = len(st.Transfers) })
		if len(recSigner.ctxs) != 0 || recs != 0 {
			t.Fatalf("dust HTLC claims: signs=%d recs=%d, want 0/0", len(recSigner.ctxs), recs)
		}
	})

	// 4. Gated order fill rejects wrong-asset prevout and unbalanced restricted outputs.
	t.Run("gated fill enforces prevout asset and balance", func(t *testing.T) {
		f := newPolicyFixture(t, store.Rules{})
		recSigner := &recordingSigner{inner: f.s.signer}
		f.s.signer = recSigner
		now := time.Unix(1_800_000_000, 0)
		f.s.clock = func() time.Time { return now }
		maker, _ := regUserWithKey(t, f.st)
		buyer, buyerKey := regUserWithKey(t, f.st)

		fillScript := []byte{0x51}
		expiry := uint32(now.Add(2 * time.Hour).Unix())
		otree, err := f.s.orderTree(f.asset, maker, fillScript, expiry)
		if err != nil {
			t.Fatal(err)
		}
		ordSpk := hex.EncodeToString(otree.ScriptPubKey())
		if err := f.st.Update(func(st *store.State) error {
			st.GatedOrders[ordSpk] = &store.GatedOrder{
				SPK: ordSpk, Asset: f.asset.ID, MakerAID: maker.AID, Fill: hex.EncodeToString(fillScript), Expiry: expiry,
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}

		wrongAssetPrev := &elements.Tx{Version: 2, LockTime: 9500}
		wrongAssetPrev.Out = []*elements.TxOut{explicitOut(oa4USDX, 100, ordSpk)}
		wrongAssetPrev.NormalizeWitness()
		f.node.rawTxs[wrongAssetPrev.TxID()] = hex.EncodeToString(wrongAssetPrev.Serialize())

		goodPrev := &elements.Tx{Version: 2, LockTime: 9501}
		goodPrev.Out = []*elements.TxOut{{
			Asset: elements.ExplicitAsset(elements.MustHex32(f.asset.ID)), Value: elements.ExplicitValue(100),
			Nonce: elements.NullNonce(), ScriptPubKey: otree.ScriptPubKey(),
		}}
		goodPrev.NormalizeWitness()
		f.node.rawTxs[goodPrev.TxID()] = hex.EncodeToString(goodPrev.Serialize())

		badAssetTx := &elements.Tx{Version: 2}
		badAssetTx.In = []*elements.TxIn{{Prevout: elements.OutPoint{Hash: internalHash(wrongAssetPrev.TxID()), N: 0}, Sequence: 0xffffffff}}
		badAssetTx.Out = []*elements.TxOut{enclaveOut(t, f.s, buyer, f.asset, 100)}
		badAssetTx.NormalizeWitness()
		takerExp := now.Add(10 * time.Minute).Unix()
		code, body := callCosignWith(t, f.s, map[string]any{
			"tx": hex.EncodeToString(badAssetTx.Serialize()), "asset": f.asset.ID, "sender_aid": maker.AID,
			"order_inputs": []map[string]any{{"input": 0}}, "broadcast": true,
			"expires_at": takerExp, "expiry_sig": signFillExpiry(t, buyerKey, badAssetTx, takerExp),
		})
		if code != 403 || !strings.Contains(body, "does not carry this asset") {
			t.Fatalf("gated fill wrong asset: got %d %s, want 403", code, body)
		}

		unbalTx := &elements.Tx{Version: 2}
		unbalTx.In = []*elements.TxIn{{Prevout: elements.OutPoint{Hash: internalHash(goodPrev.TxID()), N: 0}, Sequence: 0xffffffff}}
		unbalTx.Out = []*elements.TxOut{enclaveOut(t, f.s, buyer, f.asset, 150)}
		unbalTx.NormalizeWitness()
		code, body = callCosignWith(t, f.s, map[string]any{
			"tx": hex.EncodeToString(unbalTx.Serialize()), "asset": f.asset.ID, "sender_aid": maker.AID,
			"order_inputs": []map[string]any{{"input": 0}}, "broadcast": true,
			"expires_at": takerExp, "expiry_sig": signFillExpiry(t, buyerKey, unbalTx, takerExp),
		})
		if code != 403 || !strings.Contains(body, "do not match output atoms") {
			t.Fatalf("gated fill unbalanced: got %d %s, want 403", code, body)
		}
		if len(recSigner.ctxs) != 0 {
			t.Fatalf("SignPolicy called %d times on invalid gated fills", len(recSigner.ctxs))
		}
	})

	// 5. Server.now() re-samples the wall clock after getblockchaininfo completes.
	t.Run("now resamples wall clock after rpc", func(t *testing.T) {
		f := newPolicyFixture(t, store.Rules{})
		t1 := time.Unix(1_800_000_000, 0)
		t2 := t1.Add(30 * time.Second)
		calls := 0
		f.s.clock = func() time.Time {
			calls++
			if calls == 1 {
				return t1
			}
			return t2
		}
		got := f.s.now()
		if !got.Equal(t2) {
			t.Fatalf("now()=%v, want post-RPC sample %v", got, t2)
		}
	})

	// 6. release() does not restore h.replaced if the follower already confirmed h.txid.
	t.Run("release skips restoring replaced record after confirmation", func(t *testing.T) {
		f := newPolicyFixture(t, store.Rules{})
		oldRec := store.TransferRecord{Txid: strings.Repeat("aa", 32), Asset: f.asset.ID, Kind: "htlc-claim", ID: "op:0", Height: -1}
		newRec := store.TransferRecord{Txid: strings.Repeat("bb", 32), Asset: f.asset.ID, Kind: "htlc-claim", ID: "op:0", Height: 505}
		if err := f.st.Update(func(st *store.State) error {
			st.Transfers = append(st.Transfers, newRec)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		f.s.release(&hold{made: true, asset: f.asset.ID, txid: newRec.Txid, replaced: []store.TransferRecord{oldRec}})
		var recs []store.TransferRecord
		f.st.View(func(st *store.State) { recs = append(recs, st.Transfers...) })
		if len(recs) != 1 || recs[0].Txid != newRec.Txid {
			t.Fatalf("release after confirmation corrupted transfers: %+v", recs)
		}
	})

	// 7. approve refuses an HTLC re-claim atomically if the follower already confirmed a claim of that outpoint.
	t.Run("approve refuses htlc reclaim once mined", func(t *testing.T) {
		f := newPolicyFixture(t, store.Rules{})
		seller, _ := regUserWithKey(t, f.st)
		buyer, _ := regUserWithKey(t, f.st)
		op := strings.Repeat("cc", 32) + ":0"
		mined := store.TransferRecord{Txid: strings.Repeat("dd", 32), Asset: f.asset.ID, Kind: "htlc-claim", ID: op, Height: 505}
		if err := f.st.Update(func(st *store.State) error {
			st.Transfers = append(st.Transfers, mined)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		tx := &elements.Tx{Version: 2, Out: []*elements.TxOut{enclaveOut(t, f.s, buyer, f.asset, 100)}}
		tx.NormalizeWitness()
		move := &movement{asset: f.asset, sender: seller, tx: tx, txid: tx.TxID(), reclaim: op}
		_, _, err := f.s.approve(move, &commitment{
			rec: store.TransferRecord{Txid: tx.TxID(), Kind: "htlc-claim", ID: op}, atoms: 100, supersede: true,
		})
		wantRefusal(t, err, "htlc")
		var recs []store.TransferRecord
		f.st.View(func(st *store.State) { recs = append(recs, st.Transfers...) })
		if len(recs) != 1 || recs[0].Txid != mined.Txid {
			t.Fatalf("expected only the mined claim to remain, got %+v", recs)
		}
	})

	// 8. releaseWithPlacements restores pre-existing HTLC/order entries and removes the hold atomically.
	t.Run("releaseWithPlacements restores prior entries", func(t *testing.T) {
		f := newPolicyFixture(t, store.Rules{})
		prevH := &store.HTLC{SPK: "h1", Asset: f.asset.ID, LockTxid: "old"}
		newH := &store.HTLC{SPK: "h1", Asset: f.asset.ID, LockTxid: "new"}
		newO := &store.GatedOrder{SPK: "o1", Asset: f.asset.ID, LockTxid: "new"}
		rec := store.TransferRecord{Txid: strings.Repeat("ee", 32), Asset: f.asset.ID, Height: -1}
		if err := f.st.Update(func(st *store.State) error {
			st.Transfers = append(st.Transfers, rec)
			st.HTLCs["h1"] = newH
			st.GatedOrders["o1"] = newO
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		f.s.releaseWithPlacements(
			&hold{made: true, asset: f.asset.ID, txid: rec.Txid},
			map[string]*store.HTLC{"h1": prevH},
			map[string]*store.GatedOrder{"o1": nil},
		)
		var gotTransfers int
		var gotHTLC *store.HTLC
		var hasOrder bool
		f.st.View(func(st *store.State) {
			gotTransfers = len(st.Transfers)
			gotHTLC = st.HTLCs["h1"]
			_, hasOrder = st.GatedOrders["o1"]
		})
		if gotTransfers != 0 || gotHTLC == nil || gotHTLC.LockTxid != "old" || hasOrder {
			t.Fatalf("releaseWithPlacements state: transfers=%d htlc=%+v hasOrder=%v", gotTransfers, gotHTLC, hasOrder)
		}
	})

	// 9. Malformed transaction hex is rejected 400 (no silent prefix truncation).
	t.Run("malformed tx hex rejected", func(t *testing.T) {
		f := newPolicyFixture(t, store.Rules{})
		seller, _ := regUserWithKey(t, f.st)
		code, body := callCosignWith(t, f.s, map[string]any{
			"tx": "02000000zz", "asset": f.asset.ID, "sender_aid": seller.AID, "inputs": []int{0},
		})
		if code != 400 || !strings.Contains(body, "tx:") {
			t.Fatalf("malformed tx hex: got %d %s, want 400 tx:", code, body)
		}
	})
}

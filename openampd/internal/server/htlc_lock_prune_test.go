package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/ConcatenaLabs/openamp/openampd/internal/elements"
	"github.com/ConcatenaLabs/openamp/openampd/internal/rpc"
	"github.com/ConcatenaLabs/openamp/openampd/internal/store"
)

func buildPotOut(t *testing.T, buyer *store.User, hash [32]byte, tSeq uint32, sellerProg []byte, feeAssetDisplay string, value uint64) (*elements.TxOut, string) {
	t.Helper()
	var feeInternal [32]byte
	copy(feeInternal[:], explicitAssetCommit(feeAssetDisplay)[1:])
	potTree, err := elements.FeePotTree(elements.FeePotTerms{
		Hash:          hash,
		BuyerX:        elements.MustHex32(buyer.Pubkeys[0]),
		TSeq:          tSeq,
		SellerVersion: 1,
		SellerProgram: sellerProg,
		FeeAsset:      feeInternal,
		Value:         value,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &elements.TxOut{
		Asset:        elements.ExplicitAsset(elements.MustHex32(feeAssetDisplay)),
		Value:        elements.ExplicitValue(value),
		Nonce:        elements.NullNonce(),
		ScriptPubKey: potTree.ScriptPubKey(),
	}, hex.EncodeToString(sellerProg)
}

func TestHTLCLockRequiresSellerAuthority(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{})
	now := time.Unix(1_800_000_000, 0)
	f.s.clock = func() time.Time { return now }

	seller, sellerKey := regUserWithKey(t, f.st)
	buyer, buyerKey := regUserWithKey(t, f.st)
	stranger, strangerKey := regUserWithKey(t, f.st)
	_ = stranger
	coin := f.fund(t, seller, 100)[0]

	h := sha256.Sum256([]byte("htlc-lock-seller-authority-secret"))
	tSeq := uint32(now.Add(4 * time.Hour).Unix())
	htree, err := f.s.htlcTree(f.asset, seller, buyer, h, tSeq, 100)
	if err != nil {
		t.Fatal(err)
	}
	sellerPayout := mustHexBytes(oa3Xonly(t))
	potOut, potProgHex := buildPotOut(t, buyer, h, tSeq, sellerPayout, oa4FeeID, 500)

	lockTx := &elements.Tx{
		Version: 2,
		In:      []*elements.TxIn{{Prevout: coin, Sequence: 0xffffffff}},
		Out: []*elements.TxOut{
			{
				Asset:        elements.ExplicitAsset(elements.MustHex32(f.asset.ID)),
				Value:        elements.ExplicitValue(100),
				Nonce:        elements.NullNonce(),
				ScriptPubKey: htree.ScriptPubKey(),
			},
			potOut,
		},
	}
	lockTx.NormalizeWitness()
	txHex := hex.EncodeToString(lockTx.Serialize())

	otherTx := &elements.Tx{Version: 2, LockTime: 99, In: lockTx.In, Out: lockTx.Out}
	otherDigest, _ := CosignDigest(otherTx.TxID())
	wrongTxSig, _ := elements.SignSchnorr(sellerKey, otherDigest)

	signCosign := func(priv []byte) string {
		d, _ := CosignDigest(lockTx.TxID())
		sig, err := elements.SignSchnorr(priv, d)
		if err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(sig)
	}

	htlcEntry := map[string]any{
		"output":    0,
		"buyer_aid": buyer.AID,
		"hash":      hex.EncodeToString(h[:]),
		"t_seq":     tSeq,
		"fee_pot":   map[string]any{"output": 1, "seller_program": potProgHex},
	}

	// Plain /v1/cosign without the seller's signature over this tx must record nothing.
	for _, tc := range []struct {
		name string
		sig  string
	}{
		{"missing sender_sig", ""},
		{"buyer sender_sig", signCosign(buyerKey)},
		{"stranger sender_sig", signCosign(strangerKey)},
		{"seller sig over different tx", hex.EncodeToString(wrongTxSig)},
	} {
		req := map[string]any{
			"tx":           txHex,
			"asset":        f.asset.ID,
			"sender_aid":   seller.AID,
			"inputs":       []int{0},
			"htlc_outputs": []any{htlcEntry},
		}
		if tc.sig != "" {
			req["sender_sig"] = tc.sig
		}
		code, body := callCosignWith(t, f.s, req)
		if code != 403 || !strings.Contains(body, "sender_sig") {
			t.Fatalf("%s: got %d %s, want 403 sender_sig", tc.name, code, body)
		}
		f.st.View(func(st *store.State) {
			if len(st.HTLCs) != 0 || len(st.Transfers) != 0 {
				t.Fatalf("%s recorded state without seller authority: htlcs=%d transfers=%d", tc.name, len(st.HTLCs), len(st.Transfers))
			}
		})
	}

	// Broadcast /v1/cosign without valid seller expiry_sig or user_sigs must record nothing.
	later := now.Add(5 * time.Minute).Unix()
	expDigest, _ := ExpiryDigest(lockTx.TxID(), later)
	buyerExpSig, _ := elements.SignSchnorr(buyerKey, expDigest)
	sellerExpSig, _ := elements.SignSchnorr(sellerKey, expDigest)

	code, body := callCosignWith(t, f.s, map[string]any{
		"tx":           txHex,
		"asset":        f.asset.ID,
		"sender_aid":   seller.AID,
		"inputs":       []int{0},
		"broadcast":    true,
		"expires_at":   later,
		"expiry_sig":   hex.EncodeToString(buyerExpSig),
		"user_sigs":    map[string]string{"0": strings.Repeat("11", 64)},
		"htlc_outputs": []any{htlcEntry},
	})
	if code != 400 {
		t.Fatalf("broadcast with buyer expiry_sig: got %d %s, want 400", code, body)
	}
	code, body = callCosignWith(t, f.s, map[string]any{
		"tx":           txHex,
		"asset":        f.asset.ID,
		"sender_aid":   seller.AID,
		"inputs":       []int{0},
		"broadcast":    true,
		"expires_at":   later,
		"expiry_sig":   hex.EncodeToString(sellerExpSig),
		"user_sigs":    map[string]string{"0": strings.Repeat("11", 64)},
		"htlc_outputs": []any{htlcEntry},
	})
	if code != 409 {
		t.Fatalf("broadcast with invalid seller user_sig: got %d %s, want 409", code, body)
	}
	f.st.View(func(st *store.State) {
		if len(st.HTLCs) != 0 || len(st.Transfers) != 0 {
			t.Fatalf("unauthenticated broadcast recorded state: htlcs=%d transfers=%d", len(st.HTLCs), len(st.Transfers))
		}
	})

	// /v1/check validates without recording anything.
	code, body = callCheckWith(t, f.s, map[string]any{
		"tx":           txHex,
		"asset":        f.asset.ID,
		"sender_aid":   seller.AID,
		"inputs":       []int{0},
		"htlc_outputs": []any{htlcEntry},
	})
	if code != 200 {
		t.Fatalf("/v1/check valid lock: got %d %s, want 200", code, body)
	}
	f.st.View(func(st *store.State) {
		if len(st.HTLCs) != 0 || len(st.Transfers) != 0 {
			t.Fatalf("/v1/check recorded state: htlcs=%d transfers=%d", len(st.HTLCs), len(st.Transfers))
		}
	})

	// With the seller's own sender_sig, /v1/cosign admits and records the HTLC.
	code, body = callCosignWith(t, f.s, map[string]any{
		"tx":           txHex,
		"asset":        f.asset.ID,
		"sender_aid":   seller.AID,
		"inputs":       []int{0},
		"sender_sig":   signCosign(sellerKey),
		"htlc_outputs": []any{htlcEntry},
	})
	if code != 200 {
		t.Fatalf("authenticated /v1/cosign lock: got %d %s, want 200", code, body)
	}
	htlcSpk := hex.EncodeToString(htree.ScriptPubKey())
	f.st.View(func(st *store.State) {
		if _, ok := st.HTLCs[htlcSpk]; !ok {
			t.Fatalf("authenticated lock did not record HTLC %s", htlcSpk)
		}
	})
}

func TestFollowTickPrunesSpentAndReleasedHTLCAndGatedOrderBeforeExpiry(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	node := newFakeFollowerNode(200, t0.Unix())
	s, st, now := newFollowerTestServer(t, node, t0)

	issuer := regUser(t, st, nil)
	seller := regUser(t, st, nil)
	buyer := regUser(t, st, nil)
	maker := regUser(t, st, nil)
	asset := oa3Asset(t, issuer.AID, store.Rules{})
	putAsset(t, st, asset)

	// All deadlines are well in the future (hours/days ahead).
	futureTSeq := uint32(t0.Add(6 * time.Hour).Unix())
	futureExpiry := uint32(t0.Add(24 * time.Hour).Unix())

	const (
		claimedSPK   = "5120" + "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
		activeSPK    = "5120" + "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"
		releasedSPK  = "5120" + "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3"
		twinSPK      = "5120" + "d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4"
		filledOrdSPK = "5120" + "e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5"
	)

	// Active unclaimed HTLC, second twin HTLC, and partially-filled gated order have live UTXOs at height 200.
	node.unspents[activeSPK] = rpc.ScanUnspent{TxID: "lock-active", Vout: 0, ScriptPubKey: activeSPK, Amount: 2.0, Asset: asset.ID}
	node.unspents[twinSPK] = rpc.ScanUnspent{TxID: "lock-twin", Vout: 0, ScriptPubKey: twinSPK, Amount: 1.0, Asset: asset.ID}
	node.unspents[filledOrdSPK] = rpc.ScanUnspent{TxID: "fill-part-1", Vout: 3, ScriptPubKey: filledOrdSPK, Amount: 4.0, Asset: asset.ID}

	if err := st.Update(func(x *store.State) error {
		x.Height = 199
		x.HTLCs[claimedSPK] = &store.HTLC{
			SPK: claimedSPK, Asset: asset.ID, SellerAID: seller.AID, BuyerAID: buyer.AID,
			TSeq: futureTSeq, Value: 100_000_000, LockTxid: "lock-claimed", Vout: 0,
		}
		x.HTLCs[activeSPK] = &store.HTLC{
			SPK: activeSPK, Asset: asset.ID, SellerAID: seller.AID, BuyerAID: buyer.AID,
			TSeq: futureTSeq, Value: 200_000_000, LockTxid: "lock-active", Vout: 0,
		}
		x.HTLCs[releasedSPK] = &store.HTLC{
			SPK: releasedSPK, Asset: asset.ID, SellerAID: seller.AID, BuyerAID: buyer.AID,
			TSeq: futureTSeq, Value: 50_000_000, LockTxid: "lock-abandoned", Vout: 0,
		}
		// Same-tx twin HTLC (vout 0 and vout 1 both paid twinSPK; vout 1 claimed first, vout 0 still live).
		x.HTLCs[twinSPK] = &store.HTLC{
			SPK: twinSPK, Asset: asset.ID, SellerAID: seller.AID, BuyerAID: buyer.AID,
			TSeq: futureTSeq, Value: 100_000_000, LockTxid: "lock-twin", Vout: 1,
			ExtraLockTxids: []string{"lock-twin"},
		}
		x.GatedOrders[filledOrdSPK] = &store.GatedOrder{
			SPK: filledOrdSPK, Asset: asset.ID, MakerAID: maker.AID,
			Expiry: futureExpiry, LockTxid: "order-lock", Vout: 0,
		}
		x.Transfers = []store.TransferRecord{
			{Txid: "lock-claimed", Asset: asset.ID, SenderAID: seller.AID, Height: 150},
			{Txid: "claim-1", Asset: asset.ID, SenderAID: seller.AID, Atoms: 100_000_000, Height: 200, Kind: "htlc-claim", ID: "lock-claimed:0"},
			{Txid: "lock-active", Asset: asset.ID, SenderAID: seller.AID, Height: 150},
			{Txid: "lock-abandoned", Asset: asset.ID, SenderAID: seller.AID, Height: -1, Released: 200},
			{Txid: "lock-twin", Asset: asset.ID, SenderAID: seller.AID, Height: 150},
			{Txid: "claim-twin-1", Asset: asset.ID, SenderAID: seller.AID, Atoms: 100_000_000, Height: 200, Kind: "htlc-claim", ID: "lock-twin:1"},
			{Txid: "order-lock", Asset: asset.ID, SenderAID: maker.AID, Height: 150},
			{Txid: "fill-part-1", Asset: asset.ID, SenderAID: maker.AID, Atoms: 100_000_000, Height: 200, Kind: "order-fill", ID: filledOrdSPK},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Tick at 200: claimedSPK and releasedSPK are observed empty (EmptyAt=200),
	// while twinSPK and filledOrdSPK still have live UTXOs (EmptyAt=0) and activeSPK is not scanned at all.
	if err := s.followTick(); err != nil {
		t.Fatalf("tick 200: %v", err)
	}
	st.View(func(x *store.State) {
		if got := x.HTLCs[claimedSPK].EmptyAt; got != 200 {
			t.Fatalf("claimedSPK EmptyAt = %d, want 200 (spent before TSeq)", got)
		}
		if got := x.HTLCs[releasedSPK].EmptyAt; got != 200 {
			t.Fatalf("releasedSPK EmptyAt = %d, want 200 (lock released before TSeq)", got)
		}
		if got := x.HTLCs[twinSPK].EmptyAt; got != 0 {
			t.Fatalf("twinSPK EmptyAt = %d, want 0 while vout 0 is live", got)
		}
		if got := x.GatedOrders[filledOrdSPK].EmptyAt; got != 0 {
			t.Fatalf("filledOrdSPK EmptyAt = %d, want 0 while partial remainder is live", got)
		}
	})
	for _, sSPK := range node.lastScanSPKs {
		if sSPK == activeSPK {
			t.Fatal("active unclaimed HTLC must not be scanned before TSeq")
		}
	}

	// Partial fill and live twin must NOT trigger repeated scans when blocks advance with no new fills/claims.
	scansAfter200 := node.scanCalls
	node.setChain("aa", 201, 240)
	if err := s.followTick(); err != nil {
		t.Fatalf("tick 240: %v", err)
	}
	if node.scanCalls != scansAfter200 {
		t.Fatalf("unexpected rescan on idle partial fill / live twin: scanCalls %d -> %d", scansAfter200, node.scanCalls)
	}

	// Reorg safety: a fork at 199 un-mines claim-1 and un-releases lock-abandoned;
	// EmptyAt must reset to 0 and holderBalances must still include claimedSPK!
	node.mu.Lock()
	node.unspents[claimedSPK] = rpc.ScanUnspent{TxID: "lock-claimed", Vout: 0, ScriptPubKey: claimedSPK, Amount: 1.0, Asset: asset.ID}
	node.mu.Unlock()
	node.setChain("bb", 199, 245)
	if err := s.followTick(); err != nil {
		t.Fatalf("tick 245 fork: %v", err)
	}
	st.View(func(x *store.State) {
		if x.HTLCs[claimedSPK].EmptyAt != 0 || x.HTLCs[releasedSPK].EmptyAt != 0 {
			t.Fatalf("EmptyAt not cleared after fork un-mining claim/release: claimed=%d released=%d",
				x.HTLCs[claimedSPK].EmptyAt, x.HTLCs[releasedSPK].EmptyAt)
		}
	})

	// Now settle claim-1, lock-abandoned release, twin vout 0 claim, and full order fill at height 250.
	node.mu.Lock()
	delete(node.unspents, claimedSPK)
	delete(node.unspents, twinSPK)
	delete(node.unspents, filledOrdSPK)
	node.mu.Unlock()
	if err := st.Update(func(x *store.State) error {
		for i := range x.Transfers {
			switch x.Transfers[i].Txid {
			case "claim-1", "claim-twin-1", "fill-part-1":
				x.Transfers[i].Height = 250
			case "lock-abandoned":
				x.Transfers[i].Released = 250
			}
		}
		x.Transfers = append(x.Transfers,
			store.TransferRecord{Txid: "claim-twin-0", Asset: asset.ID, SenderAID: seller.AID, Atoms: 100_000_000, Height: 250, Kind: "htlc-claim", ID: "lock-twin:0"},
			store.TransferRecord{Txid: "fill-full-2", Asset: asset.ID, SenderAID: maker.AID, Atoms: 400_000_000, Height: 250, Kind: "order-fill", ID: filledOrdSPK},
		)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	node.setChain("bb", 246, 250)
	if err := s.followTick(); err != nil {
		t.Fatalf("tick 250: %v", err)
	}
	st.View(func(x *store.State) {
		for _, spk := range []string{claimedSPK, releasedSPK, twinSPK} {
			if got := x.HTLCs[spk].EmptyAt; got != 250 {
				t.Fatalf("%s EmptyAt = %d, want 250", spk, got)
			}
		}
		if got := x.GatedOrders[filledOrdSPK].EmptyAt; got != 250 {
			t.Fatalf("filledOrdSPK EmptyAt = %d, want 250", got)
		}
	})

	// Simulate a transient scan failure at height 350 (where pruneReleased drops lock-abandoned)
	// plus an in-flight unconfirmed claim on twinSPK blocking twinSPK pruning until confirmed.
	node.mu.Lock()
	node.failScan = true
	node.mu.Unlock()
	if err := st.Update(func(x *store.State) error {
		x.Transfers = append(x.Transfers, store.TransferRecord{
			Txid: "claim-twin-pending", Asset: asset.ID, SenderAID: seller.AID,
			Atoms: 100_000_000, Height: -1, Kind: "htlc-claim", ID: "lock-twin:9",
		})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	*now = t0.Add(10 * time.Minute)
	node.setChain("bb", 251, 350)
	if err := s.followTick(); err != nil {
		t.Fatalf("tick 350 failScan: %v", err)
	}
	// Clear scan failure + backoff while claim-twin-pending is STILL unconfirmed (Height == -1):
	// claimedSPK, releasedSPK (whose TransferRecord was already dropped at 350!),
	// and filledOrdSPK prune at 351, while twinSPK remains protected by its pending claim!
	node.mu.Lock()
	node.failScan = false
	node.mu.Unlock()
	*now = now.Add(time.Minute)
	node.setChain("bb", 351, 351)
	if err := s.followTick(); err != nil {
		t.Fatalf("tick 351: %v", err)
	}
	st.View(func(x *store.State) {
		for _, spk := range []string{claimedSPK, releasedSPK} {
			if _, ok := x.HTLCs[spk]; ok {
				t.Fatalf("spent/released HTLC %s was NOT pruned at height 351 before TSeq", spk)
			}
		}
		if _, ok := x.GatedOrders[filledOrdSPK]; ok {
			t.Fatal("completely-filled GatedOrder was NOT pruned at height 351 before Expiry")
		}
		if _, ok := x.HTLCs[twinSPK]; !ok {
			t.Fatal("twinSPK was pruned while an unconfirmed htlc-claim was still pending")
		}
		if _, ok := x.HTLCs[activeSPK]; !ok {
			t.Fatal("active unclaimed HTLC was erroneously pruned")
		}
	})

	// Once the pending twin claim settles (released at 351), twinSPK prunes on the next tick (250 <= 352-100).
	if err := st.Update(func(x *store.State) error {
		for i := range x.Transfers {
			if x.Transfers[i].Txid == "claim-twin-pending" {
				x.Transfers[i].Released = 351
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	node.setChain("bb", 352, 352)
	if err := s.followTick(); err != nil {
		t.Fatalf("tick 352: %v", err)
	}
	st.View(func(x *store.State) {
		if _, ok := x.HTLCs[twinSPK]; ok {
			t.Fatal("twinSPK was NOT pruned at height 352 after pending claim settled")
		}
		if _, ok := x.HTLCs[activeSPK]; !ok {
			t.Fatal("active unclaimed HTLC was erroneously pruned")
		}
	})

	// holderBalances must no longer scan any of the pruned scripts, while still scanning activeSPK.
	bals, err := s.holderBalances(asset)
	if err != nil {
		t.Fatalf("holderBalances: %v", err)
	}
	if bals[seller.AID] != 200_000_000 {
		t.Fatalf("seller balance = %d, want 200000000 from activeSPK", bals[seller.AID])
	}
	for _, sSPK := range node.lastScanSPKs {
		for _, pruned := range []string{claimedSPK, releasedSPK, twinSPK, filledOrdSPK} {
			if sSPK == pruned {
				t.Fatalf("holderBalances still scanned pruned SPK %s", pruned)
			}
		}
	}
}

func TestHTLCLockDoesNotLeakBuyerFreezeStatus(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{
		AllowedCategories: []string{"kyc:eu"},
		CategoryDenies:    []store.CategoryDeny{{Prefix: "j:US", UntilHeight: 1000}},
	})
	now := time.Unix(1_800_000_000, 0)
	f.s.clock = func() time.Time { return now }

	seller, sellerKey := regUserWithKey(t, f.st)
	coin := f.fund(t, seller, 100)[0]

	frozenBuyer := regUser(t, f.st, []string{"kyc:eu"})
	setFrozen(t, f.st, frozenBuyer, true)

	// Shared-key enclave where only the peer account is marked frozen.
	peerSingle, peerAlias := sharedEnclave(t, f.st)
	if err := f.st.Update(func(x *store.State) error {
		x.Users[peerSingle.AID].Categories = []string{"kyc:eu"}
		x.Users[peerAlias.AID].Categories = []string{"kyc:eu"}
		x.Users[peerSingle.AID].Frozen = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	noCatBuyer := regUser(t, f.st, nil)
	deniedBuyer := regUser(t, f.st, []string{"kyc:eu", "j:US"})
	unregisteredAID := strings.Repeat("cd", 20)
	dummyKeyUser := regUser(t, f.st, []string{"kyc:eu"})

	h := sha256.Sum256([]byte("buyer-status-oracle-test-secret!"))
	tSeq := uint32(now.Add(4 * time.Hour).Unix())
	sellerPayout := mustHexBytes(oa3Xonly(t))

	makeLockReq := func(targetAID string, scriptBuyer *store.User) (*elements.Tx, map[string]any) {
		htree, err := f.s.htlcTree(f.asset, seller, scriptBuyer, h, tSeq, 100)
		if err != nil {
			t.Fatal(err)
		}
		potOut, potProgHex := buildPotOut(t, scriptBuyer, h, tSeq, sellerPayout, oa4FeeID, 500)
		tx := &elements.Tx{
			Version: 2,
			In:      []*elements.TxIn{{Prevout: coin, Sequence: 0xffffffff}},
			Out: []*elements.TxOut{
				{
					Asset:        elements.ExplicitAsset(elements.MustHex32(f.asset.ID)),
					Value:        elements.ExplicitValue(100),
					Nonce:        elements.NullNonce(),
					ScriptPubKey: htree.ScriptPubKey(),
				},
				potOut,
			},
		}
		tx.NormalizeWitness()
		d, _ := CosignDigest(tx.TxID())
		sig, _ := elements.SignSchnorr(sellerKey, d)
		return tx, map[string]any{
			"tx":         hex.EncodeToString(tx.Serialize()),
			"asset":      f.asset.ID,
			"sender_aid": seller.AID,
			"inputs":     []int{0},
			"sender_sig": hex.EncodeToString(sig),
			"htlc_outputs": []any{map[string]any{
				"output":    0,
				"buyer_aid": targetAID,
				"hash":      hex.EncodeToString(h[:]),
				"t_seq":     tSeq,
				"fee_pot":   map[string]any{"output": 1, "seller_program": potProgHex},
			}},
		}
	}

	cases := []struct {
		name        string
		targetAID   string
		scriptBuyer *store.User
	}{
		{"frozen buyer", frozenBuyer.AID, frozenBuyer},
		{"frozen shared-enclave peer", peerAlias.AID, peerAlias},
		{"unregistered buyer", unregisteredAID, dummyKeyUser},
		{"missing category buyer", noCatBuyer.AID, noCatBuyer},
		{"category-denied buyer", deniedBuyer.AID, deniedBuyer},
	}

	var canonicalCosignBody, canonicalCheckBody string
	for i, tc := range cases {
		// 1. Unauthenticated /v1/check must not leak freeze status or write to the transparency log.
		_, req := makeLockReq(tc.targetAID, tc.scriptBuyer)
		checkReq := map[string]any{
			"tx":           req["tx"],
			"asset":        req["asset"],
			"sender_aid":   req["sender_aid"],
			"inputs":       req["inputs"],
			"htlc_outputs": req["htlc_outputs"],
		}
		beforeLogs := logLineCount(t, f.st)
		checkCode, checkBody := callCheckWith(t, f.s, checkReq)
		if checkCode != 403 {
			t.Fatalf("%s /v1/check: got %d %s, want 403", tc.name, checkCode, checkBody)
		}
		if strings.Contains(strings.ToLower(checkBody), "frozen") || strings.Contains(checkBody, tc.targetAID) {
			t.Fatalf("%s /v1/check leaked buyer status: %s", tc.name, checkBody)
		}
		if logLineCount(t, f.st) != beforeLogs {
			t.Fatalf("%s /v1/check wrote to public transparency log", tc.name)
		}

		// 2. Authenticated /v1/cosign must return the exact same coarse refusal across all cases.
		cosignCode, cosignBody := callCosignWith(t, f.s, req)
		if cosignCode != 403 {
			t.Fatalf("%s /v1/cosign: got %d %s, want 403", tc.name, cosignCode, cosignBody)
		}
		if strings.Contains(strings.ToLower(cosignBody), "frozen") || strings.Contains(cosignBody, tc.targetAID) {
			t.Fatalf("%s /v1/cosign leaked buyer status: %s", tc.name, cosignBody)
		}
		if i == 0 {
			canonicalCheckBody = checkBody
			canonicalCosignBody = cosignBody
		} else {
			if checkBody != canonicalCheckBody {
				t.Fatalf("%s /v1/check body %q differs from frozen buyer body %q (oracle!)", tc.name, checkBody, canonicalCheckBody)
			}
			if cosignBody != canonicalCosignBody {
				t.Fatalf("%s /v1/cosign body %q differs from frozen buyer body %q (oracle!)", tc.name, cosignBody, canonicalCosignBody)
			}
		}
	}

	// 3. Public transparency log (/v1/log) must never contain "frozen" or any buyer's AID.
	entries, err := readLog(f.st)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		raw := string(e.Data)
		if strings.Contains(strings.ToLower(raw), "frozen") {
			t.Fatalf("public transparency log leaked frozen status: %s", raw)
		}
		for _, tc := range cases {
			if strings.Contains(raw, tc.targetAID) {
				t.Fatalf("public transparency log leaked buyer AID %s: %s", tc.targetAID, raw)
			}
		}
	}

	// 4. Probing with a bogus HTLC script (without building the real HTLC for buyer)
	// must fail on script mismatch identically for frozen and unfrozen buyers.
	eligibleBuyer := regUser(t, f.st, []string{"kyc:eu"})
	_, bogusFrozenReq := makeLockReq(frozenBuyer.AID, dummyKeyUser)
	_, bogusEligibleReq := makeLockReq(eligibleBuyer.AID, dummyKeyUser)
	c1, b1 := callCosignWith(t, f.s, bogusFrozenReq)
	c2, b2 := callCosignWith(t, f.s, bogusEligibleReq)
	if c1 != 403 || c2 != 403 || b1 != b2 || !strings.Contains(b1, "not the HTLC its terms describe") {
		t.Fatalf("bogus-script probe differed between frozen (%d %s) and unfrozen (%d %s)", c1, b1, c2, b2)
	}
}

func TestHTLCLockRequiresOneValidFeePotPerHTLC(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{})
	now := time.Unix(1_800_000_000, 0)
	f.s.clock = func() time.Time { return now }

	seller, sellerKey := regUserWithKey(t, f.st)
	buyer, _ := regUserWithKey(t, f.st)
	coin := f.fund(t, seller, 200)[0]

	h1 := sha256.Sum256([]byte("fee-pot-required-secret-number-1"))
	h2 := sha256.Sum256([]byte("fee-pot-required-secret-number-2"))
	tSeq := uint32(now.Add(4 * time.Hour).Unix())
	sellerPayout := mustHexBytes(oa3Xonly(t))

	htree1, err := f.s.htlcTree(f.asset, seller, buyer, h1, tSeq, 100)
	if err != nil {
		t.Fatal(err)
	}
	htree2, err := f.s.htlcTree(f.asset, seller, buyer, h2, tSeq, 100)
	if err != nil {
		t.Fatal(err)
	}
	htlcOut1 := &elements.TxOut{
		Asset:        elements.ExplicitAsset(elements.MustHex32(f.asset.ID)),
		Value:        elements.ExplicitValue(100),
		Nonce:        elements.NullNonce(),
		ScriptPubKey: htree1.ScriptPubKey(),
	}
	htlcOut2 := &elements.TxOut{
		Asset:        elements.ExplicitAsset(elements.MustHex32(f.asset.ID)),
		Value:        elements.ExplicitValue(100),
		Nonce:        elements.NullNonce(),
		ScriptPubKey: htree2.ScriptPubKey(),
	}
	changeOut := enclaveOut(t, f.s, seller, f.asset, 100)
	potOut1, potProgHex := buildPotOut(t, buyer, h1, tSeq, sellerPayout, oa4FeeID, 500)
	potOut2, _ := buildPotOut(t, buyer, h2, tSeq, sellerPayout, oa4FeeID, 500)

	submit := func(outs []*elements.TxOut, htlcOutputs []any) (int, string) {
		tx := &elements.Tx{
			Version: 2,
			In:      []*elements.TxIn{{Prevout: coin, Sequence: 0xffffffff}},
			Out:     outs,
		}
		tx.NormalizeWitness()
		d, _ := CosignDigest(tx.TxID())
		sig, _ := elements.SignSchnorr(sellerKey, d)
		return callCosignWith(t, f.s, map[string]any{
			"tx":           hex.EncodeToString(tx.Serialize()),
			"asset":        f.asset.ID,
			"sender_aid":   seller.AID,
			"inputs":       []int{0},
			"sender_sig":   hex.EncodeToString(sig),
			"htlc_outputs": htlcOutputs,
		})
	}

	// 1. Lock with NO fee pot must be refused (403).
	code, body := submit(
		[]*elements.TxOut{htlcOut1, changeOut},
		[]any{map[string]any{"output": 0, "buyer_aid": buyer.AID, "hash": hex.EncodeToString(h1[:]), "t_seq": tSeq}},
	)
	if code != 403 {
		t.Fatalf("lock with no fee_pot accepted: got %d %s, want 403", code, body)
	}

	// 2. Two HTLCs (even identical twins!) sharing ONE fee pot must be refused.
	code, body = submit(
		[]*elements.TxOut{htlcOut1, htlcOut1, potOut1},
		[]any{
			map[string]any{"output": 0, "buyer_aid": buyer.AID, "hash": hex.EncodeToString(h1[:]), "t_seq": tSeq,
				"fee_pot": map[string]any{"output": 2, "seller_program": potProgHex}},
			map[string]any{"output": 1, "buyer_aid": buyer.AID, "hash": hex.EncodeToString(h1[:]), "t_seq": tSeq,
				"fee_pot": map[string]any{"output": 2, "seller_program": potProgHex}},
		},
	)
	if code != 403 {
		t.Fatalf("two HTLCs sharing one fee pot accepted: got %d %s, want 403", code, body)
	}

	// 3. Smuggling a second twin HTLC output in tx.Out without listing it in htlc_outputs must be refused.
	code, body = submit(
		[]*elements.TxOut{htlcOut1, htlcOut1, potOut1},
		[]any{
			map[string]any{"output": 0, "buyer_aid": buyer.AID, "hash": hex.EncodeToString(h1[:]), "t_seq": tSeq,
				"fee_pot": map[string]any{"output": 2, "seller_program": potProgHex}},
		},
	)
	if code != 403 {
		t.Fatalf("unnamed twin HTLC output smuggled with only one fee pot: got %d %s, want 403", code, body)
	}

	// 4. Unaccepted fee asset (oa4USDX is not in getfeeexchangerates) must be refused.
	unacceptedPot, _ := buildPotOut(t, buyer, h1, tSeq, sellerPayout, oa4USDX, 500)
	code, body = submit(
		[]*elements.TxOut{htlcOut1, changeOut, unacceptedPot},
		[]any{
			map[string]any{"output": 0, "buyer_aid": buyer.AID, "hash": hex.EncodeToString(h1[:]), "t_seq": tSeq,
				"fee_pot": map[string]any{"output": 2, "seller_program": potProgHex}},
		},
	)
	if code != 403 {
		t.Fatalf("fee pot in unaccepted fee asset accepted: got %d %s, want 403", code, body)
	}

	// 5. Pot amount below configured fee (FeeSats=100 at rate 1e8 -> min 100 atoms) must be refused.
	tinyPot, _ := buildPotOut(t, buyer, h1, tSeq, sellerPayout, oa4FeeID, 99)
	code, body = submit(
		[]*elements.TxOut{htlcOut1, changeOut, tinyPot},
		[]any{
			map[string]any{"output": 0, "buyer_aid": buyer.AID, "hash": hex.EncodeToString(h1[:]), "t_seq": tSeq,
				"fee_pot": map[string]any{"output": 2, "seller_program": potProgHex}},
		},
	)
	if code != 403 {
		t.Fatalf("underfunded fee pot (99 < 100) accepted: got %d %s, want 403", code, body)
	}

	// 6. Legacy unguarded FeePotTreeLegacy script must be refused on new locks.
	var feeInternal [32]byte
	copy(feeInternal[:], explicitAssetCommit(oa4FeeID)[1:])
	legacyPotTree, err := elements.FeePotTreeLegacy(elements.FeePotTerms{
		Hash: h1, BuyerX: elements.MustHex32(buyer.Pubkeys[0]), TSeq: tSeq,
		SellerVersion: 1, SellerProgram: sellerPayout, FeeAsset: feeInternal, Value: 500,
	})
	if err != nil {
		t.Fatal(err)
	}
	legacyPotOut := &elements.TxOut{
		Asset: elements.ExplicitAsset(elements.MustHex32(oa4FeeID)), Value: elements.ExplicitValue(500),
		Nonce: elements.NullNonce(), ScriptPubKey: legacyPotTree.ScriptPubKey(),
	}
	code, body = submit(
		[]*elements.TxOut{htlcOut1, changeOut, legacyPotOut},
		[]any{
			map[string]any{"output": 0, "buyer_aid": buyer.AID, "hash": hex.EncodeToString(h1[:]), "t_seq": tSeq,
				"fee_pot": map[string]any{"output": 2, "seller_program": potProgHex}},
		},
	)
	if code != 403 {
		t.Fatalf("legacy unguarded fee pot accepted: got %d %s, want 403", code, body)
	}

	// 7. Wrong pot terms (pot built for h2 while HTLC is h1) must be refused.
	code, body = submit(
		[]*elements.TxOut{htlcOut1, changeOut, potOut2},
		[]any{
			map[string]any{"output": 0, "buyer_aid": buyer.AID, "hash": hex.EncodeToString(h1[:]), "t_seq": tSeq,
				"fee_pot": map[string]any{"output": 2, "seller_program": potProgHex}},
		},
	)
	if code != 403 {
		t.Fatalf("mismatched hash fee pot accepted: got %d %s, want 403", code, body)
	}

	// 7b. Fee pot carrying the restricted asset itself must be refused even if rated.
	restrictedPot, _ := buildPotOut(t, buyer, h1, tSeq, sellerPayout, f.asset.ID, 100)
	code, body = submit(
		[]*elements.TxOut{htlcOut1, restrictedPot},
		[]any{
			map[string]any{"output": 0, "buyer_aid": buyer.AID, "hash": hex.EncodeToString(h1[:]), "t_seq": tSeq,
				"fee_pot": map[string]any{"output": 1, "seller_program": potProgHex}},
		},
	)
	if code != 403 {
		t.Fatalf("fee pot carrying restricted asset accepted: got %d %s, want 403", code, body)
	}

	// 7c. Fee pot with a non-null nonce must be refused.
	noncedPot, _ := buildPotOut(t, buyer, h1, tSeq, sellerPayout, oa4FeeID, 500)
	noncedPot.Nonce = append([]byte{0x02}, make([]byte, 32)...)
	code, body = submit(
		[]*elements.TxOut{htlcOut1, changeOut, noncedPot},
		[]any{
			map[string]any{"output": 0, "buyer_aid": buyer.AID, "hash": hex.EncodeToString(h1[:]), "t_seq": tSeq,
				"fee_pot": map[string]any{"output": 2, "seller_program": potProgHex}},
		},
	)
	if code != 403 {
		t.Fatalf("fee pot carrying non-null nonce accepted: got %d %s, want 403", code, body)
	}

	// 8. Valid lock with two HTLCs and two distinct valid fee pots succeeds!
	code, body = submit(
		[]*elements.TxOut{htlcOut1, htlcOut2, potOut1, potOut2},
		[]any{
			map[string]any{"output": 0, "buyer_aid": buyer.AID, "hash": hex.EncodeToString(h1[:]), "t_seq": tSeq,
				"fee_pot": map[string]any{"output": 2, "seller_program": potProgHex}},
			map[string]any{"output": 1, "buyer_aid": buyer.AID, "hash": hex.EncodeToString(h2[:]), "t_seq": tSeq,
				"fee_pot": map[string]any{"output": 3, "seller_program": potProgHex}},
		},
	)
	if code != 200 {
		t.Fatalf("valid two-HTLC two-pot lock refused: got %d %s, want 200", code, body)
	}
}

func TestHTLCLockPreservesSellerRuleRefusalsWhileCoarseningBuyerRefusals(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{AllowedCategories: []string{"kyc:eu"}})
	now := time.Unix(1_800_000_000, 0)
	f.s.clock = func() time.Time { return now }

	seller, sellerKey := regUserWithKey(t, f.st)
	eligibleBuyer := regUser(t, f.st, []string{"kyc:eu"})
	frozenBuyer := regUser(t, f.st, []string{"kyc:eu"})
	noCatBuyer := regUser(t, f.st, nil)
	unregisteredAID := strings.Repeat("ef", 20)
	setFrozen(t, f.st, frozenBuyer, true)
	coin := f.fund(t, seller, 100)[0]

	h := sha256.Sum256([]byte("seller-vs-buyer-refusal-codes-htlc"))
	h2 := sha256.Sum256([]byte("seller-vs-buyer-second-output-htlc"))
	tSeq := uint32(now.Add(4 * time.Hour).Unix())
	sellerPayout := mustHexBytes(oa3Xonly(t))

	lockCallAID := func(targetAID string, scriptBuyer *store.User) (int, string, error) {
		htree, err := f.s.htlcTree(f.asset, seller, scriptBuyer, h, tSeq, 100)
		if err != nil {
			t.Fatal(err)
		}
		potOut, potProgHex := buildPotOut(t, scriptBuyer, h, tSeq, sellerPayout, oa4FeeID, 500)
		tx := &elements.Tx{
			Version: 2,
			In:      []*elements.TxIn{{Prevout: coin, Sequence: 0xffffffff}},
			Out: []*elements.TxOut{
				{
					Asset:        elements.ExplicitAsset(elements.MustHex32(f.asset.ID)),
					Value:        elements.ExplicitValue(100),
					Nonce:        elements.NullNonce(),
					ScriptPubKey: htree.ScriptPubKey(),
				},
				potOut,
			},
		}
		tx.NormalizeWitness()
		_, _, directErr := f.s.admitHTLCOutputs(tx, f.asset, seller, []htlcOutput{{
			Output:   0,
			BuyerAID: targetAID,
			Hash:     hex.EncodeToString(h[:]),
			TSeq:     tSeq,
			FeePot:   &feePotOutput{Output: intPtr(1), SellerProgram: potProgHex},
		}}, true)
		d, _ := CosignDigest(tx.TxID())
		sig, _ := elements.SignSchnorr(sellerKey, d)
		code, body := callCosignWith(t, f.s, map[string]any{
			"tx":         hex.EncodeToString(tx.Serialize()),
			"asset":      f.asset.ID,
			"sender_aid": seller.AID,
			"inputs":     []int{0},
			"sender_sig": hex.EncodeToString(sig),
			"htlc_outputs": []any{map[string]any{
				"output":    0,
				"buyer_aid": targetAID,
				"hash":      hex.EncodeToString(h[:]),
				"t_seq":     tSeq,
				"fee_pot":   map[string]any{"output": 1, "seller_program": potProgHex},
			}},
		})
		return code, body, directErr
	}
	lockCall := func(buyer *store.User) (int, string, error) {
		return lockCallAID(buyer.AID, buyer)
	}

	// Crossed oracle check: under any active seller rule violation, all four
	// buyer states (unfrozen eligible, frozen with category, unfrozen missing
	// category, and unregistered) MUST receive the byte-identical seller refusal.
	assertSellerRefusalAcrossAllBuyerStates := func(wantCode, wantSubstr string) {
		t.Helper()
		probes := []struct {
			name        string
			targetAID   string
			scriptBuyer *store.User
		}{
			{"unfrozen eligible buyer", eligibleBuyer.AID, eligibleBuyer},
			{"frozen buyer with category", frozenBuyer.AID, frozenBuyer},
			{"unfrozen buyer lacking category", noCatBuyer.AID, noCatBuyer},
			{"unregistered buyer", unregisteredAID, eligibleBuyer},
		}
		var baseBody string
		for i, p := range probes {
			code, body, err := lockCallAID(p.targetAID, p.scriptBuyer)
			wantRefusal(t, err, wantCode)
			if code != 403 || !strings.Contains(body, wantSubstr) || strings.Contains(body, "the buyer cannot receive") {
				t.Fatalf("%s (%s): got %d %s (err=%v), want 403 containing %q", wantCode, p.name, code, body, err, wantSubstr)
			}
			if i == 0 {
				baseBody = body
			} else if body != baseBody {
				t.Fatalf("%s crossed oracle leak: %s got %q vs %q", wantCode, p.name, body, baseBody)
			}
		}
	}

	// 1. Seller velocity refusal across all 4 buyer states.
	f.setRules(t, store.Rules{
		AllowedCategories:    []string{"kyc:eu"},
		VelocityMaxAtoms:     50,
		VelocityWindowBlocks: 100,
	})
	assertSellerRefusalAcrossAllBuyerStates("velocity", "velocity limit")

	// 2. Seller lock-in refusal across all 4 buyer states.
	f.setRules(t, store.Rules{
		AllowedCategories: []string{"kyc:eu"},
		LockinUntilHeight: 1000,
	})
	assertSellerRefusalAcrossAllBuyerStates("lockin", "locked in until height")

	// 3. Seller vesting refusal across all 4 buyer states.
	f.setRules(t, store.Rules{
		AllowedCategories: []string{"kyc:eu"},
		Vesting:           []store.VestingEntry{{AID: seller.AID, Atoms: 80, UntilHeight: 1000}},
	})
	assertSellerRefusalAcrossAllBuyerStates("vesting", "vesting:")

	// 4. Seller pledged refusal across all 4 buyer states.
	f.setRules(t, store.Rules{AllowedCategories: []string{"kyc:eu"}})
	if err := f.st.Update(func(x *store.State) error {
		if x.Pledges == nil {
			x.Pledges = map[string]*store.Pledge{}
		}
		x.Pledges["p1"] = &store.Pledge{
			ID: "p1", AssetID: f.asset.ID, Holder: seller.AID, Lender: eligibleBuyer.AID,
			Atoms: 60, State: store.PledgeOpen,
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	assertSellerRefusalAcrossAllBuyerStates("pledged", "pledged as loan collateral")
	if err := f.st.Update(func(x *store.State) error {
		x.Pledges["p1"].State = store.PledgeReleased
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 4b. Multi-output cumulative seller refusal: output 0 (50 atoms) targets an
	// unregistered / no-category / frozen / eligible buyer while output 1 (50 atoms)
	// pushes total locked (100 atoms) past VelocityMaxAtoms (75) or open pledge (30).
	// The seller refusal must be returned identically regardless of output 0's buyer!
	multiLockCall := func(out0AID string, out0ScriptBuyer *store.User) (int, string, error) {
		ht0, err := f.s.htlcTree(f.asset, seller, out0ScriptBuyer, h, tSeq, 50)
		if err != nil {
			t.Fatal(err)
		}
		ht1, err := f.s.htlcTree(f.asset, seller, eligibleBuyer, h2, tSeq, 50)
		if err != nil {
			t.Fatal(err)
		}
		pot0, progHex := buildPotOut(t, out0ScriptBuyer, h, tSeq, sellerPayout, oa4FeeID, 500)
		pot1, _ := buildPotOut(t, eligibleBuyer, h2, tSeq, sellerPayout, oa4FeeID, 500)
		tx := &elements.Tx{
			Version: 2,
			In:      []*elements.TxIn{{Prevout: coin, Sequence: 0xffffffff}},
			Out: []*elements.TxOut{
				{Asset: elements.ExplicitAsset(elements.MustHex32(f.asset.ID)), Value: elements.ExplicitValue(50), Nonce: elements.NullNonce(), ScriptPubKey: ht0.ScriptPubKey()},
				{Asset: elements.ExplicitAsset(elements.MustHex32(f.asset.ID)), Value: elements.ExplicitValue(50), Nonce: elements.NullNonce(), ScriptPubKey: ht1.ScriptPubKey()},
				pot0,
				pot1,
			},
		}
		tx.NormalizeWitness()
		outs := []htlcOutput{
			{Output: 0, BuyerAID: out0AID, Hash: hex.EncodeToString(h[:]), TSeq: tSeq, FeePot: &feePotOutput{Output: intPtr(2), SellerProgram: progHex}},
			{Output: 1, BuyerAID: eligibleBuyer.AID, Hash: hex.EncodeToString(h2[:]), TSeq: tSeq, FeePot: &feePotOutput{Output: intPtr(3), SellerProgram: progHex}},
		}
		_, _, directErr := f.s.admitHTLCOutputs(tx, f.asset, seller, outs, true)
		d, _ := CosignDigest(tx.TxID())
		sig, _ := elements.SignSchnorr(sellerKey, d)
		code, body := callCosignWith(t, f.s, map[string]any{
			"tx":         hex.EncodeToString(tx.Serialize()),
			"asset":      f.asset.ID,
			"sender_aid": seller.AID,
			"inputs":     []int{0},
			"sender_sig": hex.EncodeToString(sig),
			"htlc_outputs": []any{
				map[string]any{"output": 0, "buyer_aid": out0AID, "hash": hex.EncodeToString(h[:]), "t_seq": tSeq, "fee_pot": map[string]any{"output": 2, "seller_program": progHex}},
				map[string]any{"output": 1, "buyer_aid": eligibleBuyer.AID, "hash": hex.EncodeToString(h2[:]), "t_seq": tSeq, "fee_pot": map[string]any{"output": 3, "seller_program": progHex}},
			},
		})
		return code, body, directErr
	}

	f.setRules(t, store.Rules{
		AllowedCategories:    []string{"kyc:eu"},
		VelocityMaxAtoms:     75,
		VelocityWindowBlocks: 100,
	})
	var baseMultiBody string
	for i, p := range []struct {
		name string
		aid  string
		u    *store.User
	}{
		{"eligible out0", eligibleBuyer.AID, eligibleBuyer},
		{"frozen out0", frozenBuyer.AID, frozenBuyer},
		{"no-category out0", noCatBuyer.AID, noCatBuyer},
		{"unregistered out0", unregisteredAID, eligibleBuyer},
	} {
		code, body, err := multiLockCall(p.aid, p.u)
		wantRefusal(t, err, "velocity")
		if code != 403 || !strings.Contains(body, "velocity limit") {
			t.Fatalf("multi-output %s: got %d %s (err=%v), want 403 velocity", p.name, code, body, err)
		}
		if i == 0 {
			baseMultiBody = body
		} else if body != baseMultiBody {
			t.Fatalf("multi-output order dependence leak (%s): got %q vs %q", p.name, body, baseMultiBody)
		}
	}

	// 5. Buyer holder_cap refusal (when all seller rules pass): coarsened to code
	// "htlc", byte-identical to buyer frozen, missing-category, and unregistered!
	f.setRules(t, store.Rules{
		AllowedCategories: []string{"kyc:eu"},
		HolderCap:         1, // seller already holds 100 atoms (1 holder), so adding a new buyer exceeds cap 1
	})
	capCode, capBody, capErr := lockCall(eligibleBuyer)
	f.setRules(t, store.Rules{AllowedCategories: []string{"kyc:eu"}})
	frzCode, frzBody, frzErr := lockCall(frozenBuyer)
	catCode, catBody, catErr := lockCall(noCatBuyer)
	unregCode, unregBody, unregErr := lockCallAID(unregisteredAID, eligibleBuyer)
	wantRefusal(t, capErr, "htlc")
	wantRefusal(t, frzErr, "htlc")
	wantRefusal(t, catErr, "htlc")
	wantRefusal(t, unregErr, "htlc")
	if capCode != 403 || frzCode != 403 || catCode != 403 || unregCode != 403 ||
		capBody != frzBody || frzBody != catBody || catBody != unregBody {
		t.Fatalf("buyer refusals differed: holder_cap=(%d %s) frozen=(%d %s) category=(%d %s) unreg=(%d %s)",
			capCode, capBody, frzCode, frzBody, catCode, catBody, unregCode, unregBody)
	}

	// 6. Log injection protection: untrusted buyer_aid with newline/control chars
	// is safely quoted (%q) in server-side logs without splitting log lines.
	var logBuf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(origOut)
	injectedAID := "bad-aid\nFORGED_LOG_LINE"
	injCode, injBody, _ := lockCallAID(injectedAID, eligibleBuyer)
	if injCode != 403 || injBody != unregBody {
		t.Fatalf("injected buyer_aid response differed: got %d %s, want 403 %s", injCode, injBody, unregBody)
	}
	logged := strings.TrimSpace(logBuf.String())
	if strings.Contains(logged, "\nFORGED_LOG_LINE") || !strings.Contains(logged, `\nFORGED_LOG_LINE`) {
		t.Fatalf("untrusted buyer_aid was not safely quoted in server log: %q", logged)
	}
}

func TestFollowTickSkippedScanFromConcurrentOwnerPendingDoesNotSuppressRescan(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	node := newFakeFollowerNode(200, t0.Unix())
	s, st, now := newFollowerTestServer(t, node, t0)

	futureExpiry := uint32(t0.Add(30 * 24 * time.Hour).Unix())
	const orderSPK = "5120" + "f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6"

	if err := st.Update(func(x *store.State) error {
		x.Height = 199
		x.GatedOrders[orderSPK] = &store.GatedOrder{
			SPK: orderSPK, Asset: "aa", MakerAID: "maker1",
			Expiry: futureExpiry, LockTxid: "ord-lock-1", Vout: 0,
		}
		x.Transfers = []store.TransferRecord{
			{Txid: "ord-lock-1", Asset: "aa", SenderAID: "maker1", Height: 150},
			{Txid: "ord-fill-1", Asset: "aa", SenderAID: "maker1", Atoms: 100, Height: 200, Kind: "order-fill", ID: orderSPK},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// While scantxoutset runs at height 200, the maker submits a concurrent unrelated transfer.
	// applyPlacementPrune must skip orderSPK AND must NOT stamp placementScannedAt[orderSPK] = 200.
	node.mu.Lock()
	node.onScan = func() {
		_ = st.Update(func(x *store.State) error {
			x.Transfers = append(x.Transfers, store.TransferRecord{
				Txid: "maker-concurrent-tx", Asset: "aa", SenderAID: "maker1", Height: -1,
			})
			return nil
		})
	}
	node.mu.Unlock()

	if err := s.followTick(); err != nil {
		t.Fatalf("tick 200: %v", err)
	}
	st.View(func(x *store.State) {
		if got := x.GatedOrders[orderSPK].EmptyAt; got != 0 {
			t.Fatalf("EmptyAt = %d at tick 200 while concurrent owner tx pending, want 0", got)
		}
	})
	s.placementScanMu.Lock()
	_, stamped := s.placementScannedAt[orderSPK]
	s.placementScanMu.Unlock()
	if stamped {
		t.Fatal("skipped scan due to concurrent ownerPending must not stamp placementScannedAt")
	}

	// Confirm the unrelated maker transfer at height 201: orderSPK must be rescanned immediately
	// at tick 201 (setting EmptyAt = 201) rather than stalling until futureExpiry!
	if err := st.Update(func(x *store.State) error {
		for i := range x.Transfers {
			if x.Transfers[i].Txid == "maker-concurrent-tx" {
				x.Transfers[i].Height = 201
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	node.setChain("aa", 201, 201)
	if err := s.followTick(); err != nil {
		t.Fatalf("tick 201: %v", err)
	}
	st.View(func(x *store.State) {
		if got := x.GatedOrders[orderSPK].EmptyAt; got != 201 {
			t.Fatalf("EmptyAt after concurrent tx confirmed = %d, want 201", got)
		}
	})

	// Advance 100 blocks to 301: pruned cleanly 30 days before futureExpiry.
	*now = t0.Add(5 * time.Minute)
	node.setChain("aa", 202, 301)
	if err := s.followTick(); err != nil {
		t.Fatalf("tick 301: %v", err)
	}
	st.View(func(x *store.State) {
		if _, ok := x.GatedOrders[orderSPK]; ok {
			t.Fatal("orderSPK was not pruned at height 301")
		}
	})
}

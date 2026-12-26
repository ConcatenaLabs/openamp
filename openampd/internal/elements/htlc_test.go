package elements

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type htlcVec struct {
	Hash          string `json:"hash"`
	BuyerX        string `json:"buyer_x"`
	PolicyX       string `json:"policy_x"`
	IssuerX       string `json:"issuer_x"`
	TSeq          uint32 `json:"t_seq"`
	SellerVersion byte   `json:"seller_version"`
	SellerProgram string `json:"seller_program"`
	Asset         string `json:"asset"`
	FeeAsset      string `json:"fee_asset"`
	Value         uint64 `json:"value"`
	Spk           string `json:"spk"`
	ClaimScript   string `json:"claim_script"`
	ClaimControl  string `json:"claim_control"`
	RefundScript  string `json:"refund_script"`
	RefundControl string `json:"refund_control"`
	ClawScript    string `json:"claw_script"`
	ClawControl   string `json:"claw_control"`
	// Gated orders.
	Expiry       uint32 `json:"expiry"`
	Fill         string `json:"fill"`
	MakerProgram string `json:"maker_program"`
	FillScript   string `json:"fill_script"`
	FillControl  string `json:"fill_control"`
}

func loadHTLCVectors(t *testing.T) map[string]htlcVec {
	t.Helper()
	b, err := os.ReadFile("testdata/htlc_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]htlcVec
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func checkTree(t *testing.T, name string, tree *TapTree, v htlcVec, leaves map[string][2]string) {
	t.Helper()
	if got := hex.EncodeToString(tree.ScriptPubKey()); got != v.Spk {
		t.Errorf("%s spk = %s want %s", name, got, v.Spk)
	}
	if len(tree.Leaves) != len(leaves) {
		t.Errorf("%s: %d leaves, want %d", name, len(tree.Leaves), len(leaves))
	}
	for leaf, want := range leaves {
		if got := hex.EncodeToString(tree.Leaves[leaf].Script); got != want[0] {
			t.Errorf("%s %s script = %s want %s", name, leaf, got, want[0])
		}
		cb, err := tree.ControlBlock(leaf)
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(cb); got != want[1] {
			t.Errorf("%s %s control = %s want %s", name, leaf, got, want[1])
		}
	}
}

// The HTLC and the pot match the test framework's construction byte for
// byte, three leaves included.
func TestSwapHTLCVectors(t *testing.T) {
	vs := loadHTLCVectors(t)
	for _, name := range []string{"htlc_claw", "htlc_noclaw"} {
		v := vs[name]
		terms := SwapHTLCTerms{
			Hash: hb32(t, v.Hash), BuyerX: hb32(t, v.BuyerX), PolicyX: hb32(t, v.PolicyX),
			TSeq: v.TSeq, SellerProgram: hb32(t, v.SellerProgram), Asset: hb32(t, v.Asset), Value: v.Value,
		}
		leaves := map[string][2]string{"claim": {v.ClaimScript, v.ClaimControl}, "refund": {v.RefundScript, v.RefundControl}}
		if v.IssuerX != "" {
			x := hb32(t, v.IssuerX)
			terms.IssuerX = &x
			leaves["claw"] = [2]string{v.ClawScript, v.ClawControl}
		}
		tree, err := SwapHTLCTree(terms)
		if err != nil {
			t.Fatal(err)
		}
		checkTree(t, name, tree, v, leaves)
	}
	for _, name := range []string{"pot_v1", "pot_v1_b"} {
		v := vs[name]
		prog, _ := hex.DecodeString(v.SellerProgram)
		tree, err := FeePotTree(FeePotTerms{
			Hash: hb32(t, v.Hash), BuyerX: hb32(t, v.BuyerX), TSeq: v.TSeq,
			SellerVersion: v.SellerVersion, SellerProgram: prog, FeeAsset: hb32(t, v.FeeAsset), Value: v.Value,
		})
		if err != nil {
			t.Fatal(err)
		}
		checkTree(t, name, tree, v, map[string][2]string{"claim": {v.ClaimScript, v.ClaimControl}, "refund": {v.RefundScript, v.RefundControl}})
	}
}

// Every lock is a time: a height, zero atoms or a bad payout is refused.
func TestSwapHTLCRefusals(t *testing.T) {
	base := SwapHTLCTerms{TSeq: MinTimeLock, Value: 1}
	if _, err := SwapHTLCTree(base); err != nil {
		t.Fatalf("a time lock and one atom are fine: %v", err)
	}
	h := base
	h.TSeq = MinTimeLock - 1
	if _, err := SwapHTLCTree(h); err == nil {
		t.Fatal("a height T_seq was accepted")
	}
	z := base
	z.Value = 0
	if _, err := SwapHTLCTree(z); err == nil {
		t.Fatal("an empty HTLC was accepted")
	}
	pot := FeePotTerms{TSeq: MinTimeLock, SellerVersion: 1, SellerProgram: make([]byte, 32), Value: 1}
	if _, err := FeePotTree(pot); err != nil {
		t.Fatalf("a v1 payout: %v", err)
	}
	// PV5 P1 (#66): never a v0 payout, which may be a staking controller's.
	for _, v0 := range [][]byte{make([]byte, 20), make([]byte, 32)} {
		if _, err := FeePotTree(FeePotTerms{TSeq: MinTimeLock, SellerVersion: 0, SellerProgram: v0, Value: 1}); err == nil {
			t.Fatalf("a v0 payout of %d bytes was accepted", len(v0))
		}
	}
	for _, bad := range []FeePotTerms{
		{TSeq: MinTimeLock - 1, SellerVersion: 0, SellerProgram: make([]byte, 20), Value: 1},
		{TSeq: MinTimeLock, SellerVersion: 1, SellerProgram: make([]byte, 20), Value: 1},
		{TSeq: MinTimeLock, SellerVersion: 2, SellerProgram: make([]byte, 32), Value: 1},
		{TSeq: MinTimeLock, SellerVersion: 0, SellerProgram: make([]byte, 20), Value: 0},
	} {
		if _, err := FeePotTree(bad); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

// Three and four leaves split as the test framework splits them.
func TestBuildTreeShapes(t *testing.T) {
	a, b, c := []byte{0x51}, []byte{0x52}, []byte{0x53}
	tree, err := BuildTree(NUMS, Leaf{"a", a}, Leaf{"b", b}, Leaf{"c", c})
	if err != nil {
		t.Fatal(err)
	}
	ha, hb, hc := TapLeafHash(a), TapLeafHash(b), TapLeafHash(c)
	bc := TapBranchHash(hb, hc)
	if tree.Root != TapBranchHash(ha, bc) {
		t.Fatal("three leaves are not [a, [b, c]]")
	}
	if hex.EncodeToString(tree.Leaves["a"].MerkleBranch) != hex.EncodeToString(bc[:]) ||
		hex.EncodeToString(tree.Leaves["b"].MerkleBranch) != hex.EncodeToString(append(hc[:], ha[:]...)) {
		t.Fatal("branches run leaf to root")
	}
	if _, err := BuildTree(NUMS, Leaf{"a", a}, Leaf{"a", b}); err == nil {
		t.Fatal("two leaves of one name were accepted")
	}
}

func TestSwapHTLCAndPotIssuanceGuardAndLegacy(t *testing.T) {
	guard := []byte{opPushCurrentInputIndex, opInspectInputIssuance, op0, opEqualVerify}
	anchor := []byte{opPushCurrentInputIndex, op0, opEqualVerify}
	frozenLegacy := map[string]struct {
		spk, refundScript, refundControl string
	}{
		"htlc_claw": {
			spk:           "5120edfc96e38a3525dd3295847bc7e4532220dd4f9a7b39b369a55291ef059b1659",
			refundScript:  "04e9b9f46ab175cd0088cd7676d151882062c0a046dacce86ddd0343c6d3c7c79c2208ba0d9c9cf24a6d046d21d21f90f788ce518820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f88cf51880840420f000000000087",
			refundControl: "c450929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac07c6f03515d27cc7b1d13740c343648ce451ed4de790b9b677b7e1691fb44348db71940abf3c55e78963d0f4964fcbd059f15778144617f5609357b75c64cd093",
		},
		"htlc_noclaw": {
			spk:           "51204729f29a7aae335f6a243b1995b9c02b7cd30eb20087ca2aa1b8f169b073763f",
			refundScript:  "0400943577b175cd0088cd7676d151882062c0a046dacce86ddd0343c6d3c7c79c2208ba0d9c9cf24a6d046d21d21f90f788ce518820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f88cf518808800000000000000087",
			refundControl: "c450929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0b71940abf3c55e78963d0f4964fcbd059f15778144617f5609357b75c64cd093",
		},
		"pot_v1": {
			spk:           "51209247baca133266543462f63cc58b6bca5a6fa0077089386d422cd102acae50ac",
			refundScript:  "04e9b9f46ab175cd0088cd7676d1518820070707070707070707070707070707070707070707070707070707070707070788ce518820202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f88cf518808881300000000000087",
			refundControl: "c550929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0c5066a76be1e8dc3cc083491f1eac60dd5fa415ac2991b445e9d83a105340558",
		},
		"pot_v1_b": {
			spk:           "51206787a77a3d011dfc2d4b1513a37b294402ded43a53fb746fd36336156ff9dc24",
			refundScript:  "04e9b9f46ab175cd0088cd7676d1518820060606060606060606060606060606060606060606060606060606060606060688ce518820202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f88cf518808881300000000000087",
			refundControl: "c450929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0c5066a76be1e8dc3cc083491f1eac60dd5fa415ac2991b445e9d83a105340558",
		},
	}
	assertExactSplice := func(name string, cur, leg *TapTree) {
		t.Helper()
		want := frozenLegacy[name]
		if got := hex.EncodeToString(leg.ScriptPubKey()); got != want.spk {
			t.Fatalf("%s legacy spk = %s want %s", name, got, want.spk)
		}
		if got := hex.EncodeToString(leg.Leaves["refund"].Script); got != want.refundScript {
			t.Fatalf("%s legacy refund = %s want %s", name, got, want.refundScript)
		}
		legCB, err := leg.ControlBlock("refund")
		if err != nil {
			t.Fatal(err)
		}
		if got := hex.EncodeToString(legCB); got != want.refundControl {
			t.Fatalf("%s legacy refund control = %s want %s", name, got, want.refundControl)
		}
		legRefund := leg.Leaves["refund"].Script
		idx := bytes.Index(legRefund, anchor)
		if idx < 0 {
			t.Fatalf("%s legacy refund missing anchor", name)
		}
		split := idx + len(anchor)
		expectedCur := append(append(append([]byte(nil), legRefund[:split]...), guard...), legRefund[split:]...)
		if !bytes.Equal(cur.Leaves["refund"].Script, expectedCur) {
			t.Fatalf("%s guarded refund = %x want exact splice %x", name, cur.Leaves["refund"].Script, expectedCur)
		}
		if bytes.Equal(cur.ScriptPubKey(), leg.ScriptPubKey()) {
			t.Fatalf("%s guarded and legacy SPKs must differ", name)
		}
		if !bytes.Equal(cur.Leaves["claim"].Script, leg.Leaves["claim"].Script) {
			t.Fatalf("%s claim leaf changed between guarded and legacy", name)
		}
	}
	vs := loadHTLCVectors(t)
	for _, name := range []string{"htlc_claw", "htlc_noclaw"} {
		v := vs[name]
		terms := SwapHTLCTerms{
			Hash: hb32(t, v.Hash), BuyerX: hb32(t, v.BuyerX), PolicyX: hb32(t, v.PolicyX),
			TSeq: v.TSeq, SellerProgram: hb32(t, v.SellerProgram), Asset: hb32(t, v.Asset), Value: v.Value,
		}
		if v.IssuerX != "" {
			x := hb32(t, v.IssuerX)
			terms.IssuerX = &x
		}
		cur, err := SwapHTLCTree(terms)
		if err != nil {
			t.Fatal(err)
		}
		leg, err := SwapHTLCTreeLegacy(terms)
		if err != nil {
			t.Fatal(err)
		}
		assertExactSplice(name, cur, leg)
	}
	for _, name := range []string{"pot_v1", "pot_v1_b"} {
		v := vs[name]
		prog, _ := hex.DecodeString(v.SellerProgram)
		terms := FeePotTerms{
			Hash: hb32(t, v.Hash), BuyerX: hb32(t, v.BuyerX), TSeq: v.TSeq,
			SellerVersion: v.SellerVersion, SellerProgram: prog, FeeAsset: hb32(t, v.FeeAsset), Value: v.Value,
		}
		cur, err := FeePotTree(terms)
		if err != nil {
			t.Fatal(err)
		}
		leg, err := FeePotTreeLegacy(terms)
		if err != nil {
			t.Fatal(err)
		}
		assertExactSplice(name, cur, leg)
	}
}

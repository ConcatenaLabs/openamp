package elements

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// The gated order matches the test framework's construction byte for byte,
// with and without clawback.
func TestGatedOrderVectors(t *testing.T) {
	vs := loadHTLCVectors(t)
	for _, name := range []string{"gated_claw", "gated_noclaw"} {
		v := vs[name]
		fill, _ := hex.DecodeString(v.Fill)
		terms := GatedOrderTerms{
			PolicyX: hb32(t, v.PolicyX), Fill: fill, Expiry: v.Expiry,
			MakerProgram: hb32(t, v.MakerProgram), Asset: hb32(t, v.Asset),
		}
		leaves := map[string][2]string{"fill": {v.FillScript, v.FillControl}, "refund": {v.RefundScript, v.RefundControl}}
		if v.IssuerX != "" {
			x := hb32(t, v.IssuerX)
			terms.IssuerX = &x
			leaves["claw"] = [2]string{v.ClawScript, v.ClawControl}
		}
		tree, err := GatedOrderTree(terms)
		if err != nil {
			t.Fatal(err)
		}
		checkTree(t, name, tree, v, leaves)
	}
}

// An expiry is a time, and the wrapped fill is neither empty nor oversized.
func TestGatedOrderRefusals(t *testing.T) {
	base := GatedOrderTerms{Fill: []byte{0x51}, Expiry: MinTimeLock}
	if _, err := GatedOrderTree(base); err != nil {
		t.Fatalf("a time and a fill are fine: %v", err)
	}
	for name, edit := range map[string]func(*GatedOrderTerms){
		"a height expiry": func(g *GatedOrderTerms) { g.Expiry = MinTimeLock - 1 },
		"no fill":         func(g *GatedOrderTerms) { g.Fill = nil },
		"a huge fill":     func(g *GatedOrderTerms) { g.Fill = make([]byte, GatedFillMax+1) },
	} {
		g := base
		edit(&g)
		if _, err := GatedOrderTree(g); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}

func TestGatedOrderIssuanceGuardAndLegacy(t *testing.T) {
	guard := []byte{opPushCurrentInputIndex, opInspectInputIssuance, op0, opEqualVerify}
	anchor := []byte{opPushCurrentInputIndex, op0, opEqualVerify}
	frozenLegacy := map[string]struct {
		spk, refundScript, refundControl string
	}{
		"gated_claw": {
			spk:           "51206cf63b643cb0f9cf5501ec4fe045721e718c2a3a08d85fffae75766aec0bdb49",
			refundScript:  "04e9b9f46ab175cd008800d151882062c0a046dacce86ddd0343c6d3c7c79c2208ba0d9c9cf24a6d046d21d21f90f78800ce518820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f8800cf518800c9518887",
			refundControl: "c550929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac07c6f03515d27cc7b1d13740c343648ce451ed4de790b9b677b7e1691fb44348d75378a33aeb8bb8eeb3d0ffeb2eb34dd51c160dcb696d7c931c203dff18137dc",
		},
		"gated_noclaw": {
			spk:           "5120a1c74f07ae190c0bbc291531ee96e68e3b1fb829043bf92d0037f170039c0ff5",
			refundScript:  "0400943577b175cd008800d151882062c0a046dacce86ddd0343c6d3c7c79c2208ba0d9c9cf24a6d046d21d21f90f78800ce518820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f8800cf518800c9518887",
			refundControl: "c450929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac075378a33aeb8bb8eeb3d0ffeb2eb34dd51c160dcb696d7c931c203dff18137dc",
		},
	}
	vs := loadHTLCVectors(t)
	for _, name := range []string{"gated_claw", "gated_noclaw"} {
		v := vs[name]
		fill, _ := hex.DecodeString(v.Fill)
		terms := GatedOrderTerms{
			PolicyX: hb32(t, v.PolicyX), Fill: fill, Expiry: v.Expiry,
			MakerProgram: hb32(t, v.MakerProgram), Asset: hb32(t, v.Asset),
		}
		if v.IssuerX != "" {
			x := hb32(t, v.IssuerX)
			terms.IssuerX = &x
		}
		cur, err := GatedOrderTree(terms)
		if err != nil {
			t.Fatal(err)
		}
		leg, err := GatedOrderTreeLegacy(terms)
		if err != nil {
			t.Fatal(err)
		}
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
		if !bytes.Equal(cur.Leaves["fill"].Script, leg.Leaves["fill"].Script) {
			t.Fatalf("%s fill leaf changed between guarded and legacy", name)
		}
	}
}

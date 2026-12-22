package server

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/ConcatenaLabs/openamp/openampd/internal/elements"
	"github.com/ConcatenaLabs/openamp/openampd/internal/rpc"
)

const oa4WalletSpk = "0014aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func paymentBody(f *oa4Fixture) map[string]any {
	return map[string]any{
		"asset": f.asset.ID, "sender_aid": f.escrow.AID, "recipient_aid": f.investor.AID,
		"atoms": 1000, "fee_mode": "sponsor",
		"payment": map[string]any{
			"asset": oa4USDX, "atoms": 500000,
			"from_address": "escrow-usdx-addr", "to_address": "issuer-payout-addr",
		},
	}
}

func signEscrow(t *testing.T, f *oa4Fixture, resp buildResp) []byte {
	t.Helper()
	sh := mustHexBytes(resp.ToSign[0].Sighash)
	var sh32 [32]byte
	copy(sh32[:], sh)
	sig, err := elements.SignSchnorr(f.escrowKy, sh32)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func paymentWitnessTx(t *testing.T, raw string) string {
	t.Helper()
	payTx, err := elements.DeserializeTx(mustHexBytes(raw))
	if err != nil {
		t.Fatal(err)
	}
	payTx.NormalizeWitness()
	if len(payTx.InWit) < 3 {
		t.Fatalf("built tx has %d inputs, want the payment input at index 2", len(payTx.In))
	}
	payTx.InWit[2].ScriptWitness = [][]byte{bytes.Repeat([]byte{0x33}, 64)}
	return hex.EncodeToString(payTx.Serialize())
}

func TestPayment_RejectsWalletOwnedFromAddress(t *testing.T) {
	t.Run("ismine", func(t *testing.T) {
		f := newOA4Fixture(t)
		f.node.mine["escrow-usdx-addr"] = true
		code, _, body := callBuild(t, f.s, paymentBody(f))
		if code != 400 || !strings.Contains(body, "controlled by the server wallet") {
			t.Fatalf("want 400 wallet-owned from_address, got %d %s", code, body)
		}
		if f.node.sends != 0 {
			t.Fatalf("rejected build broadcast %d times", f.node.sends)
		}
	})
	t.Run("iswatchonly", func(t *testing.T) {
		f := newOA4Fixture(t)
		f.node.watch["escrow-usdx-addr"] = true
		code, _, body := callBuild(t, f.s, paymentBody(f))
		if code != 400 || !strings.Contains(body, "controlled by the server wallet") {
			t.Fatalf("want 400 watch-only from_address, got %d %s", code, body)
		}
		if f.node.sends != 0 {
			t.Fatalf("rejected build broadcast %d times", f.node.sends)
		}
	})
	t.Run("unconfidential form is mine", func(t *testing.T) {
		f := newOA4Fixture(t)
		f.node.unconf["escrow-usdx-addr"] = "escrow-usdx-plain"
		f.node.addrSpk["escrow-usdx-plain"] = oa4FromSpk
		f.node.mine["escrow-usdx-plain"] = true
		code, _, body := callBuild(t, f.s, paymentBody(f))
		if code != 400 || !strings.Contains(body, "controlled by the server wallet") {
			t.Fatalf("want 400 when the unconfidential address is the wallet's, got %d %s", code, body)
		}
		if f.node.sends != 0 {
			t.Fatalf("rejected build broadcast %d times", f.node.sends)
		}
	})
	t.Run("from script matches a wallet coin", func(t *testing.T) {
		f := newOA4Fixture(t)
		f.node.feeUnspent = append(f.node.feeUnspent, rpc.Unspent{
			TxID: strings.Repeat("cd", 32), Vout: 1, Amount: 1, Asset: oa4USDX,
			ScriptPubKey: oa4FromSpk, Spendable: false,
		})
		code, _, body := callBuild(t, f.s, paymentBody(f))
		if code != 400 || !strings.Contains(body, "controlled by the server wallet") {
			t.Fatalf("want 400 when from_address pays a wallet coin, got %d %s", code, body)
		}
		if f.node.sends != 0 {
			t.Fatalf("rejected build broadcast %d times", f.node.sends)
		}
	})
	t.Run("selected payment input script is a wallet coin", func(t *testing.T) {
		f := newOA4Fixture(t)
		f.node.scan[oa4FromSpk] = []rpc.ScanUnspent{{
			TxID: strings.Repeat("ab", 32), Vout: 0, Asset: oa4USDX,
			Amount: 500000.0 / 1e8, ScriptPubKey: oa4WalletSpk, Height: 1,
		}}
		f.node.feeUnspent = append(f.node.feeUnspent, rpc.Unspent{
			TxID: strings.Repeat("cd", 32), Vout: 1, Amount: 1, Asset: oa4USDX,
			ScriptPubKey: oa4WalletSpk, Spendable: false,
		})
		code, _, body := callBuild(t, f.s, paymentBody(f))
		if code != 400 || !strings.Contains(body, "controlled by the server wallet") {
			t.Fatalf("want 400 when a selected payment input is a wallet coin, got %d %s", code, body)
		}
		if f.node.sends != 0 {
			t.Fatalf("rejected build broadcast %d times", f.node.sends)
		}
	})
}

// A from_address the node cannot parse is the caller's mistake, not the
// server's.
func TestPayment_MalformedFromAddressIs400(t *testing.T) {
	f := newOA4Fixture(t)
	f.node.badAddr["not-an-address"] = true
	req := paymentBody(f)
	req["payment"].(map[string]any)["from_address"] = "not-an-address"
	code, _, body := callBuild(t, f.s, req)
	if code != 400 || !strings.Contains(body, "payment from_address") {
		t.Fatalf("want 400 for a malformed from_address, got %d %s", code, body)
	}
}

func TestPayment_WalletSignatureOnPaymentInputIsNotBroadcast(t *testing.T) {
	f := newOA4Fixture(t)
	code, resp, body := callBuild(t, f.s, paymentBody(f))
	if code != 200 {
		t.Fatalf("build: %d %s", code, body)
	}
	if len(resp.PaymentInputs) != 1 || resp.PaymentInputs[0] != 2 {
		t.Fatalf("payment inputs = %v, want [2]", resp.PaymentInputs)
	}
	f.node.signTouch = func(tx *elements.Tx) {
		tx.InWit[2].ScriptWitness = append(tx.InWit[2].ScriptWitness, []byte{0x99})
	}
	sig := signEscrow(t, f, resp)
	code, body = callComplete(t, f.s, resp.ID, map[string]any{
		"sigs":       map[string]string{"0": hex.EncodeToString(sig)},
		"payment_tx": paymentWitnessTx(t, resp.Tx),
	})
	if code != 502 || !strings.Contains(body, "refusing to broadcast") {
		t.Fatalf("want 502 refusing to broadcast, got %d %s", code, body)
	}
	if f.node.sends != 0 || f.node.lastBroadcast != "" {
		t.Fatalf("wallet-signed payment input was broadcast: sends=%d hex=%s", f.node.sends, f.node.lastBroadcast)
	}
	if f.node.mempoolChecks != 0 {
		t.Fatalf("refused signature reached the mempool gate %d times", f.node.mempoolChecks)
	}
}

func TestPayment_SponsoredFeeSignatureLeavesPaymentWitness(t *testing.T) {
	f := newOA4Fixture(t)
	code, resp, body := callBuild(t, f.s, paymentBody(f))
	if code != 200 {
		t.Fatalf("build: %d %s", code, body)
	}
	// A legacy fee signature rewrites the fee input's scriptSig, which changes
	// the txid. The payment witness the caller supplied must survive, and the
	// fee witness is the wallet's signature.
	f.node.signTouch = func(tx *elements.Tx) {
		tx.In[1].ScriptSig = []byte{0x47}
		tx.InWit[1].ScriptWitness = [][]byte{{0x11}}
	}
	sig := signEscrow(t, f, resp)
	code, body = callComplete(t, f.s, resp.ID, map[string]any{
		"sigs":       map[string]string{"0": hex.EncodeToString(sig)},
		"payment_tx": paymentWitnessTx(t, resp.Tx),
	})
	if code != 200 {
		t.Fatalf("complete: %d %s", code, body)
	}
	if f.node.sends != 1 {
		t.Fatalf("want one broadcast, got %d", f.node.sends)
	}
	got, err := elements.DeserializeTx(mustHexBytes(f.node.lastBroadcast))
	if err != nil {
		t.Fatal(err)
	}
	got.NormalizeWitness()
	if !bytes.Equal(got.In[1].ScriptSig, []byte{0x47}) {
		t.Fatalf("fee scriptSig = %x, want 47", got.In[1].ScriptSig)
	}
	if len(got.InWit[1].ScriptWitness) != 1 || !bytes.Equal(got.InWit[1].ScriptWitness[0], []byte{0x11}) {
		t.Fatalf("fee witness = %x, want 11", got.InWit[1].ScriptWitness)
	}
	wantPay := bytes.Repeat([]byte{0x33}, 64)
	if len(got.InWit[2].ScriptWitness) != 1 || !bytes.Equal(got.InWit[2].ScriptWitness[0], wantPay) {
		t.Fatalf("payment witness changed: %x", got.InWit[2].ScriptWitness)
	}
	if len(got.InWit[0].ScriptWitness) == 0 {
		t.Fatal("enclave witness missing")
	}
}

package server

import (
	"encoding/hex"
	"fmt"
	"math"
	"net/http"
	"time"

	"github.com/ConcatenaLabs/openamp/openampd/internal/elements"
	"github.com/ConcatenaLabs/openamp/openampd/internal/store"
)

// Gated orders: a holder's resting offer to sell a restricted asset on the
// chain (elements/gated.go has the scripts). The maker places it through
// POST /v1/cosign with the output named in order_outputs, as its own move: the
// order stays the maker's coin for every rule. A taker fills it through the
// same endpoint with the order named in order_inputs and "broadcast": true:
// that fill is the transfer maker -> taker, judged then by every rule, and this
// server co-signs it and broadcasts it in one step, so its signature never
// outlives the decision (a freeze, a rule change, the expiry). No fill is
// co-signed at or after the expiry; after it anyone sends the coin home to the
// maker's enclave by the keyless refund leaf.

const (
	minOrderLife = time.Hour
	maxOrderLife = 30 * 24 * time.Hour
)

type orderOutput struct {
	Output int    `json:"output"`
	Fill   string `json:"fill"`   // the SeqDEX fill covenant the order wraps (hex)
	Expiry uint32 `json:"expiry"` // Unix time
}

type orderInput struct {
	Input int `json:"input"`
}

// orderTree rebuilds a gated order from its terms and the asset's record.
func (s *Server) orderTree(asset *store.Asset, maker *store.User, fill []byte, expiry uint32) (*elements.TapTree, error) {
	makerTree, err := s.treeFor(maker, asset)
	if err != nil {
		return nil, err
	}
	var assetID [32]byte
	copy(assetID[:], explicitAssetCommit(asset.ID)[1:])
	terms := elements.GatedOrderTerms{
		PolicyX:      elements.MustHex32(asset.PolicyPub),
		Fill:         fill,
		Expiry:       expiry,
		MakerProgram: makerTree.OutputKey,
		Asset:        assetID,
	}
	if asset.Clawback {
		x := elements.MustHex32(asset.IssuerPub)
		terms.IssuerX = &x
	}
	return elements.GatedOrderTree(terms)
}

// admitOrderOutputs checks each named output is the gated order its terms
// describe and admits it as the sender's own coin. It returns the admitted
// scripts and the records to store once the placement is co-signed.
func (s *Server) admitOrderOutputs(tx *elements.Tx, asset *store.Asset, sender *store.User, outs []orderOutput) (map[string]*store.User, []*store.GatedOrder, error) {
	admitted := map[string]*store.User{}
	var recs []*store.GatedOrder
	now := s.now()
	assetCommit := hex.EncodeToString(explicitAssetCommit(asset.ID))
	for _, o := range outs {
		if o.Output < 0 || o.Output >= len(tx.Out) {
			return nil, nil, refuseCode("order", "order output %d out of range", o.Output)
		}
		out := tx.Out[o.Output]
		if hex.EncodeToString(out.Asset) != assetCommit {
			return nil, nil, refuseCode("order", "order output %d does not carry this asset", o.Output)
		}
		if v, ok := elements.ExplicitValueAmount(out.Value); !ok || v == 0 {
			return nil, nil, refuseCode("order", "order output %d must carry an explicit, nonzero amount", o.Output)
		}
		fill, err := hex.DecodeString(o.Fill)
		if err != nil || len(fill) == 0 || len(fill) > elements.GatedFillMax {
			return nil, nil, refuseCode("order", "order output %d: fill must be 1 to %d bytes of hex", o.Output, elements.GatedFillMax)
		}
		if o.Expiry < elements.MinTimeLock {
			return nil, nil, refuseCode("order", "order output %d: expiry %d is a height; an order's expiry is a time", o.Output, o.Expiry)
		}
		exp := time.Unix(int64(o.Expiry), 0)
		if exp.Before(now.Add(minOrderLife)) || exp.After(now.Add(maxOrderLife)) {
			return nil, nil, refuseCode("order", "order output %d: expiry must be between %s and %s from now", o.Output, minOrderLife, maxOrderLife)
		}
		tree, err := s.orderTree(asset, sender, fill, o.Expiry)
		if err != nil {
			return nil, nil, err
		}
		spk := hex.EncodeToString(tree.ScriptPubKey())
		if spk != hex.EncodeToString(out.ScriptPubKey) {
			return nil, nil, refuseCode("order", "output %d is not the gated order its terms describe", o.Output)
		}
		admitted[spk] = sender
		recs = append(recs, &store.GatedOrder{SPK: spk, Asset: asset.ID, MakerAID: sender.AID, Fill: o.Fill,
			Expiry: o.Expiry, Vout: uint32(o.Output)})
	}
	return admitted, recs, nil
}

// handleOrderFill judges a fill of one gated order and, unless dry, verifies
// the taker's signed expiry, co-signs its order input and broadcasts the
// transaction. Every other input must arrive signed.
func (s *Server) handleOrderFill(w http.ResponseWriter, tx *elements.Tx, spent []*elements.SpentOutput, asset *store.Asset,
	sender *store.User, ins []orderInput, chk *checkCaller, broadcast bool, expiresAt int64, expirySig string) {
	dry := chk != nil
	txid := tx.TxID()
	refuse := func(err error) {
		if pr, isRefusal := err.(*PolicyRefusal); isRefusal {
			if !dry {
				pr = redactLiveRefusal("order-fill", sender, asset, txid, pr)
				logRefusal("order-fill", s.st, map[string]any{"maker": sender.AID, "asset": asset.ID, "reason": pr.Reason})
			}
			s.answerRefusal(w, chk, "order-fill", sender, asset, txid, pr)
			return
		}
		httpErr(w, 502, "%v", err)
	}
	if !dry && !broadcast {
		httpErr(w, 400, "an order is filled only with \"broadcast\": true: this server co-signs a fill and broadcasts it in one step")
		return
	}
	if !dry && (expiresAt <= 0 || expirySig == "") {
		httpErr(w, 400, "a broadcast needs expires_at and the taker's expiry_sig over it")
		return
	}
	if len(ins) != 1 {
		refuse(refuseCode("order", "a fill spends exactly one gated order"))
		return
	}
	idx := ins[0].Input
	if idx < 0 || idx >= len(tx.In) {
		refuse(refuseCode("order", "order input %d out of range", idx))
		return
	}
	spk := hex.EncodeToString(spent[idx].ScriptPubKey)
	var rec *store.GatedOrder
	s.st.View(func(st *store.State) {
		if o, ok := st.GatedOrders[spk]; ok {
			cp := *o
			rec = &cp
		}
	})
	if rec == nil || rec.Asset != asset.ID {
		refuse(refuseCode("order", "input %d is not a gated order of this asset", idx))
		return
	}
	if rec.MakerAID != sender.AID {
		refuse(refuseCode("order", "input %d is not the sender's order", idx))
		return
	}
	if !s.now().Before(time.Unix(int64(rec.Expiry), 0)) {
		refuse(refuseCode("expired", "the order expired at %s; it goes home to its maker", time.Unix(int64(rec.Expiry), 0).UTC().Format(time.RFC3339)))
		return
	}
	fill, _ := hex.DecodeString(rec.Fill)
	tree, err := s.orderTree(asset, sender, fill, rec.Expiry)
	if err != nil {
		refuse(err)
		return
	}
	if hex.EncodeToString(tree.ScriptPubKey()) != spk {
		if makerTree, merr := s.treeFor(sender, asset); merr == nil {
			var assetID [32]byte
			copy(assetID[:], explicitAssetCommit(asset.ID)[1:])
			legacyTerms := elements.GatedOrderTerms{
				PolicyX:      elements.MustHex32(asset.PolicyPub),
				Fill:         fill,
				Expiry:       rec.Expiry,
				MakerProgram: makerTree.OutputKey,
				Asset:        assetID,
			}
			if asset.Clawback {
				x := elements.MustHex32(asset.IssuerPub)
				legacyTerms.IssuerX = &x
			}
			if legacyTree, lerr := elements.GatedOrderTreeLegacy(legacyTerms); lerr == nil && hex.EncodeToString(legacyTree.ScriptPubKey()) == spk {
				refuse(refuseCode("order", "pre-upgrade gated order cannot be filled; refund at expiry"))
				return
			}
		}
		refuse(fmt.Errorf("order %s no longer rebuilds from its record", spk))
		return
	}
	assetCommit := hex.EncodeToString(explicitAssetCommit(asset.ID))
	if hex.EncodeToString(spent[idx].Asset) != assetCommit {
		refuse(refuseCode("order", "input %d does not carry this asset", idx))
		return
	}
	inVal, ok := elements.ExplicitValueAmount(spent[idx].Value)
	if !ok || inVal == 0 {
		refuse(refuseCode("order", "input %d must carry an explicit, nonzero amount of this asset", idx))
		return
	}
	for i := range tx.In {
		if i != idx && hex.EncodeToString(spent[i].Asset) == assetCommit {
			refuse(refuseCode("order", "input %d: a fill spends the order and no other coin of the asset", i))
			return
		}
	}
	var outVal uint64
	for i, out := range tx.Out {
		if hex.EncodeToString(out.Asset) != assetCommit {
			continue
		}
		v, ok := elements.ExplicitValueAmount(out.Value)
		if !ok {
			refuse(refuseCode("order", "output %d carries a blinded value of this asset", i))
			return
		}
		if outVal > math.MaxUint64-v {
			refuse(refuseCode("order", "output %d amount overflows", i))
			return
		}
		outVal += v
	}
	if outVal != inVal {
		refuse(refuseCode("order", "order input atoms (%d) do not match output atoms (%d) for this asset", inVal, outVal))
		return
	}
	// Resolve taker / recipient enclave eligibility before dry-run so /v1/check
	// and broadcast agree on single-recipient and enclave-delivery rules.
	taker, statusCode, err := s.resolveOrderFillTaker(tx, asset, sender, spk)
	if err != nil {
		if statusCode == 403 {
			refuse(err)
			return
		}
		httpErr(w, statusCode, "%v", err)
		return
	}
	// The remainder at the order's own script stays the maker's.
	atomsOut := map[string]uint64{}
	move := &movement{asset: asset, sender: sender, tx: tx, admitted: map[string]*store.User{spk: sender}, txid: txid, atomsOut: atomsOut}
	if dry {
		if _, _, err := s.decide(move, nil); err != nil {
			refuse(err)
			return
		}
		var sent uint64
		for _, a := range atomsOut {
			sent += a
		}
		httpJSON(w, map[string]any{"ok": true, "atoms": sent})
		return
	}
	// Authenticate the taker's signed expiry BEFORE locking the asset, recording
	// any commitment, or running policy rules (preventing free-option broadcast
	// delays and unauthenticated policy probes). Signature verification runs
	// inside checkExpiryFor before checking whether expires_at has passed.
	if err := s.checkExpiryFor(tx, taker, "taker", expiresAt, expirySig); err != nil {
		if pr, isRefusal := err.(*PolicyRefusal); isRefusal {
			refuse(pr)
			return
		}
		httpErr(w, 400, "%v", err)
		return
	}
	leaf := tree.Leaves["fill"].Script
	control, _ := tree.ControlBlock("fill")
	sh, err := elements.TaprootSighash(tx, spent, elements.SighashDefault, s.genesis, idx, leaf)
	if err != nil {
		httpErr(w, 500, "sighash: %v", err)
		return
	}
	// The fill is judged and recorded in one store update, before it is
	// signed; a fill the node does not take is taken back.
	unlock := s.lockAsset(asset.ID)
	defer unlock()
	_, held, err := s.approve(move, &commitment{rec: store.TransferRecord{
		Txid: txid, Kind: "order-fill", ID: spk, Inputs: txInputs(tx),
	}})
	if err != nil {
		refuse(err)
		return
	}
	fillExpired := func() error {
		if !s.now().Before(time.Unix(int64(rec.Expiry), 0)) {
			return refuseCode("expired", "the order expired at %s; it goes home to its maker", time.Unix(int64(rec.Expiry), 0).UTC().Format(time.RFC3339))
		}
		return s.checkExpiryTimeFor("taker", expiresAt)
	}
	if err := fillExpired(); err != nil {
		s.release(held)
		refuse(err)
		return
	}
	var sent uint64
	for _, a := range atomsOut {
		sent += a
	}
	sig, err := s.signer.SignPolicy(asset.ID, sh, PolicyContext{Action: "order-fill", AID: sender.AID, TxID: txid, InputIndex: idx})
	if err != nil {
		s.release(held)
		httpErr(w, 500, "%v", err)
		return
	}
	for len(tx.InWit) < len(tx.In) {
		tx.InWit = append(tx.InWit, &elements.TxInWitness{})
	}
	tx.InWit[idx].ScriptWitness = [][]byte{sig, leaf, control}
	signed := hex.EncodeToString(tx.Serialize())
	if err := s.mempoolGate("order-fill", signed, map[string]any{"maker": sender.AID}); err != nil {
		s.release(held)
		httpErr(w, 409, "%v", err)
		return
	}
	if err := fillExpired(); err != nil {
		s.release(held)
		refuse(err)
		return
	}
	if _, err := s.broadcast(signed); err != nil {
		if !broadcastUnanswered(err) {
			s.release(held)
		}
		httpErr(w, 409, "%v", err)
		return
	}
	s.st.AppendLog("order-fill", map[string]any{"txid": txid, "maker": sender.AID, "taker": taker.AID, "asset": asset.ID, "atoms": sent, "order": spk})
	httpJSON(w, map[string]any{"txid": txid})
}

// resolveOrderFillTaker identifies the single taker enclave whose key must
// sign expiry_sig for a gated order fill by inspecting the transaction's
// restricted-asset outputs, using canonical enclave grouping (groupEnclaves).
func (s *Server) resolveOrderFillTaker(tx *elements.Tx, asset *store.Asset, sender *store.User, orderSPK string) (*store.User, int, error) {
	assetCommit := hex.EncodeToString(explicitAssetCommit(asset.ID))
	var (
		recipients    = map[string]*store.User{}
		makerReceived bool
		outOfEnclave  bool
	)
	s.st.View(func(st *store.State) {
		groups := groupEnclaves(st)
		spks := map[string]*store.User{}
		for _, canon := range groups.accounts() {
			u := st.Users[canon]
			if u == nil {
				continue
			}
			cp := *u
			if tr, err := s.treeFor(&cp, asset); err == nil {
				spks[hex.EncodeToString(tr.ScriptPubKey())] = &cp
			}
		}
		senderCanon := groups.of(sender.AID)
		for _, out := range tx.Out {
			if hex.EncodeToString(out.Asset) != assetCommit {
				continue
			}
			if len(out.ScriptPubKey) == 0 || (len(out.ScriptPubKey) == 1 && out.ScriptPubKey[0] == 0x6a) {
				continue
			}
			spk := hex.EncodeToString(out.ScriptPubKey)
			if spk == orderSPK {
				continue
			}
			u, ok := spks[spk]
			if !ok {
				outOfEnclave = true
				return
			}
			v, ok := elements.ExplicitValueAmount(out.Value)
			if !ok || v == 0 {
				continue
			}
			if u.AID == senderCanon {
				makerReceived = true
				continue
			}
			recipients[u.AID] = u
		}
	})
	if outOfEnclave {
		return nil, 403, refuse("restricted asset to an out-of-enclave destination")
	}
	switch len(recipients) {
	case 0:
		if makerReceived {
			return sender, 0, nil
		}
		return nil, 400, fmt.Errorf("a gated order fill must deliver the restricted asset to an enclave")
	case 1:
		for _, u := range recipients {
			return u, 0, nil
		}
	}
	return nil, 400, fmt.Errorf("a gated order fill must deliver to a single recipient enclave")
}

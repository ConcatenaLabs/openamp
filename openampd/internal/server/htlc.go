package server

import (
	"encoding/hex"
	"fmt"
	"log"
	"maps"
	"math"
	"net/http"
	"time"

	"github.com/ConcatenaLabs/openamp/openampd/internal/elements"
	"github.com/ConcatenaLabs/openamp/openampd/internal/store"
)

// Swap HTLCs: the Sequentia side of a restricted asset traded for on-chain
// BTC (elements/htlc.go has the scripts). The seller locks its coin in an
// HTLC for one registered buyer, through POST /v1/cosign with the output
// named in htlc_outputs: the HTLC stays the seller's coin for every rule,
// and the buyer must be able to receive it now. The buyer claims it, also
// through POST /v1/cosign, with the HTLC named in htlc_inputs: that claim
// is the transfer seller -> buyer, judged then by every rule, and this server
// co-signs it, again on request with a different fee, until the cut-off an
// hour before T_seq. After T_seq anyone sends the coin home to the seller's
// enclave by the keyless refund leaf, which needs nothing from this server.

const (
	// We stop co-signing claims at T_seq minus claimCutoff. Honest producers
	// leave roughly an hour of blocks for a claim broadcast at the cut-off.
	// Producers censoring the claim can stamp blocks up to two hours ahead.
	// In about six consecutive blocks they can push median-time-past (the
	// median of the last 11 block times) beyond T_seq, enabling the keyless
	// refund. Wallets must claim as soon as the lock is final and treat the
	// cut-off as a last resort.
	claimCutoff = time.Hour
	// minHTLCWindow: at the lock, T_seq must leave the buyer at least an hour
	// to claim before the cut-off.
	minHTLCWindow = 2 * time.Hour
	// maxHTLCWindow bounds how long a seller's coin can be tied up.
	maxHTLCWindow = 7 * 24 * time.Hour
)

type feePotOutput struct {
	Output        *int   `json:"output"`
	SellerProgram string `json:"seller_program"`
}

type htlcOutput struct {
	Output   int           `json:"output"`
	BuyerAID string        `json:"buyer_aid"`
	Hash     string        `json:"hash"`
	TSeq     uint32        `json:"t_seq"`
	FeePot   *feePotOutput `json:"fee_pot"`
}

type htlcInput struct {
	Input int `json:"input"`
}

// now is the later of this server's clock (sampled again after the RPC so a
// slow node call cannot return a stale wall-clock reading) and the chain's
// median time past: a deadline has passed when either says so.
func (s *Server) now() time.Time {
	t := s.wallClock()
	if s.node != nil {
		var info struct {
			MedianTime int64 `json:"mediantime"`
		}
		if err := s.node.Call(&info, "getblockchaininfo"); err == nil && info.MedianTime > 0 {
			if m := time.Unix(info.MedianTime, 0); m.After(t) {
				t = m
			}
		}
		if after := s.wallClock(); after.After(t) {
			t = after
		}
	}
	return t
}

// htlcTree rebuilds an HTLC from its terms and the asset's record.
func (s *Server) htlcTree(asset *store.Asset, seller, buyer *store.User, hash [32]byte, tSeq uint32, value uint64) (*elements.TapTree, error) {
	terms, err := s.htlcTerms(asset, seller, buyer, hash, tSeq, value)
	if err != nil {
		return nil, err
	}
	return elements.SwapHTLCTree(terms)
}

func (s *Server) htlcTerms(asset *store.Asset, seller, buyer *store.User, hash [32]byte, tSeq uint32, value uint64) (elements.SwapHTLCTerms, error) {
	sellerTree, err := s.treeFor(seller, asset)
	if err != nil {
		return elements.SwapHTLCTerms{}, err
	}
	var assetID [32]byte
	copy(assetID[:], explicitAssetCommit(asset.ID)[1:])
	terms := elements.SwapHTLCTerms{
		Hash:          hash,
		BuyerX:        elements.MustHex32(buyer.Pubkeys[0]),
		PolicyX:       elements.MustHex32(asset.PolicyPub),
		TSeq:          tSeq,
		SellerProgram: sellerTree.OutputKey,
		Asset:         assetID,
		Value:         value,
	}
	if asset.Clawback {
		x := elements.MustHex32(asset.IssuerPub)
		terms.IssuerX = &x
	}
	return terms, nil
}

// htlcTreeForSPK rebuilds an already-recorded HTLC for claim co-signing,
// accepting either the current guarded tree or a pre-upgrade legacy tree whose
// scriptPubKey matches spk.
func (s *Server) htlcTreeForSPK(asset *store.Asset, seller, buyer *store.User, hash [32]byte, tSeq uint32, value uint64, spk string) (*elements.TapTree, error) {
	terms, err := s.htlcTerms(asset, seller, buyer, hash, tSeq, value)
	if err != nil {
		return nil, err
	}
	tree, err := elements.SwapHTLCTree(terms)
	if err != nil {
		return nil, err
	}
	if hex.EncodeToString(tree.ScriptPubKey()) == spk {
		return tree, nil
	}
	legacy, err := elements.SwapHTLCTreeLegacy(terms)
	if err != nil {
		return nil, err
	}
	if hex.EncodeToString(legacy.ScriptPubKey()) == spk {
		return legacy, nil
	}
	return nil, fmt.Errorf("HTLC %s no longer rebuilds from its record", spk)
}

func parseHash(h string) ([32]byte, error) {
	var out [32]byte
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != 32 {
		return out, fmt.Errorf("hash must be 64 hex characters")
	}
	copy(out[:], b)
	return out, nil
}

func isSellerRuleRefusal(code string) bool {
	switch code {
	case "sender_frozen", "pledged", "lockin", "velocity", "vesting":
		return true
	default:
		return false
	}
}

// admitHTLCOutputs checks each named output is the HTLC its terms describe,
// paired with its own valid fee pot, for a registered buyer who could receive
// it now, and admits it as the sender's own coin. On this HTLC lock path,
// buyer-side eligibility and freeze refusals answer coarsely (without leaking
// buyer status in HTTP responses or /v1/log, keeping detailed reasons in
// server-side logs on live requests), while seller-side rule refusals keep
// their specific codes.
func (s *Server) admitHTLCOutputs(tx *elements.Tx, asset *store.Asset, sender *store.User, outs []htlcOutput, dry bool) (map[string]*store.User, []*store.HTLC, error) {
	if len(outs) == 0 {
		return nil, nil, nil
	}
	now := s.now()
	assetCommit := hex.EncodeToString(explicitAssetCommit(asset.ID))
	var height int64
	var senderPeers, issuerPeers map[string]bool
	s.st.View(func(st *store.State) {
		height = st.Height
		senderPeers = enclavePeers(st, sender)
		if asset.IssuerAID != "" {
			if iu := st.Users[asset.IssuerAID]; iu != nil {
				issuerPeers = enclavePeers(st, iu)
			} else {
				issuerPeers = map[string]bool{asset.IssuerAID: true}
			}
		}
	})
	if sender != nil && sender.AID != "" {
		if senderPeers == nil {
			senderPeers = map[string]bool{}
		}
		senderPeers[sender.AID] = true
	}

	usedOutputs := make(map[int]bool, 2*len(outs))
	namedHTLCOutputs := make(map[int]bool, len(outs))
	var restricted map[string]bool
	var rates map[string]uint64

	isPlainOut := func(idx int, out *elements.TxOut) bool {
		if !isNullNonce(out.Nonce) {
			return false
		}
		return idx >= len(tx.OutWit) || tx.OutWit[idx].IsNull()
	}
	refuseBuyer := func(output int, buyerAID, detail string) error {
		if !dry {
			log.Printf("htlc-lock refused: seller=%q buyer=%q asset=%q output=%d: %q", sender.AID, buyerAID, asset.ID, output, detail)
		}
		return refuseCode("htlc", "HTLC output %d: the buyer cannot receive this asset", output)
	}

	type parsedHTLC struct {
		output           int
		buyerAID         string
		hash             [32]byte
		tSeq             uint32
		value            uint64
		potIdx           int
		sellerProg       []byte
		potAssetInternal [32]byte
		potValue         uint64
		buyer            *store.User
	}
	parsed := make([]parsedHTLC, 0, len(outs))
	var totalLocked uint64
	onlyIssuer := true

	// Pass 1: validate structure, fee-pot assets/amounts, self-lock, and cumulative
	// seller-side rules across all outputs before inspecting any buyer's status.
	for _, o := range outs {
		if o.Output < 0 || o.Output >= len(tx.Out) {
			return nil, nil, refuseCode("htlc", "HTLC output %d out of range", o.Output)
		}
		if usedOutputs[o.Output] {
			return nil, nil, refuseCode("htlc", "HTLC output %d is already used", o.Output)
		}
		usedOutputs[o.Output] = true
		namedHTLCOutputs[o.Output] = true

		out := tx.Out[o.Output]
		if hex.EncodeToString(out.Asset) != assetCommit {
			return nil, nil, refuseCode("htlc", "HTLC output %d does not carry this asset", o.Output)
		}
		value, ok := elements.ExplicitValueAmount(out.Value)
		if !ok || value == 0 {
			return nil, nil, refuseCode("htlc", "HTLC output %d must carry an explicit, nonzero amount", o.Output)
		}
		if !isPlainOut(o.Output, out) {
			return nil, nil, refuseCode("htlc", "HTLC output %d carries a proof or a nonce: every lock output is plain", o.Output)
		}
		hash, err := parseHash(o.Hash)
		if err != nil {
			return nil, nil, refuseCode("htlc", "HTLC output %d: %v", o.Output, err)
		}
		if o.TSeq < elements.MinTimeLock {
			return nil, nil, refuseCode("htlc", "HTLC output %d: t_seq %d is a height; a swap's locks are times", o.Output, o.TSeq)
		}
		tSeq := time.Unix(int64(o.TSeq), 0)
		if tSeq.Before(now.Add(minHTLCWindow)) || tSeq.After(now.Add(maxHTLCWindow)) {
			return nil, nil, refuseCode("htlc", "HTLC output %d: t_seq must be between %s and %s from now", o.Output, minHTLCWindow, maxHTLCWindow)
		}

		if o.FeePot == nil || o.FeePot.Output == nil {
			return nil, nil, refuseCode("htlc", "HTLC output %d requires a fee_pot", o.Output)
		}
		potIdx := *o.FeePot.Output
		if potIdx < 0 || potIdx >= len(tx.Out) {
			return nil, nil, refuseCode("htlc", "HTLC output %d: fee pot output %d out of range", o.Output, potIdx)
		}
		if usedOutputs[potIdx] {
			return nil, nil, refuseCode("htlc", "HTLC output %d: fee pot output %d is already used", o.Output, potIdx)
		}
		usedOutputs[potIdx] = true

		sellerProg, err := hex.DecodeString(o.FeePot.SellerProgram)
		if err != nil || len(sellerProg) != 32 {
			return nil, nil, refuseCode("htlc", "HTLC output %d: fee_pot.seller_program must be 64 hex characters", o.Output)
		}
		potOut := tx.Out[potIdx]
		if len(potOut.Asset) != 33 || potOut.Asset[0] != 1 {
			return nil, nil, refuseCode("htlc", "HTLC output %d: fee pot output %d must carry an explicit fee asset", o.Output, potIdx)
		}
		potValue, ok := elements.ExplicitValueAmount(potOut.Value)
		if !ok || potValue == 0 {
			return nil, nil, refuseCode("htlc", "HTLC output %d: fee pot output %d must carry an explicit, nonzero amount", o.Output, potIdx)
		}
		if !isPlainOut(potIdx, potOut) {
			return nil, nil, refuseCode("htlc", "HTLC output %d: fee pot output %d carries a proof or a nonce: every lock output is plain", o.Output, potIdx)
		}
		var potAssetInternal [32]byte
		copy(potAssetInternal[:], potOut.Asset[1:])
		potAssetDisplay := displayHash(potAssetInternal)
		if restricted == nil {
			restricted = s.restrictedIDs()
		}
		if restricted[potAssetDisplay] {
			return nil, nil, refuseCode("htlc", "HTLC output %d: fee pot output %d carries a restricted asset, which never pays a fee", o.Output, potIdx)
		}
		if rates == nil {
			if s.node == nil {
				return nil, nil, fmt.Errorf("node RPC client unavailable for fee rate check")
			}
			rates, err = FeeRates(s.node.Call)
			if err != nil {
				return nil, nil, err
			}
		}
		rate := rates[potAssetDisplay]
		if rate == 0 {
			return nil, nil, refuseCode("htlc", "HTLC output %d: fee pot output %d does not carry an accepted fee asset", o.Output, potIdx)
		}
		if s.cfg.FeeSats > 0 {
			minFee, ok := feeAtomsAt(s.cfg.FeeSats, rate)
			if !ok || potValue < minFee {
				return nil, nil, refuseCode("htlc", "HTLC output %d: fee pot output %d carries %d atoms, below the %d atoms needed for a claim fee", o.Output, potIdx, potValue, minFee)
			}
		}

		if senderPeers[o.BuyerAID] {
			return nil, nil, refuseCode("htlc", "HTLC output %d: the buyer is the seller", o.Output)
		}
		if totalLocked > math.MaxUint64-value {
			return nil, nil, refuseCode("htlc", "HTLC output %d amount overflows", o.Output)
		}
		totalLocked += value
		if !issuerPeers[o.BuyerAID] {
			onlyIssuer = false
		}
		parsed = append(parsed, parsedHTLC{
			output:           o.Output,
			buyerAID:         o.BuyerAID,
			hash:             hash,
			tSeq:             o.TSeq,
			value:            value,
			potIdx:           potIdx,
			sellerProg:       sellerProg,
			potAssetInternal: potAssetInternal,
			potValue:         potValue,
		})
	}

	if err := s.checkSellerRules(asset, sender, totalLocked, onlyIssuer, height); err != nil {
		return nil, nil, err
	}

	// Pass 2: all seller-side rules passed; resolve buyers, verify both scripts,
	// reject unnamed twin HTLC outputs, and evaluate buyer-side eligibility coarsely.
	admitted := map[string]*store.User{}
	recs := make([]*store.HTLC, 0, len(parsed))
	for i := range parsed {
		p := &parsed[i]
		s.st.View(func(st *store.State) {
			if u, ok := st.Users[p.buyerAID]; ok {
				cp := *u
				p.buyer = &cp
			}
		})
		if p.buyer == nil || len(p.buyer.Pubkeys) == 0 || !validXOnly(p.buyer.Pubkeys[0]) {
			return nil, nil, refuseBuyer(p.output, p.buyerAID, "buyer is not registered")
		}
		tree, err := s.htlcTree(asset, sender, p.buyer, p.hash, p.tSeq, p.value)
		if err != nil {
			return nil, nil, err
		}
		spk := hex.EncodeToString(tree.ScriptPubKey())
		if spk != hex.EncodeToString(tx.Out[p.output].ScriptPubKey) {
			return nil, nil, refuseCode("htlc", "output %d is not the HTLC its terms describe", p.output)
		}
		potTree, err := elements.FeePotTree(elements.FeePotTerms{
			Hash:          p.hash,
			BuyerX:        elements.MustHex32(p.buyer.Pubkeys[0]),
			TSeq:          p.tSeq,
			SellerVersion: 1,
			SellerProgram: p.sellerProg,
			FeeAsset:      p.potAssetInternal,
			Value:         p.potValue,
		})
		if err != nil {
			return nil, nil, refuseCode("htlc", "HTLC output %d: fee pot: %v", p.output, err)
		}
		if hex.EncodeToString(potTree.ScriptPubKey()) != hex.EncodeToString(tx.Out[p.potIdx].ScriptPubKey) {
			return nil, nil, refuseCode("htlc", "HTLC output %d: output %d is not the fee pot its terms describe", p.output, p.potIdx)
		}
		admitted[spk] = sender
		recs = append(recs, &store.HTLC{
			SPK: spk, Asset: asset.ID, SellerAID: sender.AID, BuyerAID: p.buyer.AID,
			Hash: hex.EncodeToString(p.hash[:]), TSeq: p.tSeq, Value: p.value, Vout: uint32(p.output),
		})
	}
	for i, out := range tx.Out {
		if !namedHTLCOutputs[i] && admitted[hex.EncodeToString(out.ScriptPubKey)] != nil {
			return nil, nil, refuseCode("htlc", "output %d carries an HTLC script without being listed in htlc_outputs", i)
		}
	}

	buyerTotals := make(map[string]uint64, len(parsed))
	for i := range parsed {
		p := &parsed[i]
		if s.recipientFrozen(p.buyer, asset) {
			return nil, nil, refuseBuyer(p.output, p.buyer.AID, "buyer is frozen")
		}
		buyerTotals[p.buyer.AID] += p.value
		if err := s.checkRules(asset, sender, maps.Clone(buyerTotals), 0, height); err != nil {
			if pr, ok := err.(*PolicyRefusal); ok {
				if isSellerRuleRefusal(pr.Code) {
					return nil, nil, pr
				}
				return nil, nil, refuseBuyer(p.output, p.buyer.AID, pr.Reason)
			}
			return nil, nil, err
		}
	}
	return admitted, recs, nil
}

// htlcClaim checks a claim: one HTLC of this asset, owned by the sender,
// spent before the cut-off, its whole amount paid to its buyer's enclave and
// nowhere else. It returns the HTLC, its rebuilt tree and the input index.
func (s *Server) htlcClaim(tx *elements.Tx, spent []*elements.SpentOutput, asset *store.Asset, sender *store.User, ins []htlcInput) (*store.HTLC, *elements.TapTree, int, error) {
	if len(ins) != 1 {
		return nil, nil, 0, refuseCode("htlc", "a claim spends exactly one HTLC")
	}
	idx := ins[0].Input
	if idx < 0 || idx >= len(tx.In) {
		return nil, nil, 0, refuseCode("htlc", "HTLC input %d out of range", idx)
	}
	var rec *store.HTLC
	var buyer *store.User
	spk := hex.EncodeToString(spent[idx].ScriptPubKey)
	s.st.View(func(st *store.State) {
		if e, ok := st.HTLCs[spk]; ok {
			cp := *e
			rec = &cp
			if u, ok := st.Users[e.BuyerAID]; ok {
				cu := *u
				buyer = &cu
			}
		}
	})
	if rec == nil || rec.Asset != asset.ID {
		return nil, nil, 0, refuseCode("htlc", "input %d is not an HTLC of this asset", idx)
	}
	if rec.SellerAID != sender.AID {
		return nil, nil, 0, refuseCode("htlc", "input %d is not the sender's HTLC", idx)
	}
	if buyer == nil {
		return nil, nil, 0, refuseCode("unregistered", "the HTLC's buyer is no longer registered")
	}
	// A claim must be valid now: with a lock time it could be mined only
	// when the keyless refund is valid too, and lose to it with the secret out
	// (#67).
	if tx.LockTime != 0 {
		return nil, nil, 0, refuseCode("htlc", "a claim carries no lock time: it must be final now")
	}
	for i, in := range tx.In {
		if in.Sequence != 0xffffffff {
			return nil, nil, 0, refuseCode("htlc", "input %d of a claim is not final", i)
		}
	}
	var mined bool
	op := outpointString(tx.In[idx].Prevout)
	s.st.View(func(st *store.State) {
		for _, t := range st.Transfers {
			if t.Kind == "htlc-claim" && t.ID == op && t.Height >= 0 {
				mined = true
			}
		}
	})
	if mined {
		return nil, nil, 0, refuseCode("htlc", "this HTLC was already claimed")
	}
	cutoff := time.Unix(int64(rec.TSeq), 0).Add(-claimCutoff)
	if !s.now().Before(cutoff) {
		return nil, nil, 0, refuseCode("claim_cutoff", "the claim cut-off has passed (%s); the HTLC goes home to its seller at t_seq", cutoff.UTC().Format(time.RFC3339))
	}
	hash, _ := parseHash(rec.Hash)
	tree, err := s.htlcTreeForSPK(asset, sender, buyer, hash, rec.TSeq, rec.Value, spk)
	if err != nil {
		return nil, nil, 0, err
	}
	buyerTree, err := s.treeFor(buyer, asset)
	if err != nil {
		return nil, nil, 0, err
	}
	// Every output plain: a proof or a nonce on an explicit output makes the
	// node refuse the claim (bad-txns-in-ne-out), and a co-sign of a claim
	// that cannot be mined only puts the secret where it does nobody good
	// (PV5 S17).
	tx.NormalizeWitness()
	for i, out := range tx.Out {
		if !tx.OutWit[i].IsNull() || !isNullNonce(out.Nonce) {
			return nil, nil, 0, refuseCode("htlc", "output %d of a claim carries a proof or a nonce: every output of a claim is plain", i)
		}
	}
	assetCommit := hex.EncodeToString(explicitAssetCommit(asset.ID))
	if hex.EncodeToString(spent[idx].Asset) != assetCommit {
		return nil, nil, 0, refuseCode("htlc", "input %d does not carry this asset", idx)
	}
	if inVal, ok := elements.ExplicitValueAmount(spent[idx].Value); !ok || inVal != rec.Value {
		return nil, nil, 0, refuseCode("htlc", "input %d does not carry the HTLC's exact amount", idx)
	}
	buyerSpk := hex.EncodeToString(buyerTree.ScriptPubKey())
	paid := 0
	for i, out := range tx.Out {
		if hex.EncodeToString(out.Asset) != assetCommit {
			continue
		}
		v, _ := elements.ExplicitValueAmount(out.Value)
		if hex.EncodeToString(out.ScriptPubKey) != buyerSpk || v != rec.Value {
			return nil, nil, 0, refuseCode("htlc", "output %d: a claim pays the HTLC's whole amount to its buyer's enclave and nothing else", i)
		}
		paid++
	}
	if paid != 1 {
		return nil, nil, 0, refuseCode("htlc", "a claim pays the HTLC to its buyer's enclave in exactly one output")
	}
	for i := range tx.In {
		if i != idx && hex.EncodeToString(spent[i].Asset) == assetCommit {
			return nil, nil, 0, refuseCode("htlc", "input %d: a claim spends the HTLC and no other coin of the asset", i)
		}
	}
	return rec, tree, idx, nil
}

// handleHTLCClaim co-signs a buyer's claim of an HTLC: the claim leaf's
// policy signature, never a broadcast, because the buyer adds the secret. A
// later request for the same HTLC (a higher fee, after a stuck claim) is
// judged without the earlier one's velocity record, and replaces it rather
// than adding a second. The record stops counting at T_seq unless mined.
func (s *Server) handleHTLCClaim(w http.ResponseWriter, tx *elements.Tx, spent []*elements.SpentOutput, asset *store.Asset, sender *store.User, ins []htlcInput, chk *checkCaller) {
	dry := chk != nil
	txid := tx.TxID()
	refused := func(err error) {
		if pr, isRefusal := err.(*PolicyRefusal); isRefusal {
			if !dry {
				pr = redactLiveRefusal("htlc-claim", sender, asset, txid, pr)
				logRefusal("htlc-claim", s.st, map[string]any{"seller": sender.AID, "asset": asset.ID, "reason": pr.Reason})
			}
			s.answerRefusal(w, chk, "htlc-claim", sender, asset, txid, pr)
			return
		}
		httpErr(w, 502, "%v", err)
	}
	rec, tree, idx, err := s.htlcClaim(tx, spent, asset, sender, ins)
	if err != nil {
		refused(err)
		return
	}
	outpoint := outpointString(tx.In[idx].Prevout)
	move := &movement{asset: asset, sender: sender, tx: tx, txid: txid, reclaim: outpoint}
	if dry {
		if _, _, err := s.decide(move, nil); err != nil {
			refused(err)
			return
		}
		httpJSON(w, map[string]any{"ok": true, "atoms": rec.Value, "cutoff": time.Unix(int64(rec.TSeq), 0).Add(-claimCutoff).Unix()})
		return
	}
	leaf := tree.Leaves["claim"].Script
	control, _ := tree.ControlBlock("claim")
	sh, err := elements.TaprootSighash(tx, spent, elements.SighashDefault, s.genesis, idx, leaf)
	if err != nil {
		httpErr(w, 500, "sighash: %v", err)
		return
	}
	// The claim is judged and recorded in one store update, before it is
	// signed. A re-claim replaces the same HTLC's unmined claim there, and a
	// signature that fails puts the earlier record back.
	unlock := s.lockAsset(asset.ID)
	defer unlock()
	_, held, err := s.approve(move, &commitment{
		rec:   store.TransferRecord{Txid: txid, Kind: "htlc-claim", ID: outpoint, Inputs: txInputs(tx)},
		atoms: rec.Value, supersede: true,
	})
	if err != nil {
		refused(err)
		return
	}
	cutoff := time.Unix(int64(rec.TSeq), 0).Add(-claimCutoff)
	if !s.now().Before(cutoff) {
		s.release(held)
		refused(refuseCode("claim_cutoff", "the claim cut-off has passed (%s); the HTLC goes home to its seller at t_seq", cutoff.UTC().Format(time.RFC3339)))
		return
	}
	sig, err := s.signer.SignPolicy(asset.ID, sh, PolicyContext{Action: "htlc-claim", AID: sender.AID, TxID: txid, InputIndex: idx})
	if err != nil {
		s.release(held)
		httpErr(w, 500, "%v", err)
		return
	}
	if !s.now().Before(cutoff) {
		s.release(held)
		refused(refuseCode("claim_cutoff", "the claim cut-off has passed (%s); the HTLC goes home to its seller at t_seq", cutoff.UTC().Format(time.RFC3339)))
		return
	}
	s.st.AppendLog("htlc-claim", map[string]any{"txid": txid, "seller": rec.SellerAID, "buyer": rec.BuyerAID,
		"asset": asset.ID, "atoms": rec.Value, "htlc": rec.SPK})
	httpJSON(w, map[string]any{
		"sigs": []map[string]any{{
			"input": idx, "sighash": hex.EncodeToString(sh[:]), "policy_sig": hex.EncodeToString(sig),
			"leaf": hex.EncodeToString(leaf), "control": hex.EncodeToString(control),
		}},
		"cutoff": cutoff.Unix(),
	})
}

// isNullNonce: an output's nonce is absent (one zero byte, or empty).
func isNullNonce(n []byte) bool { return len(n) == 0 || (len(n) == 1 && n[0] == 0) }

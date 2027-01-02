package server

import (
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/ConcatenaLabs/openamp/openampd/internal/elements"
	"github.com/ConcatenaLabs/openamp/openampd/internal/store"
)

// A movement is approved at one moment and shows on the chain at a later one.
// In between the chain still credits the sender with what it sent and the
// recipient with nothing, so a rule judged against the chain alone approves the
// same atoms again: a second transfer of a vested or pledged balance, a second
// new holder under a cap with room for one. Two requests judged at the same
// time have the same blind spot for each other.
//
// So an approval is a record, and the record is part of the decision:
//
//   - The rules are judged and the movement recorded in one store update
//     (approve). A request that arrives meanwhile is judged after it and sees it.
//   - Every rule that reads a balance takes off the sender what its recorded
//     movements still have in flight, and counts the recipients of every
//     movement in flight as holders (flight).
//   - The decisions of one asset run one at a time (lockAsset), from the read
//     of the chain to the signature, so that the holdings a decision is judged
//     on cannot be older than a record it does not know about.
//   - A record whose signature never left this server is taken back (release).
//
// A record stays in flight until the follower confirms it or one of its
// inputs is spent elsewhere (store.TransferRecord.Pending).

// movement is what a decision is asked about: a transaction, read from its
// outputs, or bare recipients (tx nil), which is what a what-if question has.
type movement struct {
	asset  *store.Asset
	sender *store.User

	tx       *elements.Tx
	admitted map[string]*store.User // outputs proved to be a holder's own, by script (hex)
	txid     string                 // tx's id; a record of this very transaction is not held against it
	// atomsOut, when given, receives what each other account is paid, by the
	// account its output resolved to.
	atomsOut map[string]uint64

	// With tx nil: what each other holder receives, what is burned and the
	// height the rules are judged at. With a tx they are read from it and
	// from the store.
	recipients map[string]uint64
	burned     uint64
	height     int64

	// reclaim is the outpoint of the HTLC a claim spends: an earlier unmined
	// claim of it is the same movement and is not counted beside this one.
	reclaim string

	// sellerOnly judges only the sender's own outflow rules (sender_frozen,
	// pledged, lockin, velocity, vesting) over sellerSent atoms, independent of
	// any recipient's identity, categories, or freeze status.
	sellerOnly bool
	sellerSent uint64
	onlyIssuer bool

	// recipientOnly judges only recipient and asset-wide rules (categories,
	// category-deny windows, lockin, holder caps), excluding sender-specific
	// checks (sender_frozen, pledged, velocity, vesting). When sender is non-nil,
	// its AID is checked against rules.PrimaryAIDs inside judge's rules snapshot.
	recipientOnly bool
}

// same reports whether rec records the movement being judged.
func (m *movement) same(rec *store.TransferRecord) bool {
	if m.txid != "" && rec.Txid == m.txid {
		return true
	}
	return m.reclaim != "" && rec.Kind == "htlc-claim" && rec.ID == m.reclaim && rec.Height < 0
}

// verdict is an approved movement, as the rules read it.
type verdict struct {
	recipients map[string]uint64 // what each other holder receives, by its enclave's canonical account
	atomsOut   map[string]uint64 // the same by the account each output resolved to
	sent       uint64            // what other holders receive in all
	leaving    uint64            // sent, and what is burned
}

// holderView is an asset's confirmed holdings as one read of the chain gave
// them.
type holderView struct {
	balances map[string]uint64 // atoms by canonical account
	mined    map[string]bool   // ids of the transactions those coins came from
}

// policyInputs is what a decision needs from outside the store, fetched
// before the store is locked and only when a rule asks for it.
type policyInputs struct {
	now     int64
	haveNow bool

	view *holderView
	// pending names the records that were in flight just before view was
	// read. One the follower confirmed while the chain was being read may or
	// may not be in the view, so it still counts.
	pending map[string]bool

	// spks maps each enclave script to its canonical account, for as long as
	// the registry has the users it was built from.
	spks     map[string]string
	spkUsers int
}

var (
	errNeedClock = errors.New("the decision needs the time")
	errNeedView  = errors.New("the decision needs the holdings")
)

// flight is what the movements in flight do to the holdings the chain shows.
type flight struct {
	leaving  uint64            // still to leave the sender's enclave
	arriving map[string]uint64 // still to arrive, by canonical account
}

// recordKey names a record across a follower pass. A claim's record takes the
// id of whichever claim is mined, so it is named by its HTLC instead.
func recordKey(rec *store.TransferRecord) string {
	if rec.Kind == "htlc-claim" {
		return "htlc-claim|" + rec.ID
	}
	return rec.Txid
}

// flight totals the asset's movements in flight that the view does not show.
// A transaction with an output among the confirmed coins is in the view
// already, whatever its record says yet.
func (in *policyInputs) flight(st *store.State, m *movement, peers map[string]bool, groups enclaveGroups) flight {
	fl := flight{arriving: map[string]uint64{}}
	for i := range st.Transfers {
		rec := &st.Transfers[i]
		if rec.Asset != m.asset.ID || m.same(rec) {
			continue
		}
		if !rec.Pending(in.now) && !in.pending[recordKey(rec)] {
			continue
		}
		if in.view != nil && in.view.mined[rec.Txid] {
			continue
		}
		if peers[rec.SenderAID] {
			fl.leaving += rec.Outflow()
		}
		for aid, amt := range rec.Recipients {
			if amt > 0 {
				fl.arriving[groups.of(aid)] += amt
			}
		}
	}
	return fl
}

// senderFrozenIn reports whether sender, or any account that spends from the
// same active key, is frozen. The issuer exemption does not apply to a sender.
func senderFrozenIn(st *store.State, sender *store.User) bool {
	if sender == nil {
		return false
	}
	if sender.Frozen {
		return true
	}
	for aid := range enclavePeers(st, sender) {
		if u := st.Users[aid]; u != nil && u.Frozen {
			return true
		}
	}
	return false
}

// recipientFrozenIn reports whether user may not receive asset because it, or
// another account on its key, is frozen. The issuer's own freeze does not count.
func recipientFrozenIn(st *store.State, user *store.User, asset *store.Asset) bool {
	if user == nil {
		return false
	}
	if user.Frozen && user.AID != asset.IssuerAID {
		return true
	}
	for aid := range enclavePeers(st, user) {
		if aid == asset.IssuerAID {
			continue
		}
		if u := st.Users[aid]; u != nil && u.Frozen {
			return true
		}
	}
	return false
}

// readOutputs re-derives a transaction's movement from its outputs and the
// registry; it never trusts request metadata. It enforces containment (Rule 1
// included): every output of the asset is explicit and lands at an enclave, an
// admitted script or, where the asset allows it, the burn script.
func (s *Server) readOutputs(st *store.State, m *movement, in *policyInputs, atomsOut map[string]uint64) (map[string]uint64, uint64, error) {
	asset, sender := m.asset, m.sender
	if senderFrozenIn(st, sender) {
		return nil, 0, refuseCode("sender_frozen", "sender frozen")
	}
	assetCommit := hex.EncodeToString(explicitAssetCommit(asset.ID))

	// An enclave shared by several accounts resolves to the canonical one.
	// Accounts are only ever added, so the index holds while their number does.
	if in.spks == nil || in.spkUsers != len(st.Users) {
		in.spks = map[string]string{}
		for _, aid := range groupEnclaves(st).accounts() {
			if tree, err := s.treeFor(st.Users[aid], asset); err == nil {
				in.spks[hex.EncodeToString(tree.ScriptPubKey())] = aid
			}
		}
		in.spkUsers = len(st.Users)
	}

	senderPeers := enclavePeers(st, sender)
	recipients := map[string]uint64{} // aid -> atoms received
	var burned uint64                 // atoms destroyed, which also leave the sender
	for i, out := range m.tx.Out {
		if len(out.Asset) != 33 || out.Asset[0] != 1 {
			return nil, 0, refuse("output %d: confidential or malformed asset in a restricted transfer", i)
		}
		if len(out.Value) != 9 || out.Value[0] != 1 {
			return nil, 0, refuse("output %d: confidential value in a restricted transfer", i)
		}
		if hex.EncodeToString(out.Asset) != assetCommit {
			continue
		}
		if len(out.ScriptPubKey) == 0 {
			return nil, 0, refuse("restricted asset in a fee output")
		}
		if len(out.ScriptPubKey) == 1 && out.ScriptPubKey[0] == 0x6a {
			if !asset.BurnAllowed {
				return nil, 0, refuse("burns are not permitted for this asset")
			}
			amt, _ := elements.ExplicitValueAmount(out.Value)
			burned += amt
			continue
		}
		spk := hex.EncodeToString(out.ScriptPubKey)
		u, ok := m.admitted[spk]
		if !ok {
			var aid string
			if aid, ok = in.spks[spk]; ok {
				cp := *st.Users[aid]
				u = &cp
			}
		}
		if !ok {
			return nil, 0, refuse("restricted asset to an out-of-enclave destination")
		}
		amt, _ := elements.ExplicitValueAmount(out.Value)
		if !senderPeers[u.AID] {
			recipients[u.AID] += amt
			atomsOut[u.AID] += amt
		}
		if recipientFrozenIn(st, u, asset) {
			return nil, 0, refuseCode("frozen", "recipient %s frozen", u.AID)
		}
	}
	return recipients, burned, nil
}

// judge is the policy engine: the asset's rules over one movement, read from
// the store as it stands and from in. It changes nothing. Everything a holder
// holds counts (holderView). Accounts on one key are one holder: a recipient is
// judged as its enclave's canonical account, with the categories of every
// account on that key, and an account on the sender's key receives nothing.
//
// It returns errNeedClock or errNeedView when a rule needs an input that in
// does not have yet; the caller fetches it and asks again.
func (s *Server) judge(st *store.State, m *movement, in *policyInputs) (*verdict, error) {
	asset, sender := m.asset, m.sender
	v := &verdict{atomsOut: map[string]uint64{}}
	recipients, burned, height := m.recipients, m.burned, m.height
	if m.tx != nil {
		var err error
		if recipients, burned, err = s.readOutputs(st, m, in, v.atomsOut); err != nil {
			return nil, err
		}
		height = st.Height
	}
	if m.sellerOnly && senderFrozenIn(st, sender) {
		return nil, refuseCode("sender_frozen", "sender frozen")
	}

	// Accounts that spend from the sender's active key share one enclave, so
	// the pledge, the velocity window and the vest are judged across all of
	// them. With a single account the set is that account alone.
	var peers map[string]bool
	if !m.recipientOnly {
		peers = enclavePeers(st, sender)
	}
	senderAID := ""
	if sender != nil {
		senderAID = sender.AID
	}
	groups := groupEnclaves(st)
	received := map[string]uint64{}
	for aid, amt := range recipients {
		if !peers[aid] {
			received[groups.of(aid)] += amt
		}
	}
	categories := map[string][]string{} // recipient -> its enclave's categories
	for aid := range received {
		categories[aid] = groups.categories(st, aid)
	}
	recipients = received
	recipientAIDs := slices.Sorted(maps.Keys(recipients))
	issuerAID := groups.of(asset.IssuerAID)
	var sent uint64
	for _, amt := range recipients {
		sent += amt
	}
	if m.sellerOnly {
		sent = m.sellerSent
	}
	leaving := sent + burned
	v.recipients, v.sent, v.leaving = recipients, sent, leaving

	// What the sender can still dispose of: its confirmed holdings less what
	// its movements in flight are about to take.
	var fl flight
	var available uint64
	holdings := func() error {
		if in.view == nil {
			return errNeedView
		}
		if fl.arriving == nil {
			fl = in.flight(st, m, peers, groups)
			available = saturatingSub(peerBalance(in.view.balances, peers, senderAID), fl.leaving)
		}
		return nil
	}

	// Pledged collateral (Pignus Tier C). A restricted asset cannot be locked
	// in a lending covenant -- it may only sit at an enclave output this server
	// co-signs for -- so the collateral does not move at all and this check is
	// what holds it: a holder may spend anything ABOVE their open pledges and
	// nothing below. See internal/store/pledge.go for why that is the honest
	// construction and what it costs the lender. Pledges on every account that
	// spends from this key add.
	if !m.recipientOnly {
		if pledged := pledgedAcross(st, asset.ID, peers); pledged > 0 && leaving > 0 {
			if err := holdings(); err != nil {
				return nil, err
			}
			if available < leaving || available-leaving < pledged {
				return nil, refuseCode("pledged",
					"%d atoms are pledged as loan collateral; this transfer "+
						"would leave %s holding %d%s. Repay or settle the loan "+
						"first, or ask the issuer to release the pledge",
					pledged, senderAID, saturatingSub(available, leaving), inFlightNote(fl.leaving))
			}
		}
	}

	// The rules are the asset's as the store has them now, so a build made
	// before the issuer changed them is judged by the new ones.
	rules := asset.Rules
	if live := st.Assets[asset.ID]; live != nil {
		rules = live.Rules
	}
	// Sender scoping (OA-3): a primary sender (per-offering escrow / entity
	// treasury) is exempt from the lock-in and the Reg S category-deny windows,
	// so it can deliver to investors during a lockup. Every other rule still
	// applies to it.
	senderIsPrimary := senderAID != "" && slices.Contains(rules.PrimaryAIDs, senderAID)

	// Category gating (issuer exempt as conversion/redemption counterparty).
	if !m.sellerOnly && len(rules.AllowedCategories) > 0 {
		for _, aid := range recipientAIDs {
			if aid == issuerAID {
				continue
			}
			if !slices.ContainsFunc(categories[aid], func(c string) bool {
				return slices.Contains(rules.AllowedCategories, c)
			}) {
				return nil, refuseCode("category", "recipient %s lacks a permitted category", aid)
			}
		}
	}

	// Reg S category-deny windows (OA-3): only bind non-primary senders.
	if !m.sellerOnly && !senderIsPrimary && len(rules.CategoryDenies) > 0 {
		for _, aid := range recipientAIDs {
			if aid == issuerAID {
				continue
			}
			for _, d := range rules.CategoryDenies {
				if height >= d.UntilHeight {
					continue
				}
				for _, c := range categories[aid] {
					if strings.HasPrefix(c, d.Prefix) {
						return nil, refuseCode("category_denied", "recipient %s holds category %s denied until height %d (current %d)",
							aid, c, d.UntilHeight, height)
					}
				}
			}
		}
	}

	// Lock-in period: only binds non-primary senders (OA-3 scoping).
	if !senderIsPrimary && rules.LockinUntilHeight > 0 && height < rules.LockinUntilHeight {
		onlyIssuer := m.onlyIssuer
		if !m.sellerOnly {
			onlyIssuer = true
			for aid := range recipients {
				if aid != issuerAID {
					onlyIssuer = false
				}
			}
		}
		if !(onlyIssuer && rules.ConvertDuringLockin) {
			return nil, refuseCode("lockin", "asset is locked in until height %d (current %d)", rules.LockinUntilHeight, height)
		}
	}

	// Velocity. A movement in flight counts, and this one counts once however
	// often it is asked for.
	if !m.recipientOnly && rules.VelocityMaxAtoms > 0 && rules.VelocityWindowBlocks > 0 {
		if !in.haveNow {
			return nil, errNeedClock
		}
		var window uint64
		for i := range st.Transfers {
			rec := &st.Transfers[i]
			if rec.Asset != asset.ID || !peers[rec.SenderAID] || m.same(rec) {
				continue
			}
			if velocityCounts(*rec, height, rules.VelocityWindowBlocks, in.now) {
				window += rec.Atoms
			}
		}
		if window+sent > rules.VelocityMaxAtoms {
			return nil, refuseCode("velocity", "velocity limit: %d atoms in window plus %d exceeds %d",
				window, sent, rules.VelocityMaxAtoms)
		}
	}

	// Holder cap, per-category caps and vesting need the holdings.
	needCapHoldings := !m.sellerOnly && (rules.HolderCap > 0 || len(rules.HolderCapsByCategory) > 0)
	needVestHoldings := !m.recipientOnly && len(rules.Vesting) > 0
	if needCapHoldings || needVestHoldings {
		if err := holdings(); err != nil {
			return nil, err
		}
		balances := in.view.balances
		// Holder caps count investors: the issuer is exempt (its enclave receives
		// fee-conversion slices and redemptions), matching the category checks.
		if !m.sellerOnly && rules.HolderCap > 0 {
			holders := map[string]bool{}
			for _, set := range []map[string]uint64{balances, fl.arriving, recipients} {
				for aid, atoms := range set {
					if atoms > 0 {
						canon := groups.of(aid)
						if issuerAID != "" && canon == issuerAID {
							continue
						}
						holders[canon] = true
					}
				}
			}
			// The sender may be exiting entirely; keep the check conservative
			// (sender still counted) — a cap breach on exit is never created.
			if len(holders) > rules.HolderCap {
				return nil, refuseCode("holder_cap", "holder cap %d would be exceeded (%d holders)", rules.HolderCap, len(holders))
			}
		}
		// Per-category holder caps (OA-3): each holder's categories come from the
		// registry; a distinct nonzero holder (existing, on its way or incoming)
		// carrying the exact category token counts once against that category's cap.
		if !m.sellerOnly && len(rules.HolderCapsByCategory) > 0 {
			for _, set := range []map[string]uint64{balances, fl.arriving, recipients} {
				for aid := range set {
					canon := groups.of(aid)
					if _, known := categories[canon]; !known {
						categories[canon] = groups.categories(st, canon)
					}
				}
			}
			for _, cat := range slices.Sorted(maps.Keys(rules.HolderCapsByCategory)) {
				limit := rules.HolderCapsByCategory[cat]
				if limit <= 0 {
					continue
				}
				holders := map[string]bool{}
				for _, set := range []map[string]uint64{balances, fl.arriving, recipients} {
					for aid, atoms := range set {
						if atoms > 0 {
							canon := groups.of(aid)
							if issuerAID != "" && canon == issuerAID {
								continue
							}
							if slices.Contains(categories[canon], cat) {
								holders[canon] = true
							}
						}
					}
				}
				if len(holders) > limit {
					return nil, refuseCode("holder_cap", "holder cap for category %s: %d holders would exceed %d", cat, len(holders), limit)
				}
			}
		}
		// Each vest that names any account on this key is checked against the
		// shared balance, so the strictest lock binds and two records of one
		// lock do not add. A burn leaves the enclave as a transfer does.
		if !m.recipientOnly {
			for _, vest := range rules.Vesting {
				if !peers[vest.AID] || vest.UntilHeight <= height {
					continue
				}
				if available < leaving || available-leaving < vest.Atoms {
					return nil, refuseCode("vesting", "vesting: %d atoms locked until height %d%s", vest.Atoms, vest.UntilHeight, inFlightNote(fl.leaving))
				}
			}
		}
	}
	return v, nil
}

// inFlightNote says, in a refusal, that unconfirmed movements were counted.
func inFlightNote(atoms uint64) string {
	if atoms == 0 {
		return ""
	}
	return fmt.Sprintf(" (%d atoms of this account's earlier transfers are not confirmed yet)", atoms)
}

// commitment is the record an approval leaves: its transaction and kind. What
// moved is filled in from the verdict.
type commitment struct {
	rec store.TransferRecord // Txid, Kind, ID, Inputs, Expires
	// atoms, when set, is what the record counts for velocity in place of what
	// other holders receive (a burn's burned amount).
	atoms uint64
	// supersede replaces the unmined claim records of the HTLC rec.ID names:
	// a re-claim is the same movement at another fee.
	supersede bool
}

// hold is an approval's record, kept so that it can be taken back.
type hold struct {
	asset, txid string
	// made is false when an earlier approval of the same transaction already
	// holds the record: taking this one back must not take that one's.
	made     bool
	replaced []store.TransferRecord
}

// record writes an approved movement into the store. One transaction has one
// record, however often it is approved.
func record(st *store.State, m *movement, v *verdict, c *commitment) *hold {
	h := &hold{asset: m.asset.ID, txid: c.rec.Txid}
	if c.supersede {
		// A re-claim replaces the same HTLC's unmined claim, never a mined
		// one, and never another HTLC's: two HTLCs of the same terms share a
		// script, not an outpoint (#65).
		kept := make([]store.TransferRecord, 0, len(st.Transfers))
		for _, t := range st.Transfers {
			if t.Kind == "htlc-claim" && t.ID == c.rec.ID && t.Height < 0 {
				h.replaced = append(h.replaced, t)
				continue
			}
			kept = append(kept, t)
		}
		st.Transfers = kept
	} else {
		peers := enclavePeers(st, m.sender)
		for i := range st.Transfers {
			t := &st.Transfers[i]
			if t.Txid == c.rec.Txid && t.Asset == m.asset.ID && peers[t.SenderAID] {
				return h
			}
		}
	}
	rec := c.rec
	rec.Asset, rec.SenderAID, rec.Height = m.asset.ID, m.sender.AID, -1
	rec.Atoms = v.sent
	if c.atoms > 0 {
		rec.Atoms = c.atoms
	}
	rec.Out = v.leaving
	if len(v.recipients) > 0 {
		rec.Recipients = maps.Clone(v.recipients)
	}
	st.Transfers = append(st.Transfers, rec)
	h.made = true
	return h
}

// maxPolicyPasses bounds how often a decision is asked again for an input: the
// time, then the holdings.
const maxPolicyPasses = 4

// decide judges m and, when c is given, records it in the same store update
// that approved it. The inputs a rule needs are fetched between passes, with
// the store unlocked: the time, and the holdings read from the chain. A caller
// that records holds the asset's lock (lockAsset).
func (s *Server) decide(m *movement, c *commitment) (*verdict, *hold, error) {
	in := &policyInputs{}
	for pass := 0; pass < maxPolicyPasses; pass++ {
		var v *verdict
		var h *hold
		var jerr error
		run := func(st *store.State) error {
			if c != nil && c.supersede && c.rec.Kind == "htlc-claim" {
				for _, t := range st.Transfers {
					if t.Kind == "htlc-claim" && t.ID == c.rec.ID && t.Height >= 0 {
						jerr = refuseCode("htlc", "this HTLC was already claimed")
						return jerr
					}
				}
			}
			if v, jerr = s.judge(st, m, in); jerr != nil {
				return jerr
			}
			if c != nil {
				h = record(st, m, v, c)
			}
			return nil
		}
		if c == nil {
			s.st.View(func(st *store.State) { _ = run(st) })
		} else if err := s.st.Update(run); err != nil && jerr == nil {
			// Approved, and the store could not be written: nothing is signed.
			s.release(h)
			return nil, nil, fmt.Errorf("record the approval: %w", err)
		}
		switch {
		case errors.Is(jerr, errNeedClock):
			in.now, in.haveNow = s.now().Unix(), true
		case errors.Is(jerr, errNeedView):
			if !in.haveNow {
				in.now, in.haveNow = s.now().Unix(), true
			}
			in.pending = s.pendingRecords(m.asset.ID, in.now)
			view, err := s.holderView(m.asset)
			if err != nil {
				return nil, nil, fmt.Errorf("holder scan: %w", err)
			}
			in.view = view
		case jerr != nil:
			return nil, nil, jerr
		default:
			if m.atomsOut != nil {
				maps.Copy(m.atomsOut, v.atomsOut)
			}
			return v, h, nil
		}
	}
	return nil, nil, fmt.Errorf("the transfer could not be judged; retry")
}

// approve judges m and records it as in flight.
func (s *Server) approve(m *movement, c *commitment) (*verdict, *hold, error) {
	return s.decide(m, c)
}

// checkSellerRules evaluates only the sender's own rules (sender_frozen,
// pledged, lockin, velocity, vesting) for sent atoms at height, independent of
// any recipient's registration, categories, holder-cap effect, or freeze state.
func (s *Server) checkSellerRules(asset *store.Asset, sender *store.User, sent uint64, onlyIssuer bool, height int64) error {
	_, _, err := s.decide(&movement{
		asset: asset, sender: sender, height: height,
		sellerOnly: true, sellerSent: sent, onlyIssuer: onlyIssuer,
	}, nil)
	return err
}

// checkRecipientRules evaluates only recipient and asset-wide rules (categories,
// category-deny windows, lockin, holder caps) at height, excluding sender-specific
// checks (sender_frozen, pledged, velocity, vesting). When sender is non-nil,
// its AID is resolved against rules.PrimaryAIDs inside judge's store snapshot.
func (s *Server) checkRecipientRules(asset *store.Asset, sender *store.User, recipients map[string]uint64, height int64) error {
	_, _, err := s.decide(&movement{
		asset: asset, sender: sender, recipients: recipients, height: height,
		recipientOnly: true,
	}, nil)
	return err
}

// pendingRecords names the asset's records that are in flight now.
func (s *Server) pendingRecords(assetID string, now int64) map[string]bool {
	keys := map[string]bool{}
	s.st.View(func(st *store.State) {
		for i := range st.Transfers {
			rec := &st.Transfers[i]
			if rec.Asset == assetID && rec.Pending(now) {
				keys[recordKey(rec)] = true
			}
		}
	})
	return keys
}

// release takes back the record of an approval whose signature never left
// this server, and puts back what it replaced. A record the chain has
// confirmed meanwhile stays.
func (s *Server) release(h *hold) {
	s.releaseWithPlacements(h, nil, nil)
}

// releaseWithPlacements atomically undoes an unconfirmed approval hold and
// restores any HTLC or gated-order placement entries modified for it in one
// store update.
func (s *Server) releaseWithPlacements(h *hold, prevHTLCs map[string]*store.HTLC, prevOrders map[string]*store.GatedOrder) {
	hasHold := h != nil && h.made
	if !hasHold && len(prevHTLCs) == 0 && len(prevOrders) == 0 {
		return
	}
	err := s.st.Update(func(st *store.State) error {
		if hasHold {
			removed := false
			for i := range st.Transfers {
				t := &st.Transfers[i]
				if t.Txid == h.txid && t.Asset == h.asset && t.Height < 0 && t.Released == 0 {
					st.Transfers = append(st.Transfers[:i], st.Transfers[i+1:]...)
					removed = true
					break
				}
			}
			if removed {
				st.Transfers = append(st.Transfers, h.replaced...)
			}
		}
		for spk, prev := range prevHTLCs {
			if prev == nil {
				delete(st.HTLCs, spk)
			} else {
				restored := *prev
				restored.EmptyAt = 0
				st.HTLCs[spk] = &restored
			}
		}
		for spk, prev := range prevOrders {
			if prev == nil {
				delete(st.GatedOrders, spk)
			} else {
				restored := *prev
				restored.EmptyAt = 0
				st.GatedOrders[spk] = &restored
			}
		}
		return nil
	})
	if err != nil {
		txid := ""
		if h != nil {
			txid = h.txid
		}
		log.Printf("release the record of %s: %v", txid, err)
	}
	if h != nil {
		h.made = false
	}
}

// settle gives an approval's record the id the transaction was broadcast
// under, which differs from the id it was approved under when signing a fee
// input changed it.
func (s *Server) settle(h *hold, txid string) {
	if h == nil || !h.made || txid == "" || txid == h.txid {
		return
	}
	err := s.st.Update(func(st *store.State) error {
		for i := range st.Transfers {
			t := &st.Transfers[i]
			if t.Txid == h.txid && t.Asset == h.asset && t.Height < 0 && t.Released == 0 {
				t.Txid = txid
				break
			}
		}
		return nil
	})
	if err != nil {
		log.Printf("record the broadcast of %s as %s: %v", h.txid, txid, err)
		return
	}
	h.txid = txid
}

// lockAsset serialises the decisions that record a movement of one asset,
// from the read of the chain to the signature, and returns the unlock. Its
// caller has resolved the asset, so the locks number as the assets do.
func (s *Server) lockAsset(assetID string) func() {
	s.mu.Lock()
	if s.assetLocks == nil {
		s.assetLocks = map[string]*sync.Mutex{}
	}
	mu := s.assetLocks[assetID]
	if mu == nil {
		mu = new(sync.Mutex)
		s.assetLocks[assetID] = mu
	}
	s.mu.Unlock()
	mu.Lock()
	return mu.Unlock
}

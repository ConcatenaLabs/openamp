package server

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"

	"github.com/ConcatenaLabs/openamp/openampd/internal/damp"
	"github.com/ConcatenaLabs/openamp/openampd/internal/elements"
	"github.com/ConcatenaLabs/openamp/openampd/internal/store"
)

// --- policy engine -----------------------------------------------------------

// enclavePeers lists every account that spends through the same active key as
// user (Pubkeys[0], compared case-insensitively), including user. The enclave
// script is derived from that key alone, so those accounts control the same
// coins and a freeze, a velocity limit, a vest or a pledge on any of them
// binds the rest. A user with no key contributes only its own account id. An
// empty account matches nobody, so a check with no sender does not pick up a
// real account.
func enclavePeers(st *store.State, user *store.User) map[string]bool {
	peers := map[string]bool{}
	if user == nil {
		return peers
	}
	if user.AID != "" {
		peers[user.AID] = true
	}
	if st == nil {
		return peers
	}
	key := ""
	if len(user.Pubkeys) > 0 {
		key = user.Pubkeys[0]
	} else if user.AID != "" {
		if u := st.Users[user.AID]; u != nil && len(u.Pubkeys) > 0 {
			key = u.Pubkeys[0]
		}
	}
	if key == "" {
		return peers
	}
	for _, u := range st.Users {
		if u == nil || u.AID == "" || len(u.Pubkeys) == 0 {
			continue
		}
		if strings.EqualFold(u.Pubkeys[0], key) {
			peers[u.AID] = true
		}
	}
	return peers
}

// enclaveGroups sorts the registered accounts by the active key they spend
// through (see enclavePeers) and names one account per key, so that whatever is
// attributed to an enclave goes to the same account every time.
type enclaveGroups struct {
	canonical map[string]string   // account id -> the canonical account of its key
	members   map[string][]string // canonical account id -> every account on its key, sorted
}

// groupEnclaves groups every account in st. The canonical account of a key is
// the one registered with that key alone, in lowercase; without it, the
// smallest account id.
func groupEnclaves(st *store.State) enclaveGroups {
	byKey := map[string][]string{}
	for aid, u := range st.Users {
		if u != nil && len(u.Pubkeys) > 0 {
			key := strings.ToLower(u.Pubkeys[0])
			byKey[key] = append(byKey[key], aid)
		}
	}
	g := enclaveGroups{canonical: map[string]string{}, members: map[string][]string{}}
	for key, aids := range byKey {
		slices.Sort(aids)
		canon := aids[0]
		if single := store.AID([]string{key}); slices.Contains(aids, single) {
			canon = single
		}
		g.members[canon] = aids
		for _, aid := range aids {
			g.canonical[aid] = canon
		}
	}
	return g
}

// accounts is every canonical account id, sorted.
func (g enclaveGroups) accounts() []string { return slices.Sorted(maps.Keys(g.members)) }

// of is the canonical account for aid, or aid itself when it is not registered
// (an unregistered whitelist key has an account id all the same).
func (g enclaveGroups) of(aid string) string {
	if canon, ok := g.canonical[aid]; ok {
		return canon
	}
	return aid
}

// categories is the union of the categories of every account on canon's key.
func (g enclaveGroups) categories(st *store.State, canon string) []string {
	var cats []string
	for _, aid := range g.members[canon] {
		if u := st.Users[aid]; u != nil {
			cats = append(cats, u.Categories...)
		}
	}
	slices.Sort(cats)
	return slices.Compact(cats)
}

func (s *Server) peersOf(user *store.User) map[string]bool {
	if user == nil {
		return map[string]bool{}
	}
	var peers map[string]bool
	s.st.View(func(st *store.State) {
		peers = enclavePeers(st, user)
	})
	if user.AID != "" {
		peers[user.AID] = true
	}
	return peers
}

// senderFrozen reports whether sender, or any account that spends from the
// same active key, is frozen. The issuer exemption does not apply to a sender.
func (s *Server) senderFrozen(sender *store.User) bool {
	if sender == nil {
		return false
	}
	if sender.Frozen {
		return true
	}
	var frozen bool
	s.st.View(func(st *store.State) {
		for aid := range enclavePeers(st, sender) {
			if u := st.Users[aid]; u != nil && u.Frozen {
				frozen = true
			}
		}
	})
	return frozen
}

// peerFrozen reports whether an account other than skipAID that spends from
// the same active key as user is frozen. skipAID is the issuer when the
// caller is judging a recipient, so the issuer's own freeze still does not
// block a receipt at the issuer enclave.
func (s *Server) peerFrozen(user *store.User, skipAID string) bool {
	if user == nil {
		return false
	}
	var frozen bool
	s.st.View(func(st *store.State) {
		for aid := range enclavePeers(st, user) {
			if aid == skipAID {
				continue
			}
			if u := st.Users[aid]; u != nil && u.Frozen {
				frozen = true
			}
		}
	})
	return frozen
}

// recipientFrozen reports whether user may not receive asset because it, or
// another account on its key, is frozen. The issuer's own freeze does not count.
func (s *Server) recipientFrozen(user *store.User, asset *store.Asset) bool {
	return (user.Frozen && user.AID != asset.IssuerAID) || s.peerFrozen(user, asset.IssuerAID)
}

// pledgedAcross totals the open pledges of every account in peers.
func pledgedAcross(st *store.State, assetID string, peers map[string]bool) uint64 {
	var pledged uint64
	for aid := range peers {
		pledged += store.PledgedAtoms(st, assetID, aid)
	}
	return pledged
}

// peerBalance sums the holdings of every account in peers. senderAID is added
// once when it is outside the set, and is never added twice.
func peerBalance(balances map[string]uint64, peers map[string]bool, senderAID string) uint64 {
	var have uint64
	seen := false
	for aid := range peers {
		have += balances[aid]
		if aid == senderAID {
			seen = true
		}
	}
	if senderAID != "" && !seen {
		have += balances[senderAID]
	}
	return have
}

// checkTransfer re-derives every claim from the transaction itself and the
// chain; it never trusts request metadata. It enforces containment (Rule 1
// included) and the asset's policy rules.
func (s *Server) checkTransfer(tx *elements.Tx, asset *store.Asset, sender *store.User, atomsOut map[string]uint64) error {
	return s.checkTransferAdmitting(tx, asset, sender, atomsOut, nil)
}

// checkTransferAdmitting is checkTransfer with admitted outputs beside the
// registered enclaves: scripts (hex) of outputs the caller has proved are a
// holder's own (a swap HTLC, a gated order), each mapped to that holder. Such
// an output is that holder's for every rule, exactly as an output at the
// holder's enclave is.
func (s *Server) checkTransferAdmitting(tx *elements.Tx, asset *store.Asset, sender *store.User, atomsOut map[string]uint64,
	admitted map[string]*store.User) error {
	return s.checkTransferExcept(tx, asset, sender, atomsOut, admitted, "")
}

// checkTransferExcept is checkTransferAdmitting for a re-claim of the HTLC
// reclaim (its script, hex): that HTLC's earlier claim record is the same
// movement, so it is not counted again (see checkRulesExcept).
func (s *Server) checkTransferExcept(tx *elements.Tx, asset *store.Asset, sender *store.User, atomsOut map[string]uint64,
	admitted map[string]*store.User, reclaim string) error {
	if s.senderFrozen(sender) {
		return refuseCode("sender_frozen", "sender frozen")
	}
	assetCommit := hex.EncodeToString(explicitAssetCommit(asset.ID))

	// Snapshot registry data. An enclave shared by several accounts resolves to
	// the canonical one.
	spkToUser := map[string]*store.User{}
	var height int64
	s.st.View(func(st *store.State) {
		height = st.Height
		for _, aid := range groupEnclaves(st).accounts() {
			cp := *st.Users[aid]
			tree, err := s.treeFor(&cp, asset)
			if err == nil {
				spkToUser[hex.EncodeToString(tree.ScriptPubKey())] = &cp
			}
		}
	})
	for spk, u := range admitted {
		spkToUser[spk] = u
	}

	senderPeers := s.peersOf(sender)
	recipients := map[string]uint64{} // aid -> atoms received
	var burned uint64                 // atoms destroyed, which also leave the sender
	for i, out := range tx.Out {
		if len(out.Asset) != 33 || out.Asset[0] != 1 {
			return refuse("output %d: confidential or malformed asset in a restricted transfer", i)
		}
		if len(out.Value) != 9 || out.Value[0] != 1 {
			return refuse("output %d: confidential value in a restricted transfer", i)
		}
		if hex.EncodeToString(out.Asset) != assetCommit {
			continue
		}
		if len(out.ScriptPubKey) == 0 {
			return refuse("restricted asset in a fee output")
		}
		if len(out.ScriptPubKey) == 1 && out.ScriptPubKey[0] == 0x6a {
			if !asset.BurnAllowed {
				return refuse("burns are not permitted for this asset")
			}
			amt, _ := elements.ExplicitValueAmount(out.Value)
			burned += amt
			continue
		}
		u, ok := spkToUser[hex.EncodeToString(out.ScriptPubKey)]
		if !ok {
			return refuse("restricted asset to an out-of-enclave destination")
		}
		amt, _ := elements.ExplicitValueAmount(out.Value)
		if !senderPeers[u.AID] {
			recipients[u.AID] += amt
			atomsOut[u.AID] += amt
		}
		if s.recipientFrozen(u, asset) {
			return refuseCode("frozen", "recipient %s frozen", u.AID)
		}
	}
	return s.checkRulesExcept(asset, sender, recipients, burned, height, reclaim)
}

// checkRules is the asset's policy over one movement (checkTransferAdmitting).
// recipients is what each other holder receives, burned what is destroyed,
// height the chain's height the rules are judged at. Everything a holder holds
// counts (holderBalances). Accounts on one key are one holder: a recipient is
// judged as its enclave's canonical account, with the categories of every
// account on that key, and an account on the sender's key receives nothing.
func (s *Server) checkRules(asset *store.Asset, sender *store.User, recipients map[string]uint64, burned uint64, height int64) error {
	return s.checkRulesExcept(asset, sender, recipients, burned, height, "")
}

// checkRulesExcept is checkRules for a re-claim of the HTLC whose script is
// reclaim (hex, or "" for none). A re-claim replaces that HTLC's earlier
// claim record, which may never be mined, so velocity does not count it.
func (s *Server) checkRulesExcept(asset *store.Asset, sender *store.User, recipients map[string]uint64, burned uint64, height int64, reclaim string) error {
	// Accounts that spend from the sender's active key share one enclave, so
	// the pledge, the velocity window and the vest are judged across all of
	// them. With a single account the set is that account alone.
	peers := s.peersOf(sender)
	senderAID := ""
	if sender != nil {
		senderAID = sender.AID
	}
	var groups enclaveGroups
	categories := map[string][]string{} // recipient -> its enclave's categories
	received := map[string]uint64{}
	s.st.View(func(st *store.State) {
		groups = groupEnclaves(st)
		for aid, amt := range recipients {
			if !peers[aid] {
				received[groups.of(aid)] += amt
			}
		}
		for aid := range received {
			categories[aid] = groups.categories(st, aid)
		}
	})
	recipients = received
	recipientAIDs := slices.Sorted(maps.Keys(recipients))
	issuerAID := groups.of(asset.IssuerAID)
	// Pledged collateral (Pignus Tier C). A restricted asset cannot be locked
	// in a lending covenant -- it may only sit at an enclave output this server
	// co-signs for -- so the collateral does not move at all and this check is
	// what holds it: a holder may spend anything ABOVE their open pledges and
	// nothing below. See internal/store/pledge.go for why that is the honest
	// construction and what it costs the lender. Pledges on every account that
	// spends from this key add.
	var pledged uint64
	s.st.View(func(st *store.State) {
		pledged = pledgedAcross(st, asset.ID, peers)
	})
	if pledged > 0 {
		var leaving uint64 = burned
		for _, amt := range recipients {
			leaving += amt
		}
		if leaving > 0 {
			balances, err := s.holderBalances(asset)
			if err != nil {
				return fmt.Errorf("pledge check needs a holder scan: %w", err)
			}
			have := peerBalance(balances, peers, senderAID)
			if have < leaving || have-leaving < pledged {
				return refuseCode("pledged",
					"%d atoms are pledged as loan collateral; this transfer "+
						"would leave %s holding %d. Repay or settle the loan "+
						"first, or ask the issuer to release the pledge",
					pledged, sender.AID, saturatingSub(have, leaving))
			}
		}
	}

	rules := asset.Rules
	// Sender scoping (OA-3): a primary sender (per-offering escrow / entity
	// treasury) is exempt from the lock-in and the Reg S category-deny windows,
	// so it can deliver to investors during a lockup. Every other rule still
	// applies to it.
	senderIsPrimary := false
	for _, a := range rules.PrimaryAIDs {
		if a == sender.AID {
			senderIsPrimary = true
			break
		}
	}

	// Category gating (issuer exempt as conversion/redemption counterparty).
	if len(rules.AllowedCategories) > 0 {
		for _, aid := range recipientAIDs {
			if aid == issuerAID {
				continue
			}
			if !slices.ContainsFunc(categories[aid], func(c string) bool {
				return slices.Contains(rules.AllowedCategories, c)
			}) {
				return refuseCode("category", "recipient %s lacks a permitted category", aid)
			}
		}
	}

	// Reg S category-deny windows (OA-3): only bind non-primary senders.
	if !senderIsPrimary && len(rules.CategoryDenies) > 0 {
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
						return refuseCode("category_denied", "recipient %s holds category %s denied until height %d (current %d)",
							aid, c, d.UntilHeight, height)
					}
				}
			}
		}
	}

	// Lock-in period: only binds non-primary senders (OA-3 scoping).
	if !senderIsPrimary && rules.LockinUntilHeight > 0 && height < rules.LockinUntilHeight {
		onlyIssuer := true
		for aid := range recipients {
			if aid != issuerAID {
				onlyIssuer = false
			}
		}
		if !(onlyIssuer && rules.ConvertDuringLockin) {
			return refuseCode("lockin", "asset is locked in until height %d (current %d)", rules.LockinUntilHeight, height)
		}
	}

	var sent uint64
	for _, a := range recipients {
		sent += a
	}

	// Velocity.
	if rules.VelocityMaxAtoms > 0 && rules.VelocityWindowBlocks > 0 {
		var window uint64
		now := s.now().Unix()
		s.st.View(func(st *store.State) {
			for _, rec := range st.Transfers {
				if rec.Asset != asset.ID || !peers[rec.SenderAID] {
					continue
				}
				// A re-claim replaces the same HTLC's unmined claim; a mined
				// claim always counts.
				if reclaim != "" && rec.Kind == "htlc-claim" && rec.ID == reclaim && rec.Height < 0 {
					continue
				}
				if velocityCounts(rec, height, rules.VelocityWindowBlocks, now) {
					window += rec.Atoms
				}
			}
		})
		if window+sent > rules.VelocityMaxAtoms {
			return refuseCode("velocity", "velocity limit: %d atoms in window plus %d exceeds %d",
				window, sent, rules.VelocityMaxAtoms)
		}
	}

	// Holder cap, per-category caps and vesting need chain balances.
	if rules.HolderCap > 0 || len(rules.Vesting) > 0 || len(rules.HolderCapsByCategory) > 0 {
		balances, err := s.holderBalances(asset)
		if err != nil {
			return fmt.Errorf("holder scan: %w", err)
		}
		if rules.HolderCap > 0 {
			holders := map[string]bool{}
			for aid, atoms := range balances {
				if atoms > 0 {
					holders[aid] = true
				}
			}
			for aid, got := range recipients {
				if got > 0 {
					holders[aid] = true
				}
			}
			// The sender may be exiting entirely; keep the check conservative
			// (sender still counted) — a cap breach on exit is never created.
			if len(holders) > rules.HolderCap {
				return refuseCode("holder_cap", "holder cap %d would be exceeded (%d holders)", rules.HolderCap, len(holders))
			}
		}
		// Per-category holder caps (OA-3): each holder's categories come from the
		// registry; a distinct nonzero holder (existing or incoming) carrying the
		// exact category token counts once against that category's cap.
		if len(rules.HolderCapsByCategory) > 0 {
			s.st.View(func(st *store.State) {
				for aid := range balances {
					categories[aid] = groups.categories(st, aid)
				}
			})
			for _, cat := range slices.Sorted(maps.Keys(rules.HolderCapsByCategory)) {
				limit := rules.HolderCapsByCategory[cat]
				if limit <= 0 {
					continue
				}
				holders := map[string]bool{}
				for aid, atoms := range balances {
					if atoms > 0 && slices.Contains(categories[aid], cat) {
						holders[aid] = true
					}
				}
				for aid, got := range recipients {
					if got > 0 && slices.Contains(categories[aid], cat) {
						holders[aid] = true
					}
				}
				if len(holders) > limit {
					return refuseCode("holder_cap", "holder cap for category %s: %d holders would exceed %d", cat, len(holders), limit)
				}
			}
		}
		// Each vest that names any account on this key is checked against the
		// shared balance, so the strictest lock binds and two records of one
		// lock do not add.
		shared := peerBalance(balances, peers, senderAID)
		for _, v := range rules.Vesting {
			if !peers[v.AID] || v.UntilHeight <= height {
				continue
			}
			if shared < sent+v.Atoms {
				return refuseCode("vesting", "vesting: %d atoms locked until height %d", v.Atoms, v.UntilHeight)
			}
		}
	}
	return nil
}

func explicitAssetCommit(displayID string) []byte {
	id := elements.MustHex32(displayID)
	return elements.ExplicitAsset(id)
}

// holderBalances scans confirmed holdings for every account that could hold the
// asset. It is the
// single read behind the ownership report, the circulating supply figure and
// every rule that reads a balance.
//
// WHICH ACCOUNTS THOSE ARE DIFFERS BY TIER, and getting it wrong is silent:
//
//   - A co-signed asset can only sit in an enclave this server derived, and every
//     enclave belongs to a REGISTERED user, so the registered set is the whole
//     population.
//   - A network-enforced asset sits in covenants C_U(X) keyed by raw x-only keys
//     that need never register here at all, and the policy WHITELIST is the
//     authoritative enumeration of who may hold it. Scanning only registered
//     users reported 0 with an empty holder map for a live asset with units on
//     chain, which reads as a truthful empty register rather than as a missing
//     input. The scan set is therefore the UNION of the asset's stored whitelist
//     and the registered users, because a whitelisted key may ALSO be registered
//     and must not be counted twice.
//
// An unregistered whitelist key is reported under the AID it WOULD have on
// registering (store.AID of that one key), so the identifier is stable and a
// later registration does not renumber the holder. An enclave that several
// registered accounts spend from is one holder, reported under its canonical
// account (groupEnclaves).
func (s *Server) holderBalances(asset *store.Asset) (map[string]uint64, error) {
	spkToAID := map[string]string{}
	var spks []string
	var scanErr error
	add := func(spk, aid string) {
		if _, seen := spkToAID[spk]; seen {
			return
		}
		spkToAID[spk] = aid
		spks = append(spks, spk)
	}
	// The holder set of a network-enforced asset is its policy whitelist. The
	// binding retains it, but an asset issued before the binding did must not
	// report an empty register as if it were true, so fall back to the
	// published snapshot chain, which is the authoritative policy record and
	// is what a holder proves against anyway.
	dampHolders := s.dampHolderList(asset)
	s.st.View(func(st *store.State) {
		if asset.Enforcement == "damp" && asset.Damp != nil {
			for _, e := range dampHolders {
				raw, err := dampHolderSPK(asset, e.Key)
				if err != nil {
					scanErr = err
					return
				}
				add(hex.EncodeToString(raw), store.AID([]string{e.Key}))
			}
		}
		groups := groupEnclaves(st)
		for _, aid := range groups.accounts() {
			u := st.Users[aid]
			// A damp asset lives in covenants, so the script to scan is C_U(X), not
			// an enclave tree. Ownership reporting and supply therefore keep working
			// for a network-enforced asset, even though nothing about it is co-signed.
			if asset.Enforcement == "damp" {
				raw, err := dampHolderSPK(asset, u.Pubkeys[0])
				if err != nil {
					scanErr = err
					return
				}
				spk := hex.EncodeToString(raw)
				// A registered user whose active key is whitelisted resolves to the SAME
				// script. Prefer the registered AID: it is the identifier every other
				// surface (claims, mandates, travel-rule records) is keyed by.
				if prior, seen := spkToAID[spk]; seen && prior != u.AID {
					spkToAID[spk] = u.AID
					continue
				}
				add(spk, u.AID)
				continue
			}
			tree, err := s.treeFor(u, asset)
			if err != nil {
				scanErr = err
				return
			}
			add(hex.EncodeToString(tree.ScriptPubKey()), u.AID)
		}
		// A coin in a swap HTLC is its seller's until claimed, and every rule
		// reading a balance must see it there.
		for spk, e := range st.HTLCs {
			if e.Asset == asset.ID {
				add(spk, groups.of(e.SellerAID))
			}
		}
		// So is a coin in a gated order its maker's, until filled.
		for spk, o := range st.GatedOrders {
			if o.Asset == asset.ID {
				add(spk, groups.of(o.MakerAID))
			}
		}
	})
	if scanErr != nil {
		return nil, scanErr
	}
	balances := map[string]uint64{}
	if len(spks) == 0 {
		return balances, nil
	}
	// Unified view for EVERY asset: any enclave may hold a mix of explicit and
	// blinded coins (confidentiality is per transfer), so the balance is the
	// deduped union of the UTXO-set scan and the watch wallet's unblinded
	// listing. There is no per-asset branch: a legacy Asset.Confidential flag
	// only means some existing UTXOs are blinded, which this read absorbs.
	utxos, err := s.unifiedUTXOs(spks, asset.ID)
	if err != nil {
		return nil, err
	}
	for _, u := range utxos {
		balances[spkToAID[u.spk]] += u.atoms
	}
	return balances, nil
}

// spentOutputs resolves every input's prevout from the node (mempool included).
// spentOutputs resolves each input's prevout to the EXACT on-chain nAsset,
// nValue and scriptPubKey bytes (commitments for confidential outputs), read
// from the raw prevout transaction. This is what the taproot sighash commits
// to, uniformly for explicit and confidential inputs.
// rawTxViaElectrs fetches a transaction's raw hex from the explorer (electrs),
// which indexes every transaction, so a confirmed prevout resolves even though
// the node runs without -txindex.
func (s *Server) rawTxViaElectrs(txid string) (string, error) {
	if s.cfg.ElectrsURL == "" {
		return "", fmt.Errorf("getrawtransaction failed and no electrs URL is configured (node needs -txindex)")
	}
	url := strings.TrimRight(s.cfg.ElectrsURL, "/") + "/tx/" + txid + "/hex"
	resp, err := http.Get(url)
	if err != nil {
		return "", fmt.Errorf("electrs fetch %s: %w", txid, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("electrs %s -> HTTP %d", txid, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func (s *Server) spentOutputs(tx *elements.Tx) ([]*elements.SpentOutput, error) {
	spent := make([]*elements.SpentOutput, len(tx.In))
	cache := map[string]*elements.Tx{}
	for i, in := range tx.In {
		txid := displayHash(in.Prevout.Hash)
		prev, ok := cache[txid]
		if !ok {
			// getrawtransaction resolves a mempool prevout without -txindex, but a
			// CONFIRMED prevout needs -txindex, which the shared producer node does
			// not run. Fall back to electrs (which indexes every tx) so a transfer
			// from a confirmed enclave UTXO still resolves.
			raw, err := s.node.GetRawTransactionHex(txid)
			if err != nil {
				raw, err = s.rawTxViaElectrs(txid)
				if err != nil {
					return nil, refuse("input %d (%s:%d): %v", i, txid, in.Prevout.N, err)
				}
			}
			prev, err = elements.DeserializeTx(mustHexBytes(raw))
			if err != nil {
				return nil, fmt.Errorf("decode prevout %s: %w", txid, err)
			}
			cache[txid] = prev
		}
		if int(in.Prevout.N) >= len(prev.Out) {
			return nil, refuse("input %d: prevout %s:%d out of range", i, txid, in.Prevout.N)
		}
		o := prev.Out[in.Prevout.N]
		spent[i] = &elements.SpentOutput{Asset: o.Asset, Value: o.Value, ScriptPubKey: o.ScriptPubKey}
	}
	return spent, nil
}

func displayHash(internal [32]byte) string {
	var d [32]byte
	for i := 0; i < 32; i++ {
		d[i] = internal[31-i]
	}
	return hex.EncodeToString(d[:])
}

func internalHash(display string) [32]byte {
	b := mustHexBytes(display)
	var out [32]byte
	for i := 0; i < 32 && i < len(b); i++ {
		out[i] = b[31-i]
	}
	return out
}

func mustHexBytes(s string) []byte {
	b, _ := hex.DecodeString(s)
	return b
}

// addressScriptPubKey resolves an ordinary address to its (unconfidential)
// scriptPubKey hex. A confidential address is reduced to its unconfidential
// form first, mirroring the change-address handling in the build path.
func (s *Server) addressScriptPubKey(addr string) (string, error) {
	info, err := s.wallet.GetAddressInfo(addr)
	if err != nil {
		return "", err
	}
	spk := info.ScriptPubKey
	if info.Unconfidential != "" && info.Unconfidential != addr {
		if info2, err := s.wallet.GetAddressInfo(info.Unconfidential); err == nil {
			spk = info2.ScriptPubKey
		}
	}
	if spk == "" {
		return "", fmt.Errorf("no scriptPubKey for %s", addr)
	}
	return spk, nil
}

// walletControlsAddress reports whether the signing wallet owns or watches
// addr, or the unconfidential address it reduces to. An RPC error fails closed.
func (s *Server) walletControlsAddress(addr string) (bool, error) {
	info, err := s.wallet.GetAddressInfo(addr)
	if err != nil {
		return false, err
	}
	if info.IsMine || info.IsWatchOnly {
		return true, nil
	}
	if info.Unconfidential != "" && info.Unconfidential != addr {
		info2, err := s.wallet.GetAddressInfo(info.Unconfidential)
		if err != nil {
			return false, err
		}
		if info2.IsMine || info2.IsWatchOnly {
			return true, nil
		}
	}
	return false, nil
}

// walletControlsScript reports whether the signing wallet can spend spkHex:
// a coin it lists pays that script, or the address the script decodes to is
// one the wallet owns or watches. An RPC error fails closed.
func (s *Server) walletControlsScript(spkHex string) (bool, error) {
	coins, err := s.wallet.ListUnspent(0, "")
	if err != nil {
		return false, err
	}
	for _, c := range coins {
		if c.ScriptPubKey != "" && strings.EqualFold(c.ScriptPubKey, spkHex) {
			return true, nil
		}
	}
	addr, err := s.wallet.AddressForScript(spkHex)
	if err != nil {
		return false, err
	}
	return s.walletControlsAddress(addr)
}

// --- hosted transfer build -----------------------------------------------------

func (s *Server) handleTransferBuild(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Asset        string `json:"asset"`
		SenderAID    string `json:"sender_aid"`
		RecipientAID string `json:"recipient_aid"`
		Atoms        uint64 `json:"atoms"`
		FeeMode      string `json:"fee_mode"` // "convert" | "sponsor"
		// Confidential is the PER-TRANSFER privacy choice (default false): true
		// blinds the recipient/change/conversion enclave outputs of THIS
		// transaction to the derived per-(holder, asset) blinding keys, whatever
		// the asset and however its earlier UTXOs look; false builds the asset
		// legs explicit even when some selected inputs are blinded.
		Confidential bool `json:"confidential"`
		// Payment (OA-4): an optional ordinary-asset (e.g. USDX) leg carried in the
		// SAME transaction as the restricted transfer, turning delivery-versus-
		// payment into one atomic tx. from_address is an ordinary address the
		// caller controls (the escrow's payment coins); to_address is the payee
		// (the issuer's registered payout address). The caller signs the payment
		// inputs with its own wallet at /complete. Absent = exactly the M5 flow.
		Payment *struct {
			Asset       string `json:"asset"`
			Atoms       uint64 `json:"atoms"`
			FromAddress string `json:"from_address"`
			ToAddress   string `json:"to_address"`
		} `json:"payment,omitempty"`
	}
	if err := decodeBody(r, &req); err != nil {
		httpErr(w, 400, "%v", err)
		return
	}
	if req.FeeMode != "convert" && req.FeeMode != "sponsor" {
		httpErr(w, 400, "fee_mode must be convert or sponsor (self-paid transactions use POST /v1/cosign)")
		return
	}
	senderTree, sender, asset, err := s.enclaveFor(req.SenderAID, req.Asset)
	if err != nil {
		httpErr(w, 404, "%v", err)
		return
	}
	if refuseDampCosign(w, asset) {
		return
	}
	recipTree, recipUser, _, err := s.enclaveFor(req.RecipientAID, req.Asset)
	if err != nil {
		httpErr(w, 404, "%v", err)
		return
	}
	issuerTree, issuerUser, _, err := s.enclaveFor(asset.IssuerAID, req.Asset)
	if err != nil {
		httpErr(w, 500, "issuer enclave: %v", err)
		return
	}

	// OA-4 payment leg: only for a fully explicit (confidential: false) build —
	// the atomic DvP path keeps the WHOLE tx transparent, so a per-transfer
	// confidential build cannot carry a payment leg.
	if req.Payment != nil {
		if req.Confidential {
			httpErr(w, 400, "an atomic payment leg requires a fully transparent build; it cannot be combined with \"confidential\": true")
			return
		}
		p := req.Payment
		if p.Asset == "" || p.Atoms == 0 || p.FromAddress == "" || p.ToAddress == "" {
			httpErr(w, 400, "payment requires asset, atoms, from_address and to_address")
			return
		}
	}

	convertAtoms := uint64(0)
	if req.FeeMode == "convert" {
		convertAtoms = asset.Rules.FeeConvertAtoms
		if convertAtoms == 0 {
			convertAtoms = 1
		}
	}

	// Sender coin selection over the mixed (explicit + blinded) enclave set.
	utxos, err := s.enclaveUTXOs(senderTree, asset.ID)
	if err != nil {
		httpErr(w, 502, "scan: %v", err)
		return
	}
	need := req.Atoms + convertAtoms
	chosen, total, anyBlindedIn := selectUTXOs(utxos, need, req.Confidential)
	if total < need {
		httpErr(w, 409, "insufficient balance: have %d atoms, need %d", total, need)
		return
	}
	// The payment leg needs the whole tx explicit; blinded inputs would force a
	// blinded balancing output into the atomic settlement.
	if req.Payment != nil && anyBlindedIn {
		httpErr(w, 409, "an atomic payment leg requires the transfer to be funded from explicit enclave coins; the sender's explicit balance cannot cover %d atoms", need)
		return
	}

	// Server fee funding (consolidates blinded fee change when that is all
	// that is left; see consolidate.go).
	feeIn, err := s.feeUTXO(2)
	if err != nil {
		httpErr(w, feeStatus(err), "fee funding: %v", err)
		return
	}
	changeAddr, err := s.wallet.GetNewAddress()
	if err != nil {
		httpErr(w, 502, "%v", err)
		return
	}
	changeInfo, err := s.wallet.GetAddressInfo(changeAddr)
	if err != nil {
		httpErr(w, 502, "%v", err)
		return
	}
	changeSpk := changeInfo.ScriptPubKey
	if changeInfo.Unconfidential != "" && changeInfo.Unconfidential != changeAddr {
		info2, err := s.wallet.GetAddressInfo(changeInfo.Unconfidential)
		if err == nil {
			changeSpk = info2.ScriptPubKey
		}
	}

	// Assemble.
	tx := &elements.Tx{Version: 2}
	assetID := elements.MustHex32(asset.ID)
	feeAssetID := elements.MustHex32(feeIn.asset)
	var enclaveIdx []int
	for i, u := range chosen {
		tx.In = append(tx.In, &elements.TxIn{Prevout: elements.OutPoint{Hash: internalHash(u.txid), N: u.vout}})
		enclaveIdx = append(enclaveIdx, i)
	}
	tx.In = append(tx.In, &elements.TxIn{Prevout: elements.OutPoint{Hash: internalHash(feeIn.txid), N: feeIn.vout}})

	// Output nonces: null for an explicit build; for a confidential REQUEST the
	// enclave outputs carry per-(holder, asset) blinding pubkeys, whatever the
	// asset (each derivation also registers that enclave in the watch wallet so
	// the server can unblind the output later). A confidential:false build
	// keeps the asset legs explicit even when blinded inputs were selected —
	// the holder chose to reveal these amounts.
	recipNonce, changeNonce, convNonce := elements.NullNonce(), elements.NullNonce(), elements.NullNonce()
	if req.Confidential {
		if recipNonce, err = s.enclaveConfNonce(asset.ID, elements.MustHex32(recipUser.Pubkeys[0]), hex.EncodeToString(recipTree.ScriptPubKey())); err != nil {
			httpErr(w, 500, "confidential recipient: %v", err)
			return
		}
		if changeNonce, err = s.enclaveConfNonce(asset.ID, elements.MustHex32(sender.Pubkeys[0]), hex.EncodeToString(senderTree.ScriptPubKey())); err != nil {
			httpErr(w, 500, "confidential change: %v", err)
			return
		}
		if convertAtoms > 0 {
			if convNonce, err = s.enclaveConfNonce(asset.ID, elements.MustHex32(issuerUser.Pubkeys[0]), hex.EncodeToString(issuerTree.ScriptPubKey())); err != nil {
				httpErr(w, 500, "confidential conversion: %v", err)
				return
			}
		}
	}

	tx.Out = append(tx.Out, &elements.TxOut{
		Asset: elements.ExplicitAsset(assetID), Value: elements.ExplicitValue(req.Atoms),
		Nonce: recipNonce, ScriptPubKey: recipTree.ScriptPubKey(),
	})
	if change := total - need; change > 0 {
		tx.Out = append(tx.Out, &elements.TxOut{
			Asset: elements.ExplicitAsset(assetID), Value: elements.ExplicitValue(change),
			Nonce: changeNonce, ScriptPubKey: senderTree.ScriptPubKey(),
		})
	}
	if convertAtoms > 0 {
		tx.Out = append(tx.Out, &elements.TxOut{
			Asset: elements.ExplicitAsset(assetID), Value: elements.ExplicitValue(convertAtoms),
			Nonce: convNonce, ScriptPubKey: issuerTree.ScriptPubKey(),
		})
	}

	// OA-4 payment leg: the escrow's ordinary payment coins (from_address) in and
	// the payee's payment output (to_address) out, both explicit, in this same
	// transaction. The inputs are ordinary (not enclave) coins; the caller signs
	// them with its own wallet at /complete. Added before the fee output so the
	// fee output stays last, and after the restricted outputs so the enclave
	// input indices are unchanged (fully additive for a no-payment request).
	var paymentIdx []int
	if req.Payment != nil {
		p := req.Payment
		// The signing wallet must not fund the payment leg. from_address is the
		// caller's coin; a wallet-owned or watch-only address would add the
		// server's own coins as inputs that pay to_address.
		// The address is resolved first, so a malformed one is the caller's 400.
		fromSpk, err := s.addressScriptPubKey(p.FromAddress)
		if err != nil {
			httpErr(w, 400, "payment from_address: %v", err)
			return
		}
		if owned, err := s.walletControlsAddress(p.FromAddress); err != nil {
			httpErr(w, 502, "payment from_address: %v", err)
			return
		} else if owned {
			httpErr(w, 400, "payment from_address is controlled by the server wallet")
			return
		}
		if owned, err := s.walletControlsScript(fromSpk); err != nil {
			httpErr(w, 502, "payment from_address: %v", err)
			return
		} else if owned {
			httpErr(w, 400, "payment from_address is controlled by the server wallet")
			return
		}
		toSpk, err := s.addressScriptPubKey(p.ToAddress)
		if err != nil {
			httpErr(w, 400, "payment to_address: %v", err)
			return
		}
		unspents, err := s.node.ScanTxOutSet([]string{fromSpk})
		if err != nil {
			httpErr(w, 502, "payment scan: %v", err)
			return
		}
		var payTotal uint64
		for _, u := range unspents {
			if u.Asset != p.Asset {
				continue
			}
			spk := u.ScriptPubKey
			if spk == "" {
				spk = fromSpk
			}
			if !strings.EqualFold(spk, fromSpk) {
				owned, err := s.walletControlsScript(spk)
				if err != nil {
					httpErr(w, 502, "payment input: %v", err)
					return
				}
				if owned {
					httpErr(w, 400, "payment input is controlled by the server wallet")
					return
				}
			}
			idx := len(tx.In)
			tx.In = append(tx.In, &elements.TxIn{Prevout: elements.OutPoint{Hash: internalHash(u.TxID), N: u.Vout}})
			paymentIdx = append(paymentIdx, idx)
			payTotal += sats(u.Amount)
			if payTotal >= p.Atoms {
				break
			}
		}
		if payTotal < p.Atoms {
			httpErr(w, 409, "insufficient payment balance at from_address: have %d atoms, need %d", payTotal, p.Atoms)
			return
		}
		payAssetID := elements.MustHex32(p.Asset)
		tx.Out = append(tx.Out, &elements.TxOut{
			Asset: elements.ExplicitAsset(payAssetID), Value: elements.ExplicitValue(p.Atoms),
			Nonce: elements.NullNonce(), ScriptPubKey: mustHexBytes(toSpk),
		})
		if change := payTotal - p.Atoms; change > 0 {
			tx.Out = append(tx.Out, &elements.TxOut{
				Asset: elements.ExplicitAsset(payAssetID), Value: elements.ExplicitValue(change),
				Nonce: elements.NullNonce(), ScriptPubKey: mustHexBytes(fromSpk),
			})
		}
	}
	// Fee change: a per-call blinded (blech32) wallet output whenever this
	// transaction blinds at all — for a confidential request it completes the
	// >=2-blinded-outputs discipline; for an explicit build that had to spend
	// blinded inputs it is the ONE blinded output consensus requires to absorb
	// the input blinding factors (see blindTx: an all-explicit-output tx over
	// blinded inputs can never balance). Otherwise a plain wallet output.
	if req.Confidential || anyBlindedIn {
		feeChange, err := s.confWalletOutput(feeIn.asset, feeIn.sats-feeIn.fee)
		if err != nil {
			httpErr(w, 502, "%v", err)
			return
		}
		tx.Out = append(tx.Out, feeChange)
	} else {
		tx.Out = append(tx.Out, &elements.TxOut{
			Asset: elements.ExplicitAsset(feeAssetID), Value: elements.ExplicitValue(feeIn.sats - feeIn.fee),
			Nonce: elements.NullNonce(), ScriptPubKey: mustHexBytes(changeSpk),
		})
	}
	tx.Out = append(tx.Out, &elements.TxOut{
		Asset: elements.ExplicitAsset(feeAssetID), Value: elements.ExplicitValue(feeIn.fee),
		Nonce: elements.NullNonce(), ScriptPubKey: nil,
	})
	tx.NormalizeWitness()

	// Keep the pre-blind (explicit) tx for the policy check, which reads
	// amounts, assets and destinations; blind the copy that gets signed and
	// broadcast (the sighash commits to the blinded outputs). Blinding runs
	// whenever any output carries a nonce OR any input is blinded (whose
	// blinders must be supplied to rawblindrawtransaction either way); a fully
	// explicit build over explicit inputs skips it, byte-identically to before.
	explicitTx := tx
	if req.Confidential || anyBlindedIn {
		blinded, err := s.blindTx(tx)
		if err != nil {
			httpErr(w, 500, "blind transfer: %v", err)
			return
		}
		tx = blinded
	}

	// Sighashes for the enclave inputs.
	spent, err := s.spentOutputs(tx)
	if err != nil {
		httpErr(w, 502, "%v", err)
		return
	}
	leaf := senderTree.Leaves["transfer"].Script
	var sighashes [][32]byte
	type toSign struct {
		Input   int    `json:"input"`
		Sighash string `json:"sighash"`
		Pubkey  string `json:"pubkey"`
	}
	var signing []toSign
	for _, idx := range enclaveIdx {
		sh, err := elements.TaprootSighash(tx, spent, elements.SighashDefault, s.genesis, idx, leaf)
		if err != nil {
			httpErr(w, 500, "sighash: %v", err)
			return
		}
		sighashes = append(sighashes, sh)
		signing = append(signing, toSign{Input: idx, Sighash: hex.EncodeToString(sh[:]), Pubkey: sender.Pubkeys[0]})
	}

	id := newID()
	pt := &pendingTransfer{
		tx: tx, explicitTx: explicitTx, asset: asset, senderAID: sender.AID, atoms: req.Atoms + convertAtoms,
		enclave: enclaveIdx, sighashes: sighashes, paymentInputs: paymentIdx,
		userPub: elements.MustHex32(sender.Pubkeys[0]), created: time.Now(), feeMode: req.FeeMode,
	}
	s.mu.Lock()
	for k, p := range s.pending { // GC the in-memory fast-path cache
		if time.Since(p.created) > pendingTTL {
			delete(s.pending, k)
		}
	}
	s.pending[id] = pt
	s.mu.Unlock()
	// Persist the build so the caller's signatures can complete it after a
	// restart (the multi-party OA-4 case); the store is the durable authority.
	s.st.GCPendingTransfers(pendingTTL)
	if err := s.st.PutPendingTransfer(pendingRecord(id, pt)); err != nil {
		httpErr(w, 500, "persist pending: %v", err)
		return
	}

	resp := map[string]any{
		"id": id, "tx": hex.EncodeToString(tx.Serialize()),
		"to_sign": signing, "convert_atoms": convertAtoms, "fee_sats": feeIn.fee, "fee_asset": feeIn.asset,
	}
	// Only surface payment_inputs when there is a payment leg, so a no-payment
	// build's response is identical to M5's.
	if len(paymentIdx) > 0 {
		resp["payment_inputs"] = paymentIdx
	}
	httpJSON(w, resp)
}

// pendingRecord serialises an in-memory build into its persisted form.
func pendingRecord(id string, p *pendingTransfer) *store.PendingTransfer {
	sh := make([]string, len(p.sighashes))
	for i := range p.sighashes {
		sh[i] = hex.EncodeToString(p.sighashes[i][:])
	}
	explicitHex := ""
	if p.explicitTx != nil && p.explicitTx != p.tx {
		explicitHex = hex.EncodeToString(p.explicitTx.Serialize())
	}
	return &store.PendingTransfer{
		ID: id, TxHex: hex.EncodeToString(p.tx.Serialize()), ExplicitTxHex: explicitHex,
		AssetID: p.asset.ID, SenderAID: p.senderAID, Atoms: p.atoms,
		Enclave: p.enclave, Sighashes: sh, UserPub: hex.EncodeToString(p.userPub[:]),
		FeeMode: p.feeMode, PaymentInputs: p.paymentInputs, BurnAtoms: p.burnAtoms, Created: p.created,
	}
}

// loadPendingRecord rebuilds an in-memory build from its persisted form,
// re-fetching the asset from the registry. It is the restart-survival path.
func (s *Server) loadPendingRecord(rec *store.PendingTransfer) (*pendingTransfer, error) {
	tx, err := elements.DeserializeTx(mustHexBytes(rec.TxHex))
	if err != nil {
		return nil, fmt.Errorf("decode pending tx: %w", err)
	}
	explicitTx := tx
	if rec.ExplicitTxHex != "" {
		explicitTx, err = elements.DeserializeTx(mustHexBytes(rec.ExplicitTxHex))
		if err != nil {
			return nil, fmt.Errorf("decode pending explicit tx: %w", err)
		}
	}
	var asset *store.Asset
	s.st.View(func(st *store.State) {
		if a, ok := st.Assets[rec.AssetID]; ok {
			cp := *a
			asset = &cp
		}
	})
	if asset == nil {
		return nil, fmt.Errorf("asset %s no longer registered", rec.AssetID)
	}
	sighashes := make([][32]byte, len(rec.Sighashes))
	for i, h := range rec.Sighashes {
		b := mustHexBytes(h)
		if len(b) != 32 {
			return nil, fmt.Errorf("bad stored sighash")
		}
		copy(sighashes[i][:], b)
	}
	return &pendingTransfer{
		tx: tx, explicitTx: explicitTx, asset: asset, senderAID: rec.SenderAID, atoms: rec.Atoms,
		enclave: rec.Enclave, sighashes: sighashes, paymentInputs: rec.PaymentInputs, burnAtoms: rec.BurnAtoms,
		userPub: elements.MustHex32(rec.UserPub), created: rec.Created, feeMode: rec.FeeMode,
	}, nil
}

// takePending consumes a pending build once: it removes the id from both the
// in-memory cache and the persisted store, returning the reconstructed build.
// The delete-before-use guarantees a completed or replayed id can never be
// settled twice (the M5 idempotency invariant, now restart-durable).
func (s *Server) takePending(id string) (*pendingTransfer, bool) {
	s.mu.Lock()
	p, ok := s.pending[id]
	if ok {
		delete(s.pending, id)
	}
	s.mu.Unlock()
	if ok {
		_ = s.st.DeletePendingTransfer(id)
		return p, true
	}
	rec, has := s.st.GetPendingTransfer(id)
	if !has {
		return nil, false
	}
	_ = s.st.DeletePendingTransfer(id)
	p, err := s.loadPendingRecord(rec)
	if err != nil {
		return nil, false
	}
	return p, true
}

func (s *Server) handleTransferComplete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Sigs map[string]string `json:"sigs"` // enclave input index (decimal string) -> 64-byte schnorr sig hex
		// PaymentTx (OA-4) is the caller's own tx, identical in body to the built
		// tx, whose payment-input witnesses the caller filled with its wallet. The
		// server lifts only those witnesses; the tx body is pinned by txid so the
		// caller cannot alter amounts or destinations. Absent for a no-payment
		// transfer (the M5 flow).
		PaymentTx string `json:"payment_tx,omitempty"`
	}
	if err := decodeBody(r, &req); err != nil {
		httpErr(w, 400, "%v", err)
		return
	}
	p, ok := s.takePending(id)
	if !ok {
		httpErr(w, 404, "unknown or expired transfer")
		return
	}

	var sender *store.User
	s.st.View(func(st *store.State) {
		if u, has := st.Users[p.senderAID]; has {
			cp := *u
			sender = &cp
		}
	})
	if sender == nil {
		httpErr(w, 404, "sender no longer registered")
		return
	}

	// Verify the user's signatures before doing anything else.
	pk, err := schnorr.ParsePubKey(p.userPub[:])
	if err != nil {
		httpErr(w, 500, "%v", err)
		return
	}
	userSigs := map[int][]byte{}
	for i, idx := range p.enclave {
		sigHex, has := req.Sigs[fmt.Sprintf("%d", idx)]
		if !has {
			httpErr(w, 400, "missing signature for input %d", idx)
			return
		}
		sigBytes := mustHexBytes(sigHex)
		sig, err := schnorr.ParseSignature(sigBytes)
		if err != nil || !sig.Verify(p.sighashes[i][:], pk) {
			httpErr(w, 400, "invalid signature for input %d", idx)
			return
		}
		userSigs[idx] = sigBytes
	}

	// OA-4: merge the caller's payment-input witnesses. The caller signed those
	// ordinary inputs with its own wallet and returns a tx identical in body to
	// the build. Pin the body by txid (which excludes witnesses) so a tampered
	// amount or destination is rejected, then lift only the payment inputs'
	// witness stacks into the build the server will co-sign and broadcast.
	if len(p.paymentInputs) > 0 {
		if req.PaymentTx == "" {
			httpErr(w, 400, "payment_tx required: this transfer carries a payment leg")
			return
		}
		payTx, err := elements.DeserializeTx(mustHexBytes(req.PaymentTx))
		if err != nil {
			httpErr(w, 400, "payment_tx: %v", err)
			return
		}
		if payTx.TxID() != p.tx.TxID() {
			httpErr(w, 400, "payment_tx body does not match the built transaction")
			return
		}
		payTx.NormalizeWitness()
		p.tx.NormalizeWitness()
		for _, idx := range p.paymentInputs {
			if idx >= len(payTx.InWit) || len(payTx.InWit[idx].ScriptWitness) == 0 {
				httpErr(w, 400, "payment_tx is missing a signature for payment input %d", idx)
				return
			}
			p.tx.InWit[idx].ScriptWitness = payTx.InWit[idx].ScriptWitness
		}
	}

	txid, err := s.cosignAndBroadcast(p, sender, userSigs)
	if err != nil {
		if pr, isRefusal := err.(*PolicyRefusal); isRefusal {
			logRefusal("cosign", s.st, map[string]any{"sender": sender.AID, "asset": p.asset.ID, "reason": pr.Reason})
			httpErr(w, 403, "%v", pr)
			return
		}
		httpErr(w, 502, "%v", err)
		return
	}
	httpJSON(w, map[string]string{"txid": txid})
}

func (s *Server) cosignAndBroadcast(p *pendingTransfer, sender *store.User, userSigs map[int][]byte) (string, error) {
	atomsOut := map[string]uint64{}
	// Policy runs on the pre-blind (explicit) tx, which has readable amounts,
	// assets and destinations; for a transparent asset it is the same tx.
	policyTx := p.explicitTx
	if policyTx == nil {
		policyTx = p.tx
	}
	if err := s.checkTransfer(policyTx, p.asset, sender, atomsOut); err != nil {
		return "", err
	}
	senderTree, err := s.treeFor(sender, p.asset)
	if err != nil {
		return "", err
	}
	leaf := senderTree.Leaves["transfer"].Script
	control, err := senderTree.ControlBlock("transfer")
	if err != nil {
		return "", err
	}
	// A burn build (OA-5) sends the sender's units to the unspendable output, so
	// none of them land in a recipient enclave (atomsOut is empty); the moved
	// amount is the burned amount. Record it as a "burn" so the reduction in the
	// chain-derived supply is attributable in the transparency log. A plain
	// transfer keeps its exact M5/M6 accounting (burnAtoms == 0 here).
	action := "transfer"
	if p.burnAtoms > 0 {
		action = "burn"
	}
	p.tx.NormalizeWitness()
	buildTxid := p.tx.TxID()
	for i, idx := range p.enclave {
		policySig, err := s.signer.SignPolicy(p.asset.ID, p.sighashes[i], PolicyContext{
			Action: action, AID: sender.AID, TxID: buildTxid, InputIndex: idx,
		})
		if err != nil {
			return "", err
		}
		p.tx.InWit[idx].ScriptWitness = [][]byte{policySig, userSigs[idx], leaf, control}
	}
	// The wallet signs the sponsored fee input. signrawtransactionwithwallet
	// signs every input it can spend. Its prevtxs argument describes previous
	// outputs; it is not a list of inputs the wallet may sign. A coin the node
	// already knows is rejected when the supplied script differs, and a
	// replacement coin drops the asset the fee sighash commits to, so prevtxs
	// cannot confine the signature to the fee input. The signature is taken
	// as the wallet returns it. Every input that is not the fee must still
	// carry the scriptSig and witness it had before the call, and the
	// prevouts, sequences and outputs must be unchanged. A fee input may gain
	// a scriptSig or a witness; that is its signature. Anything else is
	// refused here and is not broadcast.
	signedHex, err := s.signSponsoredFee(p.tx, feeInputSet(p))
	if err != nil {
		return "", err
	}
	// Safety gate (W-1): a hosted transfer or burn the node would reject is
	// refused before broadcast (the caller surfaces this as 502).
	if err := s.mempoolGate(action, signedHex, map[string]any{
		"sender": sender.AID, "asset": p.asset.ID,
	}); err != nil {
		return "", err
	}
	txid, err := s.wallet.SendRawTransaction(signedHex)
	if err != nil {
		return "", err
	}
	var sent uint64
	for _, a := range atomsOut {
		sent += a
	}
	moved := sent
	if p.burnAtoms > 0 {
		moved = p.burnAtoms
	}
	s.st.Update(func(st *store.State) error {
		st.Transfers = append(st.Transfers, store.TransferRecord{
			Txid: txid, Asset: p.asset.ID, SenderAID: sender.AID, Atoms: moved, Height: -1,
			Inputs: txInputs(p.tx),
		})
		return nil
	})
	s.st.AppendLog(action, map[string]any{
		"txid": txid, "asset": p.asset.ID, "sender": sender.AID, "atoms": moved, "fee_mode": p.feeMode,
	})
	return txid, nil
}

// feeInputSet is every input that is not an enclave input and not a payment
// input: the server's sponsored fee coin. An index named as both is treated
// as not a fee input.
func feeInputSet(p *pendingTransfer) map[int]bool {
	nonFee := map[int]bool{}
	for _, i := range p.enclave {
		nonFee[i] = true
	}
	for _, i := range p.paymentInputs {
		nonFee[i] = true
	}
	fee := map[int]bool{}
	if p.tx != nil {
		for i := range p.tx.In {
			if !nonFee[i] {
				fee[i] = true
			}
		}
	}
	return fee
}

// signSponsoredFee asks the wallet to sign tx, then returns the signed hex
// only when that signature is confined to feeInputs. The witnesses of every
// other input are compared before and after the call. On any other change the
// error is returned and the caller does not broadcast.
func (s *Server) signSponsoredFee(tx *elements.Tx, feeInputs map[int]bool) (string, error) {
	tx.NormalizeWitness()
	before := snapshotSignedTx(tx)
	signed, err := s.wallet.SignRawTransactionWithWallet(hex.EncodeToString(tx.Serialize()))
	if err != nil {
		return "", err
	}
	if signed == nil || signed.Hex == "" {
		return "", fmt.Errorf("refusing to broadcast: wallet returned no signed transaction")
	}
	after, err := elements.DeserializeTx(mustHexBytes(signed.Hex))
	if err != nil {
		return "", fmt.Errorf("refusing to broadcast: wallet signature did not decode: %w", err)
	}
	after.NormalizeWitness()
	if err := sameFeeSignScope(before, after, feeInputs); err != nil {
		return "", err
	}
	return signed.Hex, nil
}

type signedInputSnap struct {
	prevout   elements.OutPoint
	sequence  uint32
	isPegin   bool
	issuance  []byte
	scriptSig []byte
	witness   []byte
}

type signedOutSnap struct {
	asset   []byte
	value   []byte
	nonce   []byte
	spk     []byte
	witness []byte
}

type signedTxSnap struct {
	version  int32
	lockTime uint32
	ins      []signedInputSnap
	outs     []signedOutSnap
}

func snapshotSignedTx(tx *elements.Tx) signedTxSnap {
	snap := signedTxSnap{version: tx.Version, lockTime: tx.LockTime}
	for i, in := range tx.In {
		var wit *elements.TxInWitness
		if i < len(tx.InWit) {
			wit = tx.InWit[i]
		}
		snap.ins = append(snap.ins, snapInput(in, wit))
	}
	for i, out := range tx.Out {
		var wb bytes.Buffer
		if i < len(tx.OutWit) && tx.OutWit[i] != nil {
			tx.OutWit[i].Serialize(&wb)
		}
		snap.outs = append(snap.outs, signedOutSnap{
			asset: bytes.Clone(out.Asset), value: bytes.Clone(out.Value),
			nonce: bytes.Clone(out.Nonce), spk: bytes.Clone(out.ScriptPubKey),
			witness: wb.Bytes(),
		})
	}
	return snap
}

func snapInput(in *elements.TxIn, wit *elements.TxInWitness) signedInputSnap {
	var ib []byte
	if in.Issuance != nil {
		var b bytes.Buffer
		in.Issuance.Serialize(&b)
		ib = b.Bytes()
	}
	var wb bytes.Buffer
	if wit != nil {
		wit.Serialize(&wb)
	}
	return signedInputSnap{
		prevout: in.Prevout, sequence: in.Sequence, isPegin: in.IsPegin,
		issuance: ib, scriptSig: bytes.Clone(in.ScriptSig), witness: wb.Bytes(),
	}
}

func sameFeeSignScope(before signedTxSnap, after *elements.Tx, feeInputs map[int]bool) error {
	if before.version != after.Version || before.lockTime != after.LockTime ||
		len(before.ins) != len(after.In) || len(before.outs) != len(after.Out) {
		return fmt.Errorf("refusing to broadcast: wallet signing changed the transaction body")
	}
	for i := range before.ins {
		got := snapInput(after.In[i], after.InWit[i])
		b := before.ins[i]
		if b.prevout != got.prevout || b.sequence != got.sequence || b.isPegin != got.isPegin ||
			!bytes.Equal(b.issuance, got.issuance) {
			return fmt.Errorf("refusing to broadcast: wallet signing changed the transaction body")
		}
		if feeInputs[i] {
			continue
		}
		if !bytes.Equal(b.scriptSig, got.scriptSig) || !bytes.Equal(b.witness, got.witness) {
			return fmt.Errorf("refusing to broadcast: wallet signing modified a non-fee input")
		}
	}
	for i := range before.outs {
		b := before.outs[i]
		out := after.Out[i]
		var wb bytes.Buffer
		if i < len(after.OutWit) && after.OutWit[i] != nil {
			after.OutWit[i].Serialize(&wb)
		}
		if !bytes.Equal(b.asset, out.Asset) || !bytes.Equal(b.value, out.Value) ||
			!bytes.Equal(b.nonce, out.Nonce) || !bytes.Equal(b.spk, out.ScriptPubKey) ||
			!bytes.Equal(b.witness, wb.Bytes()) {
			return fmt.Errorf("refusing to broadcast: wallet signing changed the transaction body")
		}
	}
	return nil
}

// --- raw co-sign (self-built transactions, fee self-paid) ---------------------

func (s *Server) handleCosign(w http.ResponseWriter, r *http.Request) { s.cosign(w, r, false) }

// handleCheck is POST /v1/cosign's dry run: the same body, every check, and
// nothing signed, recorded or logged. A trade checks with it before any party
// signs, so a refusal costs nobody a signature.
func (s *Server) handleCheck(w http.ResponseWriter, r *http.Request) { s.cosign(w, r, true) }

func (s *Server) cosign(w http.ResponseWriter, r *http.Request, dry bool) {
	logRefusal := func(action string, st *store.Store, d map[string]any) {
		if !dry {
			logRefusal(action, st, d)
		}
	}
	var req struct {
		Tx        string `json:"tx"`
		Asset     string `json:"asset"`
		SenderAID string `json:"sender_aid"`
		Inputs    []int  `json:"inputs"`
		// TreeOutputs is kept only to refuse it by name: a request that
		// still names boards of an asset's tree gets EnclaveRetired, never a
		// co-sign that silently leaves them out.
		TreeOutputs json.RawMessage `json:"tree_outputs,omitempty"`
		// HTLCOutputs names swap HTLCs the sender locks its coin in
		// (htlc.go): admitted as the sender's own. HTLCInputs names the one
		// HTLC a claim spends; sender_aid is then the HTLC's seller.
		HTLCOutputs []htlcOutput `json:"htlc_outputs,omitempty"`
		HTLCInputs  []htlcInput  `json:"htlc_inputs,omitempty"`
		// OrderOutputs names gated orders the sender places (gated.go):
		// admitted as the sender's own. OrderInputs names the one order a fill
		// spends; sender_aid is then the order's maker, and the fill must ask
		// for the broadcast.
		OrderOutputs []orderOutput `json:"order_outputs,omitempty"`
		OrderInputs  []orderInput  `json:"order_inputs,omitempty"`
		// Broadcast asks this server to complete and broadcast the transaction
		// itself, so its signature never exists apart from a broadcast. The
		// caller supplies the sender's signature on each claimed input
		// (UserSigs) and the sender's signed expiry, which this server enforces:
		// a trade the sender signed cannot be used after the time it chose.
		Broadcast bool              `json:"broadcast,omitempty"`
		UserSigs  map[string]string `json:"user_sigs,omitempty"`
		ExpiresAt int64             `json:"expires_at,omitempty"`
		ExpirySig string            `json:"expiry_sig,omitempty"`
		// SenderSig is the sender's signature over CosignDigest(txid). A
		// plain co-sign (no broadcast, not a claim) needs it, because it
		// hands out the policy signature with no expiry and no broadcast.
		SenderSig string `json:"sender_sig,omitempty"`
	}
	if err := decodeBody(r, &req); err != nil {
		httpErr(w, 400, "%v", err)
		return
	}
	if req.TreeOutputs != nil {
		httpErr(w, 400, "tree_outputs: %s", EnclaveRetired)
		return
	}
	if len(req.HTLCInputs) > 0 && req.Broadcast {
		httpErr(w, 400, "a claim is broadcast by its buyer, who adds the secret: broadcast is refused for htlc_inputs")
		return
	}
	if len(req.OrderInputs) > 0 && (len(req.Inputs) > 0 || len(req.HTLCOutputs) > 0 || len(req.HTLCInputs) > 0 ||
		len(req.OrderOutputs) > 0) {
		httpErr(w, 400, "a fill spends one order and nothing else of the asset: no inputs, htlc_* or order_outputs beside order_inputs")
		return
	}
	if len(req.HTLCInputs) > 0 && (len(req.Inputs) > 0 || len(req.HTLCOutputs) > 0) {
		httpErr(w, 400, "a claim spends one HTLC and nothing else: no inputs or htlc_outputs beside htlc_inputs")
		return
	}
	senderTree, sender, asset, err := s.enclaveFor(req.SenderAID, req.Asset)
	if err != nil {
		httpErr(w, 404, "%v", err)
		return
	}
	if refuseDampCosign(w, asset) {
		return
	}
	tx, err := elements.DeserializeTx(mustHexBytes(req.Tx))
	if err != nil {
		httpErr(w, 400, "tx: %v", err)
		return
	}
	// A plain co-sign is the sender's own request, before anything else is
	// judged. A claim of an HTLC comes from its buyer, who alone can complete
	// it (it needs the buyer's key and secret); a broadcast proves the sender
	// by its input signatures and enforces its signed expiry; a check signs
	// nothing.
	if !dry && !req.Broadcast && len(req.HTLCInputs) == 0 && len(req.OrderInputs) == 0 {
		if err := checkSenderSig(tx, sender, req.SenderSig); err != nil {
			if pr, isRefusal := err.(*PolicyRefusal); isRefusal {
				httpErr(w, 403, "%v", pr)
				return
			}
			httpErr(w, 400, "%v", err)
			return
		}
	}
	// The refusal keys on the TRANSACTION, never on the asset: a self-built
	// transfer must be fully transparent because the policy engine cannot check
	// blinded outputs. Any asset — including one with blinded UTXOs elsewhere —
	// co-signs fine as long as this tx is explicit; per-transfer confidentiality
	// lives in the hosted flow (POST /v1/transfers with "confidential": true).
	for i, out := range tx.Out {
		if len(out.Asset) != 33 || out.Asset[0] != 1 || len(out.Value) != 9 || out.Value[0] != 1 {
			httpErr(w, 400, "output %d is blinded: self-built (cosign) transactions are transparent-only, because the policy server cannot verify blinded outputs; use the hosted transfer flow (POST /v1/transfers with \"confidential\": true) for a confidential transfer", i)
			return
		}
	}
	spent, err := s.spentOutputs(tx)
	if err != nil {
		if pr, isRefusal := err.(*PolicyRefusal); isRefusal {
			httpErr(w, 403, "%v", pr)
			return
		}
		httpErr(w, 502, "%v", err)
		return
	}
	// Claimed inputs must actually be the sender's enclave outputs; and no
	// unclaimed input may be an enclave output of this asset (a co-sign for
	// someone else's coins hidden in the same tx).
	senderSpk := hex.EncodeToString(senderTree.ScriptPubKey())
	claimed := map[int]bool{}
	for _, idx := range req.Inputs {
		if idx < 0 || idx >= len(tx.In) {
			httpErr(w, 400, "input %d out of range", idx)
			return
		}
		claimed[idx] = true
		if hex.EncodeToString(spent[idx].ScriptPubKey) != senderSpk {
			httpErr(w, 403, "input %d is not the sender's enclave output", idx)
			return
		}
		// A claimed input must spend an EXPLICIT prevout: a blinded enclave coin
		// has hidden amounts the policy engine cannot re-derive, and a valid
		// all-explicit tx cannot spend it anyway (the commitments would not
		// balance). Its holder moves it through the hosted flow instead.
		if _, ok := elements.ExplicitValueAmount(spent[idx].Value); !ok || len(spent[idx].Asset) != 33 || spent[idx].Asset[0] != 1 {
			httpErr(w, 400, "input %d spends a blinded enclave output: self-built transfers can only spend explicit coins; move blinded coins through the hosted transfer flow (POST /v1/transfers)", idx)
			return
		}
	}
	// Containment: every enclave input of this asset must be claimed. Resolve the
	// enclave scriptPubKey of every registered user for this asset, then refuse
	// any UNCLAIMED input landing on one (a co-sign hiding someone else's enclave
	// coins of the same asset in the same tx). Additive: a legitimate cosign, in
	// which all such inputs are claimed, resolves no unclaimed enclave input.
	enclaveSpks := map[string]bool{}
	s.st.View(func(st *store.State) {
		for _, u := range st.Users {
			cp := *u
			tree, err := s.treeFor(&cp, asset)
			if err == nil {
				enclaveSpks[hex.EncodeToString(tree.ScriptPubKey())] = true
			}
		}
	})
	for idx := range tx.In {
		if claimed[idx] {
			continue
		}
		if enclaveSpks[hex.EncodeToString(spent[idx].ScriptPubKey)] {
			logRefusal("cosign", s.st, map[string]any{"sender": sender.AID, "asset": asset.ID, "reason": "unclaimed enclave input"})
			httpErr(w, 403, "input %d is an unclaimed enclave output of this asset", idx)
			return
		}
	}
	var admitted map[string]*store.User
	var htlcs []*store.HTLC
	if len(req.HTLCOutputs) > 0 {
		var escAdmitted map[string]*store.User
		escAdmitted, htlcs, err = s.admitHTLCOutputs(tx, asset, sender, req.HTLCOutputs)
		if err != nil {
			if pr, isRefusal := err.(*PolicyRefusal); isRefusal {
				logRefusal("cosign", s.st, map[string]any{"sender": sender.AID, "asset": asset.ID, "reason": pr.Reason})
				httpErr(w, 403, "%v", pr)
				return
			}
			httpErr(w, 502, "%v", err)
			return
		}
		if admitted == nil {
			admitted = map[string]*store.User{}
		}
		for spk, u := range escAdmitted {
			admitted[spk] = u
		}
	}
	var orders []*store.GatedOrder
	if len(req.OrderOutputs) > 0 {
		var ordAdmitted map[string]*store.User
		ordAdmitted, orders, err = s.admitOrderOutputs(tx, asset, sender, req.OrderOutputs)
		if err != nil {
			if pr, isRefusal := err.(*PolicyRefusal); isRefusal {
				logRefusal("cosign", s.st, map[string]any{"sender": sender.AID, "asset": asset.ID, "reason": pr.Reason})
				httpErr(w, 403, "%v", pr)
				return
			}
			httpErr(w, 502, "%v", err)
			return
		}
		if admitted == nil {
			admitted = map[string]*store.User{}
		}
		for spk, u := range ordAdmitted {
			admitted[spk] = u
		}
	}
	if len(req.HTLCInputs) > 0 {
		s.handleHTLCClaim(w, tx, spent, asset, sender, req.HTLCInputs, dry)
		return
	}
	if len(req.OrderInputs) > 0 {
		s.handleOrderFill(w, tx, spent, asset, sender, req.OrderInputs, dry, req.Broadcast)
		return
	}
	atomsOut := map[string]uint64{}
	if err := s.checkTransferAdmitting(tx, asset, sender, atomsOut, admitted); err != nil {
		if pr, isRefusal := err.(*PolicyRefusal); isRefusal {
			logRefusal("cosign", s.st, map[string]any{"sender": sender.AID, "asset": asset.ID, "reason": pr.Reason})
			httpErr(w, 403, "%v", pr)
			return
		}
		httpErr(w, 502, "%v", err)
		return
	}
	var sentAtoms uint64
	for _, a := range atomsOut {
		sentAtoms += a
	}
	if dry {
		httpJSON(w, map[string]any{"ok": true, "atoms": sentAtoms})
		return
	}
	if req.Broadcast {
		if err := s.checkExpiry(tx, sender, req.ExpiresAt, req.ExpirySig); err != nil {
			if pr, isRefusal := err.(*PolicyRefusal); isRefusal {
				logRefusal("cosign", s.st, map[string]any{"sender": sender.AID, "asset": asset.ID, "reason": pr.Reason})
				httpErr(w, 403, "%v", pr)
				return
			}
			httpErr(w, 400, "%v", err)
			return
		}
	}
	leaf := senderTree.Leaves["transfer"].Script
	control, _ := senderTree.ControlBlock("transfer")
	type sigOut struct {
		Input     int    `json:"input"`
		Sighash   string `json:"sighash"`
		PolicySig string `json:"policy_sig"`
		Leaf      string `json:"leaf"`
		Control   string `json:"control"`
	}
	var sigs []sigOut
	policySigs := map[int][]byte{}
	var sent uint64
	for _, a := range atomsOut {
		sent += a
	}
	cosignTxid := tx.TxID()
	for _, idx := range req.Inputs {
		sh, err := elements.TaprootSighash(tx, spent, elements.SighashDefault, s.genesis, idx, leaf)
		if err != nil {
			httpErr(w, 500, "sighash: %v", err)
			return
		}
		sig, err := s.signer.SignPolicy(asset.ID, sh, PolicyContext{
			Action: "transfer", AID: sender.AID, TxID: cosignTxid, InputIndex: idx,
		})
		if err != nil {
			httpErr(w, 500, "%v", err)
			return
		}
		policySigs[idx] = sig
		sigs = append(sigs, sigOut{
			Input: idx, Sighash: hex.EncodeToString(sh[:]), PolicySig: hex.EncodeToString(sig),
			Leaf: hex.EncodeToString(leaf), Control: hex.EncodeToString(control),
		})
	}
	rawTxid := cosignTxid
	if req.Broadcast {
		txid, err := s.completeAndBroadcast(tx, spent, sender, policySigs, req.UserSigs, leaf, control)
		if err != nil {
			httpErr(w, 409, "%v", err)
			return
		}
		rawTxid = txid
	}
	s.st.Update(func(st *store.State) error {
		st.Transfers = append(st.Transfers, store.TransferRecord{
			Txid: rawTxid, Asset: asset.ID, SenderAID: sender.AID, Atoms: sent, Height: -1,
			Inputs: txInputs(tx),
		})
		return nil
	})
	s.st.AppendLog("cosign", map[string]any{"txid": rawTxid, "sender": sender.AID, "asset": asset.ID, "atoms": sent})
	if len(htlcs) > 0 {
		if err := s.st.Update(func(st *store.State) error {
			for _, e := range htlcs {
				e.LockTxid = rawTxid
				st.HTLCs[e.SPK] = e
			}
			return nil
		}); err != nil {
			httpErr(w, 500, "record the HTLCs: %v", err)
			return
		}
		for _, e := range htlcs {
			s.st.AppendLog("htlc-lock", map[string]any{"txid": rawTxid, "vout": e.Vout, "seller": e.SellerAID,
				"buyer": e.BuyerAID, "asset": asset.ID, "atoms": e.Value, "hash": e.Hash, "t_seq": e.TSeq})
		}
	}
	if len(orders) > 0 {
		if err := s.st.Update(func(st *store.State) error {
			for _, o := range orders {
				o.LockTxid = rawTxid
				st.GatedOrders[o.SPK] = o
			}
			return nil
		}); err != nil {
			httpErr(w, 500, "record the orders: %v", err)
			return
		}
		for _, o := range orders {
			s.st.AppendLog("order-place", map[string]any{"txid": rawTxid, "vout": o.Vout, "maker": o.MakerAID,
				"asset": asset.ID, "expiry": o.Expiry, "order": o.SPK})
		}
	}
	if req.Broadcast {
		httpJSON(w, map[string]any{"txid": rawTxid})
		return
	}
	httpJSON(w, map[string]any{"sigs": sigs})
}

// dampHolderList is the current holder list of a network-enforced asset: the
// binding's whitelist, or the published snapshot chain when the binding predates
// retaining it. Both reads and the register go through here so an ownership
// report, a supply figure and the key names beside them can never disagree
// about who holds the asset.
func (s *Server) dampHolderList(asset *store.Asset) []damp.PredicateEntry {
	if asset.Enforcement != "damp" || asset.Damp == nil {
		return nil
	}
	if len(asset.Damp.Whitelist) > 0 {
		return asset.Damp.Whitelist
	}
	latest, ok := s.st.LatestSnapshot(asset.ID)
	if !ok {
		return nil
	}
	var snap damp.Snapshot
	if err := json.Unmarshal(latest.Canonical, &snap); err != nil {
		return nil
	}
	return snap.Predicates.Whitelist.Entries
}

// saturatingSub keeps a refusal message honest: an unsigned underflow would
// report a holder as owning eighteen quintillion atoms, which is the sort of
// number that makes someone stop reading the sentence that matters.
func saturatingSub(a, b uint64) uint64 {
	if b > a {
		return 0
	}
	return a - b
}

// velocityCounts: a confirmed record counts while its height is inside the
// window; an unconfirmed one for as long as it is kept: the follower drops it
// once one of its inputs is spent elsewhere, or counts the HTLC claim that was
// mined in its place. Only a record written before inputs were kept expires
// (Expires), or counts while unconfirmed if it has no expiry either.
func velocityCounts(rec store.TransferRecord, height, window, now int64) bool {
	if rec.Released > 0 {
		return false
	}
	if rec.Height >= 0 {
		return rec.Height > height-window
	}
	if len(rec.Inputs) > 0 {
		return true
	}
	return rec.Expires == 0 || now < rec.Expires
}

// txInputs are a transaction's input outpoints as "txid:vout" (display txid).
func txInputs(tx *elements.Tx) []string {
	out := make([]string, 0, len(tx.In))
	for _, in := range tx.In {
		out = append(out, outpointString(in.Prevout))
	}
	return out
}

func outpointString(o elements.OutPoint) string {
	h := o.Hash
	for i, j := 0, len(h)-1; i < j; i, j = i+1, j-1 {
		h[i], h[j] = h[j], h[i]
	}
	return fmt.Sprintf("%s:%d", hex.EncodeToString(h[:]), o.N)
}

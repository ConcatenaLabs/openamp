package server

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/ConcatenaLabs/openamp/openampd/internal/store"
)

const (
	recentBlockWindow = 100
	// placementRescanBlocks throttles repeated UTXO-set scans for expired HTLC
	// and gated-order scripts that still hold an unspent coin waiting for
	// refund. Once a script is observed empty, it is not scanned again until
	// recentBlockWindow blocks later for final confirmation before deletion.
	placementRescanBlocks = 10
	// placementScanRetryBackoff prevents tight scan retries if getblockchaininfo
	// or scantxoutset fails or is discarded because the tip moved mid-scan.
	placementScanRetryBackoff = 30 * time.Second
)

type placementPruneSnap struct {
	lockTxid     string
	deadline     int64
	rawEmptyAt   int64
	spent        bool
	alreadyEmpty bool
}

func mergeLockTxids(current string, prevMain string, prevExtra []string) []string {
	var out []string
	seen := map[string]bool{current: true}
	add := func(id string) {
		if id == "" || seen[id] {
			return
		}
		seen[id] = true
		out = append(out, id)
	}
	add(prevMain)
	for _, id := range prevExtra {
		add(id)
	}
	return out
}

type placementPending struct {
	txids        map[string]bool
	senderAssets map[string]bool
	claimTxids   map[string]bool
	orderSPKs    map[string]bool
}

func assetSenderKey(assetID, aid string) string {
	return assetID + "\x00" + aid
}

type placementTransferState struct {
	pending           placementPending
	groups            enclaveGroups
	claimOutpoints    map[string]int64
	claimTxids        map[string]int64
	orderFills        map[string]int64
	confirmedTxids    map[string]bool
	releasedTxHeights map[string]int64
}

func inspectPlacementTransfers(st *store.State, forkAt int64, confirmed map[string]int64, spends map[string]blockSpend, simulateFollow bool) placementTransferState {
	pts := placementTransferState{
		pending: placementPending{
			txids:        make(map[string]bool),
			senderAssets: make(map[string]bool),
			claimTxids:   make(map[string]bool),
			orderSPKs:    make(map[string]bool),
		},
		groups:            groupEnclaves(st),
		claimOutpoints:    make(map[string]int64),
		claimTxids:        make(map[string]int64),
		orderFills:        make(map[string]int64),
		confirmedTxids:    make(map[string]bool),
		releasedTxHeights: make(map[string]int64),
	}
	for i := range st.Transfers {
		rec := st.Transfers[i]
		if simulateFollow {
			followRecord(&rec, forkAt, confirmed, spends)
		}
		if rec.Height >= 0 && rec.Released == 0 {
			if rec.Txid != "" {
				pts.confirmedTxids[rec.Txid] = true
			}
			switch rec.Kind {
			case "htlc-claim":
				if rec.ID != "" {
					if prev, ok := pts.claimOutpoints[rec.ID]; !ok || rec.Height > prev {
						pts.claimOutpoints[rec.ID] = rec.Height
					}
					if txid, _, ok := strings.Cut(rec.ID, ":"); ok && txid != "" {
						if prev, ok := pts.claimTxids[txid]; !ok || rec.Height > prev {
							pts.claimTxids[txid] = rec.Height
						}
					}
				}
			case "order-fill":
				if rec.ID != "" {
					if prev, ok := pts.orderFills[rec.ID]; !ok || rec.Height > prev {
						pts.orderFills[rec.ID] = rec.Height
					}
				}
			}
			continue
		}
		if rec.Released > 0 {
			if rec.Txid != "" && rec.Released > pts.releasedTxHeights[rec.Txid] {
				pts.releasedTxHeights[rec.Txid] = rec.Released
			}
			continue
		}
		if rec.Txid != "" {
			pts.pending.txids[rec.Txid] = true
		}
		switch rec.Kind {
		case "":
			// Ordinary transfers/placements (Kind == "") can fund an HTLC or gated
			// order belonging to the sender (or an enclave peer), including legacy
			// twin locks whose LockTxid was overwritten before ExtraLockTxids
			// existed.
			if rec.Asset != "" && rec.SenderAID != "" {
				pts.pending.senderAssets[assetSenderKey(rec.Asset, pts.groups.of(rec.SenderAID))] = true
			}
		case "htlc-claim":
			if txid, _, ok := strings.Cut(rec.ID, ":"); ok && txid != "" {
				pts.pending.claimTxids[txid] = true
			}
		case "order-fill":
			if rec.ID != "" {
				pts.pending.orderSPKs[rec.ID] = true
			}
		}
	}
	return pts
}

func (pts placementTransferState) allLocksReleasedHeight(lockTxid string, extra []string) int64 {
	if lockTxid == "" || pts.confirmedTxids[lockTxid] || pts.pending.txids[lockTxid] {
		return -1
	}
	maxRel := pts.releasedTxHeights[lockTxid]
	if maxRel <= 0 {
		return -1
	}
	for _, id := range extra {
		if id == "" {
			continue
		}
		if pts.confirmedTxids[id] || pts.pending.txids[id] {
			return -1
		}
		rel := pts.releasedTxHeights[id]
		if rel <= 0 {
			return -1
		}
		if rel > maxRel {
			maxRel = rel
		}
	}
	return maxRel
}

func (pts placementTransferState) htlcSpendHeight(e *store.HTLC, spends map[string]blockSpend) int64 {
	best := int64(-1)
	if e.LockTxid != "" {
		op := fmt.Sprintf("%s:%d", e.LockTxid, e.Vout)
		if h, ok := pts.claimOutpoints[op]; ok && h > best {
			best = h
		}
		if sp, ok := spends[op]; ok && sp.height > best {
			best = sp.height
		}
	}
	for _, id := range e.ExtraLockTxids {
		if id == "" {
			continue
		}
		if h, ok := pts.claimTxids[id]; ok && h > best {
			best = h
		}
	}
	if rel := pts.allLocksReleasedHeight(e.LockTxid, e.ExtraLockTxids); rel > best {
		best = rel
	}
	return best
}

func (pts placementTransferState) orderSpendHeight(spk string, o *store.GatedOrder, spends map[string]blockSpend) int64 {
	best := int64(-1)
	if h, ok := pts.orderFills[spk]; ok && h > best {
		best = h
	}
	if o.LockTxid != "" {
		op := fmt.Sprintf("%s:%d", o.LockTxid, o.Vout)
		if sp, ok := spends[op]; ok && sp.height > best {
			best = sp.height
		}
	}
	if rel := pts.allLocksReleasedHeight(o.LockTxid, o.ExtraLockTxids); rel > best {
		best = rel
	}
	return best
}

func (p placementPending) ownLockPending(lockTxid string, extra []string) bool {
	if lockTxid != "" && p.txids[lockTxid] {
		return true
	}
	for _, id := range extra {
		if id != "" && p.txids[id] {
			return true
		}
	}
	return false
}

func (p placementPending) ownerPending(groups enclaveGroups, assetID, ownerAID string) bool {
	return assetID != "" && ownerAID != "" && p.senderAssets[assetSenderKey(assetID, groups.of(ownerAID))]
}

func (p placementPending) claimPending(lockTxid string, extra []string) bool {
	if lockTxid != "" && p.claimTxids[lockTxid] {
		return true
	}
	for _, id := range extra {
		if id != "" && p.claimTxids[id] {
			return true
		}
	}
	return false
}

func (p placementPending) blocks(groups enclaveGroups, assetID, ownerAID, lockTxid string, extra []string) bool {
	return p.ownLockPending(lockTxid, extra) || p.ownerPending(groups, assetID, ownerAID)
}

func (p placementPending) blocksHTLC(groups enclaveGroups, e *store.HTLC) bool {
	return p.blocks(groups, e.Asset, e.SellerAID, e.LockTxid, e.ExtraLockTxids) || p.claimPending(e.LockTxid, e.ExtraLockTxids)
}

func (p placementPending) blocksOrder(groups enclaveGroups, spk string, o *store.GatedOrder) bool {
	return p.blocks(groups, o.Asset, o.MakerAID, o.LockTxid, o.ExtraLockTxids) || p.orderSPKs[spk]
}

func (s *Server) notePlacementScanBackoff(now time.Time) {
	s.placementScanMu.Lock()
	s.placementRetryAfter = now.Add(placementScanRetryBackoff)
	s.placementScanMu.Unlock()
}

func (s *Server) clearPlacementScanBackoff() {
	s.placementScanMu.Lock()
	s.placementRetryAfter = time.Time{}
	s.placementScanMu.Unlock()
}

func (s *Server) placementScanBackedOff(now time.Time) bool {
	s.placementScanMu.Lock()
	until := s.placementRetryAfter
	s.placementScanMu.Unlock()
	return !until.IsZero() && now.Before(until)
}

func (s *Server) recordPlacementScan(spks []string, dropped map[string]bool, tip int64) {
	s.placementScanMu.Lock()
	defer s.placementScanMu.Unlock()
	if s.placementScannedAt == nil {
		s.placementScannedAt = make(map[string]int64, len(spks))
	}
	for _, spk := range spks {
		if dropped[spk] {
			delete(s.placementScannedAt, spk)
			continue
		}
		s.placementScannedAt[spk] = tip
	}
	for spk := range dropped {
		delete(s.placementScannedAt, spk)
	}
}

func effectiveEmptyHeight(emptyAt, tip, forkAt int64, funded bool) int64 {
	if funded || (forkAt >= 0 && emptyAt >= forkAt) || (emptyAt > 0 && tip < emptyAt) {
		return 0
	}
	return emptyAt
}

func (s *Server) needsPlacementScan(spk string, emptyAt, tip, forkAt int64, funded, wallExpired bool, spendHeight int64) bool {
	if tip <= 0 {
		return false
	}
	emptyAt = effectiveEmptyHeight(emptyAt, tip, forkAt, funded)
	if emptyAt > 0 {
		// Already observed empty: only do the final verification scan once
		// recentBlockWindow blocks have elapsed since emptyAt.
		return emptyAt <= tip-recentBlockWindow
	}
	if !wallExpired && spendHeight < 0 {
		return false
	}
	s.placementScanMu.Lock()
	last, seen := s.placementScannedAt[spk]
	s.placementScanMu.Unlock()
	if !seen || forkAt >= 0 || funded || tip < last {
		return true
	}
	if spendHeight > last {
		return true
	}
	if wallExpired {
		return tip-last >= placementRescanBlocks
	}
	return false
}

// preparePlacementPrune inspects spent, released, or expired HTLC and
// gated-order records outside the store write lock and runs at most one
// batched ScanTxOutSet when any candidate needs an initial or final emptiness
// check. Every chain observation (getblockchaininfo when deadline expiry is
// needed, scantxoutset, and a post-scan tip check) must match (tip, tipHash);
// any tip advance or reorg mid-scan discards the result.
func (s *Server) preparePlacementPrune(
	tip int64,
	tipHash string,
	forkAt int64,
	confirmed map[string]int64,
	spends map[string]blockSpend,
	fundedSPKs map[string]bool,
) (
	medianTime int64,
	wallNow int64,
	htlcSnaps map[string]placementPruneSnap,
	orderSnaps map[string]placementPruneSnap,
	liveSPKs map[string]bool,
	scannedSPKs []string,
	scanned bool,
) {
	if tip <= 0 || tipHash == "" {
		return 0, 0, nil, nil, nil, nil, false
	}
	now := s.wallClock()
	wallNow = now.Unix()
	if s.placementScanBackedOff(now) {
		return 0, wallNow, nil, nil, nil, nil, false
	}
	var maybeHTLCs map[string]placementPruneSnap
	var maybeOrders map[string]placementPruneSnap
	needMedianTime := false
	s.st.View(func(st *store.State) {
		if len(st.HTLCs) == 0 && len(st.GatedOrders) == 0 {
			return
		}
		pts := inspectPlacementTransfers(st, forkAt, confirmed, spends, true)
		for spk, e := range st.HTLCs {
			if pts.pending.blocksHTLC(pts.groups, e) {
				continue
			}
			wallExpired := int64(e.TSeq) < wallNow
			spendH := pts.htlcSpendHeight(e, spends)
			alreadyEmpty := effectiveEmptyHeight(e.EmptyAt, tip, forkAt, fundedSPKs[spk]) > 0
			if !s.needsPlacementScan(spk, e.EmptyAt, tip, forkAt, fundedSPKs[spk], wallExpired, spendH) {
				continue
			}
			if maybeHTLCs == nil {
				maybeHTLCs = make(map[string]placementPruneSnap)
			}
			spent := spendH >= 0
			if !spent && !alreadyEmpty {
				needMedianTime = true
			}
			maybeHTLCs[spk] = placementPruneSnap{
				lockTxid:     e.LockTxid,
				deadline:     int64(e.TSeq),
				rawEmptyAt:   e.EmptyAt,
				spent:        spent,
				alreadyEmpty: alreadyEmpty,
			}
		}
		for spk, o := range st.GatedOrders {
			if pts.pending.blocksOrder(pts.groups, spk, o) {
				continue
			}
			wallExpired := int64(o.Expiry) < wallNow
			spendH := pts.orderSpendHeight(spk, o, spends)
			alreadyEmpty := effectiveEmptyHeight(o.EmptyAt, tip, forkAt, fundedSPKs[spk]) > 0
			if !s.needsPlacementScan(spk, o.EmptyAt, tip, forkAt, fundedSPKs[spk], wallExpired, spendH) {
				continue
			}
			if maybeOrders == nil {
				maybeOrders = make(map[string]placementPruneSnap)
			}
			spent := spendH >= 0
			if !spent && !alreadyEmpty {
				needMedianTime = true
			}
			maybeOrders[spk] = placementPruneSnap{
				lockTxid:     o.LockTxid,
				deadline:     int64(o.Expiry),
				rawEmptyAt:   o.EmptyAt,
				spent:        spent,
				alreadyEmpty: alreadyEmpty,
			}
		}
	})
	if len(maybeHTLCs) == 0 && len(maybeOrders) == 0 {
		return 0, wallNow, nil, nil, nil, nil, false
	}
	if needMedianTime {
		var info struct {
			Blocks        int64  `json:"blocks"`
			BestBlockHash string `json:"bestblockhash"`
			MedianTime    int64  `json:"mediantime"`
		}
		if err := s.node.Call(&info, "getblockchaininfo"); err != nil {
			log.Printf("follower: placement prune getblockchaininfo: %v", err)
			s.notePlacementScanBackoff(s.wallClock())
			return 0, wallNow, nil, nil, nil, nil, false
		}
		if info.MedianTime <= 0 || info.BestBlockHash != tipHash || info.Blocks != tip {
			s.notePlacementScanBackoff(s.wallClock())
			return 0, wallNow, nil, nil, nil, nil, false
		}
		medianTime = info.MedianTime
	}
	seenSPK := make(map[string]bool, len(maybeHTLCs)+len(maybeOrders))
	var scanSPKs []string
	for spk, snap := range maybeHTLCs {
		if !snap.spent && !snap.alreadyEmpty && (medianTime <= 0 || snap.deadline >= medianTime) {
			continue
		}
		if htlcSnaps == nil {
			htlcSnaps = make(map[string]placementPruneSnap)
		}
		htlcSnaps[spk] = snap
		if !seenSPK[spk] {
			seenSPK[spk] = true
			scanSPKs = append(scanSPKs, spk)
		}
	}
	for spk, snap := range maybeOrders {
		if !snap.spent && !snap.alreadyEmpty && (medianTime <= 0 || snap.deadline >= medianTime) {
			continue
		}
		if orderSnaps == nil {
			orderSnaps = make(map[string]placementPruneSnap)
		}
		orderSnaps[spk] = snap
		if !seenSPK[spk] {
			seenSPK[spk] = true
			scanSPKs = append(scanSPKs, spk)
		}
	}
	if len(scanSPKs) == 0 {
		return medianTime, wallNow, nil, nil, nil, nil, false
	}
	unspents, scanBest, scanHeight, err := s.node.ScanTxOutSetAt(scanSPKs)
	if err != nil {
		log.Printf("follower: placement prune scantxoutset: %v", err)
		s.notePlacementScanBackoff(s.wallClock())
		return medianTime, wallNow, nil, nil, nil, nil, false
	}
	if scanBest != tipHash || scanHeight != tip {
		s.notePlacementScanBackoff(s.wallClock())
		return medianTime, wallNow, nil, nil, nil, nil, false
	}
	// Atomically verify the node's active tip did not change while scantxoutset ran.
	var postBest string
	if err := s.node.Call(&postBest, "getbestblockhash"); err != nil || postBest != tipHash {
		s.notePlacementScanBackoff(s.wallClock())
		return medianTime, wallNow, nil, nil, nil, nil, false
	}
	liveSPKs = make(map[string]bool, len(unspents))
	for _, u := range unspents {
		liveSPKs[u.ScriptPubKey] = true
	}
	return medianTime, wallNow, htlcSnaps, orderSnaps, liveSPKs, scanSPKs, true
}

func (s *Server) applyPlacementPrune(
	st *store.State,
	tip int64,
	forkAt int64,
	spends map[string]blockSpend,
	fundedSPKs map[string]bool,
	medianTime int64,
	wallNow int64,
	htlcSnaps map[string]placementPruneSnap,
	orderSnaps map[string]placementPruneSnap,
	liveSPKs map[string]bool,
	scanned bool,
) ([]string, map[string]bool) {
	// Always clear EmptyAt (copy-on-write) for records invalidated by a fork,
	// tip retreat, or any new output paying the script in a scanned block, even
	// if no UTXO scan ran on this tick.
	for spk, e := range st.HTLCs {
		if e.EmptyAt > 0 && effectiveEmptyHeight(e.EmptyAt, tip, forkAt, fundedSPKs[spk]) == 0 {
			cp := *e
			cp.EmptyAt = 0
			st.HTLCs[spk] = &cp
		}
	}
	for spk, o := range st.GatedOrders {
		if o.EmptyAt > 0 && effectiveEmptyHeight(o.EmptyAt, tip, forkAt, fundedSPKs[spk]) == 0 {
			cp := *o
			cp.EmptyAt = 0
			st.GatedOrders[spk] = &cp
		}
	}
	if !scanned || tip <= 0 {
		return nil, nil
	}
	var deletedSPKs map[string]bool
	markDeleted := func(spk string) {
		if _, inHTLC := st.HTLCs[spk]; inHTLC {
			return
		}
		if _, inOrder := st.GatedOrders[spk]; inOrder {
			return
		}
		if deletedSPKs == nil {
			deletedSPKs = make(map[string]bool)
		}
		deletedSPKs[spk] = true
	}
	var touchedSPKs []string
	touchedSeen := make(map[string]bool, len(htlcSnaps)+len(orderSnaps))
	skippedSPKs := make(map[string]bool)
	markTouched := func(spk string) {
		if !touchedSeen[spk] {
			touchedSeen[spk] = true
			touchedSPKs = append(touchedSPKs, spk)
		}
	}

	pts := inspectPlacementTransfers(st, -1, nil, spends, false)
	for spk, snap := range htlcSnaps {
		e, ok := st.HTLCs[spk]
		if !ok || e.LockTxid != snap.lockTxid || e.EmptyAt != effectiveEmptyHeight(snap.rawEmptyAt, tip, forkAt, fundedSPKs[spk]) {
			skippedSPKs[spk] = true
			continue
		}
		isExpired := medianTime > 0 && int64(e.TSeq) < medianTime && int64(e.TSeq) < wallNow
		isSpent := pts.htlcSpendHeight(e, spends) >= 0
		wasEmpty := e.EmptyAt > 0
		if (!isExpired && !isSpent && !wasEmpty) || pts.pending.ownLockPending(e.LockTxid, e.ExtraLockTxids) || pts.pending.claimPending(e.LockTxid, e.ExtraLockTxids) {
			if e.EmptyAt != 0 {
				cp := *e
				cp.EmptyAt = 0
				st.HTLCs[spk] = &cp
			}
			skippedSPKs[spk] = true
			continue
		}
		if pts.pending.ownerPending(pts.groups, e.Asset, e.SellerAID) {
			skippedSPKs[spk] = true
			continue
		}
		markTouched(spk)
		if liveSPKs[spk] {
			if e.EmptyAt != 0 {
				cp := *e
				cp.EmptyAt = 0
				st.HTLCs[spk] = &cp
			}
			continue
		}
		if e.EmptyAt == 0 {
			cp := *e
			cp.EmptyAt = tip
			st.HTLCs[spk] = &cp
		} else if e.EmptyAt <= tip-recentBlockWindow {
			delete(st.HTLCs, spk)
			markDeleted(spk)
		}
	}
	for spk, snap := range orderSnaps {
		o, ok := st.GatedOrders[spk]
		if !ok || o.LockTxid != snap.lockTxid || o.EmptyAt != effectiveEmptyHeight(snap.rawEmptyAt, tip, forkAt, fundedSPKs[spk]) {
			skippedSPKs[spk] = true
			continue
		}
		isExpired := medianTime > 0 && int64(o.Expiry) < medianTime && int64(o.Expiry) < wallNow
		isSpent := pts.orderSpendHeight(spk, o, spends) >= 0
		wasEmpty := o.EmptyAt > 0
		if (!isExpired && !isSpent && !wasEmpty) || pts.pending.ownLockPending(o.LockTxid, o.ExtraLockTxids) || pts.pending.orderSPKs[spk] {
			if o.EmptyAt != 0 {
				cp := *o
				cp.EmptyAt = 0
				st.GatedOrders[spk] = &cp
			}
			skippedSPKs[spk] = true
			continue
		}
		if pts.pending.ownerPending(pts.groups, o.Asset, o.MakerAID) {
			skippedSPKs[spk] = true
			continue
		}
		markTouched(spk)
		if liveSPKs[spk] {
			if o.EmptyAt != 0 {
				cp := *o
				cp.EmptyAt = 0
				st.GatedOrders[spk] = &cp
			}
			continue
		}
		if o.EmptyAt == 0 {
			cp := *o
			cp.EmptyAt = tip
			st.GatedOrders[spk] = &cp
		} else if o.EmptyAt <= tip-recentBlockWindow {
			delete(st.GatedOrders, spk)
			markDeleted(spk)
		}
	}
	appliedSPKs := make([]string, 0, len(touchedSPKs))
	for _, spk := range touchedSPKs {
		if !skippedSPKs[spk] {
			appliedSPKs = append(appliedSPKs, spk)
		}
	}
	return appliedSPKs, deletedSPKs
}

// RunFollower tracks the chain: it confirms transfer records, and on a reorg
// (which on Sequentia is a designed-for event whenever Bitcoin reorgs) it
// re-marks records above the fork point as unconfirmed so velocity and
// reporting reflect only the surviving chain.
func (s *Server) RunFollower(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.followTick(); err != nil {
				log.Printf("follower: %v", err)
			}
		}
	}
}

func (s *Server) followTick() error {
	tip, err := s.node.GetBlockCount()
	if err != nil {
		return err
	}
	var tipHash string
	if tip >= 0 {
		tipHash, err = s.node.GetBlockHash(tip)
		if err != nil {
			return err
		}
	}
	var prevHeight int64
	var prevBlocks []string
	s.st.View(func(st *store.State) {
		prevHeight = st.Height
		prevBlocks = append([]string(nil), st.RecentBlocks...)
	})

	// Detect a fork: compare stored recent hashes against the current chain.
	forkAt := int64(-1) // height of the first mismatching stored block
	verifiedHashes := map[int64]string{}
	base := prevHeight - int64(len(prevBlocks)) + 1
	for i, stored := range prevBlocks {
		h := base + int64(i)
		if h < 0 || h > tip {
			continue
		}
		cur, err := s.node.GetBlockHash(h)
		if err != nil {
			return err
		}
		if cur != stored {
			forkAt = h
			break
		}
		verifiedHashes[h] = cur
	}
	// A pure tip retreat along the same prefix orphans everything above tip.
	if tip < prevHeight && (forkAt < 0 || tip+1 < forkAt) {
		forkAt = tip + 1
	}

	// Collect txids of blocks from the fork (or the previous tip) up to now.
	scanFrom := prevHeight + 1
	if forkAt >= 0 {
		scanFrom = forkAt
	}
	confirmed := map[string]int64{}
	// What each scanned block spent: an outpoint (txid:vout) to the spending
	// transaction, its height and the size of that input's witness.
	spends := map[string]blockSpend{}
	// Scripts funded in any scanned block, so intervening activity resets an
	// expired placement's EmptyAt window even when no UTXO scan runs.
	fundedSPKs := map[string]bool{}
	scannedHashes := map[int64]string{}
	for h := scanFrom; h <= tip; h++ {
		hash, err := s.node.GetBlockHash(h)
		if err != nil {
			return err
		}
		scannedHashes[h] = hash
		var blk struct {
			Hash              string `json:"hash"`
			PreviousBlockHash string `json:"previousblockhash"`
			Tx                []struct {
				Txid string `json:"txid"`
				Vin  []struct {
					Txid        string   `json:"txid"`
					Vout        uint32   `json:"vout"`
					Txinwitness []string `json:"txinwitness"`
				} `json:"vin"`
				Vout []struct {
					ScriptPubKey struct {
						Hex string `json:"hex"`
					} `json:"scriptPubKey"`
				} `json:"vout"`
			} `json:"tx"`
		}
		if err := s.node.Call(&blk, "getblock", hash, 2); err != nil {
			return err
		}
		// Fail closed on missing/mismatched block identity or parent-hash links
		// across the entire scanned range so even a temporary A -> B -> A reorg
		// during long catch-up cannot mix blocks from competing branches.
		if blk.Hash == "" || blk.Hash != hash {
			return fmt.Errorf("block %d hash mismatch mid-tick", h)
		}
		if h > 0 {
			if blk.PreviousBlockHash == "" {
				return fmt.Errorf("block %d missing parent hash", h)
			}
			if h == scanFrom {
				if anchor, ok := verifiedHashes[h-1]; ok && blk.PreviousBlockHash != anchor {
					return fmt.Errorf("block %d parent diverged from verified ancestor mid-tick", h)
				}
			} else if blk.PreviousBlockHash != scannedHashes[h-1] {
				return fmt.Errorf("block %d parent link broken mid-tick", h)
			}
		}
		for _, tx := range blk.Tx {
			confirmed[tx.Txid] = h
			for _, in := range tx.Vin {
				if in.Txid != "" {
					spends[fmt.Sprintf("%s:%d", in.Txid, in.Vout)] = blockSpend{txid: tx.Txid, height: h, witness: len(in.Txinwitness)}
				}
			}
			for _, out := range tx.Vout {
				if out.ScriptPubKey.Hex != "" {
					fundedSPKs[out.ScriptPubKey.Hex] = true
				}
			}
		}
	}
	if scanFrom <= tip && scannedHashes[tip] != tipHash {
		return fmt.Errorf("scanned tip block %d changed mid-tick", tip)
	}

	// New recent-hash window. Verify every height agrees with tipHash,
	// scannedHashes, and verifiedHashes so a mid-tick reorg aborts before
	// committing mismatched blocks or poisoning st.RecentBlocks.
	start := tip - recentBlockWindow + 1
	if start < 0 {
		start = 0
	}
	var recent []string
	for h := start; h <= tip; h++ {
		hash, err := s.node.GetBlockHash(h)
		if err != nil {
			return err
		}
		if h == tip && hash != tipHash {
			return fmt.Errorf("chain tip changed mid-tick at height %d", tip)
		}
		if prev, ok := scannedHashes[h]; ok && prev != hash {
			return fmt.Errorf("block %d changed mid-tick", h)
		}
		if (forkAt < 0 || h < forkAt) && verifiedHashes[h] != "" && verifiedHashes[h] != hash {
			return fmt.Errorf("ancestor block %d changed mid-tick", h)
		}
		recent = append(recent, hash)
	}
	if tip >= 0 {
		curTipHash, err := s.node.GetBlockHash(tip)
		if err != nil {
			return err
		}
		if curTipHash != tipHash {
			return fmt.Errorf("chain tip changed mid-tick at height %d", tip)
		}
	}

	medianTime, wallNow, htlcSnaps, orderSnaps, liveSPKs, _, scanned := s.preparePlacementPrune(tip, tipHash, forkAt, confirmed, spends, fundedSPKs)
	committed := false
	if scanned {
		defer func() {
			if !committed {
				s.notePlacementScanBackoff(s.wallClock())
			}
		}()
	}

	// Re-verify that block `tip` is still canonical after the placement scan
	// before committing state, so a scan-time reorg never persists an orphaned
	// branch snapshot.
	if tip >= 0 {
		curTipHash, err := s.node.GetBlockHash(tip)
		if err != nil {
			return err
		}
		if curTipHash != tipHash {
			return fmt.Errorf("chain changed during placement scan at height %d", tip)
		}
	}

	var appliedSPKs []string
	var deletedSPKs map[string]bool
	if err := s.st.Update(func(st *store.State) error {
		st.Height = tip
		st.RecentBlocks = recent
		for i := range st.Transfers {
			followRecord(&st.Transfers[i], forkAt, confirmed, spends)
		}
		appliedSPKs, deletedSPKs = s.applyPlacementPrune(st, tip, forkAt, spends, fundedSPKs, medianTime, wallNow, htlcSnaps, orderSnaps, liveSPKs, scanned)
		st.Transfers = pruneReleased(st.Transfers, tip)
		return nil
	}); err != nil {
		return err
	}
	committed = true
	if scanned {
		s.clearPlacementScanBackoff()
		s.recordPlacementScan(appliedSPKs, deletedSPKs, tip)
	}
	return nil
}

// followRecord brings one record up to the chain: a fork at or below its
// height or its release makes it pending again, and the blocks scanned from
// the fork settle it once more.
func followRecord(rec *store.TransferRecord, forkAt int64, confirmed map[string]int64, spends map[string]blockSpend) {
	if forkAt >= 0 && rec.Height >= forkAt {
		rec.Height = -1
	}
	if forkAt >= 0 && rec.Released >= forkAt {
		rec.Released = 0
	}
	if h, ok := confirmed[rec.Txid]; ok {
		rec.Height, rec.Released = h, 0
	}
	settleBySpends(rec, spends)
}

// pruneReleased drops released records once their release is deeper than any
// fork the follower can see (recentBlockWindow).
func pruneReleased(recs []store.TransferRecord, tip int64) []store.TransferRecord {
	kept := recs[:0]
	for _, rec := range recs {
		if rec.Released > 0 && rec.Released <= tip-recentBlockWindow {
			continue
		}
		kept = append(kept, rec)
	}
	return kept
}

type blockSpend struct {
	txid    string
	height  int64
	witness int // items in the spending input's witness
}

// htlcClaimWitness is the size of an HTLC claim's witness: policy signature,
// buyer signature, secret, leaf and control block. A refund has two items, a
// claw four.
const htlcClaimWitness = 5

// settleBySpends reads what the newly scanned blocks did to an unconfirmed
// record's inputs.
//   - An HTLC claim record: the HTLC's outpoint spent by a claim is that claim,
//     counted at its height whichever co-signed claim it was (#65: a
//     superseded claim mined); spent by the refund or a claw, nothing moved
//     from the seller, and the record is released.
//   - Any other record: one of its inputs spent by another transaction makes
//     it impossible, and it is released. Until then it counts: a signature
//     never expires (#65).
//
// A released record keeps the height of the spend that released it, so a
// fork that undoes that spend makes it pending again (followRecord).
func settleBySpends(rec *store.TransferRecord, spends map[string]blockSpend) {
	if rec.Height >= 0 || rec.Released > 0 {
		return
	}
	if rec.Kind == "htlc-claim" {
		if sp, ok := spends[rec.ID]; ok {
			if sp.witness == htlcClaimWitness {
				rec.Height, rec.Txid = sp.height, sp.txid
			} else {
				rec.Released = sp.height
			}
		}
		return
	}
	for _, in := range rec.Inputs {
		if sp, ok := spends[in]; ok && sp.txid != rec.Txid {
			rec.Released = sp.height
			return
		}
	}
}

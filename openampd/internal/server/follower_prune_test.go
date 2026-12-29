package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/ConcatenaLabs/openamp/openampd/internal/rpc"
	"github.com/ConcatenaLabs/openamp/openampd/internal/store"
)

type fakeFollowerNode struct {
	mu           sync.Mutex
	tip          int64
	medianTime   int64
	hashes       map[int64]string
	prevHash     map[string]string   // block hash -> previousblockhash
	blockOutputs map[string][]string // block hash -> scriptPubKey hexes paid in that block
	unspents     map[string]rpc.ScanUnspent
	failInfo     bool
	failScan     bool
	scanUnsucc   bool        // return success:false without RPC error
	omitHash     bool        // omit getblock.hash to test fail-closed validation
	omitPrevHash bool        // omit getblock.previousblockhash to test fail-closed validation
	onGetBlock   func(int64) // optional hook executed during getblock(height)
	onScan       func()      // optional hook executed during scantxoutset before response
	onPostScan   func()      // optional hook executed on getbestblockhash after scantxoutset
	infoCalls    int
	scanCalls    int
	lastScanSPKs []string
}

func newFakeFollowerNode(tip, medianTime int64) *fakeFollowerNode {
	n := &fakeFollowerNode{
		tip:          tip,
		medianTime:   medianTime,
		hashes:       map[int64]string{},
		prevHash:     map[string]string{},
		blockOutputs: map[string][]string{},
		unspents:     map[string]rpc.ScanUnspent{},
	}
	n.setChain("aa", 0, tip)
	return n
}

func (n *fakeFollowerNode) setChain(tag string, from, to int64) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for h := from; h <= to; h++ {
		bh := fmt.Sprintf("%s%062x", tag, h)
		if h > 0 {
			n.prevHash[bh] = n.hashes[h-1]
		}
		n.hashes[h] = bh
	}
	for h := range n.hashes {
		if h > to {
			delete(n.hashes, h)
		}
	}
	n.tip = to
}

func (n *fakeFollowerNode) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     any               `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		n.mu.Lock()
		defer n.mu.Unlock()
		writeRes := func(res any) {
			_ = json.NewEncoder(w).Encode(map[string]any{"result": res, "error": nil, "id": req.ID})
		}
		writeErr := func(code int, msg string) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"result": nil,
				"error":  map[string]any{"code": code, "message": msg},
				"id":     req.ID,
			})
		}
		switch req.Method {
		case "getblockcount":
			writeRes(n.tip)
		case "getbestblockhash":
			if n.onPostScan != nil {
				hook := n.onPostScan
				n.onPostScan = nil
				n.mu.Unlock()
				hook()
				n.mu.Lock()
			}
			writeRes(n.hashes[n.tip])
		case "getblockhash":
			var h int64
			_ = json.Unmarshal(req.Params[0], &h)
			if h < 0 || h > n.tip {
				writeErr(-8, "Block height out of range")
				return
			}
			hash, ok := n.hashes[h]
			if !ok {
				writeErr(-8, "Block height out of range")
				return
			}
			writeRes(hash)
		case "getblock":
			var hash string
			_ = json.Unmarshal(req.Params[0], &hash)
			var txs []any
			matchedH := int64(-1)
			for h, bh := range n.hashes {
				if bh == hash {
					matchedH = h
					break
				}
			}
			for i, spk := range n.blockOutputs[hash] {
				txs = append(txs, map[string]any{
					"txid": fmt.Sprintf("cc%060x%02x", max(matchedH, 0), i),
					"vin":  []any{},
					"vout": []any{map[string]any{"scriptPubKey": map[string]any{"hex": spk}}},
				})
			}
			respHash := hash
			if n.omitHash {
				respHash = ""
			}
			prev := n.prevHash[hash]
			if n.omitPrevHash {
				prev = ""
			}
			if n.onGetBlock != nil {
				hook := n.onGetBlock
				n.mu.Unlock()
				hook(matchedH)
				n.mu.Lock()
			}
			writeRes(map[string]any{"hash": respHash, "previousblockhash": prev, "tx": txs})
		case "getblockchaininfo":
			n.infoCalls++
			if n.failInfo {
				writeErr(-1, "node busy")
				return
			}
			writeRes(map[string]any{
				"blocks":        n.tip,
				"bestblockhash": n.hashes[n.tip],
				"mediantime":    n.medianTime,
			})
		case "scantxoutset":
			n.scanCalls++
			if n.failScan {
				writeErr(-1, "utxo scan failed")
				return
			}
			if n.onScan != nil {
				hook := n.onScan
				n.onScan = nil
				n.mu.Unlock()
				hook()
				n.mu.Lock()
			}
			var descs []string
			if len(req.Params) >= 2 {
				_ = json.Unmarshal(req.Params[1], &descs)
			}
			n.lastScanSPKs = nil
			var out []rpc.ScanUnspent
			for _, d := range descs {
				if len(d) > 5 && d[:4] == "raw(" && d[len(d)-1] == ')' {
					spk := d[4 : len(d)-1]
					n.lastScanSPKs = append(n.lastScanSPKs, spk)
					if u, ok := n.unspents[spk]; ok {
						out = append(out, u)
					}
				}
			}
			writeRes(map[string]any{
				"success":   !n.scanUnsucc,
				"bestblock": n.hashes[n.tip],
				"height":    n.tip,
				"unspents":  out,
			})
		case "listunspent":
			writeRes([]any{})
		case "getfeeexchangerates":
			writeRes(map[string]uint64{oa4FeeID: 100000000})
		case "decodescript":
			writeRes(map[string]any{"address": "sqtestaddr"})
		case "createblindedaddress":
			writeRes("tsqb-test-conf")
		case "createwallet", "loadwallet", "importaddress", "importblindingkey", "rescanblockchain":
			writeRes(nil)
		default:
			writeErr(-32601, "unknown method "+req.Method)
		}
	})
}

func newFollowerTestServer(t *testing.T, node *fakeFollowerNode, wall time.Time) (*Server, *store.Store, *time.Time) {
	t.Helper()
	ts := httptest.NewServer(node.handler())
	t.Cleanup(ts.Close)
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cli, err := rpc.New(ts.URL, "u:p")
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{}, st, cli, cli)
	if err != nil {
		t.Fatal(err)
	}
	now := wall
	s.clock = func() time.Time { return now }
	return s, st, &now
}

func TestFollowTickPrunesExpiredEmptyHTLCAndGatedOrder(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	node := newFakeFollowerNode(200, t0.Unix())
	s, st, now := newFollowerTestServer(t, node, t0)

	expired := uint32(t0.Add(-time.Hour).Unix())
	active := uint32(t0.Add(time.Hour).Unix())
	const (
		htlcExpSPK     = "5120" + "1111111111111111111111111111111111111111111111111111111111111111"
		htlcActSPK     = "5120" + "2222222222222222222222222222222222222222222222222222222222222222"
		htlcLiveSPK    = "5120" + "3333333333333333333333333333333333333333333333333333333333333333"
		orderExpSPK    = "5120" + "4444444444444444444444444444444444444444444444444444444444444444"
		orderPendSPK   = "5120" + "5555555555555555555555555555555555555555555555555555555555555555"
		htlcTwinSPK    = "5120" + "6666666666666666666666666666666666666666666666666666666666666666"
		htlcLegacyTwin = "5120" + "7777777777777777777777777777777777777777777777777777777777777777"
		htlcPeerSPK    = "5120" + "8888888888888888888888888888888888888888888888888888888888888888"
	)

	node.unspents[htlcLiveSPK] = rpc.ScanUnspent{TxID: "live1", Vout: 0, ScriptPubKey: htlcLiveSPK, Amount: 1, Asset: "aa"}

	if err := st.Update(func(x *store.State) error {
		x.Height = 199
		// s5a and s5b share the same enclave key (enclave peers).
		x.Users["s5a"] = &store.User{AID: "s5a", Pubkeys: []string{"02" + "9999999999999999999999999999999999999999999999999999999999999999"}}
		x.Users["s5b"] = &store.User{AID: "s5b", Pubkeys: []string{"02" + "9999999999999999999999999999999999999999999999999999999999999999"}}
		x.HTLCs[htlcExpSPK] = &store.HTLC{SPK: htlcExpSPK, Asset: "aa", SellerAID: "s1", BuyerAID: "b", TSeq: expired, LockTxid: "lock-exp"}
		x.HTLCs[htlcActSPK] = &store.HTLC{SPK: htlcActSPK, Asset: "aa", SellerAID: "s1", BuyerAID: "b", TSeq: active, LockTxid: "lock-act"}
		x.HTLCs[htlcLiveSPK] = &store.HTLC{SPK: htlcLiveSPK, Asset: "aa", SellerAID: "s2", BuyerAID: "b", TSeq: expired, LockTxid: "lock-live"}
		x.HTLCs[htlcTwinSPK] = &store.HTLC{SPK: htlcTwinSPK, Asset: "aa", SellerAID: "s3", BuyerAID: "b", TSeq: expired, LockTxid: "lock-twin-2", ExtraLockTxids: []string{"lock-twin-1"}}
		x.HTLCs[htlcLegacyTwin] = &store.HTLC{SPK: htlcLegacyTwin, Asset: "aa", SellerAID: "s4", BuyerAID: "b", TSeq: expired, LockTxid: "lock-leg-2"}
		x.HTLCs[htlcPeerSPK] = &store.HTLC{SPK: htlcPeerSPK, Asset: "aa", SellerAID: "s5a", BuyerAID: "b", TSeq: expired, LockTxid: "lock-peer-1"}
		x.GatedOrders[orderExpSPK] = &store.GatedOrder{SPK: orderExpSPK, Asset: "aa", MakerAID: "m1", Expiry: expired, LockTxid: "order-exp"}
		x.GatedOrders[orderPendSPK] = &store.GatedOrder{SPK: orderPendSPK, Asset: "aa", MakerAID: "m2", Expiry: expired, LockTxid: "order-pend"}
		x.Transfers = []store.TransferRecord{
			{Txid: "lock-exp", Asset: "aa", SenderAID: "s1", Height: 150},
			{Txid: "lock-live", Asset: "aa", SenderAID: "s2", Height: 150},
			{Txid: "lock-twin-2", Asset: "aa", SenderAID: "s3", Height: 150},
			{Txid: "lock-twin-1", Asset: "aa", SenderAID: "s3", Height: -1},
			{Txid: "lock-leg-2", Asset: "aa", SenderAID: "s4", Height: 150},
			{Txid: "lock-leg-1", Asset: "aa", SenderAID: "s4", Height: -1},
			{Txid: "lock-peer-1", Asset: "aa", SenderAID: "s5a", Height: 150},
			{Txid: "lock-peer-2", Asset: "aa", SenderAID: "s5b", Height: -1},
			{Txid: "order-exp", Asset: "aa", SenderAID: "m1", Height: 150},
			{Txid: "order-pend", Asset: "aa", SenderAID: "m2", Height: -1},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if err := s.followTick(); err != nil {
		t.Fatalf("tick 200: %v", err)
	}
	st.View(func(x *store.State) {
		if got := x.HTLCs[htlcExpSPK].EmptyAt; got != 200 {
			t.Fatalf("htlcExp EmptyAt = %d, want 200", got)
		}
		if got := x.GatedOrders[orderExpSPK].EmptyAt; got != 200 {
			t.Fatalf("orderExp EmptyAt = %d, want 200", got)
		}
		for _, spk := range []string{htlcLiveSPK, htlcActSPK, htlcTwinSPK, htlcLegacyTwin, htlcPeerSPK} {
			if got := x.HTLCs[spk].EmptyAt; got != 0 {
				t.Fatalf("HTLC %s EmptyAt = %d, want 0", spk, got)
			}
		}
		if got := x.GatedOrders[orderPendSPK].EmptyAt; got != 0 {
			t.Fatalf("orderPend EmptyAt = %d, want 0", got)
		}
	})
	if node.scanCalls != 1 {
		t.Fatalf("scanCalls after tick 200 = %d, want 1", node.scanCalls)
	}

	// Throttled for < placementRescanBlocks.
	node.setChain("aa", 201, 205)
	if err := s.followTick(); err != nil {
		t.Fatalf("tick 205: %v", err)
	}
	if node.scanCalls != 1 {
		t.Fatalf("scanCalls at tick 205 = %d, want 1", node.scanCalls)
	}

	// At height 299 (< EmptyAt + 100), records survive.
	node.setChain("aa", 206, 299)
	if err := s.followTick(); err != nil {
		t.Fatalf("tick 299: %v", err)
	}
	st.View(func(x *store.State) {
		if _, ok := x.HTLCs[htlcExpSPK]; !ok {
			t.Fatal("htlcExp pruned too early at 299")
		}
		if _, ok := x.GatedOrders[orderExpSPK]; !ok {
			t.Fatal("orderExp pruned too early at 299")
		}
	})

	// At height 300 (EmptyAt + 100), final scan confirms empty -> pruned.
	node.setChain("aa", 300, 300)
	*now = t0.Add(2 * time.Minute)
	if err := s.followTick(); err != nil {
		t.Fatalf("tick 300: %v", err)
	}
	st.View(func(x *store.State) {
		if _, ok := x.HTLCs[htlcExpSPK]; ok {
			t.Fatal("htlcExp was not pruned at 300")
		}
		if _, ok := x.GatedOrders[orderExpSPK]; ok {
			t.Fatal("orderExp was not pruned at 300")
		}
		for _, spk := range []string{htlcActSPK, htlcLiveSPK, htlcTwinSPK, htlcLegacyTwin, htlcPeerSPK} {
			if _, ok := x.HTLCs[spk]; !ok {
				t.Fatalf("HTLC %s was erroneously pruned", spk)
			}
		}
		if _, ok := x.GatedOrders[orderPendSPK]; !ok {
			t.Fatal("orderPend was erroneously pruned")
		}
	})
	// Pruned scripts must NOT remain in placementScannedAt.
	s.placementScanMu.Lock()
	_, expInCache := s.placementScannedAt[htlcExpSPK]
	_, ordInCache := s.placementScannedAt[orderExpSPK]
	s.placementScanMu.Unlock()
	if expInCache || ordInCache {
		t.Fatalf("pruned SPKs remained in placementScannedAt: htlc=%v order=%v", expInCache, ordInCache)
	}

	// Refund htlcLiveSPK and release all pending lock txs; after recentBlockWindow blocks they prune too.
	node.mu.Lock()
	delete(node.unspents, htlcLiveSPK)
	node.mu.Unlock()
	if err := st.Update(func(x *store.State) error {
		for i := range x.Transfers {
			switch x.Transfers[i].Txid {
			case "lock-twin-1", "lock-leg-1", "lock-peer-2", "order-pend":
				x.Transfers[i].Released = 305
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	node.setChain("aa", 301, 310)
	if err := s.followTick(); err != nil {
		t.Fatalf("tick 310: %v", err)
	}
	node.setChain("aa", 311, 410)
	if err := s.followTick(); err != nil {
		t.Fatalf("tick 410: %v", err)
	}
	st.View(func(x *store.State) {
		for _, spk := range []string{htlcLiveSPK, htlcTwinSPK, htlcLegacyTwin, htlcPeerSPK} {
			if _, ok := x.HTLCs[spk]; ok {
				t.Fatalf("HTLC %s not pruned after refund/release + recentBlockWindow", spk)
			}
		}
		if _, ok := x.GatedOrders[orderPendSPK]; ok {
			t.Fatal("orderPend not pruned after lock released + recentBlockWindow")
		}
		if _, ok := x.HTLCs[htlcActSPK]; !ok {
			t.Fatal("active HTLC must remain until its TSeq passes")
		}
	})
}

func TestFollowTickPlacementPruneReorgFundedMidScanAndPostScanTipChange(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	node := newFakeFollowerNode(200, t0.Unix())
	s, st, now := newFollowerTestServer(t, node, t0)

	expired := uint32(t0.Add(-time.Hour).Unix())
	const (
		reorgSPK    = "5120" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		reappearSPK = "5120" + "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		fundedSPK   = "5120" + "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	)
	if err := st.Update(func(x *store.State) error {
		x.Height = 199
		x.HTLCs[reorgSPK] = &store.HTLC{SPK: reorgSPK, Asset: "aa", SellerAID: "s1", BuyerAID: "b", TSeq: expired, LockTxid: "tx-reorg"}
		x.GatedOrders[reappearSPK] = &store.GatedOrder{SPK: reappearSPK, Asset: "aa", MakerAID: "m1", Expiry: expired, LockTxid: "tx-reappear"}
		x.GatedOrders[fundedSPK] = &store.GatedOrder{SPK: fundedSPK, Asset: "aa", MakerAID: "m2", Expiry: expired, LockTxid: "tx-funded"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Mark all three empty at 200.
	if err := s.followTick(); err != nil {
		t.Fatalf("tick 200: %v", err)
	}
	// Fork at height 195 (below EmptyAt=200): EmptyAt resets to 250.
	node.setChain("bb", 195, 250)
	if err := s.followTick(); err != nil {
		t.Fatalf("tick 250 fork: %v", err)
	}
	st.View(func(x *store.State) {
		if got := x.HTLCs[reorgSPK].EmptyAt; got != 250 {
			t.Fatalf("after fork at 195->250, reorgSPK EmptyAt = %d, want 250", got)
		}
	})

	// Intervening funding to fundedSPK in block 280 EVEN WHEN scantxoutset fails:
	// followTick must reset fundedSPK.EmptyAt to 0 immediately.
	node.setChain("bb", 251, 300)
	node.mu.Lock()
	node.blockOutputs[node.hashes[280]] = []string{fundedSPK}
	node.failScan = true
	node.mu.Unlock()
	if err := s.followTick(); err != nil {
		t.Fatalf("tick 300 funded+failScan: %v", err)
	}
	st.View(func(x *store.State) {
		if got := x.GatedOrders[fundedSPK].EmptyAt; got != 0 {
			t.Fatalf("fundedSPK EmptyAt = %d, want 0 (cleared by fundedSPKs even when scan failed)", got)
		}
	})
	node.mu.Lock()
	node.failScan = false
	node.mu.Unlock()
	*now = now.Add(time.Minute) // clear failure backoff

	// Same-height reorg during block scan (between getblock and recent loop):
	// followTick must return an error without overwriting st.RecentBlocks or pruning.
	var prevRecent []string
	st.View(func(x *store.State) { prevRecent = append([]string(nil), x.RecentBlocks...) })
	node.mu.Lock()
	node.onGetBlock = func(h int64) {
		node.mu.Lock()
		node.onGetBlock = nil
		node.mu.Unlock()
		node.setChain("cc", 295, 350)
	}
	node.mu.Unlock()
	node.setChain("bb", 301, 350)
	if err := s.followTick(); err == nil {
		t.Fatal("expected error on mid-tick same-height reorg during getblock, got nil")
	}
	st.View(func(x *store.State) {
		if x.Height != 300 || !reflect.DeepEqual(x.RecentBlocks, prevRecent) {
			t.Fatalf("mid-tick reorg mutated persisted height/RecentBlocks: height=%d", x.Height)
		}
		if _, ok := x.HTLCs[reorgSPK]; !ok {
			t.Fatal("reorgSPK pruned during aborted mid-tick reorg")
		}
	})

	// Next tick on branch cc detects fork at 295 (which is > 250).
	// Simulate a same-height reorg AFTER scantxoutset returns (on getbestblockhash):
	// followTick must abort with error so stale cc350 state is NOT committed.
	node.mu.Lock()
	node.unspents[reappearSPK] = rpc.ScanUnspent{TxID: "late-utxo", Vout: 0, ScriptPubKey: reappearSPK, Amount: 1, Asset: "aa"}
	node.onPostScan = func() { node.setChain("dd", 350, 350) }
	node.mu.Unlock()
	if err := s.followTick(); err == nil {
		t.Fatal("expected error when chain reorgs during/after placement scan, got nil")
	}
	st.View(func(x *store.State) {
		if x.Height != 300 || !reflect.DeepEqual(x.RecentBlocks, prevRecent) {
			t.Fatalf("post-scan reorg mutated persisted height/RecentBlocks: height=%d", x.Height)
		}
		if _, ok := x.HTLCs[reorgSPK]; !ok {
			t.Fatal("reorgSPK pruned despite post-scan tip change")
		}
	})

	// Next tick on stable dd branch at 351 (after backoff): reorgSPK prunes (250 <= 351-100),
	// reappearSPK stays with EmptyAt=0 (UTXO present), fundedSPK marks EmptyAt=351 (restarted).
	*now = now.Add(time.Minute)
	node.setChain("dd", 351, 351)
	if err := s.followTick(); err != nil {
		t.Fatalf("tick 351 stable: %v", err)
	}
	st.View(func(x *store.State) {
		if _, ok := x.HTLCs[reorgSPK]; ok {
			t.Fatal("reorgSPK not pruned at stable tip 351")
		}
		o, ok := x.GatedOrders[reappearSPK]
		if !ok || o.EmptyAt != 0 {
			t.Fatalf("reappearSPK = %+v (ok=%v), want kept with EmptyAt=0", o, ok)
		}
		f, ok := x.GatedOrders[fundedSPK]
		if !ok || f.EmptyAt != 351 {
			t.Fatalf("fundedSPK = %+v (ok=%v), want kept with EmptyAt=351", f, ok)
		}
	})
}

func TestFollowTickTemporaryReorgDuringLongCatchupRejected(t *testing.T) {
	// Catch up >100 blocks (100 -> 300) and inject a temporary A -> B -> A switch
	// entirely below the final recent window (heights 120..180): previousblockhash
	// continuity must abort the tick so no mixed-chain state commits.
	t0 := time.Unix(1_800_000_000, 0)
	node := newFakeFollowerNode(300, t0.Unix())
	s, st, _ := newFollowerTestServer(t, node, t0)

	if err := st.Update(func(x *store.State) error {
		x.Height = 100
		x.RecentBlocks = []string{node.hashes[100]}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	node.mu.Lock()
	node.onGetBlock = func(h int64) {
		switch h {
		case 120:
			node.setChain("bb", 120, 300)
		case 180:
			node.setChain("aa", 120, 300)
		}
	}
	node.mu.Unlock()
	if err := s.followTick(); err == nil {
		t.Fatal("expected parent-hash continuity error on temporary A->B->A reorg during long catch-up, got nil")
	}
	st.View(func(x *store.State) {
		if x.Height != 100 {
			t.Fatalf("Height mutated on mixed-chain catch-up: got %d, want 100", x.Height)
		}
	})

	// Missing getblock.hash and missing previousblockhash must both fail closed.
	node.mu.Lock()
	node.onGetBlock = nil
	node.omitHash = true
	node.mu.Unlock()
	if err := s.followTick(); err == nil {
		t.Fatal("expected error when getblock omits hash, got nil")
	}
	node.mu.Lock()
	node.omitHash = false
	node.omitPrevHash = true
	node.mu.Unlock()
	if err := s.followTick(); err == nil {
		t.Fatal("expected error when getblock omits previousblockhash, got nil")
	}
}

func TestFollowTickPureTipRetreatInvalidatesOrphanedTransfersAndBlocksPruning(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	node := newFakeFollowerNode(300, t0.Unix())
	s, st, now := newFollowerTestServer(t, node, t0)

	expired := uint32(t0.Add(-time.Hour).Unix())
	const (
		confirmedLockSPK = "5120" + "1212121212121212121212121212121212121212121212121212121212121212"
		releasedLockSPK  = "5120" + "3434343434343434343434343434343434343434343434343434343434343434"
	)
	if err := st.Update(func(x *store.State) error {
		x.Height = 299
		x.HTLCs[confirmedLockSPK] = &store.HTLC{SPK: confirmedLockSPK, Asset: "aa", SellerAID: "s1", BuyerAID: "b", TSeq: expired, LockTxid: "tx-conf"}
		x.GatedOrders[releasedLockSPK] = &store.GatedOrder{SPK: releasedLockSPK, Asset: "aa", MakerAID: "m1", Expiry: expired, LockTxid: "tx-rel"}
		x.Transfers = []store.TransferRecord{
			{Txid: "tx-conf", Asset: "aa", SenderAID: "s1", Height: 295},
			{Txid: "tx-rel", Asset: "aa", SenderAID: "m1", Height: -1, Released: 295},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Tick at 300 records RecentBlocks for 201..300 and marks both EmptyAt=300.
	if err := s.followTick(); err != nil {
		t.Fatalf("tick 300: %v", err)
	}

	// Pure tip retreat along the same prefix (300 -> 290):
	// forkAt must be set to 291, restoring tx-conf Height=-1 and tx-rel Released=0,
	// and clearing EmptyAt on both placements!
	node.setChain("aa", 0, 290)
	if err := s.followTick(); err != nil {
		t.Fatalf("tick 290 retreat: %v", err)
	}
	st.View(func(x *store.State) {
		for _, tr := range x.Transfers {
			if tr.Height >= 0 || tr.Released != 0 {
				t.Fatalf("orphaned transfer %s not unconfirmed/unreleased after retreat to 290: %+v", tr.Txid, tr)
			}
		}
		if x.HTLCs[confirmedLockSPK].EmptyAt != 0 || x.GatedOrders[releasedLockSPK].EmptyAt != 0 {
			t.Fatalf("EmptyAt not cleared after retreat: htlc=%d order=%d",
				x.HTLCs[confirmedLockSPK].EmptyAt, x.GatedOrders[releasedLockSPK].EmptyAt)
		}
	})

	// Replacement branch advances 100 blocks to 390 without mining or releasing either lock:
	// both placements MUST remain protected because both lock txs are pending again!
	node.setChain("ee", 291, 390)
	*now = now.Add(2 * time.Minute)
	if err := s.followTick(); err != nil {
		t.Fatalf("tick 390 replacement: %v", err)
	}
	st.View(func(x *store.State) {
		if _, ok := x.HTLCs[confirmedLockSPK]; !ok {
			t.Fatal("confirmedLockSPK pruned after retreat restored its lock tx to pending")
		}
		if _, ok := x.GatedOrders[releasedLockSPK]; !ok {
			t.Fatal("releasedLockSPK pruned after retreat restored its lock tx to pending")
		}
	})
}

func TestFollowTickPlacementPruneClockBoundariesAndRPCFailures(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	deadline := uint32(t0.Unix())
	node := newFakeFollowerNode(200, int64(deadline))
	s, st, now := newFollowerTestServer(t, node, t0)

	const spk = "5120" + "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	if err := st.Update(func(x *store.State) error {
		x.Height = 199
		x.HTLCs[spk] = &store.HTLC{SPK: spk, Asset: "aa", SellerAID: "s", BuyerAID: "b", TSeq: deadline, LockTxid: "tx-mt"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.followTick(); err != nil {
		t.Fatalf("tick 200 eq wall: %v", err)
	}
	if node.infoCalls != 0 || node.scanCalls != 0 {
		t.Fatalf("expected 0 calls at wallNow==deadline, got info=%d scan=%d", node.infoCalls, node.scanCalls)
	}

	// Wall clock past deadline, mediantime still equal to deadline -> still must not scan.
	*now = t0.Add(time.Minute)
	node.setChain("aa", 201, 201)
	if err := s.followTick(); err != nil {
		t.Fatalf("tick 201 eq mediantime: %v", err)
	}
	if node.scanCalls != 0 {
		t.Fatalf("scanCalls = %d, want 0 when mediantime == deadline", node.scanCalls)
	}

	// getblockchaininfo failure: followTick still advances Height safely.
	node.mu.Lock()
	node.medianTime = int64(deadline) + 60
	node.failInfo = true
	node.mu.Unlock()
	node.setChain("aa", 202, 202)
	if err := s.followTick(); err != nil {
		t.Fatalf("tick 202 failing info: %v", err)
	}
	st.View(func(x *store.State) {
		if x.Height != 202 || x.HTLCs[spk].EmptyAt != 0 {
			t.Fatalf("unexpected state after failInfo: height=%d htlc=%+v", x.Height, x.HTLCs[spk])
		}
	})

	// Backoff suppresses immediate retry within placementScanRetryBackoff.
	node.mu.Lock()
	node.failInfo = false
	node.mu.Unlock()
	prevInfo := node.infoCalls
	node.setChain("aa", 203, 203)
	if err := s.followTick(); err != nil {
		t.Fatalf("tick 203 during backoff: %v", err)
	}
	if node.infoCalls != prevInfo {
		t.Fatalf("expected backoff to suppress immediate retry, infoCalls %d -> %d", prevInfo, node.infoCalls)
	}

	// After backoff, scantxoutset returning success:false without RPC error must be rejected.
	*now = now.Add(time.Minute)
	node.mu.Lock()
	node.scanUnsucc = true
	node.mu.Unlock()
	node.setChain("aa", 204, 204)
	if err := s.followTick(); err != nil {
		t.Fatalf("tick 204 scan success=false: %v", err)
	}
	st.View(func(x *store.State) {
		if x.Height != 204 || x.HTLCs[spk].EmptyAt != 0 {
			t.Fatalf("unexpected state after success=false: height=%d htlc=%+v", x.Height, x.HTLCs[spk])
		}
	})

	// Same-height reorg during scantxoutset must abort the tick without advancing Height or EmptyAt.
	*now = now.Add(time.Minute)
	node.mu.Lock()
	node.scanUnsucc = false
	node.onScan = func() { node.setChain("ff", 205, 205) }
	node.mu.Unlock()
	node.setChain("aa", 205, 205)
	if err := s.followTick(); err == nil {
		t.Fatal("expected error on mid-scan same-height reorg, got nil")
	}
	st.View(func(x *store.State) {
		if x.Height != 204 || x.HTLCs[spk].EmptyAt != 0 {
			t.Fatalf("unexpected state after mid-scan same-height reorg: height=%d htlc=%+v", x.Height, x.HTLCs[spk])
		}
	})
}

func TestMergeLockTxidsAndReleaseClearsEmptyAt(t *testing.T) {
	got := mergeLockTxids("tx3", "tx2", []string{"tx1", "tx3", "", "tx1"})
	want := []string{"tx2", "tx1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("mergeLockTxids = %v, want %v", got, want)
	}

	t0 := time.Unix(1_800_000_000, 0)
	node := newFakeFollowerNode(200, t0.Unix())
	s, st, _ := newFollowerTestServer(t, node, t0)

	prevH := &store.HTLC{SPK: "h1", Asset: "aa", LockTxid: "tx1", EmptyAt: 200}
	prevO := &store.GatedOrder{SPK: "o1", Asset: "aa", LockTxid: "tx1", EmptyAt: 200}
	if err := st.Update(func(x *store.State) error {
		x.HTLCs["h1"] = &store.HTLC{SPK: "h1", Asset: "aa", LockTxid: "tx2", ExtraLockTxids: []string{"tx1"}}
		x.GatedOrders["o1"] = &store.GatedOrder{SPK: "o1", Asset: "aa", LockTxid: "tx2", ExtraLockTxids: []string{"tx1"}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	s.releaseWithPlacements(nil, map[string]*store.HTLC{"h1": prevH}, map[string]*store.GatedOrder{"o1": prevO})
	st.View(func(x *store.State) {
		if x.HTLCs["h1"].LockTxid != "tx1" || x.HTLCs["h1"].EmptyAt != 0 {
			t.Fatalf("restored HTLC = %+v, want LockTxid=tx1 EmptyAt=0", x.HTLCs["h1"])
		}
		if x.GatedOrders["o1"].LockTxid != "tx1" || x.GatedOrders["o1"].EmptyAt != 0 {
			t.Fatalf("restored GatedOrder = %+v, want LockTxid=tx1 EmptyAt=0", x.GatedOrders["o1"])
		}
	})
	if prevH.EmptyAt != 200 || prevO.EmptyAt != 200 {
		t.Fatal("releaseWithPlacements mutated caller's prev snapshot in place")
	}
}

func TestFollowTickZeroExtraRPCsWhenNoExpiredPlacements(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	node := newFakeFollowerNode(200, t0.Unix())
	s, st, _ := newFollowerTestServer(t, node, t0)

	active := uint32(t0.Add(time.Hour).Unix())
	const spk = "5120" + "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	if err := st.Update(func(x *store.State) error {
		x.Height = 199
		x.HTLCs[spk] = &store.HTLC{SPK: spk, Asset: "aa", SellerAID: "s", BuyerAID: "b", TSeq: active, LockTxid: "tx-active"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.followTick(); err != nil {
		t.Fatalf("tick 200: %v", err)
	}
	if node.infoCalls != 0 || node.scanCalls != 0 {
		t.Fatalf("expected 0 info/scan calls for active placement, got info=%d scan=%d", node.infoCalls, node.scanCalls)
	}
}

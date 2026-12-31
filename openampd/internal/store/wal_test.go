package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func mustOpen(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func writeFile(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func update(t *testing.T, s *Store, fn func(*State)) {
	t.Helper()
	if err := s.Update(func(st *State) error {
		fn(st)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func stateJSON(t *testing.T, s *Store) string {
	t.Helper()
	data, err := json.Marshal(s.state)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestLegacyStateAndReplay(t *testing.T) {
	dir := t.TempDir()
	doc := []byte(`{"users":{"u":{"aid":"u","pubkeys":["ABC"]}},"assets":{},"height":3,"log_seq":7,"log_head":"prior"}`)
	path := filepath.Join(dir, "state.json")
	writeFile(t, path, doc)
	s := mustOpen(t, dir)
	if !bytes.Equal(doc, readFile(t, path)) || s.state.Height != 3 || owner(t, s, "abc") != "u" {
		t.Fatal("legacy state changed on open")
	}
	update(t, s, func(st *State) {
		st.Users["u"].Pubkeys[0] = "XYZ"
		st.Height = 0
		st.PendingTransfers["p"] = &PendingTransfer{ID: "p"}
		st.Transfers = []TransferRecord{approvalRecord(1), approvalRecord(2)}
		st.RecentBlocks = []string{"a", "b"}
	})
	head, err := s.AppendLog("decision", 123)
	if err != nil {
		t.Fatal(err)
	}
	s = mustOpen(t, dir)
	if s.state.LogSeq != 8 || s.state.LogHead != head || s.state.Height != 0 ||
		owner(t, s, "xyz") != "u" || owner(t, s, "abc") != "" || s.state.PendingTransfers["p"] == nil {
		t.Fatalf("replayed state: %s", stateJSON(t, s))
	}
	update(t, s, func(st *State) {
		delete(st.PendingTransfers, "p")
		st.Transfers = st.Transfers[1:]
		st.Transfers[0].Recipients["new"] = ^uint64(0)
		st.RecentBlocks = nil
	})
	if got, want := stateJSON(t, mustOpen(t, dir)), stateJSON(t, s); got != want {
		t.Fatalf("replayed %s, want %s", got, want)
	}
}

func TestFailedUpdateRollsBack(t *testing.T) {
	s := seedApprovals(t, 1)
	update(t, s, func(st *State) {
		st.Users["u"] = &User{AID: "u", Pubkeys: []string{"abc"}}
		st.Assets["a"] = &Asset{Contract: json.RawMessage(`{ "n": 1 }`), Rules: Rules{HolderCapsByCategory: map[string]int{"x": 3}}}
		st.Snapshots["a"] = []*StoredSnapshot{{Canonical: json.RawMessage(`{"a":1}`)}}
		st.RecentBlocks = []string{"block"}
	})
	before := cloneState(s.state)
	wal := readFile(t, s.walPath())
	refused := errors.New("refused")
	err := s.Update(func(st *State) error {
		st.Assets["a"].Rules.HolderCapsByCategory["x"]++
		st.Assets["a"].Contract[0] = '!'
		st.Snapshots["a"][0].Canonical[0] = '!'
		st.Users["u"].Pubkeys[0] = "changed"
		st.Transfers[0].Inputs[0] = "changed"
		st.Transfers[0].Recipients["other"] = 100
		st.RecentBlocks[0] = "changed"
		st.Height = 10
		if err := st.AddUser(&User{AID: "v", Pubkeys: []string{"def"}}); err != nil {
			return err
		}
		return refused
	})
	if !errors.Is(err, refused) {
		t.Fatal(err)
	}
	if err := s.Update(func(st *State) error {
		st.Assets["a"].Contract = json.RawMessage("bad")
		return nil
	}); err == nil {
		t.Fatal("invalid JSON accepted")
	}
	before.indexPubkeys()
	if !reflect.DeepEqual(before, s.state) || !bytes.Equal(wal, readFile(t, s.walPath())) || owner(t, s, "def") != "" {
		t.Fatal("failed update leaked into memory, index or WAL")
	}
	if err := s.MarkReissue("r", "tx"); err != nil {
		t.Fatal(err)
	}
	if got, want := stateJSON(t, mustOpen(t, s.Dir())), stateJSON(t, s); got != want {
		t.Fatalf("after rollback got %s, want %s", got, want)
	}
}

func TestWALAppendFailure(t *testing.T) {
	s := mustOpen(t, t.TempDir())
	if err := os.Mkdir(s.walPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkReissue("r", "bad"); err == nil {
		t.Fatal("write to directory succeeded")
	}
	if _, ok := s.GetReissue("r"); ok {
		t.Fatal("failed write visible")
	}
	if _, err := s.AppendLog("bad", nil); err == nil || s.state.LogSeq != 0 || len(readFile(t, s.log)) != 0 {
		t.Fatal("orphaned transparency entry")
	}
	if err := os.Remove(s.walPath()); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkReissue("r", "good"); err != nil {
		t.Fatal(err)
	}
	if got, _ := mustOpen(t, s.Dir()).GetReissue("r"); got != "good" {
		t.Fatal(got)
	}
}

func checkDiscarded(t *testing.T, path string, want []byte) {
	t.Helper()
	files, err := filepath.Glob(path + ".discarded-*")
	if err != nil || len(files) != 1 {
		t.Fatalf("expected one sidecar for %s, got %v, error %v", path, files, err)
	}
	info, err := os.Stat(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("%s permissions %o, want 0600", files[0], info.Mode().Perm())
	}
	if got := readFile(t, files[0]); len(got) == 0 || !bytes.Equal(got, want) {
		t.Fatalf("%s contains %q, want %q", files[0], got, want)
	}
}

func TestTornWALTail(t *testing.T) {
	for _, damage := range []string{"short header", "short data", "checksum", "checksum after valid line"} {
		t.Run(damage, func(t *testing.T) {
			s := seedApprovals(t, 1)
			var prefix []byte
			if damage == "checksum after valid line" {
				if _, err := s.AppendLog("kept", nil); err != nil {
					t.Fatal(err)
				}
				prefix = readFile(t, s.log)
			}
			seq := s.state.LogSeq
			prev := readFile(t, s.walPath())
			if _, err := s.AppendLog("lost", nil); err != nil {
				t.Fatal(err)
			}
			lost := readFile(t, s.log)[len(prefix):]
			b := readFile(t, s.walPath())
			switch damage {
			case "short header":
				b = b[:len(prev)+3]
			case "short data":
				b = b[:len(b)-1]
			case "checksum", "checksum after valid line":
				b[len(b)-1] ^= 1
			}
			writeFile(t, s.walPath(), b)
			s = mustOpen(t, s.Dir())
			checkDiscarded(t, s.walPath(), b[len(prev):])
			checkDiscarded(t, s.log, lost)
			if !bytes.Equal(prev, readFile(t, s.walPath())) || s.state.LogSeq != seq || !bytes.Equal(prefix, readFile(t, s.log)) || len(s.state.Transfers) != 1 {
				t.Fatal("did not recover exactly the valid prefix")
			}
			if _, err := s.AppendLog("next", nil); err != nil {
				t.Fatal(err)
			}
			if mustOpen(t, s.Dir()).state.LogSeq != seq+1 {
				t.Fatal("append after recovery lost")
			}
		})
	}
}

func TestWALReplayRejectsInvalidSequence(t *testing.T) {
	for _, tc := range []struct {
		name        string
		sequences   []uint64
		missingBase bool
		wantErr     string
	}{
		{"sequence gap", []uint64{6, 8}, false, "WAL sequence gap"},
		{"does not follow snapshot", []uint64{7}, false, "WAL does not follow snapshot"},
		{"missing snapshot", []uint64{1}, true, "WAL without its base snapshot"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if !tc.missingBase {
				writeFile(t, filepath.Join(dir, "state.json"), []byte(`{"_wal":{"sequence":5}}`))
			}
			var wal []byte
			for _, seq := range tc.sequences {
				b, err := frame(transaction{Sequence: seq})
				if err != nil {
					t.Fatal(err)
				}
				wal = append(wal, b...)
			}
			path := filepath.Join(dir, "state.json.wal")
			writeFile(t, path, wal)
			if _, err := Open(dir); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Open returned %v, want %q", err, tc.wantErr)
			}
			if !bytes.Equal(readFile(t, path), wal) {
				t.Fatal("failed replay modified WAL")
			}
		})
	}
}

func TestMidFileCorruption(t *testing.T) {
	for _, offset := range []int{0, 8, 12, headerSize + 1} {
		s := seedApprovals(t, 1)
		update(t, s, func(st *State) { st.Height++ })
		b := readFile(t, s.walPath())
		b[offset] ^= 0x40
		writeFile(t, s.walPath(), b)
		if _, err := Open(s.Dir()); err == nil || !bytes.Equal(b, readFile(t, s.walPath())) {
			t.Fatalf("corruption at %d was accepted or modified", offset)
		}
	}
}

func TestTransparencyRecovery(t *testing.T) {
	s := mustOpen(t, t.TempDir())
	if _, err := s.AppendLog("prior", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.compact(); err != nil {
		t.Fatal(err)
	}
	base := readFile(t, s.log)
	head, err := s.AppendLog("next", "<line>\n")
	if err != nil {
		t.Fatal(err)
	}
	want := readFile(t, s.log)
	for _, damaged := range [][]byte{base, want[:len(want)-1], append(bytes.Clone(want), '!'), append(bytes.Clone(want[:len(want)-1]), '!')} {
		writeFile(t, s.log, damaged)
		s = mustOpen(t, s.Dir())
		if s.state.LogHead != head || !bytes.Equal(want, readFile(t, s.log)) {
			t.Fatal("log tail was not restored")
		}
	}
	writeFile(t, s.log, base[:len(base)-1])
	if _, err := Open(s.Dir()); err == nil {
		t.Fatal("missing checkpointed log prefix accepted")
	}
}

func TestCompactionAndInterruptedRollover(t *testing.T) {
	s := seedApprovals(t, 2)
	update(t, s, func(st *State) {
		st.Height = 45
		st.RecentBlocks = []string{"a", "b"}
		st.Users["u"] = &User{AID: "u", Pubkeys: []string{"pub"}}
		st.Assets["a"] = &Asset{ID: "a", Contract: json.RawMessage(`{"k":1}`)}
		st.Reissues["r"] = "tx"
		st.PendingTransfers["p"] = &PendingTransfer{ID: "p"}
		st.PendingReissues["pr"] = &PendingReissue{Txid: "pr"}
		st.Clawbacks["c"] = "sweep"
		st.Pledges = map[string]*Pledge{"l": {ID: "l"}}
		st.PendingClawbacks["pc"] = &PendingClawback{ID: "pc"}
		st.PendingDampIssuances["i"] = &PendingDampIssuance{ID: "i"}
		st.PendingDampPolicies["p"] = &PendingDampPolicy{ID: "p"}
		st.DampPolicies["d"] = "done"
		st.Snapshots["a"] = []*StoredSnapshot{{Hash: "hash"}}
		st.HTLCs["h"] = &HTLC{SPK: "h"}
		st.GatedOrders["g"] = &GatedOrder{SPK: "g"}
	})
	if _, err := s.AppendLog("first", 1); err != nil {
		t.Fatal(err)
	}
	want := stateJSON(t, s)
	s = mustOpen(t, s.Dir())
	if stateJSON(t, s) != want {
		t.Fatal("collection missing from replay")
	}
	oldWAL := readFile(t, s.walPath())
	// Simulate reaching the entry limit without a thousand syncs.
	s.walEntries = maxWALEntries - 1
	update(t, s, func(st *State) {
		st.Transfers[0].Height = 45
		delete(st.Users, "u")
		delete(st.PendingReissues, "pr")
	})
	want = stateJSON(t, s)
	if len(readFile(t, s.walPath())) != 0 || s.walEntries != 0 {
		t.Fatal("WAL did not roll over")
	}
	check := func() {
		t.Helper()
		s = mustOpen(t, s.Dir())
		if stateJSON(t, s) != want || owner(t, s, "pub") != "" {
			t.Fatalf("got %s, want %s", stateJSON(t, s), want)
		}
	}
	check()
	// Crash with the newer snapshot in place but stale WAL bytes remaining.
	writeFile(t, s.walPath(), oldWAL)
	check()
	update(t, s, func(st *State) { st.Height++ })
	want = stateJSON(t, s)
	preRename := readFile(t, s.path)
	preTruncate := readFile(t, s.walPath())
	if err := s.compact(); err != nil {
		t.Fatal(err)
	}
	postRename := readFile(t, s.path)
	writeFile(t, s.walPath(), preTruncate)
	writeFile(t, s.path, preRename)
	check()
	writeFile(t, s.path, postRename)
	check()
	update(t, s, func(st *State) { st.Transfers = st.Transfers[:1] })
	want = stateJSON(t, s)
	check()
}

func TestSupplyCapCheckpoint(t *testing.T) {
	s := mustOpen(t, t.TempDir())
	update(t, s, func(st *State) {
		st.Assets["a"] = &Asset{ID: "a", Entropy: "e", SupplyCap: &SupplyCap{Instance: json.RawMessage(`{"v":1}`)}}
	})
	var direct State
	if err := json.Unmarshal(readFile(t, s.path), &direct); err != nil || direct.Assets["a"].SupplyCap == nil {
		t.Fatal("supply cap instance unavailable to snapshot reader")
	}
	update(t, s, func(st *State) { st.Assets["a"].SupplyCap.Minted++ })
	if s.walEntries != 1 {
		t.Fatal("ordinary mint forced a checkpoint")
	}
}

func TestIncrementalApprovalWrites(t *testing.T) {
	for _, n := range []int{200, 5200} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			s := seedApprovals(t, n)
			if err := s.compact(); err != nil {
				t.Fatal(err)
			}
			before, err := os.Stat(s.path)
			if err != nil {
				t.Fatal(err)
			}
			for i := range 5 {
				update(t, s, func(st *State) {
					st.Transfers = append(st.Transfers, approvalRecord(n+i))
				})
				if _, err := s.AppendLog("cosign", strings.Repeat("x", 100)); err != nil {
					t.Fatal(err)
				}
			}
			after, err := os.Stat(s.path)
			if err != nil {
				t.Fatal(err)
			}
			if !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
				t.Fatal("approval rewrote snapshot")
			}
			wal := readFile(t, s.walPath())
			if len(wal) > 5*2048 || s.walEntries != 10 {
				t.Fatalf("five approvals produced %d bytes in %d records", len(wal), s.walEntries)
			}
			t.Logf("%d bytes per approval in WAL, %d byte snapshot unchanged", len(wal)/5, before.Size())
		})
	}
}

func TestCheckpointFailureKeepsCommittedWAL(t *testing.T) {
	s := seedApprovals(t, 1)
	// Block only the final rename. The WAL can still accept the update.
	saved := s.path + ".saved"
	if err := os.Rename(s.path, saved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(s.path, 0o700); err != nil {
		t.Fatal(err)
	}
	s.walEntries = maxWALEntries - 1
	update(t, s, func(st *State) { st.Height = 42 })
	if err := s.MarkReissue("uncommitted", "tx"); err == nil {
		t.Fatal("continued appending after repeated checkpoint failure")
	}
	if err := os.Remove(s.path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(saved, s.path); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		recovered := mustOpen(t, s.Dir())
		if recovered.state.Height != 42 || len(recovered.state.Transfers) != 1 || len(recovered.state.Reissues) != 0 {
			t.Fatalf("unexpected recovered state %s", stateJSON(t, recovered))
		}
	}
	check()
	update(t, s, func(st *State) { st.RecentBlocks = []string{"next"} })
	if s.walEntries != 1 || s.needsSnapshot {
		t.Fatal("checkpoint was not retried")
	}
	check()
}

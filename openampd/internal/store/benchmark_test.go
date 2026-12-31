package store

import (
	"fmt"
	"strings"
	"testing"
)

func approvalRecord(i int) TransferRecord {
	id := fmt.Sprintf("%064x", i)
	return TransferRecord{
		Txid: id, Asset: strings.Repeat("a", 64), SenderAID: strings.Repeat("b", 40),
		Atoms: 10, Height: -1, Inputs: []string{id + ":0"},
		Recipients: map[string]uint64{strings.Repeat("c", 40): 10},
	}
}

func seedApprovals(t testing.TB, n int) *Store {
	t.Helper()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(st *State) error {
		for i := range n {
			st.Transfers = append(st.Transfers, approvalRecord(i))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return s
}

// The issuer tree has been retired. Use live transfer records as the size
// proxy and time both store calls on the cosign path. Run with -benchtime=100x
// so each case appends the same number of records.
func BenchmarkApproval(b *testing.B) {
	for _, n := range []int{200, 5200} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			s := seedApprovals(b, n)
			b.ResetTimer()
			for i := range b.N {
				rec := approvalRecord(n + i)
				if err := s.Update(func(st *State) error {
					st.Transfers = append(st.Transfers, rec)
					return nil
				}); err != nil {
					b.Fatal(err)
				}
				if _, err := s.AppendLog("cosign", map[string]any{
					"txid": rec.Txid, "sender": rec.SenderAID, "asset": rec.Asset, "atoms": rec.Atoms,
				}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

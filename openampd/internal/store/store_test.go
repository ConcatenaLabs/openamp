package store

import (
	"errors"
	"strings"
	"testing"
)

func owner(t *testing.T, s *Store, pubkey string) string {
	t.Helper()
	var aid string
	s.View(func(st *State) { aid, _ = st.PubkeyOwner(pubkey) })
	return aid
}

func TestPubkeyIndex(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	a, b, c := strings.Repeat("aa", 32), strings.Repeat("bb", 32), strings.Repeat("cc", 32)
	if err := s.Update(func(st *State) error { return st.AddUser(&User{AID: "2", Pubkeys: []string{a, b}}) }); err != nil {
		t.Fatal(err)
	}

	check := func(s *Store) {
		t.Helper()
		if owner(t, s, a) != "2" || owner(t, s, strings.ToUpper(b)) != "2" || owner(t, s, c) != "" {
			t.Fatalf("owners: a %q, b %q, c %q", owner(t, s, a), owner(t, s, strings.ToUpper(b)), owner(t, s, c))
		}
	}
	check(s)

	// A refused account leaves nothing behind, not even its free key.
	err = s.Update(func(st *State) error { return st.AddUser(&User{AID: "1", Pubkeys: []string{c, strings.ToUpper(a)}}) })
	if !errors.Is(err, KeyTakenError{}) {
		t.Fatalf("a taken key: %v", err)
	}
	check(s)

	if s, err = Open(dir); err != nil {
		t.Fatal(err)
	}
	check(s)

	// Accounts written straight into Users are indexed as well, and a key on
	// several accounts belongs to the smallest account id, before and after a
	// reload.
	if err := s.Update(func(st *State) error {
		st.Users["1"] = &User{AID: "1", Pubkeys: []string{strings.ToUpper(a), c}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if owner(t, s, a) != "1" || owner(t, s, b) != "2" || owner(t, s, c) != "1" {
			t.Fatalf("owners: a %q, b %q, c %q", owner(t, s, a), owner(t, s, b), owner(t, s, c))
		}
		if s, err = Open(dir); err != nil {
			t.Fatal(err)
		}
	}
}

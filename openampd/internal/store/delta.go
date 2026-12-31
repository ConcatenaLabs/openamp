package store

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
)

// Update exposes mutable Go maps, slices and pointers. Keep an independent
// committed copy so even in-place edits can be detected without serializing
// unchanged records. Only changed values are copied on the success path.
// A nil patch leaves a collection alone. An empty patch creates an empty map.
type mapChange[V any] struct {
	Put    map[string]V `json:"put,omitempty"`
	Remove []string     `json:"remove,omitempty"`
	Nil    bool         `json:"nil,omitempty"`
}

func diffMap[V any](old, next map[string]V) *mapChange[V] {
	var c mapChange[V]
	for k, v := range next {
		if prev, ok := old[k]; ok && equalValue(prev, v) {
			continue
		}
		if c.Put == nil {
			c.Put = make(map[string]V)
		}
		c.Put[k] = cloneValue(reflect.ValueOf(v)).Interface().(V)
	}
	if len(next) != len(old) || len(c.Put) != 0 {
		for k := range old {
			if _, ok := next[k]; !ok {
				c.Remove = append(c.Remove, k)
			}
		}
	}
	if len(c.Put) == 0 && len(c.Remove) == 0 && (old == nil) == (next == nil) {
		return nil
	}
	c.Nil = next == nil
	return &c
}

func (c *mapChange[V]) apply(dst *map[string]V) {
	if c == nil {
		return
	}
	if c.Nil {
		*dst = nil
		return
	}
	if *dst == nil {
		*dst = make(map[string]V, len(c.Put))
	}
	for _, k := range c.Remove {
		delete(*dst, k)
	}
	maps.Copy(*dst, c.Put)
}

func equalValue[V any](a, b V) bool {
	// Registrations can be numerous. Compare them without reflection.
	if u, ok := any(a).(*User); ok {
		v := any(b).(*User)
		if u == nil || v == nil {
			return u == v
		}
		return u.AID == v.AID && u.Frozen == v.Frozen &&
			(u.Pubkeys == nil) == (v.Pubkeys == nil) && slices.Equal(u.Pubkeys, v.Pubkeys) &&
			(u.Categories == nil) == (v.Categories == nil) && slices.Equal(u.Categories, v.Categories)
	}
	return reflect.DeepEqual(a, b)
}

// State map values are acyclic JSON data. Copy their exported fields,
// retaining exact RawMessage bytes, nil slices and time.Time values.
func cloneValue(v reflect.Value) reflect.Value {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			p := reflect.New(v.Type().Elem())
			p.Elem().Set(cloneValue(v.Elem()))
			return p
		}
	case reflect.Slice:
		if !v.IsNil() {
			s := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
			switch v.Type().Elem().Kind() {
			case reflect.Uint8, reflect.String, reflect.Int:
				reflect.Copy(s, v)
				return s
			}
			for i := range v.Len() {
				s.Index(i).Set(cloneValue(v.Index(i)))
			}
			return s
		}
	case reflect.Map:
		if !v.IsNil() {
			m := reflect.MakeMapWithSize(v.Type(), v.Len())
			for it := v.MapRange(); it.Next(); {
				m.SetMapIndex(it.Key(), cloneValue(it.Value()))
			}
			return m
		}
	case reflect.Struct:
		s := reflect.New(v.Type()).Elem()
		s.Set(v)
		for i := range v.NumField() {
			if s.Field(i).CanSet() {
				s.Field(i).Set(cloneValue(v.Field(i)))
			}
		}
		return s
	}
	return v
}

// Absolute indices and final length handle appends, pruning, reordering
// and reorgs. An approval normally writes just one new record.
type transferChange struct {
	Length int                    `json:"length"`
	Nil    bool                   `json:"nil,omitempty"`
	Set    map[int]TransferRecord `json:"set,omitempty"`
}

func sameTransfer(a, b *TransferRecord) bool {
	return a.Txid == b.Txid && a.Asset == b.Asset && a.SenderAID == b.SenderAID &&
		a.Atoms == b.Atoms && a.Height == b.Height && a.Kind == b.Kind && a.ID == b.ID &&
		a.Expires == b.Expires && a.Released == b.Released && a.Out == b.Out &&
		(a.Inputs == nil) == (b.Inputs == nil) && slices.Equal(a.Inputs, b.Inputs) &&
		(a.Recipients == nil) == (b.Recipients == nil) && maps.Equal(a.Recipients, b.Recipients)
}

func diffTransfers(old, next []TransferRecord) *transferChange {
	var set map[int]TransferRecord
	for i := range next {
		if i < len(old) && sameTransfer(&old[i], &next[i]) {
			continue
		}
		if set == nil {
			set = make(map[int]TransferRecord)
		}
		r := next[i]
		r.Inputs = slices.Clone(r.Inputs)
		r.Recipients = maps.Clone(r.Recipients)
		set[i] = r
	}
	if len(set) == 0 && len(old) == len(next) && (old == nil) == (next == nil) {
		return nil
	}
	return &transferChange{Length: len(next), Nil: next == nil, Set: set}
}

func (c *transferChange) apply(st *State) error {
	if c == nil {
		return nil
	}
	old := st.Transfers
	if c.Length < 0 || c.Length > len(old)+len(c.Set) || (c.Nil && c.Length != 0) {
		return fmt.Errorf("invalid transfer length %d", c.Length)
	}
	if c.Nil {
		st.Transfers = nil
	} else if c.Length == 0 {
		st.Transfers = []TransferRecord{}
	} else {
		if c.Length < len(old) {
			clear(old[c.Length:])
		}
		st.Transfers = slices.Grow(old, max(0, c.Length-len(old)))[:c.Length]
	}
	for i, r := range c.Set {
		if i < 0 || i >= c.Length {
			return fmt.Errorf("invalid transfer index %d", i)
		}
		st.Transfers[i] = r
	}
	return nil
}

// delta is also the on-disk transaction payload. AppendLog only needs
// the two head fields. All other fields are optional replacements.
type delta struct {
	LogSeq               uint64                           `json:"log_seq"`
	LogHead              string                           `json:"log_head"`
	Height               *int64                           `json:"height,omitempty"`
	Blocks               *blockChange                     `json:"blocks,omitempty"`
	Transfers            *transferChange                  `json:"transfers,omitempty"`
	Users                *mapChange[*User]                `json:"users,omitempty"`
	Assets               *mapChange[*Asset]               `json:"assets,omitempty"`
	PendingTransfers     *mapChange[*PendingTransfer]     `json:"pending_transfers,omitempty"`
	Reissues             *mapChange[string]               `json:"reissues,omitempty"`
	PendingReissues      *mapChange[*PendingReissue]      `json:"pending_reissues,omitempty"`
	Clawbacks            *mapChange[string]               `json:"clawbacks,omitempty"`
	Pledges              *mapChange[*Pledge]              `json:"pledges,omitempty"`
	PendingClawbacks     *mapChange[*PendingClawback]     `json:"pending_clawbacks,omitempty"`
	PendingDampIssuances *mapChange[*PendingDampIssuance] `json:"pending_damp_issuances,omitempty"`
	PendingDampPolicies  *mapChange[*PendingDampPolicy]   `json:"pending_damp_policies,omitempty"`
	DampPolicies         *mapChange[string]               `json:"damp_policies,omitempty"`
	Snapshots            *mapChange[[]*StoredSnapshot]    `json:"snapshots,omitempty"`
	HTLCs                *mapChange[*HTLC]                `json:"htlcs,omitempty"`
	GatedOrders          *mapChange[*GatedOrder]          `json:"gated_orders,omitempty"`
}

type blockChange struct {
	Recent []string `json:"recent"`
}

func diff(old, next *State) delta {
	d := delta{
		LogSeq: next.LogSeq, LogHead: next.LogHead,
		Transfers:            diffTransfers(old.Transfers, next.Transfers),
		Users:                diffMap(old.Users, next.Users),
		Assets:               diffMap(old.Assets, next.Assets),
		PendingTransfers:     diffMap(old.PendingTransfers, next.PendingTransfers),
		Reissues:             diffMap(old.Reissues, next.Reissues),
		PendingReissues:      diffMap(old.PendingReissues, next.PendingReissues),
		Clawbacks:            diffMap(old.Clawbacks, next.Clawbacks),
		Pledges:              diffMap(old.Pledges, next.Pledges),
		PendingClawbacks:     diffMap(old.PendingClawbacks, next.PendingClawbacks),
		PendingDampIssuances: diffMap(old.PendingDampIssuances, next.PendingDampIssuances),
		PendingDampPolicies:  diffMap(old.PendingDampPolicies, next.PendingDampPolicies),
		DampPolicies:         diffMap(old.DampPolicies, next.DampPolicies),
		Snapshots:            diffMap(old.Snapshots, next.Snapshots),
		HTLCs:                diffMap(old.HTLCs, next.HTLCs),
		GatedOrders:          diffMap(old.GatedOrders, next.GatedOrders),
	}
	if old.Height != next.Height {
		d.Height = new(next.Height)
	}
	if !slices.Equal(old.RecentBlocks, next.RecentBlocks) || (old.RecentBlocks == nil) != (next.RecentBlocks == nil) {
		d.Blocks = &blockChange{Recent: slices.Clone(next.RecentBlocks)}
	}
	return d
}

func (d *delta) apply(st *State) error {
	st.LogHead, st.LogSeq = d.LogHead, d.LogSeq
	if d.Height != nil {
		st.Height = *d.Height
	}
	if d.Blocks != nil {
		st.RecentBlocks = d.Blocks.Recent
	}
	d.Users.apply(&st.Users)
	d.Assets.apply(&st.Assets)
	d.PendingTransfers.apply(&st.PendingTransfers)
	d.Reissues.apply(&st.Reissues)
	d.PendingReissues.apply(&st.PendingReissues)
	d.Clawbacks.apply(&st.Clawbacks)
	d.Pledges.apply(&st.Pledges)
	d.PendingClawbacks.apply(&st.PendingClawbacks)
	d.PendingDampIssuances.apply(&st.PendingDampIssuances)
	d.PendingDampPolicies.apply(&st.PendingDampPolicies)
	d.DampPolicies.apply(&st.DampPolicies)
	d.Snapshots.apply(&st.Snapshots)
	d.HTLCs.apply(&st.HTLCs)
	d.GatedOrders.apply(&st.GatedOrders)
	return d.Transfers.apply(st)
}

// cloneState is used on open and rollback only. Derived indexes are
// rebuilt on the live copy and never needed in the committed baseline.
func cloneState(st *State) *State {
	return cloneValue(reflect.ValueOf(st)).Interface().(*State)
}

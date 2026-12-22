package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ConcatenaLabs/openamp/openampd/internal/store"
)

// The wallet surface is open to anyone. These tests hold it to its bounds:
// requests and builds per source, builds for all sources, builds that wait,
// sponsored fees per sender and for the server, and the size of a body.

func TestRateLimiterCountsPerKeyAndWindow(t *testing.T) {
	l := newRateLimiter(3, time.Minute)
	now := time.Unix(1_800_000_000, 0)
	for i := 0; i < 3; i++ {
		if ok, _ := l.allow("a", now.Add(time.Duration(i)*time.Second)); !ok {
			t.Fatalf("event %d of 3 refused", i+1)
		}
	}
	ok, retry := l.allow("a", now.Add(10*time.Second))
	if ok || retry != 50*time.Second {
		t.Fatalf("a fourth event: allowed %v, retry %s (want refused, 50s)", ok, retry)
	}
	if ok, _ := l.allow("b", now.Add(10*time.Second)); !ok {
		t.Fatal("one key's events were counted against another")
	}
	if ok, _ := l.allow("a", now.Add(time.Minute)); !ok {
		t.Fatal("refused after the window passed")
	}
	if ok, _ := l.allow("a", now.Add(2*time.Minute)); !ok {
		t.Fatal("refused after a second window passed")
	}
	if len(l.slots) != 1 {
		t.Fatalf("%d keys kept after their windows passed, want 1", len(l.slots))
	}
	// No limit, and no limiter at all, allow everything.
	off := newRateLimiter(-1, time.Minute)
	for i := 0; i < 1000; i++ {
		if ok, _ := off.allow("a", now); !ok {
			t.Fatal("a limiter that is turned off refused")
		}
	}
	if ok, _ := (*rateLimiter)(nil).allow("a", now); !ok {
		t.Fatal("no limiter refused")
	}
}

// A caller with many addresses cannot make the limiter grow without end: past
// its bound, new sources share one count.
func TestRateLimiterRemembersABoundedNumberOfSources(t *testing.T) {
	l := newRateLimiter(1, time.Minute)
	l.maxKeys = 100
	now := time.Unix(1_800_000_000, 0)
	for i := 0; i < 100; i++ {
		if ok, _ := l.allow("src"+strconv.Itoa(i), now); !ok {
			t.Fatalf("source %d refused", i)
		}
	}
	if ok, _ := l.allow("one more", now); !ok {
		t.Fatal("the first source past the bound was refused")
	}
	if ok, _ := l.allow("and another", now); ok {
		t.Fatal("sources past the bound do not share a count")
	}
	if len(l.slots) > 101 {
		t.Fatalf("the limiter holds %d sources, past its bound of 100", len(l.slots))
	}
	if ok, _ := l.allow("later", now.Add(time.Minute)); !ok || len(l.slots) != 1 {
		t.Fatalf("after the window: allowed %v, %d sources kept", ok, len(l.slots))
	}
}

func TestSourceIsThePeerOrTheAddressATrustedProxyNames(t *testing.T) {
	s := &Server{}
	source := func(s *Server, remote string, forwarded ...string) string {
		r := httptest.NewRequest("GET", "/v1/assets", nil)
		r.RemoteAddr = remote
		for _, f := range forwarded {
			r.Header.Add("X-Forwarded-For", f)
		}
		return s.source(r)
	}
	for _, c := range []struct {
		name, remote string
		forwarded    []string
		want         string
	}{
		{"a direct caller", "203.0.113.7:4444", nil, "203.0.113.7"},
		{"a direct caller's header is its own word", "203.0.113.7:4444", []string{"1.2.3.4"}, "203.0.113.7"},
		{"behind the local proxy", "127.0.0.1:5555", []string{"198.51.100.9"}, "198.51.100.9"},
		{"only what the proxy appended", "127.0.0.1:5555", []string{"6.6.6.6, 198.51.100.9"}, "198.51.100.9"},
		{"in two header lines", "127.0.0.1:5555", []string{"6.6.6.6", "198.51.100.9"}, "198.51.100.9"},
		{"through two trusted hops", "[::1]:5555", []string{"198.51.100.9, 127.0.0.1"}, "198.51.100.9"},
		{"a local caller", "127.0.0.1:5555", nil, "127.0.0.1"},
		{"a header that is no address", "127.0.0.1:5555", []string{"unknown"}, "127.0.0.1"},
		{"an IPv6 subscriber is its /64", "[2001:db8:1:2:aaaa:bbbb:cccc:dddd]:99", nil, "2001:db8:1:2::/64"},
		{"an IPv4-mapped peer", "[::ffff:203.0.113.7]:99", nil, "203.0.113.7"},
	} {
		if got := source(s, c.remote, c.forwarded...); got != c.want {
			t.Errorf("%s: source %q, want %q", c.name, got, c.want)
		}
	}

	proxies, err := ParseTrustedProxies("10.0.0.0/8, 192.0.2.44")
	if err != nil || len(proxies) != 2 {
		t.Fatalf("ParseTrustedProxies: %v %v", proxies, err)
	}
	named := &Server{cfg: Config{Limits: Limits{TrustedProxies: proxies}}}
	if got := source(named, "10.1.2.3:80", "198.51.100.9"); got != "198.51.100.9" {
		t.Errorf("behind a named proxy: %q", got)
	}
	if got := source(named, "192.0.2.44:80", "198.51.100.9"); got != "198.51.100.9" {
		t.Errorf("behind a proxy named by address: %q", got)
	}
	if got := source(named, "127.0.0.1:80", "198.51.100.9"); got != "127.0.0.1" {
		t.Errorf("loopback is trusted only when named: %q", got)
	}
	none, err := ParseTrustedProxies("")
	if err != nil || none == nil || len(none) != 0 {
		t.Fatalf("an empty list names no proxy: %v %v", none, err)
	}
	if got := source(&Server{cfg: Config{Limits: Limits{TrustedProxies: none}}}, "127.0.0.1:80", "198.51.100.9"); got != "127.0.0.1" {
		t.Errorf("with no proxy trusted: %q", got)
	}
	if _, err := ParseTrustedProxies("10.0.0.0/8, proxy.example"); err == nil {
		t.Error("a host name was taken for a proxy address")
	}
}

// from sends one request from an address through the routes.
func from(h http.Handler, addr, method, path, body string, header ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = addr + ":40000"
	for i := 0; i+1 < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func registerBody(t *testing.T) string {
	return `{"pubkeys":["` + oa3Xonly(t) + `"]}`
}

func TestWalletSurfaceIsRateLimitedPerSource(t *testing.T) {
	s, _, _ := newOA3Server(t)
	s.cfg.Limits = Limits{RequestsPerMinute: 5, BuildsPerMinute: 2}
	s.cfg.IssuerToken = "issuer-token"
	now := time.Unix(1_800_000_000, 0)
	s.clock = func() time.Time { return now }
	h := s.Routes()

	// Two registrations a minute from one address.
	for i := 0; i < 2; i++ {
		if w := from(h, "198.51.100.1", "POST", "/v1/users", registerBody(t)); w.Code != 200 {
			t.Fatalf("registration %d: %d %s", i+1, w.Code, w.Body.String())
		}
	}
	w := from(h, "198.51.100.1", "POST", "/v1/users", registerBody(t))
	if w.Code != 429 || w.Header().Get("Retry-After") != "60" || !strings.Contains(w.Body.String(), "registrations and transfer builds") {
		t.Fatalf("a third registration: %d %q %s", w.Code, w.Header().Get("Retry-After"), w.Body.String())
	}
	// A build is refused the same way, before it reaches the node.
	if w := from(h, "198.51.100.1", "POST", "/v1/transfers", `{}`); w.Code != 429 {
		t.Fatalf("a build past the allowance: %d %s", w.Code, w.Body.String())
	}
	// Another address has its own allowance.
	if w := from(h, "198.51.100.2", "POST", "/v1/users", registerBody(t)); w.Code != 200 {
		t.Fatalf("another address: %d %s", w.Code, w.Body.String())
	}

	// Five requests a minute of any kind: the first address has made four.
	if w := from(h, "198.51.100.1", "GET", "/v1/assets", ""); w.Code != 200 {
		t.Fatalf("a read: %d %s", w.Code, w.Body.String())
	}
	if w := from(h, "198.51.100.1", "GET", "/v1/assets", ""); w.Code != 429 || !strings.Contains(w.Body.String(), "too many requests") {
		t.Fatalf("a sixth request: %d %s", w.Code, w.Body.String())
	}
	// The issuer surface is authenticated and is not counted.
	for i := 0; i < 10; i++ {
		if w := from(h, "198.51.100.1", "GET", "/v1/issuer/pledges", "", "Authorization", "Bearer issuer-token"); w.Code != 200 {
			t.Fatalf("an issuer request: %d %s", w.Code, w.Body.String())
		}
	}
	// A minute later the address may call again.
	now = now.Add(time.Minute)
	if w := from(h, "198.51.100.1", "POST", "/v1/users", registerBody(t)); w.Code != 200 {
		t.Fatalf("after the window: %d %s", w.Code, w.Body.String())
	}
}

// However many addresses a caller has, registrations and builds are bounded
// for all of them together.
func TestBuildsAreRateLimitedAcrossSources(t *testing.T) {
	s, st, _ := newOA3Server(t)
	s.cfg.Limits = Limits{BuildsPerMinute: 1}
	now := time.Unix(1_800_000_000, 0)
	s.clock = func() time.Time { return now }
	h := s.Routes()
	for i := 0; i < globalBuildFactor; i++ {
		if w := from(h, fmt.Sprintf("198.51.100.%d", i+1), "POST", "/v1/users", registerBody(t)); w.Code != 200 {
			t.Fatalf("source %d: %d %s", i+1, w.Code, w.Body.String())
		}
	}
	w := from(h, "198.51.100.200", "POST", "/v1/users", registerBody(t))
	if w.Code != 429 || !strings.Contains(w.Body.String(), "no more registrations") {
		t.Fatalf("a source past the server's allowance: %d %s", w.Code, w.Body.String())
	}
	var users int
	st.View(func(x *store.State) { users = len(x.Users) })
	if users != globalBuildFactor {
		t.Fatalf("%d accounts registered, want %d", users, globalBuildFactor)
	}
	// Reads are not builds.
	if w := from(h, "198.51.100.200", "GET", "/v1/assets", ""); w.Code != 200 {
		t.Fatalf("a read while builds are refused: %d", w.Code)
	}
}

func TestDefaultLimitsLeaveAWalletAlone(t *testing.T) {
	s, _, _ := newOA3Server(t)
	h := s.Routes()
	// A wallet opening: an account, then a burst of reads.
	if w := from(h, "198.51.100.1", "POST", "/v1/users", registerBody(t)); w.Code != 200 {
		t.Fatalf("register: %d %s", w.Code, w.Body.String())
	}
	for i := 0; i < 100; i++ {
		if w := from(h, "198.51.100.1", "GET", "/v1/assets", ""); w.Code != 200 {
			t.Fatalf("read %d: %d", i+1, w.Code)
		}
	}
	l := Limits{}.resolved()
	if l.RequestsPerMinute != 300 || l.BuildsPerMinute != 30 || l.PendingTransfers != 1000 ||
		l.SponsoredPerHour != 20 || l.SponsoredBudgetPerHour != 300 || len(l.TrustedProxies) != 2 {
		t.Fatalf("defaults: %+v", l)
	}
	if off := (Limits{RequestsPerMinute: -1, SponsoredPerHour: -1}).resolved(); off.RequestsPerMinute != -1 || off.SponsoredPerHour != -1 {
		t.Fatalf("a limit turned off was given a default: %+v", off)
	}
}

func TestRequestBodiesAreBounded(t *testing.T) {
	s, _, _ := newOA3Server(t)
	s.cfg.IssuerToken = "issuer-token"
	s.cfg.Limits = Limits{RequestsPerMinute: -1, BuildsPerMinute: -1}
	h := s.Routes()
	big := func(n int) string { return `{"tx":"` + strings.Repeat("a", n) + `"}` }
	for _, path := range []string{"/v1/cosign", "/v1/check", "/v1/transfers", "/v1/transfers/abc/complete"} {
		w := from(h, "198.51.100.1", "POST", path, big(maxWalletBody))
		if w.Code != 413 || !strings.Contains(w.Body.String(), "exceeds 1048576 bytes") {
			t.Fatalf("%s with a body past the limit: %d %s", path, w.Code, w.Body.String())
		}
	}
	// A body within the limit is read and judged for what it says.
	if w := from(h, "198.51.100.1", "POST", "/v1/cosign", big(1000)); w.Code == 413 {
		t.Fatalf("a small body was refused for its size: %s", w.Body.String())
	}
	// The issuer surface takes a holder list, so its limit is higher, and bounded too.
	freeze := func(n int) string { return `{"aid":"` + strings.Repeat("a", n) + `","frozen":true}` }
	if w := from(h, "198.51.100.1", "POST", "/v1/issuer/freeze", freeze(2*maxWalletBody), "Authorization", "Bearer issuer-token"); w.Code != 404 {
		t.Fatalf("an issuer body of 2 MiB: %d %s", w.Code, w.Body.String())
	}
	if w := from(h, "198.51.100.1", "POST", "/v1/issuer/freeze", freeze(maxIssuerBody), "Authorization", "Bearer issuer-token"); w.Code != 413 {
		t.Fatalf("an issuer body past its limit: %d", w.Code)
	}
	// Without the token nothing of the body is read at all.
	if w := from(h, "198.51.100.1", "POST", "/v1/issuer/freeze", freeze(maxIssuerBody)); w.Code != 401 {
		t.Fatalf("an unauthenticated issuer request: %d", w.Code)
	}
}

func TestIssuerTokenComparison(t *testing.T) {
	const token = "a-long-random-issuer-token"
	for _, c := range []struct {
		name, want, got string
		ok              bool
	}{
		{"the token", token, token, true},
		{"a wrong token of the same length", token, "b-long-random-issuer-token", false},
		{"a prefix", token, token[:len(token)-1], false},
		{"the token and more", token, token + "x", false},
		{"nothing", token, "", false},
		{"another case", token, strings.ToUpper(token), false},
		{"no token configured, none sent", "", "", false},
		{"no token configured, one sent", "", token, false},
	} {
		if got := tokenMatches(c.want, c.got); got != c.ok {
			t.Errorf("%s: matches %v, want %v", c.name, got, c.ok)
		}
	}

	s, _, _ := newOA3Server(t)
	h := s.Routes()
	// With no token configured the issuer surface is locked, whatever is sent.
	for _, auth := range []string{"", "Bearer ", "Bearer " + token} {
		if w := from(h, "198.51.100.1", "GET", "/v1/issuer/pledges", "", "Authorization", auth); w.Code != 401 {
			t.Fatalf("no token configured, Authorization %q: %d", auth, w.Code)
		}
	}
	s, _, _ = newOA3Server(t)
	s.cfg.IssuerToken = token
	h = s.Routes()
	for _, auth := range []string{"", "Bearer ", "Bearer " + token[:10], "Bearer " + token + " ", "Basic " + token} {
		if w := from(h, "198.51.100.1", "GET", "/v1/issuer/pledges", "", "Authorization", auth); w.Code != 401 {
			t.Fatalf("Authorization %q: %d", auth, w.Code)
		}
	}
	if w := from(h, "198.51.100.1", "GET", "/v1/issuer/pledges", "", "Authorization", "Bearer "+token); w.Code != 200 {
		t.Fatalf("the token: %d %s", w.Code, w.Body.String())
	}
}

// A hosted transfer of nothing moves no asset and spends the server's fee.
func TestABuildOfNothingIsRefused(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{})
	holder, other := regUser(t, f.st, nil), regUser(t, f.st, nil)
	f.fund(t, holder, 100)
	for _, mode := range []string{"sponsor", "convert"} {
		code, _, body := callBuild(t, f.s, map[string]any{
			"asset": f.asset.ID, "sender_aid": holder.AID, "recipient_aid": other.AID, "atoms": 0, "fee_mode": mode,
		})
		wantCode(t, "a "+mode+" build of zero atoms", code, body, 400, "greater than zero")
	}
	code, _, body := callBuild(t, f.s, map[string]any{
		"asset": f.asset.ID, "sender_aid": holder.AID, "recipient_aid": other.AID, "atoms": uint64(1<<64 - 1), "fee_mode": "convert",
	})
	wantCode(t, "a build past the range of an amount", code, body, 400, "out of range")
	var waiting int
	f.st.View(func(st *store.State) { waiting = len(st.PendingTransfers) })
	if waiting != 0 {
		t.Fatalf("%d refused builds were kept", waiting)
	}
}

func (f *policyFixture) complete(t *testing.T, holder, to *store.User, atoms uint64) (int, string) {
	t.Helper()
	id, done := f.hosted(t, holder, to, atoms)
	return callComplete(t, f.s, id, done)
}

// The fee of a sponsored transfer is the server's money. One sender gets so
// many an hour, and so do all senders together; a sender who pays the fee
// from the asset is not held back.
func TestSponsoredFeesAreCappedPerSenderAndForTheServer(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{})
	f.s.cfg.Limits = Limits{SponsoredPerHour: 2, SponsoredBudgetPerHour: 3}
	now := time.Unix(1_800_000_000, 0)
	f.s.clock = func() time.Time { return now }
	alice, bob, carol, other := regUser(t, f.st, nil), regUser(t, f.st, nil), regUser(t, f.st, nil), regUser(t, f.st, nil)
	for _, u := range []*store.User{alice, bob, carol} {
		f.fund(t, u, 1000)
	}
	sponsored := func(u *store.User) (int, string) {
		code, _, body := callBuild(t, f.s, map[string]any{
			"asset": f.asset.ID, "sender_aid": u.AID, "recipient_aid": other.AID, "atoms": 5, "fee_mode": "sponsor",
		})
		return code, body
	}

	for i := 0; i < 2; i++ {
		if code, body := f.complete(t, alice, other, 5); code != 200 {
			t.Fatalf("alice's sponsored transfer %d: %d %s", i+1, code, body)
		}
		now = now.Add(time.Minute)
	}
	code, body := sponsored(alice)
	wantCode(t, "alice's third sponsored transfer", code, body, 429, "2 transfer fees paid for it")
	if !strings.Contains(body, `\"fee_mode\": \"convert\"`) {
		t.Fatalf("the refusal does not say how to go on: %s", body)
	}
	// Nothing was built for the refused request.
	var waiting int
	f.st.View(func(st *store.State) { waiting = len(st.PendingTransfers) })
	if waiting != 0 {
		t.Fatalf("%d builds wait after a refused one", waiting)
	}
	// Paying the fee from the asset is always open.
	code, resp, body := callBuild(t, f.s, map[string]any{
		"asset": f.asset.ID, "sender_aid": alice.AID, "recipient_aid": other.AID, "atoms": 5, "fee_mode": "convert",
	})
	if code != 200 || resp.ID == "" {
		t.Fatalf("alice's fee-converting build: %d %s", code, body)
	}

	// Bob has his own allowance; with his first the server's three are spent.
	if code, body := f.complete(t, bob, other, 5); code != 200 {
		t.Fatalf("bob's sponsored transfer: %d %s", code, body)
	}
	code, body = sponsored(bob)
	wantCode(t, "a fourth sponsored transfer on the server", code, body, 429, "this server has paid the 3 transfer fees")
	code, body = sponsored(carol)
	wantCode(t, "a sender who has had none, with the budget spent", code, body, 429, "this server has paid the 3 transfer fees")

	// An hour after alice's first, one fee has left the window.
	now = time.Unix(1_800_000_000, 0).Add(time.Hour)
	if code, body := f.complete(t, carol, other, 5); code != 200 {
		t.Fatalf("carol, once a fee left the window: %d %s", code, body)
	}
	code, body = sponsored(bob)
	wantCode(t, "the budget, spent again", code, body, 429, "this server has paid")
}

// Two builds made while one fee is left: the second to complete is refused,
// and leaves no record.
func TestTheSponsoredFeeIsCountedWhenItIsSpent(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{})
	f.s.cfg.Limits = Limits{SponsoredPerHour: 1}
	holder, other := regUser(t, f.st, nil), regUser(t, f.st, nil)
	f.fund(t, holder, 1000)
	firstID, first := f.hosted(t, holder, other, 5)
	secondID, second := f.hosted(t, holder, other, 6)
	if code, body := callComplete(t, f.s, firstID, first); code != 200 {
		t.Fatalf("the first: %d %s", code, body)
	}
	b, _ := json.Marshal(second)
	req := httptest.NewRequest("POST", "/v1/transfers/"+secondID+"/complete", bytes.NewReader(b))
	req.SetPathValue("id", secondID)
	rec := httptest.NewRecorder()
	f.s.handleTransferComplete(rec, req)
	if rec.Code != 429 || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("the second: %d %q %s", rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
	}
	if recs := f.records(t); len(recs) != 1 {
		t.Fatalf("the refused completion left a record: %+v", recs)
	}
	f.mu.Lock()
	sends := f.node.sends
	f.mu.Unlock()
	if sends != 1 {
		t.Fatalf("%d transactions broadcast, want 1", sends)
	}
}

// A burn is built by the issuer, who answers for its fee: the holder's
// allowance does not stop it.
func TestAnIssuerBuiltBurnIsNotHeldToTheSendersAllowance(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{})
	f.s.cfg.Limits = Limits{SponsoredPerHour: 1}
	holder, other := regUser(t, f.st, nil), regUser(t, f.st, nil)
	makeBurnable(t, f.st, f.asset.ID)
	f.fund(t, holder, 1000)
	if code, body := f.complete(t, holder, other, 5); code != 200 {
		t.Fatalf("the sponsored transfer: %d %s", code, body)
	}
	code, resp, body := callBurn(t, f.s, map[string]any{"asset": f.asset.ID, "holder_aid": holder.AID, "atoms": 7})
	if code != 200 {
		t.Fatalf("burn build: %d %s", code, body)
	}
	testKeysMu.Lock()
	priv := testKeys[holder.Pubkeys[0]]
	testKeysMu.Unlock()
	sigs := map[string]string{}
	for _, in := range resp.ToSign {
		sigs[strconv.Itoa(in.Input)] = signHex(t, priv, in.Sighash)
	}
	if code, body := callComplete(t, f.s, resp.ID, map[string]any{"sigs": sigs}); code != 200 {
		t.Fatalf("burn completion past the holder's allowance: %d %s", code, body)
	}
}

// The builds that wait are bounded: past the limit the oldest goes for each
// new one, in the store and in the server's own map.
func TestWaitingBuildsAreBounded(t *testing.T) {
	f := newPolicyFixture(t, store.Rules{})
	f.s.cfg.Limits = Limits{PendingTransfers: 3}
	holder, other := regUser(t, f.st, nil), regUser(t, f.st, nil)
	f.fund(t, holder, 1000)
	type build struct {
		id   string
		done map[string]any
	}
	var builds []build
	for i := 0; i < 5; i++ {
		id, done := f.hosted(t, holder, other, uint64(10+i))
		builds = append(builds, build{id, done})
		time.Sleep(2 * time.Millisecond) // builds are ordered by when they were made
	}
	var stored int
	f.st.View(func(st *store.State) { stored = len(st.PendingTransfers) })
	if stored != 3 || len(f.s.pending) != 3 {
		t.Fatalf("%d builds stored, %d cached, want 3 of each", stored, len(f.s.pending))
	}
	for _, old := range builds[:2] {
		if code, body := callComplete(t, f.s, old.id, old.done); code != 404 {
			t.Fatalf("a build dropped for a newer one: %d %s", code, body)
		}
	}
	if code, body := callComplete(t, f.s, builds[4].id, builds[4].done); code != 200 {
		t.Fatalf("the newest build: %d %s", code, body)
	}
}

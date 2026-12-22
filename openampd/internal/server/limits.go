package server

import (
	"fmt"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ConcatenaLabs/openamp/openampd/internal/store"
)

// The wallet surface takes requests from anyone. Each one costs this server
// something a caller does not pay for: a scan of the node's UTXO set, a
// wallet address, a line in the state document, and for a sponsored transfer
// the fee itself. Limits bounds each of those, so that no caller can exhaust
// the node, grow the state without end or spend the fee float.
//
// A field left at zero takes its default; a negative one turns that limit off.
type Limits struct {
	// RequestsPerMinute is how many requests one source may make on the wallet
	// surface in a minute.
	RequestsPerMinute int
	// BuildsPerMinute is how many of those may create something: an account
	// (POST /v1/users) or a hosted build (POST /v1/transfers), which also
	// commits one of this server's fee coins. All sources together get ten
	// times as many.
	BuildsPerMinute int
	// PendingTransfers is how many hosted builds may wait for their
	// signatures at once. Past it the oldest is dropped for each new one.
	PendingTransfers int
	// SponsoredPerHour is how many transfers one sender may have this server
	// pay the fee of (fee_mode "sponsor") in an hour, and SponsoredBudgetPerHour
	// how many it pays for all senders together.
	SponsoredPerHour       int
	SponsoredBudgetPerHour int
	// TrustedProxies are the reverse proxies in front of this server. A
	// request from one of them is counted against the address the proxy names
	// in X-Forwarded-For; from anywhere else the header is ignored, since a
	// caller can write anything in it. Unset: the loopback addresses.
	TrustedProxies []netip.Prefix
}

const (
	defaultRequestsPerMinute      = 300
	defaultBuildsPerMinute        = 30
	defaultPendingTransfers       = 1000
	defaultSponsoredPerHour       = 20
	defaultSponsoredBudgetPerHour = 300

	// globalBuildFactor is how many sources' worth of builds the server takes
	// in a minute from all of them together.
	globalBuildFactor = 10

	// maxWalletBody and maxIssuerBody bound a request body: a co-sign carries
	// one transaction, an issuer request may carry a whole holder list.
	maxWalletBody = 1 << 20
	maxIssuerBody = 16 << 20

	// maxLimiterKeys bounds the sources a limiter remembers at once; past it
	// the newcomers share one count.
	maxLimiterKeys = 100_000
)

func orDefault(v, def int) int {
	if v == 0 {
		return def
	}
	return v
}

// resolved is l with every default filled in.
func (l Limits) resolved() Limits {
	l.RequestsPerMinute = orDefault(l.RequestsPerMinute, defaultRequestsPerMinute)
	l.BuildsPerMinute = orDefault(l.BuildsPerMinute, defaultBuildsPerMinute)
	l.PendingTransfers = orDefault(l.PendingTransfers, defaultPendingTransfers)
	l.SponsoredPerHour = orDefault(l.SponsoredPerHour, defaultSponsoredPerHour)
	l.SponsoredBudgetPerHour = orDefault(l.SponsoredBudgetPerHour, defaultSponsoredBudgetPerHour)
	if l.TrustedProxies == nil {
		l.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	}
	return l
}

// ParseTrustedProxies reads a comma-separated list of addresses and CIDR
// ranges. An empty list names no proxy at all.
func ParseTrustedProxies(v string) ([]netip.Prefix, error) {
	out := []netip.Prefix{}
	for _, f := range strings.Split(v, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if p, err := netip.ParsePrefix(f); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(f)
		if err != nil {
			return nil, fmt.Errorf("%q is not an address or a CIDR range", f)
		}
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

// gates are the server's limiters, made on first use from its configuration,
// so a Server built without New has them too.
type gates struct {
	limits    Limits
	requests  *rateLimiter
	builds    *rateLimiter
	allBuilds *rateLimiter
	sponsored *sponsorLedger
}

func (s *Server) gates() *gates {
	s.gatesOnce.Do(func() {
		l := s.cfg.Limits.resolved()
		s.gate = &gates{
			limits:    l,
			requests:  newRateLimiter(l.RequestsPerMinute, time.Minute),
			builds:    newRateLimiter(l.BuildsPerMinute, time.Minute),
			allBuilds: newRateLimiter(saturatingMul(l.BuildsPerMinute, globalBuildFactor), time.Minute),
			sponsored: &sponsorLedger{perSender: l.SponsoredPerHour, total: l.SponsoredBudgetPerHour, window: time.Hour},
		}
	})
	return s.gate
}

func saturatingMul(a, b int) int {
	if a <= 0 {
		return a
	}
	if a > math.MaxInt/b {
		return math.MaxInt
	}
	return a * b
}

// wallClock is this server's clock: the test clock when one is set.
func (s *Server) wallClock() time.Time {
	if s.clock != nil {
		return s.clock()
	}
	return time.Now()
}

// rateLimiter allows each key a number of events per window, counted in
// windows that start with the key's first event. It forgets a key when its
// window has passed, and never holds more than maxKeys of them.
type rateLimiter struct {
	limit   int
	window  time.Duration
	maxKeys int

	mu    sync.Mutex
	slots map[string]*rateSlot
	swept time.Time
}

type rateSlot struct {
	start time.Time
	n     int
}

func newRateLimiter(limit int, window time.Duration) *rateLimiter {
	return &rateLimiter{limit: limit, window: window, maxKeys: maxLimiterKeys, slots: map[string]*rateSlot{}}
}

// allow counts one event for key, or refuses it and says how long until the
// key's window ends. A limiter with no limit allows everything.
func (l *rateLimiter) allow(key string, now time.Time) (bool, time.Duration) {
	if l == nil || l.limit < 0 {
		return true, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.swept) >= l.window {
		for k, slot := range l.slots {
			if now.Sub(slot.start) >= l.window {
				delete(l.slots, k)
			}
		}
		l.swept = now
	}
	slot := l.slots[key]
	if slot == nil && len(l.slots) >= l.maxKeys {
		key = ""
		slot = l.slots[key]
	}
	if slot == nil || now.Sub(slot.start) >= l.window {
		slot = &rateSlot{start: now}
		l.slots[key] = slot
	}
	if slot.n >= l.limit {
		return false, slot.start.Add(l.window).Sub(now)
	}
	slot.n++
	return true, 0
}

// tooMany answers 429 with the time after which the caller may try again.
func tooMany(w http.ResponseWriter, retry time.Duration, msg string, args ...any) {
	secs := int(math.Ceil(retry.Seconds()))
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	httpErr(w, http.StatusTooManyRequests, msg, args...)
}

// limited counts a wallet-surface request against its source before the
// handler runs. A build is also counted against the source's and the server's
// build allowance.
func (s *Server) limited(build bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		g := s.gates()
		src, now := s.source(r), s.wallClock()
		if ok, retry := g.requests.allow(src, now); !ok {
			tooMany(w, retry, "too many requests from this address; retry in %s", retry.Round(time.Second))
			return
		}
		if build {
			if ok, retry := g.builds.allow(src, now); !ok {
				tooMany(w, retry, "too many registrations and transfer builds from this address; retry in %s", retry.Round(time.Second))
				return
			}
			if ok, retry := g.allBuilds.allow("", now); !ok {
				tooMany(w, retry, "the server is taking no more registrations or transfer builds for now; retry in %s", retry.Round(time.Second))
				return
			}
		}
		next(w, r)
	}
}

// source is the address a request is counted against: the peer, or behind a
// trusted proxy the nearest address in X-Forwarded-For that is not one. An
// IPv6 source is its /64, which is what one subscriber is given.
func (s *Server) source(r *http.Request) string {
	trusted := s.gates().limits.TrustedProxies
	isTrusted := func(a netip.Addr) bool {
		for _, p := range trusted {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	addr = addr.Unmap()
	if isTrusted(addr) {
		hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
		for i := len(hops) - 1; i >= 0; i-- {
			hop, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
			if err != nil {
				break
			}
			addr = hop.Unmap()
			if !isTrusted(addr) {
				break
			}
		}
	}
	if addr.Is6() {
		if p, err := addr.Prefix(64); err == nil {
			return p.String()
		}
	}
	return addr.String()
}

// sponsorLedger counts the fees this server paid for its senders within the
// last window: so many for one sender, so many for all of them.
type sponsorLedger struct {
	perSender, total int
	window           time.Duration

	mu    sync.Mutex
	spent map[string][]time.Time
}

// prune forgets the fees older than the window and returns how many remain.
func (l *sponsorLedger) prune(now time.Time) int {
	n := 0
	for key, times := range l.spent {
		kept := times[:0]
		for _, t := range times {
			if now.Sub(t) < l.window {
				kept = append(kept, t)
			}
		}
		if len(kept) == 0 {
			delete(l.spent, key)
			continue
		}
		l.spent[key] = kept
		n += len(kept)
	}
	return n
}

// room reports whether key may have one more fee paid, and if not, why and
// when the oldest fee that counts against it leaves the window.
func (l *sponsorLedger) room(key string, now time.Time) (string, time.Duration) {
	all := l.prune(now)
	if l.perSender >= 0 && len(l.spent[key]) >= l.perSender {
		return fmt.Sprintf("this account has had %d transfer fees paid for it in the last %s", l.perSender, l.window),
			l.spent[key][0].Add(l.window).Sub(now)
	}
	if l.total >= 0 && all >= l.total {
		oldest := now
		for _, times := range l.spent {
			if times[0].Before(oldest) {
				oldest = times[0]
			}
		}
		return fmt.Sprintf("this server has paid the %d transfer fees it sponsors in %s", l.total, l.window),
			oldest.Add(l.window).Sub(now)
	}
	return "", 0
}

// take counts one fee for key and returns how to give it back, or refuses.
func (l *sponsorLedger) take(key string, now time.Time) (func(), *rateRefusal) {
	if l == nil {
		return func() {}, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.spent == nil {
		l.spent = map[string][]time.Time{}
	}
	if why, retry := l.room(key, now); why != "" {
		return nil, sponsorRefusal(why, retry)
	}
	l.spent[key] = append(l.spent[key], now)
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			times := l.spent[key]
			for i, t := range times {
				if t.Equal(now) {
					l.spent[key] = append(times[:i], times[i+1:]...)
					break
				}
			}
			if len(l.spent[key]) == 0 {
				delete(l.spent, key)
			}
		})
	}, nil
}

// check is take without taking: what a build asks before it commits a coin.
func (l *sponsorLedger) check(key string, now time.Time) *rateRefusal {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if why, retry := l.room(key, now); why != "" {
		return sponsorRefusal(why, retry)
	}
	return nil
}

func sponsorRefusal(why string, retry time.Duration) *rateRefusal {
	return &rateRefusal{retry: retry,
		msg: why + `; pay the fee from the asset instead ("fee_mode": "convert"), or retry later`}
}

// rateRefusal is a request refused for now, not for good: 429, with the time
// after which it may be made again.
type rateRefusal struct {
	msg   string
	retry time.Duration
}

func (e *rateRefusal) Error() string { return e.msg }

// sponsorKey is who a sponsored fee is counted against: the enclave the
// transfer spends from, so every account on one key shares one allowance.
func sponsorKey(sender *store.User) string {
	if len(sender.Pubkeys) > 0 {
		return strings.ToLower(sender.Pubkeys[0])
	}
	return sender.AID
}

// takeSponsoredFee counts a sponsored fee against sender and the server's
// budget before the fee is spent. The func it returns gives the fee back when
// the transaction was never broadcast.
func (s *Server) takeSponsoredFee(sender *store.User) (func(), error) {
	refund, refusal := s.gates().sponsored.take(sponsorKey(sender), s.wallClock())
	if refusal != nil {
		return func() {}, refusal
	}
	return refund, nil
}

// sponsoredFeeRoom refuses a sponsored build for a sender whose allowance,
// or the server's, is spent, before any coin is committed to it.
func (s *Server) sponsoredFeeRoom(sender *store.User) *rateRefusal {
	return s.gates().sponsored.check(sponsorKey(sender), s.wallClock())
}

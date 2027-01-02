package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

const (
	// TagChallenge domain-separates account-key challenge signatures from
	// enclave transfer sighashes and other OpenAMP protocol tags.
	TagChallenge = "openamp-challenge-v1"

	// ChallengeMaxAge bounds how old a challenge timestamp may be when received.
	ChallengeMaxAge = 5 * time.Minute
	// ChallengeMaxSkew bounds how far ahead of this server's clock a challenge
	// timestamp may be to tolerate minor client clock drift.
	ChallengeMaxSkew = time.Minute

	HeaderChallenge = "X-OpenAMP-Challenge"
	HeaderSignature = "X-OpenAMP-Signature"
	HeaderPubkey    = "X-OpenAMP-Pubkey"

	maxChallengeBytes    = 1024
	minNonceBytes        = 8
	maxNonceBytes        = 128
	maxReplayKeys        = 100_000
	replayRescanInterval = time.Second
)

// ChallengeDigest returns the BIP340 tagged hash a wallet signs for an
// openamp-challenge-v1 challenge string (over the raw UTF-8 bytes of challenge).
func ChallengeDigest(challenge string) [32]byte {
	return taggedHash(TagChallenge, []byte(challenge))
}

// FormatChallenge formats a canonical request-bound challenge string:
//
//	openamp-challenge-v1|<method>|<target>|<unix_seconds>|<nonce>
func FormatChallenge(method, target string, unixSeconds int64, nonce string) string {
	return fmt.Sprintf("%s|%s|%s|%d|%s", TagChallenge, method, target, unixSeconds, nonce)
}

type challengeInput struct {
	challenge string
	sig       *schnorr.Signature
	pubHex    string
	ts        time.Time
}

type authFailure struct {
	status int
	retry  time.Duration
	msg    string
}

func (e *authFailure) Error() string { return e.msg }

func writeAuthFailure(w http.ResponseWriter, err *authFailure) {
	if err.status == http.StatusTooManyRequests {
		tooMany(w, err.retry, "%s", err.msg)
		return
	}
	httpErr(w, err.status, "%s", err.msg)
}

// replayGuard remembers verified challenge digests in process memory until
// their timestamps pass outside ChallengeMaxAge, preventing replay across the
// full acceptance window.
//
// Replay state is memory-only and does not persist across a daemon restart: a
// challenge still within its [-300s, +60s] acceptance window could be replayed
// after a restart, which is an accepted bound because openamp-challenge-v1
// gates read-only privacy disclosures and never mutates state or authorizes a
// spend.
type replayGuard struct {
	mu        sync.Mutex
	maxKeys   int
	seen      map[[32]byte]time.Time
	swept     time.Time
	fullSwept time.Time
	earliest  time.Time
	sweeps    int
}

func newReplayGuard() *replayGuard {
	return &replayGuard{
		maxKeys: maxReplayKeys,
		seen:    map[[32]byte]time.Time{},
	}
}

func (s *Server) challengeReplays() *replayGuard {
	s.replaysOnce.Do(func() {
		s.replays = newReplayGuard()
	})
	return s.replays
}

func (g *replayGuard) sweepLocked(now time.Time) {
	var earliest time.Time
	for k, until := range g.seen {
		if now.After(until) {
			delete(g.seen, k)
			continue
		}
		if earliest.IsZero() || until.Before(earliest) {
			earliest = until
		}
	}
	g.swept = now
	g.earliest = earliest
	g.sweeps++
}

// consume samples clock inside g.mu, re-validates that ts remains within
// [-ChallengeMaxAge, +ChallengeMaxSkew], atomically checks that challenge has
// not been used before, and records it until ts.Add(ChallengeMaxAge).
func (g *replayGuard) consume(challenge string, ts time.Time, clock func() time.Time) *authFailure {
	if clock == nil {
		clock = time.Now
	}
	key := sha256.Sum256([]byte(challenge))
	until := ts.Add(ChallengeMaxAge)

	g.mu.Lock()
	defer g.mu.Unlock()

	now := clock()
	if now.After(until) {
		return &authFailure{status: http.StatusUnauthorized, msg: "challenge timestamp has expired"}
	}
	if ts.After(now.Add(ChallengeMaxSkew)) {
		return &authFailure{status: http.StatusUnauthorized, msg: "challenge timestamp is too far in the future"}
	}

	if g.swept.IsZero() {
		g.swept = now
	} else if now.Sub(g.swept) >= time.Minute {
		g.sweepLocked(now)
	}
	if prevUntil, exists := g.seen[key]; exists {
		if !now.After(prevUntil) {
			return &authFailure{status: http.StatusUnauthorized, msg: "challenge has already been used"}
		}
		delete(g.seen, key)
	}
	if len(g.seen) >= g.maxKeys {
		canRescan := g.fullSwept.IsZero() || now.Sub(g.fullSwept) >= replayRescanInterval
		mayHaveExpired := g.earliest.IsZero() || now.After(g.earliest)
		if canRescan && mayHaveExpired {
			g.sweepLocked(now)
			g.fullSwept = now
		}
		if len(g.seen) >= g.maxKeys {
			retry := replayRescanInterval
			if !g.fullSwept.IsZero() {
				if wait := g.fullSwept.Add(replayRescanInterval).Sub(now); wait > retry {
					retry = wait
				}
			}
			if !g.earliest.IsZero() {
				if wait := g.earliest.Add(time.Nanosecond).Sub(now); wait > retry {
					retry = wait
				}
			}
			return &authFailure{
				status: http.StatusTooManyRequests,
				retry:  retry,
				msg:    "too many active challenges; retry shortly",
			}
		}
	}
	g.seen[key] = until
	if g.earliest.IsZero() || until.Before(g.earliest) {
		g.earliest = until
	}
	return nil
}

// parseChallengeInput inspects r for X-OpenAMP-* headers or challenge/sig/pubkey
// query parameters. When none are present it returns (nil, nil), marking an
// unauthenticated request. When any auth field is present it validates format,
// request binding, signature syntax, and timestamp bounds fail-closed.
func parseChallengeInput(r *http.Request, now time.Time) (*challengeInput, *authFailure) {
	hChal := r.Header.Values(HeaderChallenge)
	hSig := r.Header.Values(HeaderSignature)
	hPub := r.Header.Values(HeaderPubkey)
	hasHeader := len(hChal) > 0 || len(hSig) > 0 || len(hPub) > 0

	reqQuery, qErr := url.ParseQuery(r.URL.RawQuery)
	_, qHasChal := reqQuery["challenge"]
	_, qHasSig := reqQuery["sig"]
	_, qHasPub := reqQuery["pubkey"]
	hasQuery := qHasChal || qHasSig || qHasPub
	if !hasQuery && qErr != nil && rawQueryMentionsAuth(r.URL.RawQuery) {
		hasQuery = true
	}

	if !hasHeader && !hasQuery {
		return nil, nil
	}
	if r.Method != http.MethodGet {
		return nil, &authFailure{status: http.StatusUnauthorized, msg: "challenge authentication requires GET"}
	}
	if qErr != nil {
		return nil, &authFailure{status: http.StatusUnauthorized, msg: "malformed query string"}
	}
	if hasHeader && hasQuery {
		return nil, &authFailure{status: http.StatusUnauthorized, msg: "provide challenge authentication in headers or query parameters, not both"}
	}

	var challenge, sigHex, pubHex string
	if hasHeader {
		if len(hChal) > 1 || len(hSig) > 1 || len(hPub) > 1 {
			return nil, &authFailure{status: http.StatusUnauthorized, msg: "duplicate challenge authentication header"}
		}
		if len(hChal) == 1 {
			challenge = hChal[0]
		}
		if len(hSig) == 1 {
			sigHex = hSig[0]
		}
		if len(hPub) == 1 {
			pubHex = hPub[0]
			if pubHex == "" {
				return nil, &authFailure{status: http.StatusUnauthorized, msg: "empty challenge pubkey"}
			}
		}
	} else {
		if len(reqQuery["challenge"]) > 1 || len(reqQuery["sig"]) > 1 || len(reqQuery["pubkey"]) > 1 {
			return nil, &authFailure{status: http.StatusUnauthorized, msg: "duplicate challenge authentication parameter"}
		}
		if qHasChal {
			challenge = reqQuery["challenge"][0]
		}
		if qHasSig {
			sigHex = reqQuery["sig"][0]
		}
		if qHasPub {
			pubHex = reqQuery["pubkey"][0]
			if pubHex == "" {
				return nil, &authFailure{status: http.StatusUnauthorized, msg: "empty challenge pubkey"}
			}
		}
		delete(reqQuery, "challenge")
		delete(reqQuery, "sig")
		delete(reqQuery, "pubkey")
	}

	if challenge == "" || sigHex == "" {
		return nil, &authFailure{status: http.StatusUnauthorized, msg: "both challenge and signature are required"}
	}
	if len(challenge) > maxChallengeBytes {
		return nil, &authFailure{status: http.StatusUnauthorized, msg: "challenge exceeds maximum length"}
	}
	for i := 0; i < len(challenge); i++ {
		if c := challenge[i]; c < 0x21 || c > 0x7e {
			return nil, &authFailure{status: http.StatusUnauthorized, msg: "challenge must be printable non-space ASCII"}
		}
	}

	parts := strings.Split(challenge, "|")
	if len(parts) != 5 {
		return nil, &authFailure{status: http.StatusUnauthorized, msg: "challenge must have format openamp-challenge-v1|<method>|<target>|<timestamp>|<nonce>"}
	}
	if parts[0] != TagChallenge {
		return nil, &authFailure{status: http.StatusUnauthorized, msg: "challenge must start with " + TagChallenge}
	}
	if parts[1] != http.MethodGet {
		return nil, &authFailure{status: http.StatusUnauthorized, msg: "challenge method must be GET"}
	}
	if err := checkChallengeTarget(parts[2], r.URL.Path, reqQuery); err != nil {
		return nil, err
	}
	ts, err := parseChallengeTimestamp(parts[3], now)
	if err != nil {
		return nil, err
	}
	if err := checkChallengeNonce(parts[4]); err != nil {
		return nil, err
	}

	if len(sigHex) != 128 {
		return nil, &authFailure{status: http.StatusUnauthorized, msg: "signature must be 128 hex characters"}
	}
	rawSig, decErr := hex.DecodeString(sigHex)
	if decErr != nil || len(rawSig) != 64 {
		return nil, &authFailure{status: http.StatusUnauthorized, msg: "signature must be 128 hex characters"}
	}
	sig, sigErr := schnorr.ParseSignature(rawSig)
	if sigErr != nil {
		return nil, &authFailure{status: http.StatusUnauthorized, msg: "malformed BIP340 signature"}
	}

	if pubHex != "" {
		if pubHex != strings.ToLower(pubHex) || !validXOnly(pubHex) {
			return nil, &authFailure{status: http.StatusUnauthorized, msg: "pubkey must be a valid 64-character lowercase hex x-only key"}
		}
	}

	return &challengeInput{
		challenge: challenge,
		sig:       sig,
		pubHex:    pubHex,
		ts:        ts,
	}, nil
}

func rawQueryMentionsAuth(raw string) bool {
	for _, field := range strings.Split(raw, "&") {
		k, _, _ := strings.Cut(field, "=")
		if k == "challenge" || k == "sig" || k == "pubkey" {
			return true
		}
	}
	return false
}

func checkChallengeTarget(target, reqPath string, reqQuery url.Values) *authFailure {
	if !strings.HasPrefix(target, "/v1/") || strings.Contains(target, "#") || strings.Contains(target, "//") {
		return &authFailure{status: http.StatusUnauthorized, msg: "challenge target must be a canonical /v1/ path"}
	}
	targetPath, targetRawQuery, hasTargetQ := strings.Cut(target, "?")
	if hasTargetQ && targetRawQuery == "" {
		return &authFailure{status: http.StatusUnauthorized, msg: "challenge target has an empty query suffix"}
	}
	if targetPath != reqPath {
		return &authFailure{status: http.StatusUnauthorized, msg: "challenge target path does not match request"}
	}
	targetQuery, err := url.ParseQuery(targetRawQuery)
	if err != nil {
		return &authFailure{status: http.StatusUnauthorized, msg: "challenge target query is malformed"}
	}
	if _, ok := targetQuery["challenge"]; ok {
		return &authFailure{status: http.StatusUnauthorized, msg: "challenge target must not include auth parameters"}
	}
	if _, ok := targetQuery["sig"]; ok {
		return &authFailure{status: http.StatusUnauthorized, msg: "challenge target must not include auth parameters"}
	}
	if _, ok := targetQuery["pubkey"]; ok {
		return &authFailure{status: http.StatusUnauthorized, msg: "challenge target must not include auth parameters"}
	}
	for k, vals := range reqQuery {
		if len(vals) != 1 || k == "" {
			return &authFailure{status: http.StatusUnauthorized, msg: "duplicate or empty query parameter"}
		}
	}
	for k, vals := range targetQuery {
		if len(vals) != 1 || k == "" {
			return &authFailure{status: http.StatusUnauthorized, msg: "challenge target has duplicate or empty query parameter"}
		}
	}
	if len(targetQuery) != len(reqQuery) {
		return &authFailure{status: http.StatusUnauthorized, msg: "challenge target parameters do not match request"}
	}
	for k, vals := range targetQuery {
		rvals, ok := reqQuery[k]
		if !ok || rvals[0] != vals[0] {
			return &authFailure{status: http.StatusUnauthorized, msg: "challenge target parameters do not match request"}
		}
	}
	return nil
}

func parseChallengeTimestamp(s string, now time.Time) (time.Time, *authFailure) {
	if len(s) == 0 || len(s) > 12 || s[0] < '1' || s[0] > '9' {
		return time.Time{}, &authFailure{status: http.StatusUnauthorized, msg: "challenge timestamp must be positive Unix seconds"}
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return time.Time{}, &authFailure{status: http.StatusUnauthorized, msg: "challenge timestamp must be positive Unix seconds"}
		}
	}
	sec, err := strconv.ParseInt(s, 10, 64)
	if err != nil || sec <= 0 {
		return time.Time{}, &authFailure{status: http.StatusUnauthorized, msg: "challenge timestamp is out of range"}
	}
	ts := time.Unix(sec, 0)
	if ts.Before(now.Add(-ChallengeMaxAge)) {
		return time.Time{}, &authFailure{status: http.StatusUnauthorized, msg: "challenge timestamp has expired"}
	}
	if ts.After(now.Add(ChallengeMaxSkew)) {
		return time.Time{}, &authFailure{status: http.StatusUnauthorized, msg: "challenge timestamp is too far in the future"}
	}
	return ts, nil
}

func checkChallengeNonce(nonce string) *authFailure {
	if len(nonce) < minNonceBytes || len(nonce) > maxNonceBytes {
		return &authFailure{status: http.StatusUnauthorized, msg: fmt.Sprintf("challenge nonce must be %d to %d characters", minNonceBytes, maxNonceBytes)}
	}
	for i := 0; i < len(nonce); i++ {
		c := nonce[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '-') {
			return &authFailure{status: http.StatusUnauthorized, msg: "challenge nonce contains invalid characters"}
		}
	}
	return nil
}

// verifyChallenge verifies in against allowedPubs (lowercase or mixed-case 64-hex
// x-only keys) and atomically consumes the challenge in the replay guard,
// sampling s.wallClock inside the replay-guard mutex. It returns the lowercase
// hex of the key that signed, or an authFailure.
func (s *Server) verifyChallenge(in *challengeInput, allowedPubs []string) (string, *authFailure) {
	var normalized []string
	for _, pk := range allowedPubs {
		low := strings.ToLower(pk)
		if !slices.Contains(normalized, low) && validXOnly(low) {
			normalized = append(normalized, low)
		}
	}
	if in.pubHex != "" {
		if !slices.Contains(normalized, in.pubHex) {
			return "", &authFailure{status: http.StatusUnauthorized, msg: "challenge key does not belong to this account"}
		}
		normalized = []string{in.pubHex}
	}
	if len(normalized) == 0 {
		return "", &authFailure{status: http.StatusUnauthorized, msg: "challenge key does not belong to this account"}
	}

	digest := ChallengeDigest(in.challenge)
	var matched string
	for _, cand := range normalized {
		b, err := hex.DecodeString(cand)
		if err != nil || len(b) != 32 {
			continue
		}
		pk, err := schnorr.ParsePubKey(b)
		if err != nil {
			continue
		}
		if in.sig.Verify(digest[:], pk) {
			matched = cand
			break
		}
	}
	if matched == "" {
		return "", &authFailure{status: http.StatusUnauthorized, msg: "challenge signature does not verify for this account"}
	}
	if err := s.challengeReplays().consume(in.challenge, in.ts, s.wallClock); err != nil {
		return "", err
	}
	return matched, nil
}

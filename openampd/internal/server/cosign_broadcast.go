package server

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
	"time"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"

	"github.com/ConcatenaLabs/openamp/openampd/internal/elements"
	"github.com/ConcatenaLabs/openamp/openampd/internal/store"
)

// tagDvP domain-separates a sender's signed expiry from every other signature
// its enclave key makes: no transfer sighash can equal this tagged hash.
const tagDvP = "openamp-dvp-v1"

// tagCosign domain-separates a sender's request for a plain co-sign.
const tagCosign = "openamp-cosign-v1"

func taggedHash(tag string, msg []byte) [32]byte {
	t := sha256.Sum256([]byte(tag))
	h := sha256.New()
	h.Write(t[:])
	h.Write(t[:])
	h.Write(msg)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// ExpiryDigest is what a sender signs to bound a trade in time:
// tagged_hash("openamp-dvp-v1", txid (32 bytes, as displayed) || expires_at
// (8 bytes, big-endian Unix seconds)). The txid excludes witnesses, so the
// expiry binds the trade's body, signed before or after the other parties.
func ExpiryDigest(txid string, expiresAt int64) ([32]byte, error) {
	id, err := hex.DecodeString(txid)
	if err != nil || len(id) != 32 {
		return [32]byte{}, fmt.Errorf("txid must be 64 hex characters")
	}
	msg := make([]byte, 40)
	copy(msg, id)
	binary.BigEndian.PutUint64(msg[32:], uint64(expiresAt))
	return taggedHash(tagDvP, msg), nil
}

// CosignDigest is what a sender signs to ask for a plain co-sign of its own
// transaction: tagged_hash("openamp-cosign-v1", txid (32 bytes, as
// displayed)). A plain co-sign hands the policy signature to the caller,
// which may then broadcast whenever it likes; so only the sender may ask for
// one. A counterparty holding the sender's input signature and signed expiry
// (a trade) cannot make this signature, and must go through the broadcast
// path, which enforces the expiry.
func CosignDigest(txid string) ([32]byte, error) {
	id, err := hex.DecodeString(txid)
	if err != nil || len(id) != 32 {
		return [32]byte{}, fmt.Errorf("txid must be 64 hex characters")
	}
	return taggedHash(tagCosign, id), nil
}

// checkSenderSig verifies the sender's request for a plain co-sign.
func checkSenderSig(tx *elements.Tx, sender *store.User, sigHex string) error {
	if sigHex == "" {
		return refuseCode("sender_sig", "a co-sign needs sender_sig: the sender's signature over tagged_hash(\"%s\", txid)", tagCosign)
	}
	digest, err := CosignDigest(tx.TxID())
	if err != nil {
		return err
	}
	pkb, err := hex.DecodeString(sender.Pubkeys[0])
	if err != nil {
		return err
	}
	pk, err := schnorr.ParsePubKey(pkb)
	if err != nil {
		return err
	}
	raw, err := hex.DecodeString(sigHex)
	if err != nil {
		return refuseCode("sender_sig", "sender_sig: %v", err)
	}
	sig, err := schnorr.ParseSignature(raw)
	if err != nil || !sig.Verify(digest[:], pk) {
		return refuseCode("sender_sig", "sender_sig is not the sender's signature over this transaction")
	}
	return nil
}

// checkExpiryTime refuses a broadcast once its signed expiry has passed.
func (s *Server) checkExpiryTime(expiresAt int64) error {
	return s.checkExpiryTimeFor("sender", expiresAt)
}

func (s *Server) checkExpiryTimeFor(role string, expiresAt int64) error {
	if !s.now().Before(time.Unix(expiresAt, 0)) {
		return refuseCode("expired", "the %s's offer expired at %s", role, time.Unix(expiresAt, 0).UTC().Format(time.RFC3339))
	}
	return nil
}

// checkExpiry verifies the sender's signed expiry and that it has not passed.
func (s *Server) checkExpiry(tx *elements.Tx, sender *store.User, expiresAt int64, sigHex string) error {
	return s.checkExpiryFor(tx, sender, "sender", expiresAt, sigHex)
}

// checkExpiryFor verifies signer's Schnorr signature over ExpiryDigest(txid, expiresAt)
// and that expiresAt has not passed.
func (s *Server) checkExpiryFor(tx *elements.Tx, signer *store.User, role string, expiresAt int64, sigHex string) error {
	if expiresAt <= 0 || sigHex == "" {
		return fmt.Errorf("a broadcast needs expires_at and the %s's expiry_sig over it", role)
	}
	if signer == nil || len(signer.Pubkeys) == 0 {
		return fmt.Errorf("cannot verify %s's expiry_sig: signer has no registered pubkey", role)
	}
	digest, err := ExpiryDigest(tx.TxID(), expiresAt)
	if err != nil {
		return err
	}
	pkb, err := hex.DecodeString(signer.Pubkeys[0])
	if err != nil {
		return err
	}
	pk, err := schnorr.ParsePubKey(pkb)
	if err != nil {
		return err
	}
	raw, err := hex.DecodeString(sigHex)
	if err != nil {
		return fmt.Errorf("expiry_sig: %v", err)
	}
	sig, err := schnorr.ParseSignature(raw)
	if err != nil || !sig.Verify(digest[:], pk) {
		return fmt.Errorf("expiry_sig is not the %s's signature over this transaction and expiry", role)
	}
	return s.checkExpiryTimeFor(role, expiresAt)
}

// userSigError marks a client-supplied user_sigs mismatch (surfaced as HTTP 409)
// distinct from internal sighash or key parsing errors (HTTP 500).
type userSigError struct{ msg string }

func (e *userSigError) Error() string { return e.msg }

// verifyUserSigs checks the sender's signature on each claimed input against
// the sighash this server computes, before the policy signer runs.
func verifyUserSigs(tx *elements.Tx, spent []*elements.SpentOutput, sender *store.User,
	inputs []int, userSigs map[string]string, leaf []byte, genesis [32]byte) (map[int][]byte, map[int][32]byte, error) {
	pkb, err := hex.DecodeString(sender.Pubkeys[0])
	if err != nil {
		return nil, nil, err
	}
	pk, err := schnorr.ParsePubKey(pkb)
	if err != nil {
		return nil, nil, err
	}
	verified := make(map[int][]byte, len(inputs))
	sighashes := make(map[int][32]byte, len(inputs))
	for _, idx := range inputs {
		sh, err := elements.TaprootSighash(tx, spent, elements.SighashDefault, genesis, idx, leaf)
		if err != nil {
			return nil, nil, err
		}
		raw, err := hex.DecodeString(userSigs[strconv.Itoa(idx)])
		if err != nil {
			return nil, nil, &userSigError{fmt.Sprintf("user_sigs[%d]: %v", idx, err)}
		}
		sig, err := schnorr.ParseSignature(raw)
		if err != nil || !sig.Verify(sh[:], pk) {
			return nil, nil, &userSigError{fmt.Sprintf("user_sigs[%d] is not the sender's signature over this input", idx)}
		}
		verified[idx] = raw
		sighashes[idx] = sh
	}
	return verified, sighashes, nil
}

// completeAndBroadcast puts each claimed input's witness together, the policy
// signature and the verified sender signature, checks the mempool gate and
// signed expiry immediately before submission, and broadcasts. Every other
// input must arrive signed. The caller records the approval and any placement
// metadata before calling this, undoes them on a definite rejection, and keeps
// them if the broadcast outcome is uncertain.
func (s *Server) completeAndBroadcast(tx *elements.Tx, sender *store.User,
	policySigs, userSigs map[int][]byte, leaf, control []byte, expiresAt int64) (string, error) {
	for len(tx.InWit) < len(tx.In) {
		tx.InWit = append(tx.InWit, &elements.TxInWitness{})
	}
	for idx, polSig := range policySigs {
		raw, ok := userSigs[idx]
		if !ok {
			return "", &userSigError{fmt.Sprintf("user_sigs[%d] is not the sender's signature over this input", idx)}
		}
		tx.InWit[idx].ScriptWitness = [][]byte{polSig, raw, leaf, control}
	}
	signed := hex.EncodeToString(tx.Serialize())
	if err := s.mempoolGate("cosign-broadcast", signed, map[string]any{"sender": sender.AID}); err != nil {
		return "", err
	}
	if err := s.checkExpiryTime(expiresAt); err != nil {
		return "", err
	}
	return s.broadcast(signed)
}

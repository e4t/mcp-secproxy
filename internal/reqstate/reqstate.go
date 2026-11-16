// Copyright SUSE LLC
// SPDX-License-Identifier: MIT

// Package reqstate produces and verifies the requestState tokens of cancel
// and replay (D47, D49, DESIGN.md §4.7.4): opaque, encrypted and
// authenticated records of an interrupted tool call and the elicitation
// answers given so far.
//
// Keys are random 256-bit keys held only in memory. With E the validity of a
// token and L the key lifetime (L ≥ 2E), a key signs new tokens for L − E
// and verifies until it is L old; at most two keys are alive at a time. A
// restart discards all keys: outstanding tokens then no longer verify, and
// the call simply starts a fresh round.
package reqstate

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/e4t/mcp-secproxy/authz"
)

// version is the token format version, authenticated with the payload.
const version = 1

// ErrUnverifiable is returned by Open for tokens that do not verify:
// malformed, altered, signed by an unknown or discarded key (e.g. before a
// restart), or of another format version.
var ErrUnverifiable = errors.New("requestState does not verify")

// State is the content of a requestState token.
type State struct {
	// Identity is the client identity key (§0, authz.Identity.Key).
	Identity string `json:"id"`
	// Claims is the fingerprint of the token's scopes and claims under
	// which the answers were given (ClaimsFingerprint).
	Claims []byte `json:"cl"`
	Route  string `json:"r"`
	Member string `json:"m"`
	// Call is the hash of the tool name and arguments (CallHash).
	Call []byte `json:"c"`
	// Answers are the elicitations answered so far, in order.
	Answers []Answer `json:"a,omitempty"`
	// Pending is the hash of the elicitation asked in the last round, and
	// PendingID its input-request ID; the client's answer comes with the
	// repeat (inputResponses[PendingID]).
	Pending   []byte `json:"p,omitempty"`
	PendingID string `json:"pi,omitempty"`
	// Round counts the input-required results of the call so far.
	Round  int       `json:"n"`
	Expiry time.Time `json:"e"`
}

// Answer is one elicitation answered by the client.
type Answer struct {
	// Request is the hash of the elicitation's parameters (Hash).
	Request []byte `json:"q"`
	// Response is the client's answer (an ElicitResult).
	Response json.RawMessage `json:"s"`
}

// Ring holds the keys and seals and opens tokens. It is safe for concurrent
// use.
type Ring struct {
	maxAge   time.Duration // E
	lifetime time.Duration // L
	now      func() time.Time

	mu   sync.Mutex
	keys []*key // newest last
}

type key struct {
	id      uint64
	created time.Time
	aead    cipher.AEAD
}

// NewRing creates a key ring for tokens valid for maxAge with keys living
// for lifetime; lifetime must be at least twice maxAge (D49).
func NewRing(maxAge, lifetime time.Duration) (*Ring, error) {
	if maxAge <= 0 || lifetime < 2*maxAge {
		return nil, fmt.Errorf("reqstate: key lifetime %v must be at least twice the token validity %v", lifetime, maxAge)
	}
	return &Ring{maxAge: maxAge, lifetime: lifetime, now: time.Now}, nil
}

// MaxAge returns the validity of new tokens.
func (r *Ring) MaxAge() time.Duration { return r.maxAge }

// prune drops keys older than the lifetime. r.mu must be held.
func (r *Ring) prune(now time.Time) {
	r.keys = slices.DeleteFunc(r.keys, func(k *key) bool { return now.Sub(k.created) >= r.lifetime })
}

// signingKey returns the key for new tokens, generating one if the newest
// key's signing window (L − E) is over. r.mu must be held.
func (r *Ring) signingKey(now time.Time) (*key, error) {
	r.prune(now)
	if n := len(r.keys); n > 0 && now.Sub(r.keys[n-1].created) < r.lifetime-r.maxAge {
		return r.keys[n-1], nil
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(raw[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	k := &key{id: binary.BigEndian.Uint64(id[:]), created: now, aead: aead}
	r.keys = append(r.keys, k)
	return k, nil
}

// header is the authenticated, unencrypted prefix: version and key ID.
func header(id uint64) []byte {
	h := make([]byte, 9)
	h[0] = version
	binary.BigEndian.PutUint64(h[1:], id)
	return h
}

// Seal sets st's expiry to now + E and returns the token.
func (r *Ring) Seal(st State) (string, error) {
	r.mu.Lock()
	now := r.now()
	k, err := r.signingKey(now)
	r.mu.Unlock()
	if err != nil {
		return "", err
	}
	st.Expiry = now.Add(r.maxAge)
	plain, err := json.Marshal(st)
	if err != nil {
		return "", err
	}
	h := header(k.id)
	return base64.RawURLEncoding.EncodeToString(k.aead.Seal(h, nil, plain, h)), nil
}

// Open decrypts and authenticates a token. It returns ErrUnverifiable for
// tokens that do not verify; expiry and binding are checked by Check.
func (r *Ring) Open(token string) (*State, error) {
	data, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(data) < 9 || data[0] != version {
		return nil, ErrUnverifiable
	}
	id := binary.BigEndian.Uint64(data[1:9])
	r.mu.Lock()
	r.prune(r.now())
	var k *key
	for _, c := range r.keys {
		if c.id == id {
			k = c
		}
	}
	r.mu.Unlock()
	if k == nil {
		return nil, ErrUnverifiable
	}
	plain, err := k.aead.Open(nil, nil, data[9:], data[:9])
	if err != nil {
		return nil, ErrUnverifiable
	}
	var st State
	if err := json.Unmarshal(plain, &st); err != nil {
		return nil, ErrUnverifiable
	}
	return &st, nil
}

// Outcome is the result of checking a repeat's requestState (§4.7.4).
type Outcome int

const (
	// Valid: the stored answers may be used for the replay.
	Valid Outcome = iota
	// Fresh: the token is ignored, the call is replayed as a new one.
	Fresh
	// Rejected: the token belongs to another client identity (misuse).
	Rejected
)

func (o Outcome) String() string {
	switch o {
	case Valid:
		return "valid"
	case Fresh:
		return "fresh"
	case Rejected:
		return "rejected"
	}
	return fmt.Sprintf("Outcome(%d)", int(o))
}

// Check verifies a token against the repeat it came with: want holds the
// repeat's identity, claims fingerprint, route, member and call hash. A
// token of another identity is Rejected; one that does not verify, has
// expired, or does not match in any other respect leads to a Fresh round.
func (r *Ring) Check(token string, want State) (*State, Outcome) {
	st, err := r.Open(token)
	if err != nil {
		return nil, Fresh
	}
	switch {
	case st.Identity != want.Identity:
		return nil, Rejected
	case !r.now().Before(st.Expiry),
		!bytes.Equal(st.Claims, want.Claims),
		st.Route != want.Route, st.Member != want.Member,
		!bytes.Equal(st.Call, want.Call):
		return nil, Fresh
	}
	return st, Valid
}

// volatileClaims change with every token refresh and do not count as a
// change of the permission context.
var volatileClaims = []string{"exp", "iat", "nbf", "jti"}

// ClaimsFingerprint is a hash of the token's scopes and claims, except
// those that change with every refresh. Nil info (authorization disabled)
// has a fixed fingerprint.
func ClaimsFingerprint(info *authz.Info) []byte {
	v := map[string]any{}
	if info != nil {
		scopes := slices.Clone(info.Scopes)
		slices.Sort(scopes)
		claims := map[string]any{}
		for k, c := range info.Claims {
			if !slices.Contains(volatileClaims, k) {
				claims[k] = c
			}
		}
		v["scopes"], v["claims"] = scopes, claims
	}
	data, _ := json.Marshal(v) // map keys are sorted
	sum := sha256.Sum256(data)
	return sum[:]
}

// CallHash is a hash of a tool call's name and arguments, independent of
// the order of object keys.
func CallHash(tool string, args json.RawMessage) []byte {
	return Hash(json.RawMessage(fmt.Sprintf(`{"name":%q,"arguments":%s}`, tool, nonEmpty(args))))
}

// Hash is a hash of a JSON value in canonical form (object keys sorted,
// numbers as written).
func Hash(v json.RawMessage) []byte {
	sum := sha256.Sum256(canonical(v))
	return sum[:]
}

func nonEmpty(v json.RawMessage) json.RawMessage {
	if len(bytes.TrimSpace(v)) == 0 {
		return json.RawMessage("null")
	}
	return v
}

// canonical re-encodes a JSON value with sorted object keys; invalid JSON
// is used as is.
func canonical(v json.RawMessage) []byte {
	dec := json.NewDecoder(bytes.NewReader(v))
	dec.UseNumber()
	var x any
	if err := dec.Decode(&x); err != nil {
		return v
	}
	out, err := json.Marshal(x)
	if err != nil {
		return v
	}
	return out
}

// Package apikey issues and authenticates GitHub-style API tokens:
//
//	<prefix>_<30 random base62 chars><6 base62 CRC-32 chars>
//
// The prefix lets secret scanners recognise leaked tokens; the checksum lets the
// server reject typos and garbage without touching the database. Only the SHA-256
// of a token is stored. That is enough, without a slow KDF, because the token is
// ~178 bits of randomness.
package apikey

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash/crc32"
	"net/http"
	"regexp"
	"strings"

	"github.com/rum-go-framework/authn"
)

// Method is the authn.Subject.Method set by the authenticator.
const Method = "apikey"

// ErrMalformed means the token does not have the expected format, prefix or
// checksum. It wraps authn.ErrUnauthenticated, so authn.Middleware answers 401.
var ErrMalformed = fmt.Errorf("apikey: malformed token: %w", authn.ErrUnauthenticated)

// ErrNotFound is what a Store returns for an unknown, revoked or expired key. It
// wraps authn.ErrUnauthenticated, so authn.Middleware answers 401.
var ErrNotFound = fmt.Errorf("apikey: key not found: %w", authn.ErrUnauthenticated)

const (
	alphabet    = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	randomLen   = 30
	checksumLen = 6
	// Largest multiple of len(alphabet) that fits in a byte: bytes at or above it
	// are discarded so that b%62 stays uniform.
	sampleLimit = 256 - 256%len(alphabet)
)

var prefixPattern = regexp.MustCompile(`^[a-z][a-z0-9]{0,15}$`)

// Store resolves a token hash to the owner of the key.
type Store interface {
	// LookupByHash returns the ID the key belongs to. Unknown, revoked and
	// expired keys must be reported as ErrNotFound (wrapping is fine); that
	// policy lives in the app. Any other error means the store itself failed and
	// is not a verdict on the key, so it surfaces as a 500 rather than a 401.
	LookupByHash(ctx context.Context, hash [32]byte) (id string, err error)
}

// Generate returns a new token for prefix and the hash to store. The token must
// be shown to its owner once and never persisted.
func Generate(prefix string) (token string, hash [32]byte, err error) {
	if err := checkPrefix(prefix); err != nil {
		return "", [32]byte{}, err
	}
	random, err := randomBase62(randomLen)
	if err != nil {
		return "", [32]byte{}, fmt.Errorf("apikey: read random: %w", err)
	}
	token = prefix + "_" + random + checksum(random)
	return token, Hash(token), nil
}

// Hash returns the SHA-256 of the full token string.
func Hash(token string) [32]byte { return sha256.Sum256([]byte(token)) }

// Validate checks format, prefix and checksum of token without any I/O. It
// returns an error wrapping ErrMalformed on failure.
func Validate(prefix, token string) error {
	body, ok := strings.CutPrefix(token, prefix+"_")
	if !ok || len(body) != randomLen+checksumLen {
		return ErrMalformed
	}
	for i := 0; i < len(body); i++ {
		if strings.IndexByte(alphabet, body[i]) < 0 {
			return ErrMalformed
		}
	}
	if body[randomLen:] != checksum(body[:randomLen]) {
		return ErrMalformed
	}
	return nil
}

// NewAuthenticator returns an authn.Authenticator for "Authorization: Bearer"
// tokens carrying prefix. Requests without such a token yield a zero Subject so
// that other bearer schemes can handle them. It panics if prefix is invalid,
// which is a programmer error.
func NewAuthenticator(prefix string, store Store) authn.Authenticator {
	if err := checkPrefix(prefix); err != nil {
		panic(err)
	}
	return authn.AuthenticatorFunc(func(r *http.Request) (authn.Subject, error) {
		scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if !strings.EqualFold(scheme, "Bearer") || !strings.HasPrefix(token, prefix+"_") {
			return authn.Subject{}, nil
		}
		if err := Validate(prefix, token); err != nil {
			return authn.Subject{}, err
		}

		id, err := store.LookupByHash(r.Context(), Hash(token))
		if err != nil {
			return authn.Subject{}, fmt.Errorf("apikey: lookup: %w", err)
		}
		// A store that reports success with no owner would otherwise yield a
		// Subject that looks authenticated (Method is set) but is nobody.
		if id == "" {
			return authn.Subject{}, errors.New("apikey: store returned empty id")
		}
		return authn.Subject{Method: Method, ID: id}, nil
	})
}

func checkPrefix(prefix string) error {
	if !prefixPattern.MatchString(prefix) {
		return fmt.Errorf("apikey: invalid prefix %q: must match %s", prefix, prefixPattern)
	}
	return nil
}

func randomBase62(n int) (string, error) {
	out := make([]byte, 0, n)
	buf := make([]byte, n)
	for len(out) < n {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, b := range buf {
			if int(b) < sampleLimit && len(out) < n {
				out = append(out, alphabet[int(b)%len(alphabet)])
			}
		}
	}
	return string(out), nil
}

// checksum is the CRC-32 of random in base62, left-padded with '0'. 62^6 exceeds
// 2^32, so six characters always suffice.
func checksum(random string) string {
	sum := crc32.ChecksumIEEE([]byte(random))
	var out [checksumLen]byte
	for i := checksumLen - 1; i >= 0; i-- {
		out[i] = alphabet[sum%uint32(len(alphabet))]
		sum /= uint32(len(alphabet))
	}
	return string(out[:])
}

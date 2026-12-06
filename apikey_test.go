package apikey

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rum-go-framework/authn"
)

func mustGenerate(t *testing.T, prefix string) (string, [32]byte) {
	t.Helper()
	token, hash, err := Generate(prefix)
	if err != nil {
		t.Fatal(err)
	}
	return token, hash
}

func TestGenerate(t *testing.T) {
	token, hash := mustGenerate(t, "myapp")

	if len(token) != len("myapp_")+36 {
		t.Errorf("token length = %d", len(token))
	}
	if err := Validate("myapp", token); err != nil {
		t.Errorf("generated token does not validate: %v", err)
	}
	if hash != Hash(token) {
		t.Error("returned hash is not Hash(token)")
	}
	other, _ := mustGenerate(t, "myapp")
	if other == token {
		t.Error("two tokens are identical")
	}
}

func TestGenerateRejectsInvalidPrefix(t *testing.T) {
	for _, p := range []string{"", "1abc", "Abc", "my_app", "my-app", "abcdefghijklmnopq", " app", "app\n"} {
		if _, _, err := Generate(p); err == nil {
			t.Errorf("Generate(%q) succeeded", p)
		}
	}
	if _, _, err := Generate("abcdefghijklmnop"); err != nil {
		t.Errorf("16-char prefix rejected: %v", err)
	}
}

func TestHash(t *testing.T) {
	// echo -n abc | sha256sum
	const want = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	h := Hash("abc")
	if got := hex.EncodeToString(h[:]); got != want {
		t.Errorf("Hash(abc) = %s", got)
	}
}

func TestChecksumEncoding(t *testing.T) {
	// crc32.ChecksumIEEE("123456789") is the standard check value 0xCBF43926.
	// Pinning the encoding keeps already-issued tokens valid across refactors.
	tests := []struct{ in, want string }{
		{"123456789", "3jZRME"},
		{"", "000000"}, // CRC of empty input is 0: padding must be '0'
	}
	for _, tt := range tests {
		if got := checksum(tt.in); got != tt.want {
			t.Errorf("checksum(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

// mutateChar swaps the character at i for a different base62 one.
func mutateChar(token string, i int) string {
	c := byte('a')
	if token[i] == c {
		c = 'b'
	}
	return token[:i] + string(c) + token[i+1:]
}

func TestValidate(t *testing.T) {
	token, _ := mustGenerate(t, "myapp")
	body := token[len("myapp_"):]

	tests := []struct {
		name   string
		prefix string
		token  string
		ok     bool
	}{
		{"valid", "myapp", token, true},
		{"wrong prefix", "other", token, false},
		{"prefix of prefix", "my", token, false},
		{"missing underscore", "myapp", "myapp" + body, false},
		{"empty", "myapp", "", false},
		{"only prefix", "myapp", "myapp_", false},
		{"too short", "myapp", token[:len(token)-1], false},
		{"too long", "myapp", token + "0", false},
		{"random char mutated", "myapp", mutateChar(token, len("myapp_")+3), false},
		{"checksum char mutated", "myapp", mutateChar(token, len(token)-1), false},
		{"non base62 char", "myapp", token[:len(token)-1] + "-", false},
		{"unicode", "myapp", "myapp_" + strings.Repeat("é", 18), false},
		{"uppercase prefix", "myapp", strings.ToUpper(token[:5]) + token[5:], false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Validate(tt.prefix, tt.token)
			if (err == nil) != tt.ok {
				t.Fatalf("Validate = %v, want ok=%v", err, tt.ok)
			}
			if err != nil && !errors.Is(err, ErrMalformed) {
				t.Errorf("error %v does not wrap ErrMalformed", err)
			}
		})
	}
}

func TestRandomBase62UsesFullAlphabet(t *testing.T) {
	seen := map[rune]bool{}
	for range 200 {
		s, err := randomBase62(randomLen)
		if err != nil {
			t.Fatal(err)
		}
		if len(s) != randomLen {
			t.Fatalf("length = %d", len(s))
		}
		for _, c := range s {
			if !strings.ContainsRune(alphabet, c) {
				t.Fatalf("char %q outside alphabet", c)
			}
			seen[c] = true
		}
	}
	if len(seen) != len(alphabet) {
		t.Errorf("saw %d distinct chars, want %d", len(seen), len(alphabet))
	}
}

type fakeStore struct {
	hash [32]byte
	id   string
	err  error
	got  *[32]byte
}

func (s fakeStore) LookupByHash(_ context.Context, h [32]byte) (string, error) {
	if s.got != nil {
		*s.got = h
	}
	if s.err != nil {
		return "", s.err
	}
	if h != s.hash {
		return "", ErrNotFound
	}
	return s.id, nil
}

func TestAuthenticator(t *testing.T) {
	token, hash := mustGenerate(t, "myapp")
	mutated := mutateChar(token, len(token)-1)
	storeErr := errors.New("db down")

	tests := []struct {
		name      string
		header    string
		store     fakeStore
		want      authn.Subject
		wantErr   error
		wantAnyEr bool
		wantLook  bool
		want401   bool
	}{
		{name: "no header", header: "", store: fakeStore{hash: hash, id: "dev1"}},
		{name: "basic scheme", header: "Basic " + token, store: fakeStore{hash: hash, id: "dev1"}},
		{name: "scheme only", header: "Bearer", store: fakeStore{hash: hash, id: "dev1"}},
		{name: "foreign bearer token", header: "Bearer eyJhbGciOi.abc.def", store: fakeStore{hash: hash, id: "dev1"}},
		{name: "other prefix", header: "Bearer other_" + token[6:], store: fakeStore{hash: hash, id: "dev1"}},
		{name: "valid", header: "Bearer " + token, store: fakeStore{hash: hash, id: "dev1"}, want: authn.Subject{Method: Method, ID: "dev1"}, wantLook: true},
		{name: "scheme case-insensitive", header: "bEaReR " + token, store: fakeStore{hash: hash, id: "dev1"}, want: authn.Subject{Method: Method, ID: "dev1"}, wantLook: true},
		{name: "bad checksum", header: "Bearer " + mutated, store: fakeStore{hash: hash, id: "dev1"}, wantErr: ErrMalformed, wantAnyEr: true, want401: true},
		{name: "truncated", header: "Bearer " + token[:20], store: fakeStore{hash: hash, id: "dev1"}, wantErr: ErrMalformed, wantAnyEr: true, want401: true},
		{name: "unknown key", header: "Bearer " + token, store: fakeStore{id: "dev1"}, wantErr: ErrNotFound, wantAnyEr: true, wantLook: true, want401: true},
		{name: "store error", header: "Bearer " + token, store: fakeStore{err: storeErr}, wantErr: storeErr, wantAnyEr: true, wantLook: true},
		{name: "empty id", header: "Bearer " + token, store: fakeStore{hash: hash, id: ""}, wantAnyEr: true, wantLook: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var looked [32]byte
			tt.store.got = &looked
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			if tt.header != "" {
				r.Header.Set("Authorization", tt.header)
			}

			got, err := NewAuthenticator("myapp", tt.store).Authenticate(r)

			if (err != nil) != tt.wantAnyEr {
				t.Fatalf("err = %v, want error=%v", err, tt.wantAnyEr)
			}
			if err != nil && errors.Is(err, authn.ErrUnauthenticated) != tt.want401 {
				t.Errorf("errors.Is(%v, authn.ErrUnauthenticated) = %v, want %v", err, !tt.want401, tt.want401)
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Errorf("err = %v, want wrapping %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("subject = %+v, want %+v", got, tt.want)
			}
			if tt.wantLook && looked != hash {
				t.Error("store was not asked for Hash(token)")
			}
			if !tt.wantLook && looked != ([32]byte{}) {
				t.Error("store was consulted for a token that should be rejected earlier")
			}
		})
	}
}

func TestNewAuthenticatorPanicsOnInvalidPrefix(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("expected panic")
		}
	}()
	NewAuthenticator("Bad_Prefix", fakeStore{})
}

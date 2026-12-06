# apikey

GitHub-style API tokens for machine clients (devices, scripts, integrations), plus an [authn](https://github.com/rum-go-framework/authn) `Authenticator` for `Authorization: Bearer` requests.

A token looks like `<prefix>_<30 random base62 chars><6 base62 CRC-32 chars>`:

- The prefix lets secret scanners recognise a leaked token.
- The checksum lets the server reject typos and garbage without touching the database.
- Only the SHA-256 of a token is stored. A slow KDF is unnecessary because the token carries ~178 bits of randomness.

Unlike a human password, which does need a slow KDF: see [password](https://github.com/rum-go-framework/password).

Use it for long-lived, revocable credentials. For browser users use [session](https://github.com/rum-go-framework/session); for short-lived signed tokens (JWT, OAuth) use something else.

Persistence, expiry, revocation, scopes and rate limiting are yours: the module ships no storage.

## Install

```sh
go get github.com/rum-go-framework/apikey
```

## Usage

This example shows a SQL-backed `Store`, key creation, and mounting the authenticator behind `authn.Middleware`.

```go
package main

import (
	"context"
	"database/sql"
	"errors"
	"net/http"

	"github.com/rum-go-framework/apikey"
	"github.com/rum-go-framework/authn"
)

const prefix = "myapp"

// keyStore implements apikey.Store. The query is where expiry
// and revocation are enforced.
type keyStore struct{ db *sql.DB }

func (s keyStore) LookupByHash(
	ctx context.Context, hash [32]byte,
) (string, error) {
	var ownerID string
	err := s.db.QueryRowContext(ctx,
		`SELECT owner_id FROM api_keys
		 WHERE hash = $1 AND revoked_at IS NULL
		 AND (expires_at IS NULL OR expires_at > now())`,
		hash[:]).Scan(&ownerID)
	if errors.Is(err, sql.ErrNoRows) {
		// Unknown, revoked or expired key: 401.
		return "", apikey.ErrNotFound
	}
	// Any other error is an outage: 500.
	return ownerID, err
}

// createKey returns the token to show to ownerID once.
// Only the hash is stored.
func createKey(
	ctx context.Context, db *sql.DB, ownerID string,
) (string, error) {
	token, hash, err := apikey.Generate(prefix)
	if err != nil {
		return "", err
	}
	_, err = db.ExecContext(ctx,
		`INSERT INTO api_keys (hash, owner_id) VALUES ($1, $2)`,
		hash[:], ownerID)
	if err != nil {
		return "", err
	}
	return token, nil
}

type Caller struct{ OwnerID string }

func routes(db *sql.DB, api http.Handler) http.Handler {
	auth := apikey.NewAuthenticator(prefix, keyStore{db})
	build := func(ctx context.Context, s authn.Subject) (Caller, error) {
		return Caller{OwnerID: s.ID}, nil
	}

	mux := http.NewServeMux()
	mux.Handle("/api/", authn.Middleware(auth, build, true)(api))
	return mux
}
```

## API

| Name | Description |
|---|---|
| `Generate` | New token and the hash to store. |
| `Hash` | SHA-256 of the full token string. |
| `Validate` | Format, prefix and checksum check, no I/O. |
| `NewAuthenticator` | `authn.Authenticator` for `Authorization: Bearer`. |
| `Store` | Your lookup of a hash to an owner or key ID. |
| `Method` | `"apikey"`, the `authn.Subject.Method` it sets. |
| `ErrMalformed` | Wrong format, prefix or checksum. |
| `ErrNotFound` | Unknown, revoked or expired key. |

Both errors wrap `authn.ErrUnauthenticated`.

### Generate

```go
func Generate(prefix string) (token string, hash [32]byte, err error)
```

Returns a new token and the hash to store. It fails if `prefix` is invalid or the system random source fails.

`prefix` must match `^[a-z][a-z0-9]{0,15}$`: lowercase, no underscore (the underscore is the separator).

### Hash

```go
func Hash(token string) [32]byte
```

SHA-256 of the full token string.

### Validate

```go
func Validate(prefix, token string) error
```

Checks format, prefix and checksum with no I/O. It returns an error wrapping `ErrMalformed`. It does not prove the token was issued.

### NewAuthenticator

```go
func NewAuthenticator(prefix string, store Store) authn.Authenticator
```

Authenticates `Authorization: Bearer <token>`. It panics if `prefix` is invalid.

### Authenticator behaviour

- No `Authorization` header, another scheme, or a bearer token that does not start with `<prefix>_`: zero `authn.Subject` and a nil error. Another authenticator (for example a JWT one in `authn.AnyOf`) can then try.
- Token with the prefix but wrong length, alphabet or checksum: an error wrapping `ErrMalformed`, and the store is not consulted.
- The scheme name is case-insensitive.
- Well-formed token: `Store.LookupByHash` is called with `Hash(token)`.
- Success: `authn.Subject{Method: "apikey", ID: id}`.

Any store error is returned wrapped as `apikey: lookup: ...`; `errors.Is(err, ErrNotFound)` still holds.

A nil error with an empty `id` is rejected with a plain error (not `ErrUnauthenticated`: it is a store bug, so it answers `500`). A buggy store therefore cannot produce an authenticated but anonymous `Subject`.

`authn.Middleware` answers `401` for errors wrapping `authn.ErrUnauthenticated` (`ErrMalformed`, `ErrNotFound`) and `500` for any other error, such as a database outage, with no error text in the response. A good key is therefore never reported as invalid just because the store is down.

### The Store contract

```go
LookupByHash(ctx context.Context, hash [32]byte) (id string, err error)
```

It must return `ErrNotFound` (wrapping is fine) for unknown, revoked and expired keys, and an `id` that is not empty for valid ones.

Any other error is treated as an infrastructure failure (`500`); returning one for a missing key makes clients see `500` instead of `401`.

The module never sees expiry or revocation: if your store ignores them, revoked keys keep working. Make the lookup a single indexed query on the hash, as in the example.

The returned `id` becomes `Subject.ID`. Return whatever your `build` function needs to load the owner or key (an owner ID, or a key ID if you want per-key scopes or audit).

## Anti-patterns

### Storing or logging raw tokens

The token is a bearer credential: anyone who reads it can use it. Keep only the hash, show the token to its owner once, and never write it to logs, error messages or analytics. The module itself never includes a token in an error.

```go
// Wrong: raw token in the database
db.Exec(
	`INSERT INTO api_keys (token, owner_id) VALUES ($1, $2)`,
	token, ownerID)

// Right: only the hash
db.Exec(
	`INSERT INTO api_keys (hash, owner_id) VALUES ($1, $2)`,
	hash[:], ownerID)
```

### Looking keys up by the raw token

Always call `Hash` first (the authenticator does). Matching on the hash means the secret is never compared byte-by-byte against stored values, so the module needs no constant-time comparison for it.

The only plain string comparison in the code is of the public checksum, which is not secret.

### A store that ignores expiry and revocation

There is no expiry or revoked flag in the module. Put both in the lookup query (or delete revoked rows), and return `ErrNotFound` for them.

```go
// Wrong: any row with this hash is valid forever
`SELECT owner_id FROM api_keys WHERE hash = $1`

// Right
`SELECT owner_id FROM api_keys
 WHERE hash = $1 AND revoked_at IS NULL
 AND (expires_at IS NULL OR expires_at > now())`
```

### Treating Validate as authentication

A passing `Validate` means only "this looks like one of our tokens"; anyone can compute a valid checksum. Authentication requires the store lookup.

### Sending tokens anywhere but the Authorization header

The authenticator reads only that header. Putting tokens in URLs (query string) leaks them into access logs and referrers.

### Changing the format of issued tokens

The checksum encoding is pinned by tests so that issued tokens stay valid. Do not change the prefix of a deployed key family without a migration, since `Validate` and the authenticator reject any other prefix.

### Relying on the module for abuse protection

There is no rate limiting, lockout or last-used tracking. Add rate limiting in front of the authenticator, since failed lookups reach your database.

## Testing

No test helpers ship with the module. Implement `Store` with a map keyed by `[32]byte` in your tests, as the module's own tests do:

```go
type memStore map[[32]byte]string

func (m memStore) LookupByHash(
	_ context.Context, h [32]byte,
) (string, error) {
	id, ok := m[h]
	if !ok {
		return "", apikey.ErrNotFound
	}
	return id, nil
}
```

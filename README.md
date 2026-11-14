# apikey

GitHub-style API tokens: `<prefix>_<30 random base62 chars><6 base62 CRC-32 chars>`. Only the SHA-256 of a token is stored. The prefix helps secret scanners; the checksum rejects garbage without a database lookup.

```go
token, hash, err := apikey.Generate("myapp") // show token once, store hash

auth := apikey.NewAuthenticator("myapp", store) // store implements LookupByHash(ctx, [32]byte) (id string, err error)
```

The authenticator reads `Authorization: Bearer <token>`. Requests without a bearer token carrying the prefix yield a zero `authn.Subject` so another authenticator can handle them; a token with the prefix but a bad format or checksum is an error. Expiry and revocation are the store's responsibility.

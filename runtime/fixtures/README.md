# Development fixtures

`mock-idp-key.pem` and `mock-idp-jwks.json` are a fixed RS256 key pair for the
development identity provider (`src/bin/mock_idp.rs`) and the JWKS unit tests.

They are deliberately public and must never be used outside local development or
tests. The mock IdP refuses to bind a non-loopback address without an explicit
opt-in and refuses to start with `APP_ENV=production`.

# Go Auth Service

## Environment
- `DATABASE_URI`
- `DATABASE_NAME`
- `JWT_PRIVATE_KEY_PATH` (or `JWT_PRIVATE_KEY` with the PEM content): RSA key, at least 2048 bits, used to sign tokens with RS256
- `TOKEN_EXPIRATION_IN_MINUTES`
- `REFRESH_TOKEN_EXPIRATION_IN_HOURS`
- `BASE_URL`
- `FRONTEND_URL` (optional, used in welcome email)
- `BREVO_API_URL`
- `BREVO_API_KEY`
- `SUPPORT_EMAIL`
- `MAILER_SOURCE_NAME`
- `TRUSTED_PROXIES` (optional): comma-separated IPs or CIDRs of the reverse proxies in front of the service, e.g. `127.0.0.1,10.0.0.0/8`. See [Running behind a proxy](#running-behind-a-proxy)

## Signing key
Tokens are signed with RS256. Generate a key once per environment and keep it out of git:

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out jwt-private.pem
```

### Verifying tokens in other services
Other services verify tokens with the public key from `/.well-known/jwks.json` and never need the private key. A token is valid only if all of these hold:

- `alg` is `RS256` (reject anything else, `none` and `HS256` included)
- `kid` matches a key in the JWKS
- the signature verifies
- `exp` is in the future
- `type` is `access`. **Refresh tokens are signed with the same key**, so skipping this check means a refresh token is accepted as an access token.
- `iss` equals this service's `BASE_URL`, if you want to pin the issuer

Access token claims: `iss`, `sub` (user id), `type`, `jti`, `iat`, `exp`, `username`, `userId`, `email`, `roles`.

A JWT can't be revoked before it expires. If a service has to honour logout immediately, it should call `GET /auth/me`, which also checks that the session still exists.

## Running behind a proxy
Rate limits are per client IP. Behind a reverse proxy every request comes from the proxy's address, so without `TRUSTED_PROXIES` all users share one limit (5 sign-up emails per 10 minutes for everyone).

Set `TRUSTED_PROXIES` to the proxy addresses and have the proxy append the client address to `X-Forwarded-For`. With nginx:

```nginx
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
```

The header is only read when the request comes from a trusted proxy, and it is read right to left, so clients can't spoof their address by sending their own `X-Forwarded-For`.

## Rate limits
Requests over a limit get `429 Too Many Requests` with `{"code": 1, "message": "Too many requests, please try again later"}`.

| Route | Limit |
| --- | --- |
| `POST /auth/signIn` | 10/min per IP, and 5/min per username (whatever the IP) |
| `POST /auth/refreshToken` | 30/min per IP |
| `POST /auth/signUp/email`, `POST /auth/reset-password/email` | 5 per 10 min per IP |
| `POST /auth/signUp/otp`, `POST /auth/signUp/personal-details`, `POST /auth/reset-password/otp`, `POST /auth/reset-password` | 10/min per IP |

On top of these:
- a new OTP can be requested at most once a minute per email. On signup this returns `429` with how long to wait. On password reset it's hidden and returns the usual response, so it can't reveal whether the account exists.
- an OTP is valid for 5 minutes and allows 5 attempts. After that a new code must be requested.

"Per IP" means per client address, with IPv6 clients grouped by `/64` since one host usually controls a whole `/64`. Behind a proxy, see [Running behind a proxy](#running-behind-a-proxy). Limits are kept in memory, per instance. With several instances behind a load balancer, each one counts separately.

## Passwords
- Hashed with bcrypt. Passwords longer than 72 bytes (bcrypt's limit) are rejected with `400` before the verification token is used, so the user can retry with the same token.
- Hashes from older versions (unsalted SHA-256) still work and are replaced with bcrypt the next time the user signs in.

## Sign-in errors
- An unknown username and a wrong password both return `401 {"code": 1, "message": "Invalid credentials"}`.
- Every attempt costs exactly one bcrypt comparison, whether the account doesn't exist, has a bcrypt hash, still has a legacy SHA-256 hash, or is a signup that was never finished. Response times don't reveal which accounts exist or what kind of hash they have.
- `401 Account is not active` is only returned after a correct password.

## Sessions
- Access and refresh tokens are stored only as SHA-256 hashes, so a database leak doesn't expose live tokens. The indexes for these lookups are created at startup.
- Every refresh rotates the refresh token. Each refresh token works once.
- Every used refresh token is recorded (collection `used-refresh-token`, removed by a TTL index when the token expires). If any of them is presented again more than 10 seconds after it was used, the session it belongs to is revoked, however many rotations happened since: either the client or an attacker holds a stale copy, so both have to sign in again. The user's other sessions are not affected.
- Within 10 seconds a replay just gets a 401, so two tabs refreshing at once don't log the user out.
- `POST /auth/reset-password/email` returns the same response whether or not the email has an account.

## Endpoints
- `POST /auth/signIn`
- `POST /auth/refreshToken`
- `POST /auth/logout`
- `POST /auth/signUp/email`
- `POST /auth/signUp/otp`
- `POST /auth/signUp/personal-details`
- `POST /auth/reset-password/email`
- `POST /auth/reset-password/otp`
- `POST /auth/reset-password`
- `GET /auth/me` (protected)
- `GET /.well-known/jwks.json`: public signing key, for other services to verify tokens
- Swagger UI: `http://localhost:8080/swagger/index.html`

## Examples

### Sign in
```bash
curl -X POST http://localhost:8080/auth/signIn \
  -H "Content-Type: application/json" \
  -d '{"username":"user@example.com","password":"secret"}'
```

### Refresh token
```bash
curl -X POST http://localhost:8080/auth/refreshToken \
  -H "Content-Type: application/json" \
  -d '{"refreshToken":"<refresh-token>"}'
```

### Logout
```bash
curl -X POST http://localhost:8080/auth/logout \
  -H "Content-Type: application/json" \
  -d '{"refreshToken":"<refresh-token>"}'
```

### Registration flow
```bash
curl -X POST http://localhost:8080/auth/signUp/email \
  -H "Content-Type: application/json" \
  -d '{"firstname":"Ada","lastname":"Lovelace","email":"ada@example.com"}'
```

```bash
curl -X POST http://localhost:8080/auth/signUp/otp \
  -H "Content-Type: application/json" \
  -d '{"email":"ada@example.com","code":"123456"}'
```
Returns `{"message": "...", "verificationToken": "<token>"}`. The token is single-use and expires after 10 minutes. The emailed code is valid for 5 minutes and allows 5 attempts, after which a new one must be requested (at most one per minute).

```bash
curl -X POST http://localhost:8080/auth/signUp/personal-details \
  -H "Content-Type: application/json" \
  -d '{"email":"ada@example.com","verificationToken":"<token>","password":"secret","passwordConfirmation":"secret"}'
```

### Reset password flow
```bash
curl -X POST http://localhost:8080/auth/reset-password/email \
  -H "Content-Type: application/json" \
  -d '{"email":"ada@example.com"}'
```

```bash
curl -X POST http://localhost:8080/auth/reset-password/otp \
  -H "Content-Type: application/json" \
  -d '{"email":"ada@example.com","code":"123456"}'
```
Returns `{"message": "...", "verificationToken": "<token>"}`. The token is single-use and expires after 10 minutes. The emailed code is valid for 5 minutes and allows 5 attempts, after which a new one must be requested (at most one per minute).

```bash
curl -X POST http://localhost:8080/auth/reset-password \
  -H "Content-Type: application/json" \
  -d '{"email":"ada@example.com","verificationToken":"<token>","password":"newsecret","passwordConfirmation":"newsecret"}'
```

### Protected route
```bash
curl http://localhost:8080/auth/me \
  -H "Authorization: Bearer <access-token>"
```

## Tests
```bash
go test ./...
```
The unit tests cover token signing and verification (including forged and alg-swapped tokens), the JWKS output, token uniqueness, rate-limit keys and client-IP resolution. They don't need MongoDB.

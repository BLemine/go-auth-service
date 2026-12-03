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

Other services should verify tokens against `/.well-known/jwks.json` (match on `kid`, accept only `RS256`) and never need the private key.

## Running behind a proxy
Rate limits are per client IP. Behind a reverse proxy every request comes from the proxy's address, so without `TRUSTED_PROXIES` all users share one limit (5 sign-up emails per 10 minutes for everyone).

Set `TRUSTED_PROXIES` to the proxy addresses and have the proxy append the client address to `X-Forwarded-For`. With nginx:

```nginx
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
```

The header is only read when the request comes from a trusted proxy, and it is read right to left, so clients can't spoof their address by sending their own `X-Forwarded-For`.

## Sessions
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
Returns `{"message": "...", "verificationToken": "<token>"}`. The token is single-use and expires after 10 minutes. A code allows 5 attempts, after which a new one must be requested (at most one per minute).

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
Returns `{"message": "...", "verificationToken": "<token>"}`. The token is single-use and expires after 10 minutes. A code allows 5 attempts, after which a new one must be requested (at most one per minute).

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

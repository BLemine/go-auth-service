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

## Signing key
Tokens are signed with RS256. Generate a key once per environment and keep it out of git:

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out jwt-private.pem
```

Other services should verify tokens against `/.well-known/jwks.json` (match on `kid`, accept only `RS256`) and never need the private key.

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

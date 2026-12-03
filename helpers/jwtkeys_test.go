package helpers

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"go-auth-service/models"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"go.mongodb.org/mongo-driver/v2/bson"
)

// The signing key is loaded once per process, so all tests share this key.
var testKey *rsa.PrivateKey

func TestMain(m *testing.M) {
	var err error
	testKey, err = rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	dir, _ := os.MkdirTemp("", "jwtkeys")
	path := filepath.Join(dir, "key.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(testKey)})
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		panic(err)
	}
	os.Setenv("JWT_PRIVATE_KEY_PATH", path)
	os.Setenv("TOKEN_EXPIRATION_IN_MINUTES", "15")
	os.Setenv("REFRESH_TOKEN_EXPIRATION_IN_HOURS", "24")
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func TestRS256SignAndValidate(t *testing.T) {
	user := models.User{Id: bson.NewObjectID(), Username: "ada", Email: "ada@example.com", Roles: []string{"USER"}}
	access, refresh, _, _, err := GetAccessToken(user)
	if err != nil {
		t.Fatal(err)
	}

	parsed, _, err := jwt.NewParser().ParseUnverified(access, jwt.MapClaims{})
	if err != nil || parsed.Method.Alg() != "RS256" || parsed.Header["kid"] == nil {
		t.Fatalf("expected RS256 token with kid, got alg=%v kid=%v err=%v", parsed.Method.Alg(), parsed.Header["kid"], err)
	}

	if _, err := ValidateJWT(access, TokenTypeAccess); err != nil {
		t.Fatalf("access token rejected: %v", err)
	}
	if _, err := ValidateJWT(refresh, TokenTypeRefresh); err != nil {
		t.Fatalf("refresh token rejected: %v", err)
	}
	if _, err := ValidateJWT(refresh, TokenTypeAccess); err == nil {
		t.Fatal("refresh token accepted as access token")
	}
}

func TestValidateRejectsForgedTokens(t *testing.T) {
	key, _ := loadSigningKey()
	claims := jwt.MapClaims{"type": TokenTypeAccess, "exp": 9999999999, "roles": []string{"ADMIN"}}

	// HS256 signed with the public key bytes (classic alg-confusion attack).
	pubDER, _ := x509.MarshalPKIXPublicKey(&testKey.PublicKey)
	hs := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	hs.Header["kid"] = key.kid
	hsStr, _ := hs.SignedString(pubDER)
	if _, err := ValidateJWT(hsStr, TokenTypeAccess); err == nil {
		t.Fatal("HS256 token accepted")
	}

	// RS256 signed by another key that claims our kid.
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	rs := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	rs.Header["kid"] = key.kid
	rsStr, _ := rs.SignedString(other)
	if _, err := ValidateJWT(rsStr, TokenTypeAccess); err == nil {
		t.Fatal("token signed by a foreign key accepted")
	}
}

func TestJWKSMatchesSigningKey(t *testing.T) {
	rec := httptest.NewRecorder()
	JWKSHandler(rec, httptest.NewRequest("GET", "/.well-known/jwks.json", nil))

	var body jwks
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || len(body.Keys) != 1 {
		t.Fatalf("bad JWKS: %s", rec.Body.String())
	}
	k := body.Keys[0]
	n, _ := base64.RawURLEncoding.DecodeString(k.N)
	e, _ := base64.RawURLEncoding.DecodeString(k.E)
	if k.Alg != "RS256" || new(big.Int).SetBytes(n).Cmp(testKey.N) != 0 || int(new(big.Int).SetBytes(e).Int64()) != testKey.E {
		t.Fatalf("JWKS does not match the signing key: %+v", k)
	}
	if containsKey(rec.Body.Bytes(), "d") {
		t.Fatal("JWKS leaks private key material")
	}
}

func containsKey(raw []byte, field string) bool {
	var doc struct{ Keys []map[string]any }
	_ = json.Unmarshal(raw, &doc)
	for _, k := range doc.Keys {
		if _, ok := k[field]; ok {
			return true
		}
	}
	return false
}

func TestTokensIssuedTogetherAreDistinct(t *testing.T) {
	user := models.User{Id: bson.NewObjectID(), Username: "ada", Email: "ada@example.com"}
	a1, r1, _, _, err1 := GetAccessToken(user)
	a2, r2, _, _, err2 := GetAccessToken(user)
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	if a1 == a2 || r1 == r2 {
		t.Fatal("tokens issued in the same second are identical; refresh rotation is broken")
	}
}

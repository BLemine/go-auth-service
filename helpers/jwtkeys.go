package helpers

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"os"
	"sync"

	"github.com/go-chi/render"
)

// signingKey is the RSA key used to sign tokens (RS256). Other services verify
// tokens with the public key published at /.well-known/jwks.json, so they never
// need, and can never use, the private key.
type signingKey struct {
	private *rsa.PrivateKey
	kid     string
}

var loadSigningKey = sync.OnceValues(func() (*signingKey, error) {
	pemData := []byte(os.Getenv("JWT_PRIVATE_KEY"))
	if len(pemData) == 0 {
		path := os.Getenv("JWT_PRIVATE_KEY_PATH")
		if path == "" {
			return nil, errors.New("JWT_PRIVATE_KEY_PATH (or JWT_PRIVATE_KEY) is not set")
		}
		var err error
		if pemData, err = os.ReadFile(path); err != nil {
			return nil, err
		}
	}
	return parseSigningKey(pemData)
})

func parseSigningKey(pemData []byte) (*signingKey, error) {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, errors.New("JWT private key is not valid PEM")
	}

	var key *rsa.PrivateKey
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		key = k
	} else if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		rsaKey, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("JWT private key must be an RSA key")
		}
		key = rsaKey
	} else {
		return nil, errors.New("JWT private key must be a PKCS#1 or PKCS#8 RSA key")
	}
	if key.N.BitLen() < 2048 {
		return nil, errors.New("JWT private key must be at least 2048 bits")
	}

	// kid = base64url(SHA-256(public key DER)), stable for a given key.
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(der)

	return &signingKey{private: key, kid: base64.RawURLEncoding.EncodeToString(sum[:16])}, nil
}

// InitSigningKey loads the signing key, so a bad configuration fails at startup
// instead of on the first sign-in.
func InitSigningKey() error {
	_, err := loadSigningKey()
	return err
}

type jwk struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

type jwks struct {
	Keys []jwk `json:"keys"`
}

func (k *signingKey) jwks() jwks {
	pub := k.private.PublicKey
	return jwks{Keys: []jwk{{
		Kty: "RSA",
		Use: "sig",
		Alg: "RS256",
		Kid: k.kid,
		N:   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}}}
}

// JWKSHandler serves the public signing key so other services can verify tokens.
func JWKSHandler(w http.ResponseWriter, r *http.Request) {
	key, err := loadSigningKey()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		render.JSON(w, r, map[string]string{"message": "Internal server error"})
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	render.JSON(w, r, key.jwks())
}

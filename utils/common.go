package utils

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"

	"github.com/go-chi/chi/v5"
	"go.mongodb.org/mongo-driver/v2/bson"
	"golang.org/x/crypto/bcrypt"
)

func WriteResponse(w http.ResponseWriter, message string) {
	_, err := w.Write([]byte(message))
	if err != nil {
		fmt.Println("Oops got an error at request handling", err)
		return
	}
}

// StartApp initializes the application server and begins listening on the specified address with the provided router.
func StartApp(address string, router *chi.Mux) error {
	return http.ListenAndServe(address, router)
}

// MaxPasswordBytes is bcrypt's input limit; HashPassword rejects longer passwords.
const MaxPasswordBytes = 72

func HashPassword(password string) (string, error) {
	hashed, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(hashed), nil
}

func IsLegacySHA256Hash(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, r := range value {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// CheckPasswordHash reports whether password matches storedHash.
//
// Every path costs exactly one bcrypt comparison, so the response time doesn't
// reveal what kind of hash an account has: legacy SHA-256 hashes, empty values and
// placeholders (such as unfinished signups) take as long as a real bcrypt check,
// and as long as the dummy comparison done for unknown users.
func CheckPasswordHash(password string, storedHash string) bool {
	if IsLegacySHA256Hash(storedHash) {
		_ = bcrypt.CompareHashAndPassword([]byte(DummyPasswordHash()), []byte(password))
		return subtle.ConstantTimeCompare([]byte(GetSHA256Hash(password)), []byte(storedHash)) == 1
	}

	if _, err := bcrypt.Cost([]byte(storedHash)); err != nil {
		// Not a usable bcrypt hash (empty, placeholder, corrupted): never matches.
		_ = bcrypt.CompareHashAndPassword([]byte(DummyPasswordHash()), []byte(password))
		return false
	}

	return bcrypt.CompareHashAndPassword([]byte(storedHash), []byte(password)) == nil
}

var dummyPasswordHash = sync.OnceValue(func() string {
	hashed, _ := bcrypt.GenerateFromPassword([]byte("dummy-password-for-timing"), bcrypt.DefaultCost)
	return string(hashed)
})

// DummyPasswordHash is a valid bcrypt hash to compare against when a user doesn't
// exist, so the response time doesn't reveal whether the account exists.
func DummyPasswordHash() string {
	return dummyPasswordHash()
}

func GetSHA256Hash(data string) string {
	sum := sha256.Sum256([]byte(data))
	return hex.EncodeToString(sum[:])
}

func GetElementObjectId(elementId string) (bson.ObjectID, error) {
	return bson.ObjectIDFromHex(elementId)
}

func ToObjectIDs(ids []string) ([]bson.ObjectID, error) {
	oids := make([]bson.ObjectID, 0, len(ids))
	for _, s := range ids {
		oid, err := bson.ObjectIDFromHex(s)
		if err != nil {
			return nil, err
		}
		oids = append(oids, oid)
	}
	return oids, nil
}

func DecodeJSONRequest[T any](r *http.Request, dst *T) error {
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		return err
	}
	return nil
}

// GenerateSecureToken returns 32 random bytes, base64url-encoded.
func GenerateSecureToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

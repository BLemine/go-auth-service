package helpers

import (
	"crypto/subtle"
	"errors"
	"go-auth-service/models"
	"go-auth-service/utils"
	"log"
	"net/http"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

const (
	// OtpValidity is how long an emailed code can be confirmed.
	OtpValidity = 5 * time.Minute
	// OtpMaxAttempts is how many guesses a single code allows before it is burned.
	OtpMaxAttempts = 5
	// OtpResendCooldown is the minimum delay between two codes for the same email/operation.
	OtpResendCooldown = time.Minute
)

// VerifyOtp checks a submitted code against the pending OTP for (email, operationType).
//
// The OTP is looked up without the code, and every attempt, right or wrong, is counted
// atomically before the code is compared. After OtpMaxAttempts failures the code
// can no longer be confirmed, and the user has to request a new one.
func VerifyOtp(email string, operationType string, code string) (models.OTP, *AuthError) {
	otpCollection := utils.GetDatabaseCollection("otp")
	ctx, cancel := utils.GetDatabaseContext()
	defer cancel()

	invalid := &AuthError{Code: http.StatusBadRequest, Message: "Invalid or expired OTP"}
	internal := &AuthError{Code: http.StatusInternalServerError, Message: "Internal server error"}

	// Count the attempt first, and only if attempts remain, so concurrent guesses
	// can't exceed the limit.
	var otp models.OTP
	err := otpCollection.FindOneAndUpdate(ctx,
		bson.D{
			{"userEmail", email},
			{"operationType", operationType},
			{"isVerified", false},
			{"attemptCount", bson.D{{"$lt", OtpMaxAttempts}}},
		},
		bson.D{{"$inc", bson.D{{"attemptCount", 1}}}},
		options.FindOneAndUpdate().SetReturnDocument(options.After),
	).Decode(&otp)

	if errors.Is(err, mongo.ErrNoDocuments) {
		// No pending code, or it's exhausted. Exhausted codes are kept (not deleted)
		// so the resend cooldown still applies to them.
		return models.OTP{}, invalid
	}
	if err != nil {
		log.Println("Oops an error occurred during otp verification::: ", err)
		return models.OTP{}, internal
	}

	if time.Since(otp.CreationDate.Time()) > OtpValidity {
		_, _ = otpCollection.DeleteOne(ctx, bson.D{{"_id", otp.Id}})
		return models.OTP{}, &AuthError{Code: http.StatusBadRequest, Message: "OTP has expired"}
	}

	if subtle.ConstantTimeCompare([]byte(otp.Code), []byte(code)) != 1 {
		if otp.AttemptCount >= OtpMaxAttempts {
			return models.OTP{}, &AuthError{
				Code:    http.StatusBadRequest,
				Message: "Too many failed attempts. Please request a new code",
			}
		}
		return models.OTP{}, invalid
	}

	return otp, nil
}

// VerificationTokenValidity is how long the token returned by a successful OTP
// confirmation can be used to complete the flow (set a password).
const VerificationTokenValidity = 10 * time.Minute

// MarkOtpVerified marks a confirmed OTP as verified and returns a single-use
// verification token. Only its SHA-256 hash is stored.
func MarkOtpVerified(otp models.OTP) (string, *AuthError) {
	internal := &AuthError{Code: http.StatusInternalServerError, Message: "Internal server error"}

	token, err := utils.GenerateSecureToken()
	if err != nil {
		log.Println("Oops couldn't generate the verification token::: ", err)
		return "", internal
	}

	otpCollection := utils.GetDatabaseCollection("otp")
	ctx, cancel := utils.GetDatabaseContext()
	defer cancel()

	_, err = otpCollection.UpdateOne(ctx, bson.D{
		{"_id", otp.Id},
	}, bson.D{
		{"$set", bson.D{
			{"isVerified", true},
			{"verificationTokenHash", utils.GetSHA256Hash(token)},
			{"verifiedAt", utils.GetCurrentDateToTime()},
		}},
	})
	if err != nil {
		log.Println("Oops couldn't mark the otp as verified::: ", err)
		return "", internal
	}

	return token, nil
}

// ConsumeVerificationToken atomically deletes the verified OTP matching the token,
// so a token can complete its flow exactly once.
func ConsumeVerificationToken(email string, operationType string, token string) *AuthError {
	invalid := &AuthError{Code: http.StatusBadRequest, Message: "Invalid or expired verification token"}
	if token == "" {
		return invalid
	}

	otpCollection := utils.GetDatabaseCollection("otp")
	ctx, cancel := utils.GetDatabaseContext()
	defer cancel()

	var otp models.OTP
	err := otpCollection.FindOneAndDelete(ctx, bson.D{
		{"userEmail", email},
		{"operationType", operationType},
		{"isVerified", true},
		{"verificationTokenHash", utils.GetSHA256Hash(token)},
	}).Decode(&otp)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return invalid
	}
	if err != nil {
		log.Println("Oops couldn't consume the verification token::: ", err)
		return &AuthError{Code: http.StatusInternalServerError, Message: "Internal server error"}
	}

	if time.Since(otp.VerifiedAt.Time()) > VerificationTokenValidity {
		return invalid
	}
	return nil
}

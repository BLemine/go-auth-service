package helpers

import (
	"errors"
	"fmt"
	"go-auth-service/config"
	"go-auth-service/models"
	"go-auth-service/utils"
	"log"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/go-chi/render"
	"github.com/golang-jwt/jwt/v5"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

const (
	TokenTypeAccess  = "access"
	TokenTypeRefresh = "refresh"
)

type AuthError struct {
	Code    int
	Message string
}

func (e AuthError) Error() string {
	return e.Message
}

// sendOtpMail emails the code. It never writes to the HTTP response: the caller
// decides what the client sees, so failure details stay in the server logs.
func sendOtpMail(email string, otpCode string, validityInMinutes int) error {
	htmlContent, err := utils.RenderTemplate("email-verification.html", map[string]any{
		"verificationCode":  otpCode,
		"validityInMinutes": validityInMinutes,
	})
	if err != nil {
		return fmt.Errorf("render otp template: %w", err)
	}

	commonMailingConfig, err := config.GetMailingCommonConfig()
	if err != nil {
		return fmt.Errorf("load mailing-common config: %w", err)
	}

	err = utils.SendMail(
		models.SendMailRequest{
			Source: models.MailSource{
				Name:  commonMailingConfig.SourceName,
				Email: commonMailingConfig.SupportEmail,
			},
			Destinations: []models.MailDestination{
				{
					Email: email,
				},
			},
			Subject: "Email Verification Code",
			Body:    htmlContent,
		},
	)
	if err != nil {
		return fmt.Errorf("send otp mail: %w", err)
	}
	return nil
}

func SendAccountCreationMail(user models.User) error {
	frontendUrl := os.Getenv("FRONTEND_URL")
	if frontendUrl == "" {
		frontendUrl = os.Getenv("BASE_URL")
	}

	clientName := user.Firstname
	if clientName == "" {
		clientName = user.Username
	}

	htmlContent, err := utils.RenderTemplate("account-creation.html", map[string]any{
		"clientName":  clientName,
		"frontendUrl": frontendUrl,
	})
	if err != nil {
		log.Println("template render error:", err)
		return err
	}

	commonMailingConfig, mailingConfigErr := config.GetMailingCommonConfig()
	if mailingConfigErr != nil {
		log.Println("Couldn't load 'mailing-common' config with error:", mailingConfigErr)
		return mailingConfigErr
	}

	sendingMailErr := utils.SendMail(
		models.SendMailRequest{
			Source: models.MailSource{
				Name:  commonMailingConfig.SourceName,
				Email: commonMailingConfig.SupportEmail,
			},
			Destinations: []models.MailDestination{
				{
					Email: user.Email,
				},
			},
			Subject: "Welcome to SomeApp",
			Body:    htmlContent,
		},
	)
	if sendingMailErr != nil {
		log.Println("Oops couldn't send the mail", sendingMailErr)
		return sendingMailErr
	}

	return nil
}

// OtpSentMessage is the response to a successful code request. The password reset
// flow also returns it for unknown emails and during the resend cooldown, so the
// response doesn't reveal whether an account exists.
const OtpSentMessage = "Check your email for the verification code"

// HandleOtpCreation creates (or replaces) the OTP for (userEmail, operationType) and
// emails it. With concealCooldown, a request inside the resend cooldown gets the
// normal success response instead of a 429, and no new code is sent.
func HandleOtpCreation(w http.ResponseWriter, r *http.Request, userEmail string, operationType string, concealCooldown bool) {
	// Email OTP handling
	otpCollection := utils.GetDatabaseCollection("otp")
	otpCtx, otpCancel := utils.GetDatabaseContext()
	defer otpCancel()

	var existingOtp models.OTP
	otpSelectionErr := otpCollection.FindOne(otpCtx, bson.D{
		{"userEmail", userEmail},
		{"operationType", operationType},
	}).Decode(&existingOtp)

	if otpSelectionErr != nil && !errors.Is(otpSelectionErr, mongo.ErrNoDocuments) {
		w.WriteHeader(http.StatusInternalServerError)
		utils.WriteResponse(w, "Internal server error")
		log.Println("Oops an error occurred during finding otp ::: ", otpSelectionErr)
		return
	}

	otpCode, otpCreationErr := utils.GenerateOTP()
	if otpCreationErr != nil {
		w.WriteHeader(http.StatusInternalServerError)
		utils.WriteResponse(w, "Internal server error")
		log.Println("Oops couldn't generate the otp::: ", otpCreationErr)
		return
	}

	if existingOtp.Id != bson.NilObjectID {
		sinceLastCode := time.Since(existingOtp.CreationDate.Time())
		if sinceLastCode < OtpResendCooldown {
			if concealCooldown {
				render.JSON(w, r, OtpSentMessage)
				return
			}
			w.WriteHeader(http.StatusTooManyRequests)
			wait := int((OtpResendCooldown - sinceLastCode).Seconds()) + 1
			render.JSON(w, r, "Please wait "+strconv.Itoa(wait)+" seconds before requesting a new code")
			return
		}

		_, updateErr := otpCollection.UpdateOne(otpCtx, bson.D{
			{"_id", existingOtp.Id},
		}, bson.D{
			{"$set", bson.D{
				{"attemptCount", 0},
				{"creationDate", utils.GetCurrentDateToTime()},
				{"code", otpCode},
				{"isVerified", false},
			}},
		})
		if updateErr != nil {
			w.WriteHeader(http.StatusInternalServerError)
			utils.WriteResponse(w, "Internal server error")
			log.Println("Oops couldn't update the otp::: ", updateErr)
			return
		}
	} else {
		_, insertionErr := otpCollection.InsertOne(otpCtx, bson.D{
			{"userEmail", userEmail},
			{"operationType", operationType},
			{"attemptCount", 0},
			{"creationDate", utils.GetCurrentDateToTime()},
			{"code", otpCode},
			{"isVerified", false},
		})
		if insertionErr != nil {
			w.WriteHeader(http.StatusInternalServerError)
			utils.WriteResponse(w, "Internal server error")
			log.Println("Oops couldn't insert the otp::: ", insertionErr)
			return
		}
	}

	if mailErr := sendOtpMail(userEmail, otpCode, int(OtpValidity/time.Minute)); mailErr != nil {
		log.Println("Oops couldn't send the otp mail::: ", mailErr)

		// The user never received this code: drop it so it can't be guessed and the
		// resend cooldown doesn't block an immediate retry.
		_, cleanupErr := otpCollection.DeleteOne(otpCtx, bson.D{
			{"userEmail", userEmail},
			{"operationType", operationType},
			{"code", otpCode},
		})
		if cleanupErr != nil {
			log.Println("Oops couldn't remove the unsent otp::: ", cleanupErr)
		}

		w.WriteHeader(http.StatusInternalServerError)
		utils.WriteResponse(w, "Internal server error")
		return
	}

	render.JSON(w, r, OtpSentMessage)

}

func GetAccessToken(user models.User) (string, string, int, int, error) {
	baseUrl := os.Getenv("BASE_URL")

	jwtConfig, jwtConfigErr := config.GetJWTConfig()

	if jwtConfigErr != nil {
		return "", "", 0, 0, jwtConfigErr
	}

	signer, signerErr := loadSigningKey()
	if signerErr != nil {
		return "", "", 0, 0, signerErr
	}

	// A unique jti makes every token distinct. Without it, RS256 is deterministic and
	// two tokens issued for the same user in the same second would be identical,
	// which defeats refresh-token rotation.
	accessJti, accessJtiErr := utils.GenerateSecureToken()
	refreshJti, refreshJtiErr := utils.GenerateSecureToken()
	if accessJtiErr != nil || refreshJtiErr != nil {
		return "", "", 0, 0, AuthError{Code: 001, Message: "Oops couldn't generate the token id"}
	}
	issuedAt := time.Now().Unix()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256,
		jwt.MapClaims{
			"iss":      baseUrl,
			"sub":      user.Id.Hex(),
			"type":     TokenTypeAccess,
			"jti":      accessJti,
			"iat":      issuedAt,
			"username": user.Username,
			"userId":   user.Id,
			"roles":    user.Roles,
			"email":    user.Email,
			"exp":      time.Now().Add(time.Duration(jwtConfig.TokenExpirationInMinutes) * time.Minute).Unix(), // Token expires in 24 hours
		})

	refreshToken := jwt.NewWithClaims(jwt.SigningMethodRS256,
		jwt.MapClaims{
			"iss":   baseUrl,
			"sub":   user.Id.Hex(),
			"type":  TokenTypeRefresh,
			"jti":   refreshJti,
			"iat":   issuedAt,
			"email": user.Email,
			"exp":   time.Now().Add(time.Duration(jwtConfig.RefreshTokenExpirationInHours) * time.Hour).Unix(), // Token expires in 24 hours
		})

	token.Header["kid"] = signer.kid
	refreshToken.Header["kid"] = signer.kid

	tokenStr, tokenSigningErr := token.SignedString(signer.private)
	refreshTokenStr, refreshTokenSigningErr := refreshToken.SignedString(signer.private)

	if tokenSigningErr != nil || refreshTokenSigningErr != nil {
		return "", "", 0, 0, AuthError{Code: 001, Message: "Oops couldn't sign the token"}
	}

	return tokenStr, refreshTokenStr, jwtConfig.TokenExpirationInMinutes, jwtConfig.RefreshTokenExpirationInHours, nil
}

func ValidateJWT(tokenStr string, expectedType string) (jwt.MapClaims, error) {
	signer, signerErr := loadSigningKey()
	if signerErr != nil {
		return nil, signerErr
	}

	token, err := jwt.Parse(tokenStr, func(t *jwt.Token) (interface{}, error) {
		if kid, _ := t.Header["kid"].(string); kid != signer.kid {
			return nil, errors.New("unknown signing key")
		}
		return &signer.private.PublicKey, nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}))
	if err != nil || token == nil || !token.Valid {
		return nil, errors.New("invalid token")
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, errors.New("invalid token claims")
	}

	expVal, ok := claims["exp"].(float64)
	if !ok {
		return nil, errors.New("missing token expiration")
	}
	if time.Now().Unix() > int64(expVal) {
		return nil, errors.New("token expired")
	}

	tokenType, ok := claims["type"].(string)
	if !ok || tokenType == "" {
		return nil, errors.New("missing token type")
	}
	if expectedType != "" && tokenType != expectedType {
		return nil, errors.New("invalid token type")
	}

	return claims, nil
}

func PersistAuthSession(tokenStr string, refreshTokenStr string, tokenExpirationInMinutes int, userEmail string) error {
	authSessionCollection := utils.GetDatabaseCollection("auth-session")
	authSessionCtx, authSessionCancel := utils.GetDatabaseContext()
	defer authSessionCancel()

	sessionId, sessionIdErr := utils.GenerateSecureToken()
	if sessionIdErr != nil {
		return sessionIdErr
	}

	sessionDoc := bson.D{
		{"sessionId", sessionId},
		// Only hashes are stored: a database leak must not hand out live tokens.
		{"tokenHash", utils.GetSHA256Hash(tokenStr)},
		{"refreshTokenHash", utils.GetSHA256Hash(refreshTokenStr)},
		{"expiration", tokenExpirationInMinutes},
		{"creationDate", bson.NewDateTimeFromTime(time.Now())},
	}

	_, sessionErr := authSessionCollection.UpdateOne(
		authSessionCtx,
		bson.D{{"userEmail", userEmail}}, // filter
		bson.D{{"$push", bson.D{{"connections", sessionDoc}}}}, // update
		options.UpdateOne().SetUpsert(true),
	)

	if sessionErr != nil {
		return sessionErr
	}

	// clean up sessions whose refresh token can no longer be used
	jwtConfig, jwtConfigErr := config.GetJWTConfig()
	if jwtConfigErr != nil {
		log.Println("Oops couldn't load the jwt config for session cleanup::: ", jwtConfigErr)
		return nil
	}
	refreshLifetime := time.Duration(jwtConfig.RefreshTokenExpirationInHours) * time.Hour
	cutoff := bson.NewDateTimeFromTime(time.Now().Add(-refreshLifetime))

	_, oldSessionsDeletionErr := authSessionCollection.UpdateMany(
		authSessionCtx,
		bson.D{}, // all auth-session docs
		bson.D{{"$pull", bson.D{
			{"connections", bson.D{
				{"creationDate", bson.D{{"$lt", cutoff}}}},
			}},
		}},
	)

	// this isn't a critical error and not blocking the flow
	if oldSessionsDeletionErr != nil {
		log.Println("Oops couldn't delete the old sessions::: ", oldSessionsDeletionErr)
	}

	return nil
}

// RefreshReuseGracePeriod lets a client that sent the same refresh token twice in
// quick succession (two tabs, a retried request) get a plain 401 for the loser
// instead of being logged out.
const RefreshReuseGracePeriod = 10 * time.Second

// RecordUsedRefreshToken remembers a refresh token that was just rotated, until it
// expires, so a later replay can be traced to its session.
func RecordUsedRefreshToken(used models.UsedRefreshToken) error {
	collection := utils.GetDatabaseCollection("used-refresh-token")
	ctx, cancel := utils.GetDatabaseContext()
	defer cancel()
	_, err := collection.InsertOne(ctx, used)
	return err
}

// RevokeSessionOnRefreshReuse handles a refresh token that isn't the current one of
// any session. If it was already exchanged (more than RefreshReuseGracePeriod ago),
// someone is replaying it: either the client or an attacker has a stale copy, and
// we can't tell which, so the session it belongs to is revoked and both have to
// sign in again. This holds however many times the session rotated since.
// Returns true when a session was revoked.
func RevokeSessionOnRefreshReuse(refreshTokenHash string) (bool, error) {
	usedCollection := utils.GetDatabaseCollection("used-refresh-token")
	ctx, cancel := utils.GetDatabaseContext()
	defer cancel()

	var used models.UsedRefreshToken
	err := usedCollection.FindOne(ctx, bson.D{{"tokenHash", refreshTokenHash}}).Decode(&used)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if time.Since(used.RotatedAt.Time()) < RefreshReuseGracePeriod {
		return false, nil
	}

	authSessionCollection := utils.GetDatabaseCollection("auth-session")
	result, err := authSessionCollection.UpdateOne(ctx,
		bson.D{
			{"userEmail", used.UserEmail},
			{"connections.sessionId", used.SessionId},
		},
		bson.D{{"$pull", bson.D{
			{"connections", bson.D{{"sessionId", used.SessionId}}},
		}}},
	)
	if err != nil {
		return false, err
	}
	return result.ModifiedCount > 0, nil
}

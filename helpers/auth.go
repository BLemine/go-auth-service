package helpers

import (
	"errors"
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

func sendOtpMail(w http.ResponseWriter, email string, otpCode string, validityInMinutes int) {
	htmlContent, err := utils.RenderTemplate("email-verification.html", map[string]any{
		"verificationCode":  otpCode,
		"validityInMinutes": validityInMinutes,
	})
	if err != nil {
		log.Println("template render error:", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	// loading mailing common config
	commonMailingConfig, mailingConfigErr := config.GetMailingCommonConfig()
	if mailingConfigErr != nil {
		w.WriteHeader(http.StatusInternalServerError)
		log.Println("Couldn't load 'mailing-common' config with error:", mailingConfigErr)
		return
	}

	sendingMailErr := utils.SendMail(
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
	if sendingMailErr != nil {
		w.WriteHeader(http.StatusInternalServerError)
		utils.WriteResponse(w, "Internal server error")
		log.Println("Oops couldn't send the mail", sendingMailErr)
		return
	}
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

func HandleOtpCreation(w http.ResponseWriter, r *http.Request, userEmail string, operationType string) {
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

	sendOtpMail(w, userEmail, otpCode, 5)
	render.JSON(w, r, "Check your email for the verification code")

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

	sessionDoc := bson.D{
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

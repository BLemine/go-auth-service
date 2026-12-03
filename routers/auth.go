package routers

import (
	"encoding/json"
	"errors"
	"go-auth-service/helpers"
	"go-auth-service/models"
	"go-auth-service/utils"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/render"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

// @Summary Sign in
// @Description Authenticate with username and password.
// @Tags auth
// @Accept json
// @Produce json
// @Param payload body models.LoginRequest true "Login request"
// @Success 200 {object} models.LoginResponse
// @Failure 400 {object} models.BaseResponse
// @Failure 401 {object} models.BaseResponse
// @Failure 429 {object} models.BaseResponse
// @Failure 500 {object} models.BaseResponse
// @Router /signIn [post]
func getToken(w http.ResponseWriter, r *http.Request) {
	// Parse the request body
	var loginReq models.LoginRequest
	requestErr := utils.DecodeJSONRequest(r, &loginReq)
	if requestErr != nil {
		w.WriteHeader(http.StatusBadRequest)
		render.JSON(w, r, models.BaseResponse{
			Code:    001,
			Message: "Invalid request body",
		})
		return
	}

	// Validate required fields
	if loginReq.Username == "" || loginReq.Password == "" {
		w.WriteHeader(http.StatusBadRequest)
		render.JSON(w, r, models.BaseResponse{
			Code:    001,
			Message: "Username and password are required",
		})
		return
	}

	// Get database connection
	usersCollection := utils.GetDatabaseCollection("users")
	ctx, cancel := utils.GetDatabaseContext()
	defer cancel()

	// Check the user existence. Unknown users and wrong passwords get the same
	// response, and both pay the cost of a bcrypt comparison, so usernames can't be
	// enumerated by message or timing.
	var user models.User
	err := usersCollection.FindOne(ctx, bson.D{
		{"username", loginReq.Username},
	}).Decode(&user)

	if err != nil && !errors.Is(err, mongo.ErrNoDocuments) {
		w.WriteHeader(http.StatusInternalServerError)
		utils.WriteResponse(w, "Internal server error")
		log.Println("Oops couldn't find the user::: ", err)
		return
	}

	storedHash := user.Password
	if err != nil {
		storedHash = utils.DummyPasswordHash()
	}
	passwordOk := utils.CheckPasswordHash(loginReq.Password, storedHash)

	if err != nil || !passwordOk {
		w.WriteHeader(http.StatusUnauthorized)
		render.JSON(w, r, models.BaseResponse{
			Code:    001,
			Message: "Invalid credentials",
		})
		return
	}

	// Only reveal the account state to someone who proved they know the password.
	if user.Status != "CONFIRMED" {
		w.WriteHeader(http.StatusUnauthorized)
		render.JSON(w, r, models.BaseResponse{
			Code:    001,
			Message: "Account is not active",
		})
		return
	}

	// Upgrade legacy unsalted SHA-256 hashes to bcrypt now that we have the plaintext.
	if utils.IsLegacySHA256Hash(user.Password) {
		if upgraded, hashErr := utils.HashPassword(loginReq.Password); hashErr == nil {
			_, upgradeErr := usersCollection.UpdateOne(ctx,
				bson.D{{"_id", user.Id}, {"password", user.Password}},
				bson.D{{"$set", bson.D{{"password", upgraded}}}},
			)
			if upgradeErr != nil {
				log.Println("Oops couldn't upgrade the legacy password hash::: ", upgradeErr)
			}
		}
	}

	// --------

	// Building the jwt token, refresh-token
	tokenStr, refreshTokenStr, tokenExpirationInMinutes, refreshTokenExpirationInHours, tokenErr := helpers.GetAccessToken(user)
	if tokenErr != nil {
		w.WriteHeader(http.StatusInternalServerError)
		render.JSON(w, r, models.BaseResponse{
			Code: 001, Message: "Internal server error",
		})
		log.Println("Oops couldn't generate the token::: ", tokenErr)
		return
	}

	// persist the user's session
	sessionPersistenceErr := helpers.PersistAuthSession(tokenStr, refreshTokenStr, tokenExpirationInMinutes, user.Email)
	if sessionPersistenceErr != nil {
		w.WriteHeader(http.StatusInternalServerError)
		render.JSON(w, r, models.BaseResponse{
			Code:    001,
			Message: "Internal server error",
		})
		log.Println("Oops couldn't persist the session::: ", sessionPersistenceErr)
		return
	}

	// build response
	loginResponse := models.LoginResponse{
		Token:                  tokenStr,
		RefreshToken:           refreshTokenStr,
		TokenExpiration:        tokenExpirationInMinutes,
		RefreshTokenExpiration: refreshTokenExpirationInHours,
	}

	render.JSON(w, r, loginResponse)
}

// @Summary Refresh access token
// @Description Exchange a refresh token for a new access token and refresh token.
// @Tags auth
// @Accept json
// @Produce json
// @Param payload body models.RefreshTokenRequest true "Refresh token request"
// @Success 200 {object} models.LoginResponse
// @Failure 400 {object} models.BaseResponse
// @Failure 401 {object} models.BaseResponse
// @Failure 500 {object} models.BaseResponse
// @Router /refreshToken [post]
func refreshToken(w http.ResponseWriter, r *http.Request) {
	authSessionCollection := utils.GetDatabaseCollection("auth-session")
	ctx, cancel := utils.GetDatabaseContext()
	defer cancel()

	var refreshTokenRequest models.RefreshTokenRequest
	requestErr := utils.DecodeJSONRequest(r, &refreshTokenRequest)
	if requestErr != nil {
		w.WriteHeader(http.StatusBadRequest)
		render.JSON(w, r, models.BaseResponse{
			Code:    001,
			Message: "Invalid request body",
		})
		return
	}
	if refreshTokenRequest.RefreshToken == "" {
		w.WriteHeader(http.StatusBadRequest)
		render.JSON(w, r, models.BaseResponse{
			Code:    001,
			Message: "Refresh token is required",
		})
		return
	}

	// Check signature, expiry and type first: forged or expired tokens cost no
	// database work.
	refreshClaims, err := helpers.ValidateJWT(refreshTokenRequest.RefreshToken, helpers.TokenTypeRefresh)
	if err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		render.JSON(w, r, models.BaseResponse{
			Code: 1, Message: "Invalid or expired refresh-token",
		})
		return
	}

	presentedHash := utils.GetSHA256Hash(refreshTokenRequest.RefreshToken)
	filter := bson.D{
		{"connections", bson.D{
			{"$elemMatch", bson.D{
				{"refreshTokenHash", presentedHash},
			}},
		}},
	}

	var retrievedSession models.AuthSession
	authSessionRetrievalErr := authSessionCollection.FindOne(ctx, filter).Decode(&retrievedSession)
	if errors.Is(authSessionRetrievalErr, mongo.ErrNoDocuments) {
		// A valid signature but no live session: logged out, expired, or already
		// rotated. In the last case the token is being replayed.
		if revoked, reuseErr := helpers.RevokeSessionOnRefreshReuse(presentedHash); reuseErr != nil {
			log.Println("Oops couldn't check for refresh-token reuse::: ", reuseErr)
		} else if revoked {
			log.Println("Refresh-token reuse detected, session revoked")
		}
		w.WriteHeader(http.StatusUnauthorized)
		render.JSON(w, r, models.BaseResponse{
			Code: 1, Message: "Unknown or expired refresh-token",
		})
		return
	} else if authSessionRetrievalErr != nil {
		w.WriteHeader(http.StatusInternalServerError)
		render.JSON(w, r, models.BaseResponse{
			Code: 1, Message: "Internal server error",
		})
		return
	}

	// Sessions created before sessionId existed get one on their first rotation.
	sessionId := ""
	for _, connection := range retrievedSession.Connections {
		if connection.RefreshTokenHash == presentedHash {
			sessionId = connection.SessionId
			break
		}
	}
	if sessionId == "" {
		if sessionId, err = utils.GenerateSecureToken(); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			render.JSON(w, r, models.BaseResponse{
				Code: 1, Message: "Internal server error",
			})
			return
		}
	}

	// retrieve the user
	usersCollection := utils.GetDatabaseCollection("users")
	userCtx, userCancel := utils.GetDatabaseContext()
	defer userCancel()

	var user models.User
	userSelectionErr := usersCollection.FindOne(userCtx, bson.D{
		{"email", retrievedSession.UserEmail},
	}).Decode(&user)

	if userSelectionErr != nil {
		w.WriteHeader(http.StatusInternalServerError)
		render.JSON(w, r, models.BaseResponse{
			Code: 1, Message: "Couldn't find the user attached to this refresh-token",
		})
		log.Println("Oops couldn't find the user attached to this refresh-token ::: ", userSelectionErr)
		return
	}

	if user.Status != "CONFIRMED" {
		w.WriteHeader(http.StatusUnauthorized)
		render.JSON(w, r, models.BaseResponse{
			Code: 1, Message: "Account is not active",
		})
		return
	}

	tokenStr, refreshTokenStr, tokenExpirationInMinutes, refreshTokenExpirationInHours, tokenErr := helpers.GetAccessToken(user)

	if tokenErr != nil {
		w.WriteHeader(http.StatusInternalServerError)
		render.JSON(w, r, models.BaseResponse{
			Code: 1, Message: "Couldn't generate a new token",
		})
		log.Println("Oops couldn't generate the token::: ", tokenErr)
		return
	}

	// Rotate atomically: the filter only matches while the presented token is still
	// current, so of two concurrent refreshes with the same token exactly one wins.
	updateResult, updateErr := authSessionCollection.UpdateOne(
		ctx,
		bson.D{
			{"userEmail", retrievedSession.UserEmail},
			{"connections", bson.D{
				{"$elemMatch", bson.D{
					{"refreshTokenHash", presentedHash},
				}},
			}},
		},
		bson.D{{"$set", bson.D{
			{"connections.$.tokenHash", utils.GetSHA256Hash(tokenStr)},
			{"connections.$.refreshTokenHash", utils.GetSHA256Hash(refreshTokenStr)},
			{"connections.$.sessionId", sessionId},
			{"connections.$.expiration", tokenExpirationInMinutes},
			{"connections.$.creationDate", bson.NewDateTimeFromTime(time.Now())},
		}}},
	)
	if updateErr != nil {
		w.WriteHeader(http.StatusInternalServerError)
		render.JSON(w, r, models.BaseResponse{
			Code: 1, Message: "Internal server error",
		})
		return
	}
	if updateResult.MatchedCount == 0 {
		// Another request rotated (or logged out) this session first. The tokens we
		// just signed were never stored, so they must not be handed out.
		w.WriteHeader(http.StatusUnauthorized)
		render.JSON(w, r, models.BaseResponse{
			Code: 1, Message: "Unknown or expired refresh-token",
		})
		return
	}

	// Remember the token we just consumed, so replaying it later is detected.
	expiresAt := time.Now().Add(time.Duration(refreshTokenExpirationInHours) * time.Hour)
	if exp, ok := refreshClaims["exp"].(float64); ok {
		expiresAt = time.Unix(int64(exp), 0)
	}
	if recordErr := helpers.RecordUsedRefreshToken(models.UsedRefreshToken{
		TokenHash: presentedHash,
		SessionId: sessionId,
		UserEmail: retrievedSession.UserEmail,
		RotatedAt: bson.NewDateTimeFromTime(time.Now()),
		ExpiresAt: bson.NewDateTimeFromTime(expiresAt),
	}); recordErr != nil {
		// Not fatal: rotation already happened, only reuse detection for this one
		// token is lost.
		log.Println("Oops couldn't record the used refresh-token::: ", recordErr)
	}

	// build response
	loginResponse := models.LoginResponse{
		Token:                  tokenStr,
		RefreshToken:           refreshTokenStr,
		TokenExpiration:        tokenExpirationInMinutes,
		RefreshTokenExpiration: refreshTokenExpirationInHours,
	}

	render.JSON(w, r, loginResponse)
}

// @Summary Logout
// @Description Invalidate an access token or refresh token.
// @Tags auth
// @Accept json
// @Produce json
// @Param payload body models.LogoutRequest false "Logout request"
// @Success 200 {object} models.BaseResponse
// @Failure 400 {object} models.BaseResponse
// @Failure 500 {object} models.BaseResponse
// @Router /logout [post]
func logout(w http.ResponseWriter, r *http.Request) {
	var logoutRequest models.LogoutRequest
	decodeErr := json.NewDecoder(r.Body).Decode(&logoutRequest)
	if decodeErr != nil && !errors.Is(decodeErr, io.EOF) {
		w.WriteHeader(http.StatusBadRequest)
		render.JSON(w, r, models.BaseResponse{
			Code:    001,
			Message: "Invalid request body",
		})
		return
	}

	if logoutRequest.Token == "" && logoutRequest.RefreshToken == "" {
		authHeader := r.Header.Get("Authorization")
		if strings.HasPrefix(authHeader, "Bearer ") {
			logoutRequest.Token = strings.TrimPrefix(authHeader, "Bearer ")
		}
	}

	if logoutRequest.Token == "" && logoutRequest.RefreshToken == "" {
		w.WriteHeader(http.StatusBadRequest)
		render.JSON(w, r, models.BaseResponse{
			Code:    001,
			Message: "Token or refresh token is required",
		})
		return
	}

	authSessionCollection := utils.GetDatabaseCollection("auth-session")
	ctx, cancel := utils.GetDatabaseContext()
	defer cancel()

	selector := bson.A{}
	if logoutRequest.Token != "" {
		selector = append(selector, bson.D{{"tokenHash", utils.GetSHA256Hash(logoutRequest.Token)}})
	}
	if logoutRequest.RefreshToken != "" {
		selector = append(selector, bson.D{{"refreshTokenHash", utils.GetSHA256Hash(logoutRequest.RefreshToken)}})
	}

	_, updateErr := authSessionCollection.UpdateOne(
		ctx,
		bson.D{{"connections", bson.D{{"$elemMatch", bson.D{{"$or", selector}}}}}},
		bson.D{{"$pull", bson.D{
			{"connections", bson.D{{"$or", selector}}},
		}}},
	)
	if updateErr != nil {
		w.WriteHeader(http.StatusInternalServerError)
		render.JSON(w, r, models.BaseResponse{
			Code:    001,
			Message: "Internal server error",
		})
		return
	}

	render.JSON(w, r, models.BaseResponse{
		Code:    0,
		Message: "Logged out successfully",
	})
}

/*
@body

	firstname,
	lastname,
	email
*/
// @Summary Send signup OTP
// @Description Starts registration by sending an email OTP.
// @Tags auth
// @Accept json
// @Produce json
// @Param payload body models.SignUpEmailValidation true "Signup email request"
// @Success 200 {string} string "Check your email for the verification code"
// @Failure 400 {object} models.BaseResponse
// @Failure 500 {object} models.BaseResponse
// @Router /signUp/email [post]
func sendSignUpEmailOtp(w http.ResponseWriter, r *http.Request) {
	var emailValidationRequest models.SignUpEmailValidation
	requestErr := utils.DecodeJSONRequest(r, &emailValidationRequest)
	if requestErr != nil {
		w.WriteHeader(http.StatusBadRequest)
		utils.WriteResponse(w, "Invalid request body")
		return
	}
	if emailValidationRequest.Email == "" || emailValidationRequest.Firstname == "" || emailValidationRequest.Lastname == "" {
		w.WriteHeader(http.StatusBadRequest)
		utils.WriteResponse(w, "Firstname, lastname, and email are required")
		return
	}
	// Check if the email already exists
	usersCollection := utils.GetDatabaseCollection("users")
	ctx, cancel := utils.GetDatabaseContext()
	defer cancel()

	count, err := usersCollection.CountDocuments(ctx, bson.D{
		{"email", emailValidationRequest.Email},
		{"status", bson.M{"$ne": "DRAFT"}},
	})

	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		utils.WriteResponse(w, "Internal server error")
		log.Println("Oops couldn't find the user::: ", err)
		return
	}

	if count > 0 {
		w.WriteHeader(http.StatusBadRequest)
		utils.WriteResponse(w, "Email already exists")
		return
	}

	draftedUserCount, err := usersCollection.CountDocuments(ctx, bson.D{
		{"email", emailValidationRequest.Email},
		{"status", "DRAFT"},
	})

	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		utils.WriteResponse(w, "Internal server error")
		log.Println("Oops couldn't find the user::: ", err)
		return
	}

	// Create a draft user if not found
	if draftedUserCount == 0 {
		insertedUser, insertionErr := usersCollection.InsertOne(ctx, bson.D{
			{"email", emailValidationRequest.Email},
			{"username", emailValidationRequest.Email},
			{"password", "<PASSWORD>"},
			{"status", "DRAFT"},
			{"firstname", emailValidationRequest.Firstname},
			{"lastname", emailValidationRequest.Lastname},
			{"isEmailVerified", false},
		})

		if insertionErr != nil {
			w.WriteHeader(http.StatusInternalServerError)
			utils.WriteResponse(w, "Internal server error")
			log.Println("Oops couldn't insert the user::: ", err)
			return
		}

		log.Println("Inserted user id :: ", insertedUser.InsertedID)
	} else {
		_, updateErr := usersCollection.UpdateOne(ctx, bson.D{
			{"email", emailValidationRequest.Email},
			{"status", "DRAFT"},
		}, bson.D{
			{"$set", bson.D{
				{"firstname", emailValidationRequest.Firstname},
				{"lastname", emailValidationRequest.Lastname},
			}},
		})
		if updateErr != nil {
			w.WriteHeader(http.StatusInternalServerError)
			utils.WriteResponse(w, "Internal server error")
			log.Println("Oops couldn't update the draft user::: ", updateErr)
			return
		}
	}

	// Email OTP handling
	helpers.HandleOtpCreation(w, r, emailValidationRequest.Email, "SIGN_UP", false)

}

/*
@body

	code,
	email
*/
// @Summary Confirm signup OTP
// @Description Confirms the signup OTP and marks email verified.
// @Tags auth
// @Accept json
// @Produce json
// @Param payload body models.SignUpEmailOtpConfirmation true "Signup OTP confirmation"
// @Success 200 {object} models.OtpConfirmationResponse
// @Failure 400 {object} models.BaseResponse
// @Failure 500 {object} models.BaseResponse
// @Router /signUp/otp [post]
func confirmSignUpOtp(w http.ResponseWriter, r *http.Request) {
	var emailOtpConfirmationRequest models.SignUpEmailOtpConfirmation
	requestErr := utils.DecodeJSONRequest(r, &emailOtpConfirmationRequest)
	if requestErr != nil {
		w.WriteHeader(http.StatusBadRequest)
		utils.WriteResponse(w, "Invalid request body")
		return
	}
	if emailOtpConfirmationRequest.Email == "" || emailOtpConfirmationRequest.Code == "" {
		w.WriteHeader(http.StatusBadRequest)
		utils.WriteResponse(w, "Email and code are required")
		return
	}

	existingOtp, otpErr := helpers.VerifyOtp(emailOtpConfirmationRequest.Email, "SIGN_UP", emailOtpConfirmationRequest.Code)
	if otpErr != nil {
		w.WriteHeader(otpErr.Code)
		utils.WriteResponse(w, otpErr.Message)
		return
	}

	verificationToken, verifyErr := helpers.MarkOtpVerified(existingOtp)
	if verifyErr != nil {
		w.WriteHeader(verifyErr.Code)
		utils.WriteResponse(w, verifyErr.Message)
		return
	}

	usersCollection := utils.GetDatabaseCollection("users")
	userCtx, userCancel := utils.GetDatabaseContext()
	defer userCancel()
	_, userUpdateErr := usersCollection.UpdateOne(userCtx, bson.D{
		{"email", emailOtpConfirmationRequest.Email},
		{"status", "DRAFT"},
	}, bson.D{
		{"$set", bson.D{
			{"isEmailVerified", true},
		}},
	})
	if userUpdateErr != nil {
		w.WriteHeader(http.StatusInternalServerError)
		utils.WriteResponse(w, "Internal server error")
		return
	}

	render.JSON(w, r, models.OtpConfirmationResponse{
		Message:           "OTP confirmed successfully",
		VerificationToken: verificationToken,
	})
	return
}

/*
@body

	email,
	password,
	passwordConfirmation
*/
// @Summary Complete registration
// @Description Finalizes registration with password and sends welcome email.
// @Tags auth
// @Accept json
// @Produce json
// @Param payload body models.SignUpPersonalDetailsRequest true "Signup personal details"
// @Success 200 {string} string "User added successfully"
// @Failure 400 {object} models.BaseResponse
// @Failure 500 {object} models.BaseResponse
// @Router /signUp/personal-details [post]
func addSignUpPersonalDetails(w http.ResponseWriter, r *http.Request) {
	var signUpPersonalDetailsRequest models.SignUpPersonalDetailsRequest
	requestErr := utils.DecodeJSONRequest(r, &signUpPersonalDetailsRequest)
	if requestErr != nil {
		w.WriteHeader(http.StatusBadRequest)
		utils.WriteResponse(w, "Invalid request body")
		return
	}
	if signUpPersonalDetailsRequest.Email == "" || signUpPersonalDetailsRequest.Password == "" || signUpPersonalDetailsRequest.PasswordConfirmation == "" {
		w.WriteHeader(http.StatusBadRequest)
		utils.WriteResponse(w, "Email, password and password confirmation are required")
		return
	}
	if signUpPersonalDetailsRequest.Password != signUpPersonalDetailsRequest.PasswordConfirmation {
		w.WriteHeader(http.StatusBadRequest)
		utils.WriteResponse(w, "Password and confirmation do not match")
		return
	}
	if len(signUpPersonalDetailsRequest.Password) > utils.MaxPasswordBytes {
		w.WriteHeader(http.StatusBadRequest)
		utils.WriteResponse(w, "Password must be at most "+strconv.Itoa(utils.MaxPasswordBytes)+" bytes")
		return
	}

	usersCollection := utils.GetDatabaseCollection("users")
	ctx, cancel := utils.GetDatabaseContext()
	defer cancel()

	var user models.User
	userSelectionErr := usersCollection.FindOne(ctx, bson.D{
		{"email", signUpPersonalDetailsRequest.Email},
		{"status", "DRAFT"},
	}).Decode(&user)

	if errors.Is(userSelectionErr, mongo.ErrNoDocuments) {
		// No pending registration: unknown email, or the account is already completed.
		w.WriteHeader(http.StatusBadRequest)
		utils.WriteResponse(w, "No pending registration for this email")
		return
	}
	if userSelectionErr != nil {
		w.WriteHeader(http.StatusInternalServerError)
		utils.WriteResponse(w, "Internal server error")
		log.Println("Oops couldn't find the user::: ", userSelectionErr)
		return
	}

	if !user.IsEmailVerified {
		w.WriteHeader(http.StatusBadRequest)
		utils.WriteResponse(w, "Email is not verified")
		return
	}

	// Hash before consuming the single-use token, so a failure here never burns it.
	hashedPassword, hashErr := utils.HashPassword(signUpPersonalDetailsRequest.Password)
	if hashErr != nil {
		w.WriteHeader(http.StatusInternalServerError)
		utils.WriteResponse(w, "Internal server error")
		log.Println("Oops couldn't hash the password::: ", hashErr)
		return
	}

	if tokenErr := helpers.ConsumeVerificationToken(signUpPersonalDetailsRequest.Email, "SIGN_UP", signUpPersonalDetailsRequest.VerificationToken); tokenErr != nil {
		w.WriteHeader(tokenErr.Code)
		utils.WriteResponse(w, tokenErr.Message)
		return
	}

	_, userUpdateErr := usersCollection.UpdateOne(ctx, bson.D{
		{"_id", user.Id},
	}, bson.D{
		{"$set", bson.D{
			{"status", "CONFIRMED"},
			{"password", hashedPassword},
		}},
	})

	if userUpdateErr != nil {
		w.WriteHeader(http.StatusInternalServerError)
		utils.WriteResponse(w, "Internal server error")
		log.Println("Oops couldn't update the user::: ", userUpdateErr)
		return
	}

	mailErr := helpers.SendAccountCreationMail(user)
	if mailErr != nil {
		w.WriteHeader(http.StatusInternalServerError)
		utils.WriteResponse(w, "Internal server error")
		return
	}

	render.JSON(w, r, "User added successfully")

}

/*
@body

	email
*/
// @Summary Send reset-password OTP
// @Description Sends a password reset OTP to the user email.
// @Tags auth
// @Accept json
// @Produce json
// @Param payload body models.PasswordResetEmailRequest true "Password reset email"
// @Success 200 {string} string "Check your email for the verification code"
// @Failure 400 {object} models.BaseResponse
// @Failure 500 {object} models.BaseResponse
// @Router /reset-password/email [post]
func sendPasswordResetOtp(w http.ResponseWriter, r *http.Request) {
	var resetRequest models.PasswordResetEmailRequest
	requestErr := utils.DecodeJSONRequest(r, &resetRequest)
	if requestErr != nil {
		w.WriteHeader(http.StatusBadRequest)
		utils.WriteResponse(w, "Invalid request body")
		return
	}
	if resetRequest.Email == "" {
		w.WriteHeader(http.StatusBadRequest)
		utils.WriteResponse(w, "Email is required")
		return
	}

	usersCollection := utils.GetDatabaseCollection("users")
	ctx, cancel := utils.GetDatabaseContext()
	defer cancel()

	var user models.User
	userErr := usersCollection.FindOne(ctx, bson.D{
		{"email", resetRequest.Email},
		{"status", bson.M{"$ne": "ARCHIVED"}},
	}).Decode(&user)
	if errors.Is(userErr, mongo.ErrNoDocuments) {
		// Same answer as for a real account, so this endpoint can't be used to find
		// out which emails are registered.
		render.JSON(w, r, helpers.OtpSentMessage)
		return
	}
	if userErr != nil {
		w.WriteHeader(http.StatusInternalServerError)
		utils.WriteResponse(w, "Internal server error")
		return
	}

	helpers.HandleOtpCreation(w, r, resetRequest.Email, "FORGOT_PASSWORD", true)
}

/*
@body

	code,
	email
*/
// @Summary Confirm reset-password OTP
// @Description Confirms the password reset OTP.
// @Tags auth
// @Accept json
// @Produce json
// @Param payload body models.PasswordResetOtpConfirmation true "Password reset OTP confirmation"
// @Success 200 {object} models.OtpConfirmationResponse
// @Failure 400 {object} models.BaseResponse
// @Failure 500 {object} models.BaseResponse
// @Router /reset-password/otp [post]
func confirmPasswordResetOtp(w http.ResponseWriter, r *http.Request) {
	var resetOtpRequest models.PasswordResetOtpConfirmation
	requestErr := utils.DecodeJSONRequest(r, &resetOtpRequest)
	if requestErr != nil {
		w.WriteHeader(http.StatusBadRequest)
		utils.WriteResponse(w, "Invalid request body")
		return
	}
	if resetOtpRequest.Email == "" || resetOtpRequest.Code == "" {
		w.WriteHeader(http.StatusBadRequest)
		utils.WriteResponse(w, "Email and code are required")
		return
	}

	existingOtp, otpErr := helpers.VerifyOtp(resetOtpRequest.Email, "FORGOT_PASSWORD", resetOtpRequest.Code)
	if otpErr != nil {
		w.WriteHeader(otpErr.Code)
		utils.WriteResponse(w, otpErr.Message)
		return
	}

	verificationToken, verifyErr := helpers.MarkOtpVerified(existingOtp)
	if verifyErr != nil {
		w.WriteHeader(verifyErr.Code)
		utils.WriteResponse(w, verifyErr.Message)
		return
	}

	render.JSON(w, r, models.OtpConfirmationResponse{
		Message:           "OTP confirmed successfully",
		VerificationToken: verificationToken,
	})
}

/*
@body

	email,
	password,
	passwordConfirmation
*/
// @Summary Reset password
// @Description Resets the user password after OTP verification.
// @Tags auth
// @Accept json
// @Produce json
// @Param payload body models.PasswordResetRequest true "Password reset request"
// @Success 200 {string} string "Password reset successfully"
// @Failure 400 {object} models.BaseResponse
// @Failure 500 {object} models.BaseResponse
// @Router /reset-password [post]
func resetPassword(w http.ResponseWriter, r *http.Request) {
	var resetPasswordRequest models.PasswordResetRequest
	requestErr := utils.DecodeJSONRequest(r, &resetPasswordRequest)
	if requestErr != nil {
		w.WriteHeader(http.StatusBadRequest)
		utils.WriteResponse(w, "Invalid request body")
		return
	}
	if resetPasswordRequest.Email == "" || resetPasswordRequest.Password == "" || resetPasswordRequest.PasswordConfirmation == "" {
		w.WriteHeader(http.StatusBadRequest)
		utils.WriteResponse(w, "Email, password and password confirmation are required")
		return
	}
	if resetPasswordRequest.Password != resetPasswordRequest.PasswordConfirmation {
		w.WriteHeader(http.StatusBadRequest)
		utils.WriteResponse(w, "Password and confirmation do not match")
		return
	}
	if len(resetPasswordRequest.Password) > utils.MaxPasswordBytes {
		w.WriteHeader(http.StatusBadRequest)
		utils.WriteResponse(w, "Password must be at most "+strconv.Itoa(utils.MaxPasswordBytes)+" bytes")
		return
	}

	// Hash before consuming the single-use token, so a failure here never burns it.
	hashedPassword, hashErr := utils.HashPassword(resetPasswordRequest.Password)
	if hashErr != nil {
		w.WriteHeader(http.StatusInternalServerError)
		utils.WriteResponse(w, "Internal server error")
		log.Println("Oops couldn't hash the password::: ", hashErr)
		return
	}

	if tokenErr := helpers.ConsumeVerificationToken(resetPasswordRequest.Email, "FORGOT_PASSWORD", resetPasswordRequest.VerificationToken); tokenErr != nil {
		w.WriteHeader(tokenErr.Code)
		utils.WriteResponse(w, tokenErr.Message)
		return
	}

	usersCollection := utils.GetDatabaseCollection("users")
	ctx, cancel := utils.GetDatabaseContext()
	defer cancel()

	_, updateErr := usersCollection.UpdateOne(ctx, bson.D{
		{"email", resetPasswordRequest.Email},
		{"status", bson.M{"$ne": "ARCHIVED"}},
	}, bson.D{
		{"$set", bson.D{
			{"password", hashedPassword},
		}},
	})
	if updateErr != nil {
		w.WriteHeader(http.StatusInternalServerError)
		utils.WriteResponse(w, "Internal server error")
		return
	}

	authSessionCollection := utils.GetDatabaseCollection("auth-session")
	authSessionCollection.UpdateOne(ctx, bson.D{
		{"userEmail", resetPasswordRequest.Email},
	}, bson.D{
		{"$set", bson.D{
			{"connections", bson.A{}},
		}},
	})

	w.WriteHeader(http.StatusOK)
	utils.WriteResponse(w, "Password reset successfully")
}

// @Summary Get current user
// @Description Returns token claims for the current user.
// @Tags auth
// @Security BearerAuth
// @Produce json
// @Success 200 {object} map[string]any
// @Failure 401 {object} models.BaseResponse
// @Failure 500 {object} models.BaseResponse
// @Router /me [get]
func getMe(w http.ResponseWriter, r *http.Request) {
	claims, ok := helpers.GetAuthClaims(r)
	if !ok {
		w.WriteHeader(http.StatusUnauthorized)
		utils.WriteResponse(w, "Unauthorized")
		return
	}

	response := map[string]any{
		"sub":      claims["sub"],
		"userId":   claims["userId"],
		"username": claims["username"],
		"email":    claims["email"],
		"roles":    claims["roles"],
	}

	render.JSON(w, r, response)
}

func AuthRouter(r chi.Router) {
	perIP := helpers.LimitByIP
	r.With(perIP(10, time.Minute), helpers.LimitSignInByUsername(5, time.Minute)).Post("/signIn", getToken)
	r.With(perIP(30, time.Minute)).Post("/refreshToken", refreshToken)
	r.Post("/logout", logout)
	// email validation -> otp confirmation -> firstname, lastname, password, password confirmation -> success screen
	// then the user can do an upgrade inside the app
	r.With(perIP(5, 10*time.Minute)).Post("/signUp/email", sendSignUpEmailOtp)
	r.With(perIP(10, time.Minute)).Post("/signUp/otp", confirmSignUpOtp)
	r.With(perIP(10, time.Minute)).Post("/signUp/personal-details", addSignUpPersonalDetails)
	r.With(perIP(5, 10*time.Minute)).Post("/reset-password/email", sendPasswordResetOtp)
	r.With(perIP(10, time.Minute)).Post("/reset-password/otp", confirmPasswordResetOtp)
	r.With(perIP(10, time.Minute)).Post("/reset-password", resetPassword)

	r.With(helpers.AuthMiddleware).Get("/me", getMe)
}

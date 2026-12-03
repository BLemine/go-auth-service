package models

import (
	"go.mongodb.org/mongo-driver/v2/bson"
)

type User struct {
	Id              bson.ObjectID `json:"id" bson:"_id,omitempty"`
	Firstname       string        `json:"firstname" bson:"firstname"`
	Lastname        string        `json:"lastname" bson:"lastname" `
	Email           string        `json:"email" bson:"email"`
	Username        string        `json:"username" bson:"username"`
	Password        string        `json:"password" bson:"password"`
	Status          string        `json:"status" bson:"status"` // DRAFT, CONFIRMED, SUSPENDED
	Roles           []string      `json:"roles" bson:"roles"`   // ADMIN, USER
	IsEmailVerified bool          `json:"isEmailVerified" bson:"isEmailVerified"`
}

type UserSession struct {
	TokenHash        string `json:"-" bson:"tokenHash"`
	RefreshTokenHash string `json:"-" bson:"refreshTokenHash"`
	// PreviousRefreshTokenHash is the refresh token this session rotated away from.
	// Seeing it again means the old token was replayed (see RevokeSessionOnRefreshReuse).
	PreviousRefreshTokenHash string        `json:"-" bson:"previousRefreshTokenHash,omitempty"`
	Expiration               int           `json:"expiration" bson:"expiration"`
	CreationDate             bson.DateTime `json:"creationDate" bson:"creationDate"`
}

type AuthSession struct {
	Id          bson.ObjectID `json:"id" bson:"_id,omitempty"`
	UserEmail   string        `json:"userEmail" bson:"userEmail"`
	Connections []UserSession `json:"connections" bson:"connections"`
}

type OTP struct {
	Id           bson.ObjectID `json:"id" bson:"_id,omitempty"`
	UserEmail    string        `json:"userEmail" bson:"userEmail"`
	UserId       string        `json:"userId" bson:"userId"`
	AttemptCount int           `json:"attemptCount" bson:"attemptCount"`
	Code         string        `json:"code" bson:"code"`
	IsVerified   bool          `json:"isVerified" bson:"isVerified"`
	// VerificationTokenHash is the SHA-256 of the single-use token handed out on confirmation.
	VerificationTokenHash string        `json:"-" bson:"verificationTokenHash,omitempty"`
	VerifiedAt            bson.DateTime `json:"-" bson:"verifiedAt,omitempty"`
	CreationDate          bson.DateTime `json:"creationDate" bson:"creationDate"`
	OperationType         string        `json:"operationType" bson:"operationType"` // SIGN_UP, FORGOT_PASSWORD.
}

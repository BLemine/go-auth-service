package models

type LoginResponse struct {
	Token                  string `json:"token"`
	RefreshToken           string `json:"refreshToken"`
	TokenExpiration        int    `json:"tokenExpiration"`
	RefreshTokenExpiration int    `json:"refreshTokenExpiration"`
}

type OtpConfirmationResponse struct {
	Message string `json:"message"`
	// VerificationToken must be sent with the next step of the flow. It is single-use
	// and expires after 10 minutes.
	VerificationToken string `json:"verificationToken"`
}

type BaseResponse struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

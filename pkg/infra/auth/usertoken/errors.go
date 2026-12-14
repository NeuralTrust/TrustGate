package usertoken

import "errors"

var (
	ErrInvalidToken    = errors.New("invalid token")
	ErrUnknownKey      = errors.New("unknown signing key")
	ErrMissingClaim    = errors.New("missing claim")
	ErrJWKSUnavailable = errors.New("jwks unavailable")
)

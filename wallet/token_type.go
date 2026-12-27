package wallet

import (
	"fmt"
	"strings"
)

// Token types a Token Response's token_type names (RFC 6749 §7.1,
// RFC 9449 §5), compared case-insensitively.
const (
	TokenTypeDPoP   = "DPoP"
	TokenTypeBearer = "Bearer"
)

// CanonicalTokenType is tokenType ("dpop", "BEARER", ...) as
// TokenTypeDPoP or TokenTypeBearer: token_type is case-insensitive
// (RFC 6749 §7.1). Any other type is an error: a wallet can't present
// it.
func CanonicalTokenType(tokenType string) (string, error) {
	switch {
	case strings.EqualFold(tokenType, TokenTypeDPoP):
		return TokenTypeDPoP, nil
	case strings.EqualFold(tokenType, TokenTypeBearer):
		return TokenTypeBearer, nil
	default:
		return "", fmt.Errorf("wallet: unsupported token_type %q", tokenType)
	}
}

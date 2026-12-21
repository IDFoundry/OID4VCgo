package oid4vci

import "time"

// AgeLimit is how long ago a signed object — a Status List Token, an
// mdoc identifier list, signed Credential Issuer Metadata — may have
// been signed (its iat) when it's accepted. A signed object stays
// verifiable until its exp, which its issuer may put months ahead (or
// omit), so anyone who can serve bytes at its URI — a CDN, a mirror, a
// former owner of the domain — could replay a list from before a
// revocation, or metadata from before an endpoint changed, until then.
// MaxAge bounds that: an object signed longer ago is refused, so the
// bound must exceed the longest interval the issuer signs the object
// at (24 hours for status lists an issuer signs at least daily). AnyAge
// declines the bound as a visible choice, accepting an object of any
// age within its own validity.
//
// The zero value leaves the decision unset. Where it's applied, unset
// and AnyAge check the same (freshness is the object's exp's); they
// differ to the roles' production gates, which refuse an unset limit:
// production requires an explicit choice, so that declining the bound
// is a line of code, never a limit left unset by mistake. The settings
// that take one say so, as walletflow's grouped configuration does
// (walletflow.StatusConfig.Age, walletflow.IssuerMetadataConfig.Age).
//
// AgeLimit is comparable: two limits built the same way are equal.
type AgeLimit struct {
	maxAge time.Duration
	anyAge bool
}

// MaxAge bounds the time since the object was signed to d. MaxAge(0)
// is the zero value, an unset limit; a negative d is refused wherever
// the limit is validated or applied, never read as "no limit".
func MaxAge(d time.Duration) AgeLimit { return AgeLimit{maxAge: d} }

// AnyAge accepts an object of any age within its own validity, as an
// explicit choice the production gates take.
func AnyAge() AgeLimit { return AgeLimit{anyAge: true} }

// Duration is the bound MaxAge set: zero for AnyAge and for the zero
// value, negative for a MaxAge that must be refused.
func (l AgeLimit) Duration() time.Duration { return l.maxAge }

// IsAny reports whether the limit is AnyAge.
func (l AgeLimit) IsAny() bool { return l.anyAge }

// IsZero reports whether the limit is unset: neither MaxAge with a
// non-zero duration nor AnyAge.
func (l AgeLimit) IsZero() bool { return l == AgeLimit{} }

// String is "unset", "any" or the bound's duration (as
// time.Duration.String gives it), for messages naming the limit.
func (l AgeLimit) String() string {
	switch {
	case l.anyAge:
		return "any"
	case l.maxAge == 0:
		return "unset"
	}
	return l.maxAge.String()
}

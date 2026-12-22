package oid4vci

import "time"

// Clock supplies the current time: the one way every package of this
// module takes time injected, whether as a role's dependency
// (issuer.Dependencies.Clock, verifier.Dependencies.Clock,
// wallet.Dependencies.Clock, walletflow.Dependencies.Clock,
// walletprovider.Dependencies.Clock) or as a per-call or per-check
// option (verifier.VerifyResponseRequest.Clock,
// statuslist.VerifyOptions.Clock, credential/sdjwtvc.VerifyOptions.Clock,
// ...). A plain function value satisfies it through ClockFunc
// (ClockFunc(time.Now)), as does a fixed-time fake in tests, or
// fapigo/server.SystemClock.
//
// A Clock is optional wherever it appears: a dependency's left nil is
// the system clock (time.Now), and an option's left nil is the clock
// of the role running the check, or the system clock where no role
// does. Under production assurance each role checks the clock it is
// given, as its own documentation says: issuer.New takes nil or a
// Clock declaring issuer.ClockAssurance; wallet.New, verifier.New and
// walletprovider's status publishers take one reading within a minute
// of the host unless the role's AllowClockOffset is set for a
// deliberately corrected source; walletflow.New takes nil alone when
// the wallet receives credentials.
//
// A field of type time.Time named Now, where one remains
// (certrevocation.Check.Now, attestation.VerifyOptions.Now,
// issuer.AccessTokenParams.Now), is not a clock but an instant its
// caller read once and reuses, so that one request is checked at one
// time throughout.
type Clock interface {
	Now() time.Time
}

// ClockFunc adapts a function to Clock: ClockFunc(time.Now), or a
// closure returning a fixed time in tests.
type ClockFunc func() time.Time

// Now implements Clock.
func (f ClockFunc) Now() time.Time { return f() }

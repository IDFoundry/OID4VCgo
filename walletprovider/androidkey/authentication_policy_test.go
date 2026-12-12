package androidkey

import (
	"testing"

	"go.idfoundry.dev/oid4vcgo/walletprovider"
)

func TestHardwareAuthenticatorPolicy(t *testing.T) {
	for _, tc := range []struct {
		input AuthenticatorType
		want  walletprovider.AuthenticationMethods
	}{
		{AuthenticatorPassword, walletprovider.AuthenticationDeviceCredential},
		{AuthenticatorFingerprint, walletprovider.AuthenticationBiometric},
		{AuthenticatorPassword | AuthenticatorFingerprint, walletprovider.AuthenticationDeviceCredential | walletprovider.AuthenticationBiometric},
		{AuthenticatorAny, 0}, {0, 0},
	} {
		seconds := int64(12)
		methods, timeout := authenticationPolicy(&AuthorizationList{UserAuthType: &tc.input, AuthTimeout: &seconds})
		if methods != tc.want || (methods != 0 && timeout != seconds) {
			t.Errorf("methods %v: got %v, %d", tc.input, methods, timeout)
		}
	}
	if m, _ := authenticationPolicy(&AuthorizationList{}); m != 0 {
		t.Fatal("missing hardware evidence set methods")
	}
}

package walletprovider

import "testing"

func TestCommonStorageComponent(t *testing.T) {
	a := AttestedKey{StorageComponent: "a", SecurityLevel: SecurityLevelStrongBox}
	b := AttestedKey{StorageComponent: "b", SecurityLevel: SecurityLevelStrongBox}
	unknown := AttestedKey{SecurityLevel: SecurityLevelStrongBox}
	for _, tc := range []struct {
		name string
		keys []AttestedKey
		want bool
	}{
		{"one without component", []AttestedKey{unknown}, true},
		{"verified same component", []AttestedKey{a, a}, true},
		{"two components in same tier", []AttestedKey{a, b}, false},
		{"missing evidence", []AttestedKey{unknown, unknown}, false},
		{"partially identified", []AttestedKey{a, unknown}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := commonStorageComponent(tc.keys); got != tc.want {
				t.Fatalf("common component = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestKeyStorageRuleRequiresObservedAuthenticatorPolicy(t *testing.T) {
	row := KeyStorageRule{Platform: PlatformAndroid, SecurityLevel: SecurityLevelStrongBox, AuthenticationMethods: AuthenticationBiometric, MaxAuthenticationTimeoutSeconds: 30}
	for _, tc := range []struct {
		methods AuthenticationMethods
		seconds int64
		match   bool
	}{
		{AuthenticationBiometric, 0, true}, {AuthenticationBiometric, 30, true}, {AuthenticationBiometric, 31, false}, {AuthenticationDeviceCredential, 0, false}, {AuthenticationBiometric | AuthenticationDeviceCredential, 0, false}, {0, 0, false},
	} {
		key := AttestedKey{SecurityLevel: SecurityLevelStrongBox, Binding: KeyBindingAttested, AuthenticationMethods: tc.methods, AuthenticationTimeoutSeconds: tc.seconds}
		if got := row.matches(PlatformAndroid, key); got != tc.match {
			t.Errorf("methods %v timeout %d: matched %t", tc.methods, tc.seconds, got)
		}
	}
}

package walletflow

import (
	"context"
	"fmt"

	oid4vci "go.idfoundry.dev/oid4vcgo"
	"go.idfoundry.dev/oid4vcgo/wallet"
)

func grantServerHint(grants *oid4vci.Grants, grant Grant) string {
	if grants == nil {
		return ""
	}
	if grant == GrantPreAuthorizedCode {
		return grants.PreAuthorizedCode.AuthorizationServer
	}
	return grants.AuthorizationCode.AuthorizationServer
}

// withGrantServer keeps the selected server alongside the original grant parameters
// so redemption and resumption use the same issuer-authorized server.
func withGrantServer(offer oid4vci.CredentialOffer, grant Grant, server string) oid4vci.CredentialOffer {
	var grants oid4vci.Grants
	if offer.Grants != nil {
		grants = *offer.Grants
	}
	if grant == GrantPreAuthorizedCode {
		g := *grants.PreAuthorizedCode
		g.AuthorizationServer = server
		grants.PreAuthorizedCode = &g
	} else {
		var g oid4vci.GrantAuthorizationCode
		if grants.AuthorizationCode != nil {
			g = *grants.AuthorizationCode
		}
		g.AuthorizationServer = server
		grants.AuthorizationCode = &g
	}
	offer.Grants = &grants
	return offer
}

// discoverGrantServer checks only the servers in authenticated issuer metadata.
// A failed fetch leaves the choice unresolved. No grant secrets accompany discovery.
func (s *Issuance) discoverGrantServer(ctx context.Context, grant Grant) (wallet.AuthorizationServerMetadata, error) {
	const maxServers = 8
	var match wallet.AuthorizationServerMetadata
	servers := s.metadata.AuthorizationServers
	if len(servers) > maxServers {
		return match, fmt.Errorf("walletflow: more than %d authorization servers require an explicit grant hint", maxServers)
	}
	seen := make(map[string]bool, len(servers))
	for _, server := range servers {
		if seen[server.String()] {
			continue
		}
		seen[server.String()] = true
		m, err := s.w.core.FetchAuthorizationServerMetadata(ctx, server.String())
		if err != nil {
			return wallet.AuthorizationServerMetadata{}, fmt.Errorf("walletflow: authorization server discovery: %w", err)
		}
		if !m.SupportsGrantType(string(grant)) || !s.w.canUseGrantServer(m, grant) {
			continue
		}
		if match.Issuer != "" {
			return wallet.AuthorizationServerMetadata{}, fmt.Errorf("walletflow: multiple authorization servers support %s; the offer must name one", grant)
		}
		match = m
	}
	if match.Issuer == "" {
		return match, fmt.Errorf("walletflow: no listed authorization server supports %s for this wallet", grant)
	}
	return match, nil
}

func (w *Wallet) canUseGrantServer(m wallet.AuthorizationServerMetadata, grant Grant) bool {
	if _, err := w.chooseClientAuth(m, grant); err != nil {
		return false
	}
	if grant == GrantAuthorizationCode {
		_, _, err := m.ClientEndpoints(w.urlOptions()...)
		return err == nil
	}
	_, _, err := m.TokenClientEndpoints(w.urlOptions()...)
	return err == nil
}

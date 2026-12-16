package haip_test

import (
	"fmt"

	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/oid4vcgo/haip"
)

// Every replica uses the same issuer, endpoints and signing keys, and shares
// its transaction, grant, pushed request, nonce, replay and revocation stores.
// server.New checks the supplied dependencies for the chosen topology.
func ExampleRecommendedAuthorizationServerConfig_replicas() {
	cfg, err := haip.RecommendedAuthorizationServerConfig()
	if err != nil {
		panic(err)
	}
	cfg.Assurance = server.AssuranceProduction
	cfg.Deployment = server.DeploymentHorizontallyScaled
	fmt.Println(cfg.Assurance == server.AssuranceProduction, cfg.Deployment == server.DeploymentHorizontallyScaled)
	// Output: true true
}

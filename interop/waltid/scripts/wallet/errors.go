package main

import (
	"errors"

	"go.idfoundry.dev/fapigo/client"

	"go.idfoundry.dev/oid4vcgo/wallet"
)

// errorResponse is the OAuth error response, "code: description" (or
// "code" alone), that a server answered err's request with, or "" if
// none did. The Token Endpoint's comes in fapigo/client's *client.Error,
// the Credential, Deferred Credential and Notification Endpoints' in a
// *wallet.Error: the runs check the refusing side's reason here rather
// than in either package's error text.
func errorResponse(err error) string {
	var code, description string
	var we *wallet.Error
	var ce *client.Error
	switch {
	case errors.As(err, &we):
		code, description = we.Code, we.Description
	case errors.As(err, &ce):
		r, ok := ce.ServerResponse()
		if !ok {
			return ""
		}
		code, description = r.Code, r.Description
	}
	if code == "" || description == "" {
		return code
	}
	return code + ": " + description
}

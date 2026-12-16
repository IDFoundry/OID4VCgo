package main

import (
	"log"
	"net/http"
	"time"

	"go.idfoundry.dev/fapigo/server"
)

func parHandler(srv *server.Server, production bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		req, err := server.PushAuthorizationRequestFromHTTP(r)
		if err != nil {
			writeRawOAuthError(w, http.StatusBadRequest, server.ErrorInvalidRequest, err.Error())
			return
		}
		result, err := srv.PushAuthorizationRequest(r.Context(), req)
		if err != nil {
			writeOAuthJSONError(w, err)
			return
		}
		result.WriteJSON(w)
		if production {
			log.Printf("PAR timing: expires_in=%d", result.ExpiresIn/time.Second)
		}
	}
}

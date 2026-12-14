// Package jwtaud checks RFC 7519 §4.1.3 audience claims.
package jwtaud

import (
	"encoding/json"
	"errors"
	"slices"

	"go.idfoundry.dev/oid4vcgo/internal/strictjson"
)

var errAudience = errors.New("aud must be a non-empty string or array of non-empty strings")

// Decode reads an optional aud. An absent claim has a nil recipient list.
func Decode(raw json.RawMessage) ([]string, error) {
	if raw == nil {
		return nil, nil
	}
	var v any
	if err := strictjson.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	return Recipients(v)
}

// Recipients validates a present, decoded claim, including every array member.
func Recipients(v any) ([]string, error) {
	if s, ok := v.(string); ok && s != "" {
		return []string{s}, nil
	}
	list, ok := v.([]any)
	if !ok || len(list) == 0 {
		return nil, errAudience
	}
	out := make([]string, len(list))
	for i, member := range list {
		s, ok := member.(string)
		if !ok || s == "" {
			return nil, errAudience
		}
		out[i] = s
	}
	return out, nil
}

// Check requires a present audience to include the processor's identifier.
func Check(recipients []string, expected string) error {
	if recipients != nil && !slices.Contains(recipients, expected) {
		return errors.New("aud does not include the intended recipient")
	}
	return nil
}

// Package x509ext checks certificate extensions used by credential trust paths.
package x509ext

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"errors"
)

var (
	noRevAvail          = asn1.ObjectIdentifier{2, 5, 29, 56}
	crlDP               = asn1.ObjectIdentifier{2, 5, 29, 31}
	freshestCRL         = asn1.ObjectIdentifier{2, 5, 29, 46}
	authorityInfoAccess = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 1}
	ocsp                = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1}
)

// NoRevAvail reports a valid, signed RFC 9608 declaration. It rejects
// combinations forbidden by sections 2 and 3 even with strict CRL policy.
func NoRevAvail(cert *x509.Certificate) (bool, error) {
	if cert == nil {
		return false, errors.New("noRevAvail: missing certificate")
	}
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(noRevAvail) {
			// Read the signed fields before granting a revocation exception. Callers
			// may have retained and modified the parsed certificate.
			signed, err := x509.ParseCertificate(cert.Raw)
			if err != nil {
				return false, err
			}
			return checkNoRevAvail(signed)
		}
	}
	return false, nil
}

func checkNoRevAvail(cert *x509.Certificate) (bool, error) {
	present := false
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(noRevAvail) {
			if ext.Critical || !bytes.Equal(ext.Value, asn1.NullBytes) || cert.IsCA {
				return false, errors.New("invalid noRevAvail certificate extension")
			}
			present = true
			break
		}
	}
	if !present {
		return false, nil
	}
	for _, ext := range cert.Extensions {
		switch {
		case ext.Id.Equal(crlDP), ext.Id.Equal(freshestCRL):
			return false, errors.New("noRevAvail certificate also names CRL distribution points")
		case ext.Id.Equal(authorityInfoAccess):
			var access []struct {
				Method   asn1.ObjectIdentifier
				Location asn1.RawValue
			}
			rest, err := asn1.Unmarshal(ext.Value, &access)
			if err != nil || len(rest) > 0 {
				return false, errors.New("invalid authority information access on noRevAvail certificate")
			}
			for _, entry := range access {
				if entry.Method.Equal(ocsp) {
					return false, errors.New("noRevAvail certificate also names an OCSP responder")
				}
			}
		}
	}
	return true, nil
}

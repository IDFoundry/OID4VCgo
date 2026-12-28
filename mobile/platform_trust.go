package mobile

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"math"
	"net/http"
	"runtime"

	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/oid4vcgo/walletflow"
)

// PlatformTrust applies the app's Android TLS trust policy after Go has
// verified the server. ChainDER contains consecutive DER certificates with
// the peer leaf first. OCSP and the TLS-encoded SCT list can be empty.
type PlatformTrust interface {
	Verify(host string, chainDER, ocsp, sctList []byte) error
}

func platformTrustFor(trust PlatformTrust, development bool) (PlatformTrust, error) {
	if runtime.GOOS == "android" && !development && trust == nil {
		return nil, newError(CodeInvalidInput, errors.New("production on Android requires a platform TLS trust manager"))
	}
	return trust, nil
}

func platformVerify(trust PlatformTrust, pins walletflow.TLSPins) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if err := pins.VerifyConnection(cs); err != nil {
			return err
		}
		if len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 || cs.ServerName == "" {
			return errors.New("platform TLS trust requires a verified server and host name")
		}
		var chain bytes.Buffer
		for _, cert := range cs.PeerCertificates {
			chain.Write(cert.Raw)
		}
		scts, err := serializeSCTList(cs.SignedCertificateTimestamps)
		if err != nil {
			return err
		}
		return trust.Verify(cs.ServerName, chain.Bytes(), cs.OCSPResponse, scts)
	}
}

// serializeSCTList encodes the two vector lengths used by the Android trust manager.
func serializeSCTList(timestamps [][]byte) ([]byte, error) {
	if len(timestamps) == 0 {
		return nil, nil
	}
	var entries []byte
	for _, timestamp := range timestamps {
		if len(timestamp) > math.MaxUint16-2-len(entries) {
			return nil, errors.New("TLS certificate timestamp list is too long")
		}
		var err error
		entries, err = appendTLSVector(entries, timestamp)
		if err != nil {
			return nil, err
		}
	}
	return appendTLSVector(nil, entries)
}

func appendTLSVector(dst, value []byte) ([]byte, error) {
	size := len(value)
	if size == 0 || size > math.MaxUint16 {
		return nil, errors.New("invalid TLS certificate timestamp length")
	}
	return append(binary.BigEndian.AppendUint16(dst, uint16(size)), value...), nil
}

func platformClient(trust PlatformTrust, pins walletflow.TLSPins, privateHosts []string, development bool, base *http.Client) (*http.Client, error) {
	if err := pins.Validate(); err != nil {
		return nil, newError(CodeInvalidInput, err)
	}
	if base != nil {
		return withTLSCheck(base, platformVerify(trust, pins))
	}
	cfg := fapihttp.RecommendedTransportConfig()
	cfg.AllowLoopbackHosts = development
	cfg.AllowedPrivateHosts = privateHosts
	cfg.VerifyConnection = platformVerify(trust, pins)
	c, err := fapihttp.NewHTTPClient(cfg)
	if err != nil {
		return nil, err
	}
	c.Timeout = developmentTimeout
	return c, nil
}

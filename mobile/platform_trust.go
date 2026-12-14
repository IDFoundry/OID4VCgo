package mobile

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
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
		return nil, newError(CodeInvalidInput, errors.New("Android production requires a platform TLS trust manager"))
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
		var scts []byte
		for _, sct := range cs.SignedCertificateTimestamps {
			if len(sct) == 0 || len(sct) > 65535-2-len(scts) {
				return errors.New("invalid TLS certificate timestamp list")
			}
			scts = binary.BigEndian.AppendUint16(scts, uint16(len(sct)))
			scts = append(scts, sct...)
		}
		if len(scts) > 0 {
			scts = append(binary.BigEndian.AppendUint16(nil, uint16(len(scts))), scts...)
		}
		return trust.Verify(cs.ServerName, chain.Bytes(), cs.OCSPResponse, scts)
	}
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
	c, err := fapihttp.NewClient(cfg)
	if err != nil {
		return nil, err
	}
	c.Timeout = developmentTimeout
	return c, nil
}

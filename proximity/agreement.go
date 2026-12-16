package proximity

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/fips140"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/dh/x448"

	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
)

// deviceAgreementKey is the peer's public EDeviceKey. crypto/ecdh covers
// the NIST curves and X25519. The X448 key uses RFC 7748's wire encoding.
type deviceAgreementKey struct {
	standard *ecdh.PublicKey
	x448     *x448.Key
}

type readerAgreement struct {
	ecdhKey    *ecdh.PrivateKey // retained for DeviceMAC on a NIST curve
	publicCOSE []byte
	secret     []byte
}

func decodeX448Key(key compressedCoseKey) (*deviceAgreementKey, error) {
	if key.Y != nil || len(key.X) != x448.Size {
		return nil, errors.New("proximity: X448 requires a 56-byte x coordinate and no y coordinate")
	}
	public := x448.Key(key.X)
	return &deviceAgreementKey{x448: &public}, nil
}

func (k *deviceAgreementKey) agree(fixed *ecdsa.PrivateKey) (readerAgreement, error) {
	if k.x448 != nil {
		if fixed != nil {
			return readerAgreement{}, errors.New("proximity: an EC reader key cannot match an X448 device key")
		}
		return agreeX448(k.x448)
	}
	var private *ecdh.PrivateKey
	var err error
	if fixed == nil {
		private, err = k.standard.Curve().GenerateKey(rand.Reader)
	} else {
		private, err = fixed.ECDH()
	}
	if err != nil {
		return readerAgreement{}, fmt.Errorf("proximity: generate EReaderKey: %w", err)
	}
	public, err := encodeAgreementKey(private.PublicKey())
	if err != nil {
		return readerAgreement{}, err
	}
	secret, err := private.ECDH(k.standard)
	if err != nil {
		return readerAgreement{}, fmt.Errorf("proximity: ECDH: %w", err)
	}
	return readerAgreement{ecdhKey: private, publicCOSE: public, secret: secret}, nil
}

func agreeX448(peer *x448.Key) (readerAgreement, error) {
	if fips140.Enforced() {
		return readerAgreement{}, errors.New("proximity: X448 is unavailable in FIPS approved-only mode")
	}
	var private, public, shared x448.Key
	defer clear(private[:])
	rand.Read(private[:])
	x448.KeyGen(&public, &private)
	encoded, err := encMode.Marshal(mdoc.CoseKey{Kty: 1, Crv: 5, X: public[:]})
	if err != nil {
		return readerAgreement{}, fmt.Errorf("proximity: encode X448 reader key: %w", err)
	}
	if !x448.Shared(&shared, &private, peer) {
		return readerAgreement{}, errors.New("proximity: invalid X448 device public key")
	}
	return readerAgreement{publicCOSE: encoded, secret: shared[:]}, nil
}

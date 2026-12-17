package mdocauth

import (
	"crypto"
	"crypto/x509"
	"errors"

	"go.idfoundry.dev/oid4vcgo/credential/mdoc"
	"go.idfoundry.dev/oid4vcgo/internal/certchain"
)

// DocumentSignerPath selects the path that passes the document signer
// checks for the verified MSO and binds its leaf to the IssuerAuth key.
func DocumentSignerPath(mso mdoc.VerifiedMSO, paths [][]*x509.Certificate, issuerKey crypto.PublicKey) ([]*x509.Certificate, error) {
	path, err := mdoc.CheckDocumentSigner(mso, paths)
	if err != nil {
		return nil, err
	}
	if !certchain.SameKey(path[0].PublicKey, issuerKey) {
		return nil, errors.New("the issuer certificate path that passed the document signer checks isn't the key's")
	}
	return path, nil
}

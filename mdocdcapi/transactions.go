package mdocdcapi

import (
	"context"
	"crypto/ecdh"
	"fmt"

	"go.idfoundry.dev/oid4vcgo/internal/readerauth"
	"go.idfoundry.dev/oid4vcgo/verifier"
)

// ForTransactions is this package's protocol for verifier.Transactions
// (verifier.TransactionsConfig.MdocDCAPI): Transactions.BeginMdocDCAPI
// builds each request with BuildRequest, signed by readers as
// RequestParams.Readers are, and Transactions.HandleMdocDCAPIResponse
// verifies its response with VerifyResponse. Transactions keeps each
// request's Pending — sealed in its store, bound to the page's browser
// and origin, and answered at most once — and checks its revocation
// status and runs its Accept, which is the bookkeeping BuildRequest and
// VerifyResponse leave to their caller. It refuses a reader key
// BuildRequest would.
func ForTransactions(readers ...ReaderKey) (verifier.MdocDCAPIProtocol, error) {
	for i, r := range readers {
		if _, err := readerauth.CheckKey(r.Signer, r.Chain); err != nil {
			return nil, fmt.Errorf("mdocdcapi: reader %d: %w", i, err)
		}
	}
	return transactionsProtocol{readers: append([]ReaderKey(nil), readers...)}, nil
}

type transactionsProtocol struct{ readers []ReaderKey }

func (p transactionsProtocol) BuildMdocDCAPIRequest(b verifier.MdocDCAPIBuild) (verifier.MdocDCAPIBuilt, error) {
	// Transactions has checked the origin against its Origins, and keeps
	// the request's expiry itself.
	req, err := BuildRequest(RequestParams{
		Origin: b.Origin, DocType: b.DocType, Elements: b.Elements, Readers: p.readers, Random: b.Random, Clock: b.Clock,
		RecipientKey: b.RecipientKey,
	})
	if err != nil {
		return verifier.MdocDCAPIBuilt{}, err
	}
	// nil for a request built for b.RecipientKey, a key held elsewhere.
	generated, _ := req.Pending.RecipientKey.(*ecdh.PrivateKey)
	return verifier.MdocDCAPIBuilt{
		Data:         verifier.MdocDCAPIRequestData{DeviceRequest: req.Data.DeviceRequest, EncryptionInfo: req.Data.EncryptionInfo},
		RecipientKey: generated,
	}, nil
}

func (p transactionsProtocol) VerifyMdocDCAPIResponse(ctx context.Context, v verifier.MdocDCAPIVerify) (verifier.VerifiedCredential, error) {
	verified, err := VerifyResponse(ctx, VerifyParams{
		Pending: Pending{
			Origin: v.Origin, DocType: v.DocType, Elements: v.Elements, EncryptionInfo: v.EncryptionInfo,
			RecipientKey: v.RecipientKey, ExpiresAt: v.ExpiresAt,
		},
		Response: v.Response, IssuerKeys: v.IssuerKeys, Clock: v.Clock, MaxClockSkew: v.MaxClockSkew,
		Assurance: v.Assurance, AllowClockOffset: v.AllowClockOffset, Origins: v.Origins,
		IssuerAuthorized: v.IssuerAuthorized, AnyIssuerForAnyType: v.AnyIssuerForAnyType,
		credentialQueryID: v.CredentialQueryID,
		// Transactions checks status (TransactionsConfig.Status), so its
		// refusal is reported as its others are.
		NoStatusCheck: true,
	})
	if err != nil {
		return verifier.VerifiedCredential{}, err
	}
	return verified.Credential(), nil
}

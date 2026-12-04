// Package hkdf implements HKDF (RFC 5869) using SHA-256, the key
// derivation function ISO/IEC 18013-5 §12.4.5 uses to derive mdoc's
// ephemeral MAC key (EMacKey) from an ECDH shared secret — the one
// piece of key-agreement machinery credential/mdoc's DeviceMac needs
// that internal/cose deliberately doesn't own (see that package's doc
// comment).
//
// Key derives the protocol key with the standard library crypto/hkdf.
package hkdf

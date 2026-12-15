package attestation

import "crypto/x509"

// RejectDuplicateKeys makes a signed JSON payload unambiguous (Go keeps the last of two equal members, other parsers the first). It is
// used for payloads other than in-toto statements: signed security evidence, approval records and decisions.
func RejectDuplicateKeys(b []byte) error { return rejectDuplicateKeys(b) }

// Material returns the DER (PKIX) encoding of the key so two entries can be compared by key material rather than by id or PEM spelling.
func (k TrustedKey) Material() ([]byte, error) {
	pub, err := parseTrustedKey(k)
	if err != nil {
		return nil, err
	}
	return x509.MarshalPKIXPublicKey(pub)
}

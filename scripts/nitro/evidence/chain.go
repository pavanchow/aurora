package evidence

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"time"
)

// https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/nitrotpm-attestation-document-validate.html
const nitroRootSHA256 = "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b"

func certificate(raw any, issued time.Time) (*x509.Certificate, error) {
	der, _ := raw.([]byte)
	if len(der) == 0 || len(der) > 1024 {
		return nil, errors.New("invalid certificate encoding or size")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil || !cert.BasicConstraintsValid || issued.Before(cert.NotBefore) || issued.After(cert.NotAfter) {
		return nil, errors.New("invalid certificate at attestation time")
	}
	return cert, nil
}

func signingKey(claims map[string]any, pin string, now, issued time.Time) (*ecdsa.PublicKey, error) {
	bundle, _ := claims["cabundle"].([]any)
	if len(bundle) == 0 || len(bundle) > 8 {
		return nil, errors.New("invalid Nitro CA bundle")
	}
	opts := x509.VerifyOptions{
		Roots:         x509.NewCertPool(),
		Intermediates: x509.NewCertPool(),
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	authorities := make([]*x509.Certificate, len(bundle))
	for i, raw := range bundle {
		ca, err := certificate(raw, issued)
		if err != nil || !ca.IsCA || ca.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, errors.New("invalid Nitro CA certificate")
		}
		if i == 0 {
			hash := sha256.Sum256(ca.Raw)
			if hex.EncodeToString(hash[:]) != pin || ca.CheckSignatureFrom(ca) != nil {
				return nil, errors.New("untrusted Nitro root")
			}
			opts.Roots.AddCert(ca)
		} else {
			opts.Intermediates.AddCert(ca)
		}
		authorities[i] = ca
	}
	leaf, err := certificate(claims["certificate"], issued)
	if err != nil || leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, errors.New("invalid Nitro signing certificate")
	}
	key, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P384() {
		return nil, errors.New("expected P-384 signing key")
	}
	chains, err := leaf.Verify(opts)
	if err != nil || len(chains) != 1 || len(chains[0]) != len(authorities)+1 {
		return nil, errors.New("invalid Nitro certificate path")
	}
	// AWS specifies the complete CA bundle in root-first order.
	for i, ca := range authorities {
		if !ca.Equal(chains[0][len(authorities)-i]) {
			return nil, errors.New("unordered Nitro certificate path")
		}
	}
	return key, nil
}

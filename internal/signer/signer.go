// Package signer signs and verifies Git commits and tags as detached CMS
// SignedData (RFC 5652) using X.509 certificates and any crypto.Signer.
package signer

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"net/mail"
	"slices"
	"strings"
	"time"

	"github.com/smartcard-go/clikit/pki"
	"github.com/smartcard-go/cms"
	"github.com/smartcard-go/piv-gitsign/internal/gpgsm"
)

var (
	// ErrVerification is returned when CMS signature or X.509 chain verification fails.
	ErrVerification = errors.New("piv-gitsign: verification failed")

	// ErrExpired is returned when the signing certificate is expired or not yet valid.
	ErrExpired = errors.New("piv-gitsign: certificate expired")

	// ErrUntrusted is returned when the CMS signature is cryptographically valid
	// but the signer certificate chain is not trusted by the configured roots.
	ErrUntrusted = errors.New("piv-gitsign: certificate chain not trusted")
)

// SignOptions configures [Sign].
type SignOptions struct {
	// Hash selects the digest algorithm (default: crypto.SHA256).
	Hash crypto.Hash

	// Intermediates holds optional extra CA certificates to embed in the CMS
	// SignedData alongside the signer's certificate so verifiers can build the
	// full trust chain.
	Intermediates []*x509.Certificate

	// SigningTime sets the signingTime attribute (default: time.Now().UTC()).
	SigningTime time.Time
}

// Sign produces a detached DER CMS SignedData over payload with signingTime
// and SigningCertificateV2 signed attributes.
func Sign(payload []byte, cert *x509.Certificate, key crypto.Signer, opts SignOptions) ([]byte, error) {
	if cert == nil || key == nil {
		return nil, errors.New("piv-gitsign: signer certificate and key are required")
	}
	h := opts.Hash
	if h == 0 {
		h = crypto.SHA256
	}
	t := opts.SigningTime
	if t.IsZero() {
		t = time.Now().UTC()
	}

	st, err := cms.SigningTimeAttribute(t)
	if err != nil {
		return nil, fmt.Errorf("piv-gitsign: signingTime attribute: %w", err)
	}
	sc, err := cms.SigningCertificateV2Attribute(cert)
	if err != nil {
		return nil, fmt.Errorf("piv-gitsign: signingCertificateV2 attribute: %w", err)
	}

	certs := make([]*x509.Certificate, 0, 1+len(opts.Intermediates))
	certs = append(certs, cert)
	certs = append(certs, opts.Intermediates...)

	der, err := cms.Sign(payload, cert, key, cms.SignOptions{
		Hash:         h,
		Detached:     true,
		Certificates: certs,
		Attributes:   []cms.Attribute{st, sc},
	})
	if err != nil {
		return nil, fmt.Errorf("piv-gitsign: cms sign: %w", err)
	}
	return der, nil
}

// VerifyOptions configures [Verify].
type VerifyOptions struct {
	Roots           *x509.CertPool
	Intermediates   *x509.CertPool
	CRLFiles        []string
	FetchCRLs       bool
	OCSP            bool
	CurrentTime     time.Time
	SkipTrustVerify bool
}

// VerifyResult summarizes a verified CMS Git signature.
type VerifyResult struct {
	Signer      *x509.Certificate
	Signers     []*x509.Certificate
	Chains      [][][]*x509.Certificate
	SigningTime time.Time
	Hash        crypto.Hash
	Trusted     bool
	Revocation  string
}

// Verify checks a PEM- or DER-encoded detached CMS signature against payload.
// On cryptographic failure it returns an error wrapping ErrVerification; on
// trust failure it returns a non-nil VerifyResult (with Signer populated so
// callers can emit detailed diagnostics) alongside an error wrapping
// ErrUntrusted (or ErrExpired).
func Verify(ctx context.Context, payload, sigRaw []byte, opts VerifyOptions) (*VerifyResult, error) {
	der, err := gpgsm.DearmorSignature(sigRaw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrVerification, err)
	}
	sd, err := cms.Parse(der)
	if err != nil {
		return nil, fmt.Errorf("%w: parse CMS: %w", ErrVerification, err)
	}
	signers, err := sd.Verify(cms.VerifyOptions{Content: payload})
	if err != nil {
		var firstCert *x509.Certificate
		if len(sd.Certificates) > 0 {
			firstCert = sd.Certificates[0]
		}
		return &VerifyResult{Signer: firstCert}, fmt.Errorf("%w: %w", ErrVerification, err)
	}

	res := &VerifyResult{
		Signer:  signers[0],
		Signers: signers,
		Hash:    crypto.SHA256,
	}
	if len(sd.Signers) > 0 {
		if attr, ok := sd.Signers[0].Attribute(cms.OIDSigningTime); ok {
			var t time.Time
			if err := attr.Unmarshal(&t); err == nil {
				res.SigningTime = t.UTC()
			}
		}
	}

	if opts.SkipTrustVerify {
		return res, nil
	}

	now := opts.CurrentTime
	if now.IsZero() {
		now = time.Now()
	}

	inter := x509.NewCertPool()
	if opts.Intermediates != nil {
		inter = opts.Intermediates.Clone()
	}
	for _, c := range sd.Certificates {
		inter.AddCert(c)
	}

	chains := make([][][]*x509.Certificate, 0, len(signers))
	for _, cert := range signers {
		ch, err := cert.Verify(x509.VerifyOptions{
			Roots:         opts.Roots,
			Intermediates: inter,
			CurrentTime:   now,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		})
		if err != nil {
			var certInvalid x509.CertificateInvalidError
			if errors.As(err, &certInvalid) && certInvalid.Reason == x509.Expired {
				return res, fmt.Errorf("%w: %w", ErrExpired, err)
			}
			return res, fmt.Errorf("%w: %w", ErrUntrusted, err)
		}
		chains = append(chains, ch)
	}
	res.Chains = chains
	res.Trusted = true

	if len(opts.CRLFiles) > 0 || opts.FetchCRLs || opts.OCSP {
		revOpts := pki.RevocationOptions{
			CRLFiles:  opts.CRLFiles,
			FetchCRLs: opts.FetchCRLs,
			OCSP:      opts.OCSP,
		}
		for _, ch := range chains {
			rev, err := pki.CheckRevocation(ctx, ch, revOpts)
			if err != nil {
				return res, fmt.Errorf("%w: revocation check: %w", ErrVerification, err)
			}
			res.Revocation = fmt.Sprintf("ok (checked %d cert(s), %d CRL(s), %d OCSP)", rev.Checked, rev.CRLs, rev.OCSP)
		}
	}

	return res, nil
}

// MatchesUser reports whether cert matches Git's -u / user.signingKey selector.
// Accepted selectors:
//   - empty string (always matches)
//   - hex SHA-1 (40 chars) or SHA-256 (64 chars) fingerprint, or 8+/16-char suffix (optional 0x prefix, colons/spaces ignored)
//   - email address or "Display Name <email>" matching cert's SAN email or Subject emailAddress
//   - Subject Common Name (case-insensitive)
func MatchesUser(cert *x509.Certificate, selector string) bool {
	sel := strings.TrimSpace(selector)
	if sel == "" || cert == nil {
		return true
	}

	// 1. Fingerprint / key ID match (hex with optional 0x prefix, colons, spaces).
	cleanHex := strings.ToUpper(strings.NewReplacer(":", "", " ", "", "-", "").Replace(strings.TrimPrefix(strings.TrimPrefix(sel, "0x"), "0X")))
	if len(cleanHex) >= 8 && isHex(cleanHex) {
		sha1Fpr := gpgsm.CertFingerprintHex(cert)
		sha256Fpr := gpgsm.CertSHA256Hex(cert)
		if cleanHex == sha1Fpr || cleanHex == sha256Fpr ||
			strings.HasSuffix(sha1Fpr, cleanHex) || strings.HasSuffix(sha256Fpr, cleanHex) {
			return true
		}
	}

	// 2. Email match ("Name <email>" or bare "email@domain").
	if addr, err := mail.ParseAddress(sel); err == nil && addr.Address != "" {
		wantEmail := strings.ToLower(strings.TrimSpace(addr.Address))
		if slices.Contains(gpgsm.CertEmails(cert), wantEmail) {
			return true
		}
	} else if strings.Contains(sel, "@") {
		wantEmail := strings.ToLower(sel)
		if slices.Contains(gpgsm.CertEmails(cert), wantEmail) {
			return true
		}
	}

	// 3. Common Name or full Subject match.
	if strings.EqualFold(cert.Subject.CommonName, sel) || strings.EqualFold(cert.Subject.String(), sel) {
		return true
	}

	return false
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return len(s) > 0
}

package signer_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/smartcard-go/piv-gitsign/internal/gpgsm"
	"github.com/smartcard-go/piv-gitsign/internal/signer"
)

func makeChain(t *testing.T, cn, email string, key crypto.Signer, notBefore, notAfter time.Time) (root, inter, leaf *x509.Certificate) {
	t.Helper()
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             time.Now().Add(-48 * time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, _ := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	root, _ = x509.ParseCertificate(rootDER)

	interKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Test Intermediate CA"},
		NotBefore:             time.Now().Add(-48 * time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	interDER, _ := x509.CreateCertificate(rand.Reader, interTmpl, root, &interKey.PublicKey, rootKey)
	inter, _ = x509.ParseCertificate(interDER)

	leafTmpl := &x509.Certificate{
		SerialNumber:   big.NewInt(3),
		Subject:        pkix.Name{CommonName: cn},
		EmailAddresses: []string{email},
		NotBefore:      notBefore,
		NotAfter:       notAfter,
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection, x509.ExtKeyUsageCodeSigning},
	}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, inter, key.Public(), interKey)
	leaf, _ = x509.ParseCertificate(leafDER)
	return root, inter, leaf
}

func TestSignVerifyAndMatchesUser(t *testing.T) {
	ctx := context.Background()
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	p256Key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	for _, tc := range []struct {
		name string
		key  crypto.Signer
		hash crypto.Hash
	}{
		{"ECDSA-P256 SHA256", p256Key, crypto.SHA256},
		{"RSA-2048 SHA384", rsaKey, crypto.SHA384},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, inter, leaf := makeChain(t, "Alice Developer", "alice@example.com", tc.key, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
			roots := x509.NewCertPool()
			roots.AddCert(root)

			payload := []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor Alice <alice@example.com> 1700000000 +0000\n\nInitial commit\n")
			sigDER, err := signer.Sign(payload, leaf, tc.key, signer.SignOptions{
				Hash:          tc.hash,
				Intermediates: []*x509.Certificate{inter},
			})
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}

			armored := gpgsm.ArmorSignature(sigDER)
			res, err := signer.Verify(ctx, payload, armored, signer.VerifyOptions{Roots: roots})
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if !res.Trusted || res.Signer.Subject.CommonName != "Alice Developer" {
				t.Fatalf("unexpected verify result: %+v", res)
			}

			// Tampered commit payload must fail with ErrVerification.
			if _, err := signer.Verify(ctx, append(payload, '!'), armored, signer.VerifyOptions{Roots: roots}); !errors.Is(err, signer.ErrVerification) {
				t.Fatalf("expected ErrVerification on tampered payload, got %v", err)
			}

			// Untrusted root pool must fail with ErrUntrusted.
			if _, err := signer.Verify(ctx, payload, armored, signer.VerifyOptions{Roots: x509.NewCertPool()}); !errors.Is(err, signer.ErrUntrusted) {
				t.Fatalf("expected ErrUntrusted, got %v", err)
			}

			// MatchesUser checks.
			for _, sel := range []string{
				"",
				gpgsm.CertFingerprintHex(leaf),
				"0x" + gpgsm.CertKeyID(leaf),
				gpgsm.CertSHA256Hex(leaf),
				"alice@example.com",
				"Alice Developer <ALICE@EXAMPLE.COM>",
				"Alice Developer",
			} {
				if !signer.MatchesUser(leaf, sel) {
					t.Errorf("MatchesUser(%q) = false, want true", sel)
				}
			}
			if signer.MatchesUser(leaf, "bob@example.com") {
				t.Errorf("MatchesUser(bob@example.com) = true, want false")
			}
		})
	}

	t.Run("ExpiredCertificate", func(t *testing.T) {
		root, inter, leaf := makeChain(t, "Expired", "old@example.com", p256Key, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
		roots := x509.NewCertPool()
		roots.AddCert(root)
		payload := []byte("expired commit")
		sigDER, err := signer.Sign(payload, leaf, p256Key, signer.SignOptions{Intermediates: []*x509.Certificate{inter}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := signer.Verify(ctx, payload, sigDER, signer.VerifyOptions{Roots: roots}); !errors.Is(err, signer.ErrExpired) {
			t.Fatalf("expected ErrExpired, got %v", err)
		}
	})
}

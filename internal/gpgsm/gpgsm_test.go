package gpgsm_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/smartcard-go/piv-gitsign/internal/gpgsm"
)

func TestParseArgs(t *testing.T) {
	t.Run("Git sign invocation", func(t *testing.T) {
		req, ok, err := gpgsm.ParseArgs([]string{"--status-fd=2", "-bsau", "Alice <alice@example.com>"})
		if err != nil || !ok {
			t.Fatalf("ParseArgs = (%+v, %v, %v)", req, ok, err)
		}
		if req.Mode != gpgsm.ModeSign || !req.DetachSign || !req.Armor || req.StatusFD != 2 || req.LocalUser != "Alice <alice@example.com>" {
			t.Fatalf("unexpected req: %+v", req)
		}
	})

	t.Run("Git verify invocation", func(t *testing.T) {
		req, ok, err := gpgsm.ParseArgs([]string{"--status-fd=1", "--verify", "/tmp/sig.tmp", "-"})
		if err != nil || !ok {
			t.Fatalf("ParseArgs = (%+v, %v, %v)", req, ok, err)
		}
		if req.Mode != gpgsm.ModeVerify || req.StatusFD != 1 || req.SigFile != "/tmp/sig.tmp" || req.DataFile != "-" {
			t.Fatalf("unexpected req: %+v", req)
		}
	})

	t.Run("Cobra subcommand not intercepted", func(t *testing.T) {
		for _, args := range [][]string{
			{"setup", "--global"},
			{"readers", "--verbose"},
			{"--reader", "YubiKey", "cert"},
			{"verify", "sig.pem", "data.txt"},
			{"--help"},
		} {
			if _, ok, err := gpgsm.ParseArgs(args); ok || err != nil {
				t.Fatalf("ParseArgs(%v) = (ok=%v, err=%v), want (false, nil)", args, ok, err)
			}
		}
	})
}

func TestArmorAndStatusWriter(t *testing.T) {
	raw := []byte{0x30, 0x82, 0x01, 0x02, 0xAA, 0xBB}
	armored := gpgsm.ArmorSignature(raw)
	if !strings.Contains(string(armored), "-----BEGIN SIGNED MESSAGE-----") {
		t.Fatalf("unexpected PEM header:\n%s", armored)
	}
	got, err := gpgsm.DearmorSignature(armored)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("DearmorSignature = (%x, %v), want %x", got, err, raw)
	}

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:   big.NewInt(1),
		Subject:        pkix.Name{CommonName: "Alice"},
		EmailAddresses: []string{"alice@example.com"},
		NotBefore:      time.Now().Add(-time.Hour),
		NotAfter:       time.Now().Add(time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)

	var buf bytes.Buffer
	sw := gpgsm.NewStatusWriter(&buf)
	sw.NewSig()
	sw.GoodSig(cert)
	sw.ValidSig(cert, time.Unix(1700000000, 0).UTC(), crypto.SHA256)
	sw.TrustFully()

	out := buf.String()
	for _, want := range []string{"[GNUPG:] NEWSIG", "[GNUPG:] GOODSIG ", "Alice <alice@example.com>", "[GNUPG:] VALIDSIG ", "[GNUPG:] TRUST_FULLY"} {
		if !strings.Contains(out, want) {
			t.Errorf("status output missing %q:\n%s", want, out)
		}
	}
}

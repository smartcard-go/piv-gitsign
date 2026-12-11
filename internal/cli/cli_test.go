package cli_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/pcsc/pcsctest"
	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
	"github.com/smartcard-go/piv-gitsign/internal/cli"
	"github.com/smartcard-go/piv-gitsign/internal/gpgsm"
)

type testCA struct {
	cert   *x509.Certificate
	key    *ecdsa.PrivateKey
	pem    string
	serial int64
}

func newTestCA(t *testing.T, dir string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "piv-gitsign Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: key, pem: caPath, serial: 10}
}

func (c *testCA) issue(t *testing.T, cn, email string, key crypto.Signer) *x509.Certificate {
	t.Helper()
	c.serial++
	tmpl := &x509.Certificate{
		SerialNumber:   big.NewInt(c.serial),
		Subject:        pkix.Name{CommonName: cn},
		EmailAddresses: []string{email},
		NotBefore:      time.Now().Add(-time.Hour),
		NotAfter:       time.Now().Add(24 * time.Hour),
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection, x509.ExtKeyUsageCodeSigning},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, key.Public(), c.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func runApp(t *testing.T, stdin string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	app := cli.NewApp()
	app.In = strings.NewReader(stdin)
	app.Out = &outBuf
	app.Err = &errBuf
	app.Prompter.AskSecret = func(string) ([]byte, error) { return []byte("123456"), nil }
	err = app.Run(context.Background(), args)
	return outBuf.String(), errBuf.String(), err
}

func TestMultiReaderAutoMatchAndCLICommands(t *testing.T) {
	dir := t.TempDir()
	ca := newTestCA(t, dir)
	t.Setenv("PIV_GITSIGN_PIN", "123456")

	svc := pcsctest.Use(t)

	aliceCard := pivtest.NewCard()
	aliceCard.SetPIN("123456", 3)
	aliceKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	aliceCert := ca.issue(t, "Alice", "alice@example.com", aliceKey)
	aliceCard.SetKey(piv.SlotSignature, aliceKey)
	aliceCard.SetCertificate(piv.SlotSignature, aliceCert)

	bobCard := pivtest.NewCard()
	bobCard.SetPIN("123456", 3)
	bobKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	bobCert := ca.issue(t, "Bob", "bob@example.com", bobKey)
	bobCard.SetKey(piv.SlotSignature, bobKey)
	bobCard.SetCertificate(piv.SlotSignature, bobCert)

	svc.AddReader("Generic PIV Reader (Alice)", &pcsctest.Card{Respond: aliceCard.Respond})
	svc.AddReader("Generic PIV Reader (Bob)", &pcsctest.Card{Respond: bobCard.Respond})

	// 1. `piv-gitsign readers` lists both PIV cards and their signer certificates.
	out, _, err := runApp(t, "", "readers")
	if err != nil {
		t.Fatalf("readers: %v", err)
	}
	for _, want := range []string{"Generic PIV Reader (Alice)", "alice@example.com", "Generic PIV Reader (Bob)", "bob@example.com"} {
		if !strings.Contains(out, want) {
			t.Fatalf("readers output missing %q:\n%s", want, out)
		}
	}

	// 2. Multi-reader automatic card selection via Git's `-u <fingerprint>` (no --reader needed!).
	payload := "tree abc\nauthor Bob <bob@example.com> 1700000000 +0000\n\nAuto-matched commit\n"
	bobFpr := gpgsm.CertFingerprintHex(bobCert)
	sigOut, statusOut, err := runApp(t, payload, "--status-fd=2", "-bsau", bobFpr)
	if err != nil {
		t.Fatalf("gpgsm sign auto-match Bob: %v\nstderr=%s", err, statusOut)
	}
	if !strings.Contains(sigOut, "-----BEGIN SIGNED MESSAGE-----") {
		t.Fatalf("expected PEM SIGNED MESSAGE, got:\n%s", sigOut)
	}
	if !strings.Contains(statusOut, "[GNUPG:] SIG_CREATED") || !strings.Contains(statusOut, bobFpr) {
		t.Fatalf("expected SIG_CREATED with Bob's fingerprint, got:\n%s", statusOut)
	}

	// 3. Verify Bob's signature via `piv-gitsign verify --roots ca.pem`.
	sigFile := filepath.Join(dir, "bob.sig")
	if err := os.WriteFile(sigFile, []byte(sigOut), 0o600); err != nil {
		t.Fatal(err)
	}
	verOut, _, err := runApp(t, payload, "--roots", ca.pem, "verify", sigFile, "-")
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	for _, want := range []string{"valid", "bob@example.com", bobFpr} {
		if !strings.Contains(verOut, want) {
			t.Fatalf("verify output missing %q:\n%s", want, verOut)
		}
	}

	// 4. `piv-gitsign setup --reader Alice` and `piv-gitsign cert --reader Alice`.
	setupOut, _, err := runApp(t, "", "--reader", "Alice", "setup")
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	for _, want := range []string{"gpg.format", `"x509"`, gpgsm.CertFingerprintHex(aliceCert)} {
		if !strings.Contains(setupOut, want) {
			t.Fatalf("setup output missing %q:\n%s", want, setupOut)
		}
	}

	certOut, _, err := runApp(t, "", "--reader", "Alice", "cert")
	if err != nil || !strings.Contains(certOut, "-----BEGIN CERTIFICATE-----") {
		t.Fatalf("cert export failed: err=%v out=%q", err, certOut)
	}

	// 5. Config secret rejection, missing-arg help, and Cobra completions.
	badCfg := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badCfg, []byte("pin: 123456\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runApp(t, "", "--config", badCfg, "config", "show"); err == nil {
		t.Fatalf("expected secret-key rejection for pin in config")
	}

	if _, _, err := runApp(t, "", "verify"); !errors.Is(err, cobrax.ErrHelpShown) {
		t.Fatalf("expected cobrax.ErrHelpShown on missing arg, got %v", err)
	}

	compOut, _, err := runApp(t, "", "__complete", "--slot", "")
	if err != nil || !strings.Contains(compOut, "9c") {
		t.Fatalf("expected slot completions, got err=%v out=%q", err, compOut)
	}

	cfgComp, _, err := runApp(t, "", "__complete", "--config", "")
	if err != nil || !strings.Contains(cfgComp, "yaml") || !strings.Contains(cfgComp, "toml") {
		t.Fatalf("expected config extension completions, got err=%v out=%q", err, cfgComp)
	}

	verArgComp, _, err := runApp(t, "", "__complete", "verify", "")
	if err != nil || !strings.Contains(verArgComp, "sig") || !strings.Contains(verArgComp, "pem") {
		t.Fatalf("expected verify signature file extension completions, got err=%v out=%q", err, verArgComp)
	}

	readersComp, _, err := runApp(t, "", "__complete", "readers", "")
	if err != nil || !strings.Contains(readersComp, ":4") {
		t.Fatalf("expected ShellCompDirectiveNoFileComp (:4) for readers, got err=%v out=%q", err, readersComp)
	}
}

// TestGitHelperProcess acts as the `gpg.x509.program` binary invoked by the real
// `git` CLI during TestRealGitCommitTagAndVerify, wiring an in-memory SP 800-73-5
// PIV card (loaded from env-specified PEM files) behind pcsctest.
func TestGitHelperProcess(t *testing.T) {
	if os.Getenv("PIV_GITSIGN_HELPER") != "1" {
		return
	}

	keyPath := os.Getenv("PIV_GITSIGN_HELPER_KEY")
	certPath := os.Getenv("PIV_GITSIGN_HELPER_CERT")
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		os.Exit(2)
	}
	keyBlock, _ := pem.Decode(keyPEM)
	privAny, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		os.Exit(2)
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		os.Exit(2)
	}
	certBlock, _ := pem.Decode(certPEM)
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		os.Exit(2)
	}

	svc := pcsctest.Use(t)
	card := pivtest.NewCard()
	card.SetPIN("123456", 3)
	card.SetKey(piv.SlotSignature, privAny.(crypto.Signer))
	card.SetCertificate(piv.SlotSignature, cert)
	svc.AddReader("Virtual PIV Reader 0", &pcsctest.Card{Respond: card.Respond})

	// Arguments after "--" belong to piv-gitsign.
	var args []string
	for i, a := range os.Args {
		if a == "--" {
			args = os.Args[i+1:]
			break
		}
	}
	os.Exit(cli.Main(args))
}

func TestRealGitCommitTagAndVerify(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell wrapper helper requires Unix /bin/sh")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	dir := t.TempDir()
	ca := newTestCA(t, dir)
	aliceKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	aliceCert := ca.issue(t, "Alice", "alice@example.com", aliceKey)

	keyDER, err := x509.MarshalPKCS8PrivateKey(aliceKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "alice.key")
	certPath := filepath.Join(dir, "alice.crt")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: aliceCert.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}

	// Wrapper invoked by real `git` as gpg.x509.program.
	testBin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(dir, "piv-gitsign-wrapper.sh")
	script := "#!/bin/sh\n" +
		"export PIV_GITSIGN_HELPER=1\n" +
		"export PIV_GITSIGN_HELPER_KEY='" + keyPath + "'\n" +
		"export PIV_GITSIGN_HELPER_CERT='" + certPath + "'\n" +
		"export PIV_GITSIGN_PIN=123456\n" +
		"exec '" + testBin + "' -test.run=^TestGitHelperProcess$ -- \"$@\"\n"
	if err := os.WriteFile(wrapper, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	repo := filepath.Join(dir, "repo")
	runGit := func(rootsEnv string, args ...string) (string, error) {
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(), "PIV_GITSIGN_ROOTS="+rootsEnv)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	if out, err := exec.Command("git", "init", "-b", "main", repo).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	for _, kv := range [][2]string{
		{"user.name", "Alice"},
		{"user.email", "alice@example.com"},
		{"gpg.format", "x509"},
		{"gpg.x509.program", wrapper},
		{"user.signingKey", gpgsm.CertFingerprintHex(aliceCert)},
	} {
		if out, err := runGit(ca.pem, "config", kv[0], kv[1]); err != nil {
			t.Fatalf("git config %s: %v\n%s", kv[0], err, out)
		}
	}

	// 1. Real `git commit -S` signed by the PIV card!
	if out, err := runGit(ca.pem, "commit", "--allow-empty", "-S", "-m", "PIV-signed commit"); err != nil {
		t.Fatalf("git commit -S failed: %v\n%s", err, out)
	}

	// 2. Real `git verify-commit HEAD` must exit 0 with trusted CA!
	if out, err := runGit(ca.pem, "verify-commit", "HEAD"); err != nil {
		t.Fatalf("git verify-commit HEAD failed: %v\n%s", err, out)
	}

	// 3. Real `git log -1 --format="%G?|%GS|%GF"` must show G, Alice <alice@example.com>, and fingerprint!
	logOut, err := runGit(ca.pem, "log", "-1", "--format=%G?|%GS|%GF")
	if err != nil {
		t.Fatalf("git log failed: %v\n%s", err, logOut)
	}
	wantLog := "G|Alice <alice@example.com>|" + gpgsm.CertFingerprintHex(aliceCert)
	if strings.TrimSpace(logOut) != wantLog {
		t.Fatalf("git log signature format = %q, want %q", strings.TrimSpace(logOut), wantLog)
	}

	// 4. Real `git tag -s` and `git verify-tag`!
	if out, err := runGit(ca.pem, "tag", "-s", "v1.0.0", "-m", "PIV-signed release tag"); err != nil {
		t.Fatalf("git tag -s failed: %v\n%s", err, out)
	}
	if out, err := runGit(ca.pem, "verify-tag", "v1.0.0"); err != nil {
		t.Fatalf("git verify-tag v1.0.0 failed: %v\n%s", err, out)
	}

	// 5. Real `git verify-commit HEAD` MUST FAIL when verified against an unrelated CA!
	otherCA := newTestCA(t, t.TempDir())
	if out, err := runGit(otherCA.pem, "verify-commit", "HEAD"); err == nil {
		t.Fatalf("expected git verify-commit to fail with untrusted CA, but succeeded:\n%s", out)
	}
}

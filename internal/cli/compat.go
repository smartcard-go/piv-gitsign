package cli

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/smartcard-go/clikit/pki"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv-gitsign/internal/gpgsm"
	"github.com/smartcard-go/piv-gitsign/internal/signer"
)

func (a *App) runGPGSM(ctx context.Context, req *gpgsm.Request) error {
	statusW, closeStatus := a.statusWriter(req.StatusFD)
	defer closeStatus()
	sw := gpgsm.NewStatusWriter(statusW)

	switch req.Mode {
	case gpgsm.ModeSign:
		return a.runGPGSMSign(ctx, req, sw)
	case gpgsm.ModeVerify:
		return a.runGPGSMVerify(ctx, req, sw)
	default:
		return errors.New("unsupported gpgsm mode")
	}
}

func (a *App) statusWriter(fd int) (io.Writer, func()) {
	noop := func() {}
	switch fd {
	case -1:
		return nil, noop
	case 1:
		return a.Out, noop
	case 2:
		return a.Err, noop
	default:
		f := os.NewFile(uintptr(fd), "status-fd")
		if f == nil {
			return nil, noop
		}
		return f, func() { _ = f.Close() }
	}
}

func (a *App) runGPGSMSign(ctx context.Context, req *gpgsm.Request, sw *gpgsm.StatusWriter) error {
	payload, err := a.readPayload(req.DataFile)
	if err != nil {
		return err
	}
	slot, userSelector, err := a.resolveSlotAndUser(req.LocalUser)
	if err != nil {
		return err
	}
	hashAlg, err := parseHash(a.Hash)
	if err != nil {
		return err
	}
	intermediates, err := readCertList(a.Intermediates)
	if err != nil {
		return err
	}

	now := time.Now().UTC()
	var sigDER []byte
	var signedCert *x509.Certificate

	err = a.withCard(ctx, slot, userSelector, func(_ pcsc.Reader, card *piv.Card) error {
		cert, err := card.Certificate(ctx, slot)
		if err != nil {
			return fmt.Errorf("read certificate in slot %s: %w", slot, err)
		}
		if !a.NoCheckIdentity && userSelector != "" && !signer.MatchesUser(cert, userSelector) {
			return fmt.Errorf("PIV slot %s certificate (%s, %s) does not match user.signingKey %q (set --no-check-identity or update user.signingKey)",
				slot, gpgsm.SignerLabel(cert), gpgsm.CertFingerprintHex(cert), userSelector)
		}
		key, err := card.KeyFor(slot, cert.PublicKey)
		if err != nil {
			return fmt.Errorf("prepare key in slot %s: %w", slot, err)
		}
		sigDER, err = signer.Sign(payload, cert, key.Signer(ctx), signer.SignOptions{
			Hash:          hashAlg,
			Intermediates: intermediates,
			SigningTime:   now,
		})
		if err != nil {
			return err
		}
		signedCert = cert
		return nil
	})
	if err != nil {
		return err
	}

	outBytes := sigDER
	if req.Armor {
		outBytes = gpgsm.ArmorSignature(sigDER)
	}
	if _, err := a.Out.Write(outBytes); err != nil {
		return err
	}
	sw.SigCreated(signedCert, hashAlg, now)
	return nil
}

func (a *App) runGPGSMVerify(ctx context.Context, req *gpgsm.Request, sw *gpgsm.StatusWriter) error {
	if req.SigFile == "" {
		return errors.New("verify requires a signature file")
	}
	sigRaw, err := os.ReadFile(req.SigFile)
	if err != nil {
		return fmt.Errorf("read signature %s: %w", req.SigFile, err)
	}
	payload, err := a.readPayload(req.DataFile)
	if err != nil {
		return err
	}

	verifyOpts := signer.VerifyOptions{
		SkipTrustVerify: a.NoVerifyTrust,
	}
	if !a.NoVerifyTrust && (a.Roots != "" || a.Intermediates != "") {
		xOpts, err := pki.VerifyOptions(a.Roots, a.Intermediates)
		if err != nil {
			return err
		}
		verifyOpts.Roots = xOpts.Roots
		verifyOpts.Intermediates = xOpts.Intermediates
	}

	sw.NewSig()
	res, err := signer.Verify(ctx, payload, sigRaw, verifyOpts)
	if err != nil {
		switch {
		case errors.Is(err, signer.ErrExpired):
			sw.ExpKeySig(res.Signer)
			sw.TrustNever()
		case errors.Is(err, signer.ErrUntrusted):
			sw.GoodSig(res.Signer)
			sw.ValidSig(res.Signer, res.SigningTime, res.Hash)
			sw.TrustNever()
		default:
			if res != nil && res.Signer != nil {
				sw.BadSig(res.Signer)
			} else {
				sw.ErrSig(nil, verifyOptsHash(), time.Now().UTC())
			}
		}
		return err
	}

	sw.GoodSig(res.Signer)
	sw.ValidSig(res.Signer, res.SigningTime, res.Hash)
	if res.Trusted {
		sw.TrustFully()
	} else {
		sw.TrustUndefined()
	}

	if a.Err != nil {
		sigTime := ""
		if !res.SigningTime.IsZero() {
			sigTime = fmt.Sprintf(" made %s", res.SigningTime.Format(time.RFC3339))
		}
		_, _ = fmt.Fprintf(a.Err, "piv-gitsign: Good signature%s from %q\n", sigTime, gpgsm.SignerLabel(res.Signer))
		_, _ = fmt.Fprintf(a.Err, "piv-gitsign:   Issuer: %s\n", res.Signer.Issuer)
		_, _ = fmt.Fprintf(a.Err, "piv-gitsign:   Fingerprint: %s\n", gpgsm.CertFingerprintHex(res.Signer))
	}
	return nil
}

func (a *App) readPayload(path string) ([]byte, error) {
	if path == "" || path == "-" {
		return io.ReadAll(a.In)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return b, nil
}

// resolveSlotAndUser interprets Git's -u / user.signingKey. If the user set
// user.signingKey directly to a PIV slot (e.g. "9c", "9a", "9e"), that slot is
// selected and no further identity filter is applied.
func (a *App) resolveSlotAndUser(localUser string) (piv.Slot, string, error) {
	u := strings.TrimSpace(localUser)
	if u != "" && isExplicitSlotName(u) {
		slot, err := parseSlot(u)
		if err == nil {
			return slot, "", nil
		}
	}
	slot, err := parseSlot(a.Slot)
	if err != nil {
		return 0, "", err
	}
	return slot, u, nil
}

func isExplicitSlotName(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "9a", "9c", "9d", "9e":
		return true
	default:
		return false
	}
}

func readCertList(path string) ([]*x509.Certificate, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read intermediates %s: %w", path, err)
	}
	var certs []*x509.Certificate
	rest := raw
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			c, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parse intermediate cert in %s: %w", path, err)
			}
			certs = append(certs, c)
		}
	}
	if len(certs) == 0 {
		c, err := x509.ParseCertificate(raw)
		if err != nil {
			return nil, fmt.Errorf("no certificates found in %s", path)
		}
		certs = append(certs, c)
	}
	return certs, nil
}

func verifyOptsHash() crypto.Hash {
	return crypto.SHA256
}

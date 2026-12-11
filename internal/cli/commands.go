package cli

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/smartcard-go/clikit/pki"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/smartcard-go/clikit/termio"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv-gitsign/internal/gpgsm"
	"github.com/smartcard-go/piv-gitsign/internal/signer"
	"github.com/spf13/cobra"
)

func (a *App) setupCmd() *cobra.Command {
	var (
		global  bool
		apply   bool
		program string
	)
	cmd := &cobra.Command{
		Use:   "setup",
		Short: "inspect PIV signing certificate and print or apply Git x509 signing config",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			slot, err := parseSlot(a.Slot)
			if err != nil {
				return err
			}
			prog := strings.TrimSpace(program)
			if prog == "" {
				if exe, err := os.Executable(); err == nil {
					prog = exe
				} else {
					prog = "piv-gitsign"
				}
			}

			var cert *x509.Certificate
			var usedReader pcsc.Reader
			ctx := cmd.Context()
			if err := a.withCard(ctx, slot, "", func(r pcsc.Reader, card *piv.Card) error {
				usedReader = r
				var err error
				cert, err = card.Certificate(ctx, slot)
				if err != nil {
					return fmt.Errorf("read certificate in slot %s: %w", slot, err)
				}
				return nil
			}); err != nil {
				return err
			}

			fpr := gpgsm.CertFingerprintHex(cert)
			cfgMap := map[string]string{
				"gpg.format":       "x509",
				"gpg.x509.program": prog,
				"user.signingKey":  fpr,
				"commit.gpgsign":   "true",
				"tag.gpgsign":      "true",
			}

			scope := "local"
			scopeFlag := "--local"
			if global {
				scope = "global"
				scopeFlag = "--global"
			}

			keys := []string{"gpg.format", "gpg.x509.program", "user.signingKey", "commit.gpgsign", "tag.gpgsign"}
			if apply {
				for _, k := range keys {
					c := exec.CommandContext(ctx, "git", "config", scopeFlag, k, cfgMap[k])
					if out, err := c.CombinedOutput(); err != nil {
						return fmt.Errorf("git config %s %s: %w: %s", scopeFlag, k, err, strings.TrimSpace(string(out)))
					}
				}
			}

			w := cmd.OutOrStdout()
			s := sheet.New(w)
			s.Row("Reader", string(usedReader))
			s.Row("Slot", slot.String())
			s.Row("Signer", gpgsm.SignerLabel(cert))
			s.Row("Key", sheet.PublicKeyName(cert.PublicKey))
			s.Row("Fingerprint", fpr)
			s.Row("Expires", sheet.Expiry(cert.NotAfter, time.Now()))
			if err := s.Flush(); err != nil {
				return err
			}
			_, _ = fmt.Fprintln(w)
			if apply {
				_, _ = fmt.Fprintf(w, "Applied %s Git configuration:\n", scope)
			} else {
				_, _ = fmt.Fprintf(w, "Run the following commands (or re-run with --apply):\n")
			}
			for _, k := range keys {
				_, _ = fmt.Fprintf(w, "  git config %s %s %q\n", scopeFlag, k, cfgMap[k])
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.BoolVar(&global, "global", false, "target global Git config (~/.gitconfig) instead of current repository")
	f.BoolVar(&apply, "apply", false, "apply settings via `git config` instead of only printing them")
	f.StringVar(&program, "program", "", "path to piv-gitsign binary for gpg.x509.program (default: current executable)")
	return cmd
}

func (a *App) signCmd() *cobra.Command {
	var (
		user    string
		derOut  bool
		outPath string
	)
	cmd := &cobra.Command{
		Use:   "sign [FILE]",
		Short: "create a detached CMS signature over FILE or stdin using the PIV card",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			inPath := "-"
			if len(args) == 1 {
				inPath = args[0]
			}
			payload, err := readInputFile(cmd.InOrStdin(), cmd.CommandPath(), inPath)
			if err != nil {
				return err
			}
			slot, userSelector, err := a.resolveSlotAndUser(user)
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

			var sigDER []byte
			ctx := cmd.Context()
			err = a.withCard(ctx, slot, userSelector, func(_ pcsc.Reader, card *piv.Card) error {
				cert, err := card.Certificate(ctx, slot)
				if err != nil {
					return fmt.Errorf("read certificate in slot %s: %w", slot, err)
				}
				if !a.NoCheckIdentity && userSelector != "" && !signer.MatchesUser(cert, userSelector) {
					return fmt.Errorf("PIV slot %s certificate (%s) does not match --user %q", slot, gpgsm.SignerLabel(cert), userSelector)
				}
				key, err := card.KeyFor(slot, cert.PublicKey)
				if err != nil {
					return fmt.Errorf("prepare key in slot %s: %w", slot, err)
				}
				sigDER, err = signer.Sign(payload, cert, key.Signer(ctx), signer.SignOptions{
					Hash:          hashAlg,
					Intermediates: intermediates,
				})
				return err
			})
			if err != nil {
				return err
			}

			if derOut {
				return termio.OutputBinary(cmd.OutOrStdout(), a.IsTerminal, outPath, sigDER)
			}
			return termio.Output(cmd.OutOrStdout(), outPath, gpgsm.ArmorSignature(sigDER))
		},
	}
	f := cmd.Flags()
	f.StringVarP(&user, "user", "u", "", "expected signer email, CN, or certificate fingerprint")
	f.BoolVar(&derOut, "der", false, "output raw DER CMS SignedData instead of PEM SIGNED MESSAGE")
	f.StringVarP(&outPath, "out", "o", "", "write signature to file (default stdout)")
	return cmd
}

func (a *App) verifyCmd() *cobra.Command {
	var (
		crlPaths  []string
		fetchCRLs bool
		useOCSP   bool
	)
	cmd := &cobra.Command{
		Use:   "verify <SIGFILE> [DATAFILE]",
		Short: "verify a detached CMS signature against DATAFILE or stdin",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			sigRaw, err := os.ReadFile(args[0])
			if err != nil {
				return fmt.Errorf("read signature %s: %w", args[0], err)
			}
			dataPath := "-"
			if len(args) == 2 {
				dataPath = args[1]
			}
			payload, err := readInputFile(cmd.InOrStdin(), cmd.CommandPath(), dataPath)
			if err != nil {
				return err
			}

			opts := signer.VerifyOptions{
				CRLFiles:        crlPaths,
				FetchCRLs:       fetchCRLs,
				OCSP:            useOCSP,
				SkipTrustVerify: a.NoVerifyTrust,
			}
			if !a.NoVerifyTrust && (a.Roots != "" || a.Intermediates != "") {
				xOpts, err := pki.VerifyOptions(a.Roots, a.Intermediates)
				if err != nil {
					return err
				}
				opts.Roots = xOpts.Roots
				opts.Intermediates = xOpts.Intermediates
			}

			res, err := signer.Verify(cmd.Context(), payload, sigRaw, opts)
			if err != nil {
				return err
			}

			s := sheet.New(cmd.OutOrStdout())
			status := "valid"
			if !res.Trusted {
				status = "valid (trust chain not checked)"
			}
			s.Row("Signature", status)
			s.Row("Signer", gpgsm.SignerLabel(res.Signer))
			s.Row("Issuer", res.Signer.Issuer.String())
			s.Row("Key", sheet.PublicKeyName(res.Signer.PublicKey))
			s.Row("Fingerprint", gpgsm.CertFingerprintHex(res.Signer))
			if !res.SigningTime.IsZero() {
				s.Row("Signing time", res.SigningTime.UTC().Format(time.RFC3339))
			}
			s.Row("Expires", sheet.Expiry(res.Signer.NotAfter, time.Now()))
			if res.Revocation != "" {
				s.Row("Revocation", res.Revocation)
			}
			if a.Verbose {
				s.Row("SHA-256", gpgsm.CertSHA256Hex(res.Signer))
			}
			return s.Flush()
		},
	}
	f := cmd.Flags()
	f.StringSliceVar(&crlPaths, "crl", nil, "local CRL file(s) for revocation checking")
	f.BoolVar(&fetchCRLs, "fetch-crls", false, "fetch CRL distribution points over HTTP")
	f.BoolVar(&useOCSP, "ocsp", false, "query OCSP responders for revocation status")
	return cmd
}

func (a *App) certCmd() *cobra.Command {
	var (
		derOut  bool
		outPath string
	)
	cmd := &cobra.Command{
		Use:   "cert",
		Short: "export the PIV signing certificate (PEM or DER)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			slot, err := parseSlot(a.Slot)
			if err != nil {
				return err
			}
			var cert *x509.Certificate
			ctx := cmd.Context()
			if err := a.withCard(ctx, slot, "", func(_ pcsc.Reader, card *piv.Card) error {
				var err error
				cert, err = card.Certificate(ctx, slot)
				if err != nil {
					return fmt.Errorf("read certificate in slot %s: %w", slot, err)
				}
				return nil
			}); err != nil {
				return err
			}
			if derOut {
				return termio.OutputBinary(cmd.OutOrStdout(), a.IsTerminal, outPath, cert.Raw)
			}
			pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
			return termio.Output(cmd.OutOrStdout(), outPath, pemBytes)
		},
	}
	f := cmd.Flags()
	f.BoolVar(&derOut, "der", false, "output DER instead of PEM")
	f.StringVarP(&outPath, "out", "o", "", "write certificate to file (default stdout)")
	return cmd
}

func readInputFile(r io.Reader, cmdPath, path string) ([]byte, error) {
	if path == "" || path == "-" {
		return termio.Input(r, cmdPath, "-")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return b, nil
}

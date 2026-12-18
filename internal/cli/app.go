// Package cli implements the piv-gitsign CLI and Git gpg.x509.program interface.
package cli

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/clikit/termio"
	"github.com/smartcard-go/cms"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv-gitsign/internal/gpgsm"
	"github.com/smartcard-go/piv-gitsign/internal/signer"
	"github.com/spf13/cobra"
)

// App holds runtime configuration and I/O streams for one piv-gitsign run.
type App struct {
	In  io.Reader
	Out io.Writer
	Err io.Writer

	Prompter   termio.Prompter
	IsTerminal func(io.Writer) bool

	// Global persistent flags / resolved non-secret config.
	ConfigFile      string
	ConfigUsed      string
	Reader          string
	Slot            string
	Hash            string
	Roots           string
	Intermediates   string
	Askpass         string
	Pinentry        string
	NoVerifyTrust   bool
	NoCheckIdentity bool
	Verbose         bool
	Trace           bool
}

// NewApp returns an App wired to OS stdio and terminal prompts.
func NewApp() *App {
	return &App{
		In:         os.Stdin,
		Out:        os.Stdout,
		Err:        os.Stderr,
		Prompter:   termio.NewPrompter(),
		IsTerminal: termio.DefaultIsTerminal,
	}
}

// Main runs piv-gitsign with SIGINT cancellation and returns the process exit code.
func Main(args []string) int {
	if req, ok, err := gpgsm.ParseArgs(args); ok {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()

		app := NewApp()
		if err != nil {
			_, _ = fmt.Fprintf(app.Err, "piv-gitsign: %v\n", err)
			return clierr.ExitUsage
		}
		if err := app.execGPGSM(ctx, req); err != nil {
			_, _ = fmt.Fprintf(app.Err, "piv-gitsign: %v\n", err)
			return clierr.ExitCode(err, classifyError)
		}
		return clierr.ExitOK
	}
	return cobrax.Main(NewApp().rootCmd(), args, classifyError)
}

func classifyError(err error) (int, bool) {
	switch {
	case errors.Is(err, pcsc.ErrNoReadersAvailable), errors.Is(err, pcsc.ErrNoSmartcard):
		return clierr.ExitNoCard, true
	case errors.Is(err, signer.ErrVerification), errors.Is(err, signer.ErrUntrusted), errors.Is(err, signer.ErrExpired), errors.Is(err, cms.ErrVerification):
		return clierr.ExitNotVerified, true
	default:
		return 0, false
	}
}

// Run dispatches either Git's gpg.x509.program (gpgsm-compatible) invocation
// or the Cobra CLI command tree.
func (a *App) Run(ctx context.Context, args []string) error {
	if req, ok, err := gpgsm.ParseArgs(args); ok {
		if err != nil {
			if a.Err != nil {
				_, _ = fmt.Fprintf(a.Err, "piv-gitsign: %v\n", err)
			}
			return clierr.Usage("%v", err)
		}
		if err := a.execGPGSM(ctx, req); err != nil {
			if a.Err != nil {
				_, _ = fmt.Fprintf(a.Err, "piv-gitsign: %v\n", err)
			}
			return err
		}
		return nil
	}

	return cobrax.Execute(ctx, a.rootCmd(), args, a.Err)
}

func (a *App) execGPGSM(ctx context.Context, req *gpgsm.Request) error {
	if err := a.loadConfig(a.rootCmd()); err != nil {
		return err
	}
	return a.runGPGSM(ctx, req)
}

func (a *App) rootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "piv-gitsign",
		Short: "Sign and verify Git commits and tags with any PIV smart card (gpg.format = x509)",
		Long: "piv-gitsign is a pure-Go drop-in gpg.x509.program for Git that signs and " +
			"verifies commits and tags using any SP 800-73-5 PIV smart card without GnuPG or gpgsm.",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			return a.loadConfig(cmd)
		},
	}

	root.SetIn(a.In)
	root.SetOut(a.Out)
	root.SetErr(a.Err)

	pf := root.PersistentFlags()
	pf.StringVar(&a.ConfigFile, "config", "", "config file path (YAML, TOML, or JSON)")
	pf.StringVarP(&a.Reader, "reader", "r", "", "smart card reader name, substring, or 0-based index")
	pf.StringVar(&a.Slot, "slot", "9c", "PIV signing slot (default 9c)")
	pf.StringVar(&a.Hash, "hash", "sha256", "signing digest: sha256, sha384, sha512")
	pf.StringVar(&a.Roots, "roots", "", "PEM root CA bundle for signature verification (default: system roots)")
	pf.StringVar(&a.Intermediates, "intermediates", "", "PEM intermediate CA bundle embedded in signatures and used for verification")
	pf.StringVar(&a.Askpass, "askpass", "", "SSH_ASKPASS-compatible program for GUI PIN prompts (env PIV_GITSIGN_ASKPASS, SMARTCARD_ASKPASS, SSH_ASKPASS)")
	pf.StringVar(&a.Pinentry, "pinentry", "", "Assuan pinentry program for GUI/IDE PIN prompts (e.g. pinentry, pinentry-mac)")
	pf.BoolVar(&a.NoVerifyTrust, "no-verify-trust", false, "skip X.509 CA chain verification (verify cryptographic signature only)")
	pf.BoolVar(&a.NoCheckIdentity, "no-check-identity", false, "skip verifying that user.signingKey matches the PIV certificate")
	pf.BoolVarP(&a.Verbose, "verbose", "v", false, "show extra details")
	pf.BoolVar(&a.Trace, "trace", false, "trace ISO 7816-4 APDUs to stderr (secrets redacted)")

	root.AddCommand(
		a.setupCmd(),
		a.signCmd(),
		a.verifyCmd(),
		a.certCmd(),
		a.readersCmd(),
		a.configCmd(),
	)

	a.wireCompletions(root)
	attachExamples(root)
	cobrax.ApplyNoFileCompletions(root)
	return root
}

func parseSlot(name string) (piv.Slot, error) {
	s := strings.TrimSpace(name)
	if s == "" {
		return piv.SlotSignature, nil
	}
	var slot piv.Slot
	if err := slot.UnmarshalText([]byte(s)); err != nil {
		return 0, clierr.Usage("invalid PIV slot %q: %v", name, err)
	}
	return slot, nil
}

func parseHash(name string) (crypto.Hash, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "sha256", "sha-256":
		return crypto.SHA256, nil
	case "sha384", "sha-384":
		return crypto.SHA384, nil
	case "sha512", "sha-512":
		return crypto.SHA512, nil
	default:
		return 0, clierr.Usage("unsupported digest %q (want sha256, sha384, or sha512)", name)
	}
}

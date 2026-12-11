package cli

import (
	"github.com/smartcard-go/clikit/cobrax"
	"github.com/spf13/cobra"
)

var (
	slotCompletions = []string{
		"9c\tDigital Signature (default)",
		"9a\tPIV Authentication",
		"9e\tCard Authentication",
	}
	hashCompletions = []string{
		"sha256\tSHA-256 (default)",
		"sha384\tSHA-384",
		"sha512\tSHA-512",
	}
	pinentryCompletions = []string{
		"pinentry\tDefault system pinentry",
		"pinentry-mac\tmacOS native pinentry",
		"pinentry-curses\tTerminal curses pinentry",
		"pinentry-gnome3\tGNOME 3 pinentry",
		"pinentry-qt\tQt pinentry",
	}
)

func (a *App) wireCompletions(root *cobra.Command) {
	cobrax.RegisterFlagCompletions(root, map[string]cobrax.CompletionFunc{
		"config":        cobrax.CompleteFileExts("yaml", "yml", "toml", "json"),
		"reader":        cobrax.CompleteReaders(listReaders),
		"slot":          cobrax.CompleteStatic(slotCompletions...),
		"hash":          cobrax.CompleteStatic(hashCompletions...),
		"roots":         cobrax.CompleteFileExts("pem", "crt", "cer", "der"),
		"intermediates": cobrax.CompleteFileExts("pem", "crt", "cer", "der"),
		"pinentry":      cobrax.CompleteStatic(pinentryCompletions...),
		"crl":           cobrax.CompleteFileExts("crl", "pem", "der"),
		"program":       cobrax.CompleteFileExts(),
		"user":          cobrax.CompleteStatic(),
	})

	if cmd, _, err := root.Find([]string{"sign"}); err == nil && cmd != root {
		cmd.ValidArgsFunction = cobrax.CompleteArgs(cobrax.CompleteFiles)
		_ = cmd.RegisterFlagCompletionFunc("out", cobrax.CompleteFileExts("sig", "p7s", "pem", "der"))
	}

	if cmd, _, err := root.Find([]string{"verify"}); err == nil && cmd != root {
		cmd.ValidArgsFunction = cobrax.CompleteArgs(cobrax.CompleteFilesArg("sig", "p7s", "pem", "der"), cobrax.CompleteFiles)
	}

	if cmd, _, err := root.Find([]string{"cert"}); err == nil && cmd != root {
		_ = cmd.RegisterFlagCompletionFunc("out", cobrax.CompleteFileExts("pem", "crt", "cer", "der"))
	}
}

func attachExamples(root *cobra.Command) {
	cobrax.AttachExamples(root, map[string]string{
		"piv-gitsign setup": `# Print recommended Git x509 signing config for the attached PIV card
piv-gitsign setup

# Apply globally in ~/.gitconfig
piv-gitsign setup --global --apply`,

		"piv-gitsign sign": `# Create a detached PEM CMS signature from stdin
piv-gitsign sign < commit.txt > commit.sig`,

		"piv-gitsign verify": `# Verify a detached signature against a custom CA bundle
piv-gitsign verify --roots ca.pem commit.sig commit.txt`,

		"piv-gitsign cert": `# Export slot 9C signing certificate to upload to GitHub/GitLab or a trust store
piv-gitsign cert -o signing-cert.pem`,
	})
}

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
	_ = root.RegisterFlagCompletionFunc("reader", cobrax.CompleteReaders(listReaders))
	_ = root.RegisterFlagCompletionFunc("slot", cobrax.CompleteStatic(slotCompletions...))
	_ = root.RegisterFlagCompletionFunc("hash", cobrax.CompleteStatic(hashCompletions...))
	_ = root.RegisterFlagCompletionFunc("pinentry", cobrax.CompleteStatic(pinentryCompletions...))
	_ = root.MarkPersistentFlagFilename("config", "yaml", "yml", "toml", "json")
	_ = root.MarkPersistentFlagFilename("roots", "pem", "crt")
	_ = root.MarkPersistentFlagFilename("intermediates", "pem", "crt")

	if cmd, _, err := root.Find([]string{"sign"}); err == nil && cmd != root {
		cmd.ValidArgsFunction = cobrax.CompleteArgs(cobrax.CompleteFiles)
		_ = cmd.MarkFlagFilename("out", "sig", "p7s", "pem")
	}

	if cmd, _, err := root.Find([]string{"verify"}); err == nil && cmd != root {
		cmd.ValidArgsFunction = cobrax.CompleteArgs(cobrax.CompleteFiles, cobrax.CompleteFiles)
		_ = cmd.MarkFlagFilename("crl", "crl", "pem", "der")
	}

	if cmd, _, err := root.Find([]string{"cert"}); err == nil && cmd != root {
		_ = cmd.MarkFlagFilename("out", "pem", "crt", "der")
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

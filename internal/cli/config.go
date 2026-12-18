package cli

import (
	"os"
	"slices"
	"strconv"

	clikitcfg "github.com/smartcard-go/clikit/config"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/spf13/cobra"
)

var pivGitsignForbiddenSecretKeys = slices.Concat(
	clikitcfg.DefaultForbiddenSecretKeys,
	[]string{
		"pin",
		"puk",
		"piv_pin",
		"piv-pin",
		"piv_gitsign_pin",
		"piv-gitsign-pin",
		"admin_key",
		"admin-key",
		"private_key",
		"private-key",
		"passphrase",
	},
)

func (a *App) loadConfig(cmd *cobra.Command) error {
	cfgFile := a.ConfigFile
	if cfgFile == "" && !cmd.Flags().Changed("config") {
		cfgFile = os.Getenv("PIV_GITSIGN_CONFIG")
	}

	v, usedFile, err := clikitcfg.Load(cmd, clikitcfg.Options{
		AppName:       "piv-gitsign",
		EnvPrefix:     "PIV_GITSIGN",
		ConfigFile:    cfgFile,
		Defaults:      map[string]any{"slot": "9c", "hash": "sha256"},
		ForbiddenKeys: pivGitsignForbiddenSecretKeys,
	})
	if err != nil {
		return err
	}

	a.ConfigUsed = usedFile
	a.Slot = v.GetString("slot")
	a.Hash = v.GetString("hash")
	a.Roots = v.GetString("roots")
	a.Intermediates = v.GetString("intermediates")
	a.Askpass = v.GetString("askpass")
	a.Pinentry = v.GetString("pinentry")
	a.NoVerifyTrust = v.GetBool("no-verify-trust") || v.GetBool("no_verify_trust")
	a.NoCheckIdentity = v.GetBool("no-check-identity") || v.GetBool("no_check_identity")
	a.Verbose = v.GetBool("verbose")
	a.Trace = v.GetBool("trace")

	if !cmd.Flags().Changed("reader") {
		a.Reader = v.GetString("reader")
		if a.Reader == "" {
			a.Reader = os.Getenv("PIV_READER")
		}
	}
	return nil
}

func (a *App) configCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "inspect resolved CLI configuration (flags, environment, and config file)",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "show",
		Short: "show active config file and resolved non-secret settings",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s := sheet.New(cmd.OutOrStdout())
			cfgFile := a.ConfigUsed
			if cfgFile == "" {
				cfgFile = "(none)"
			}
			s.Row("Config file", cfgFile)
			if a.Reader != "" {
				s.Row("Reader", a.Reader)
			}
			s.Row("Slot", a.Slot)
			s.Row("Hash", a.Hash)
			if a.Roots != "" {
				s.Row("Roots", a.Roots)
			}
			if a.Intermediates != "" {
				s.Row("Intermediates", a.Intermediates)
			}
			if a.Pinentry != "" {
				s.Row("Pinentry", a.Pinentry)
			}
			if a.NoVerifyTrust {
				s.Row("Verify trust", "disabled (--no-verify-trust)")
			}
			s.Row("Trace", strconv.FormatBool(a.Trace))
			return s.Flush()
		},
	})
	return cmd
}

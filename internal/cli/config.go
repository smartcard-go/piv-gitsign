package cli

import (
	"io"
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

// ResolvedConfigJSON is the non-secret configuration summary printed by
// `piv-gitsign config show`.
type ResolvedConfigJSON struct {
	ConfigFile      string `json:"config_file,omitempty"`
	Reader          string `json:"reader,omitempty"`
	Slot            string `json:"slot"`
	Hash            string `json:"hash"`
	Roots           string `json:"roots,omitempty"`
	Intermediates   string `json:"intermediates,omitempty"`
	Pinentry        string `json:"pinentry,omitempty"`
	NoVerifyTrust   bool   `json:"no_verify_trust"`
	NoCheckIdentity bool   `json:"no_check_identity"`
	JSON            bool   `json:"json"`
	Verbose         bool   `json:"verbose"`
	Trace           bool   `json:"trace"`
}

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
	a.Pinentry = v.GetString("pinentry")
	a.NoVerifyTrust = v.GetBool("no-verify-trust") || v.GetBool("no_verify_trust")
	a.NoCheckIdentity = v.GetBool("no-check-identity") || v.GetBool("no_check_identity")
	a.JSON = v.GetBool("json")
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
		RunE: func(*cobra.Command, []string) error {
			out := ResolvedConfigJSON{
				ConfigFile:      a.ConfigUsed,
				Reader:          a.Reader,
				Slot:            a.Slot,
				Hash:            a.Hash,
				Roots:           a.Roots,
				Intermediates:   a.Intermediates,
				Pinentry:        a.Pinentry,
				NoVerifyTrust:   a.NoVerifyTrust,
				NoCheckIdentity: a.NoCheckIdentity,
				JSON:            a.JSON,
				Verbose:         a.Verbose,
				Trace:           a.Trace,
			}
			return a.report(&out, func(w io.Writer) error {
				s := sheet.New(w)
				cfgFile := out.ConfigFile
				if cfgFile == "" {
					cfgFile = "(none)"
				}
				s.Row("Config file", cfgFile)
				if out.Reader != "" {
					s.Row("Reader", out.Reader)
				}
				s.Row("Slot", out.Slot)
				s.Row("Hash", out.Hash)
				if out.Roots != "" {
					s.Row("Roots", out.Roots)
				}
				if out.Intermediates != "" {
					s.Row("Intermediates", out.Intermediates)
				}
				if out.Pinentry != "" {
					s.Row("Pinentry", out.Pinentry)
				}
				if out.NoVerifyTrust {
					s.Row("Verify trust", "disabled (--no-verify-trust)")
				}
				s.Row("JSON", strconv.FormatBool(out.JSON))
				s.Row("Trace", strconv.FormatBool(out.Trace))
				return s.Flush()
			})
		},
	})
	return cmd
}

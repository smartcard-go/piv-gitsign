package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/smartcard-go/clikit/apdutrace"
	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/smartcard-go/clikit/termio"
	"github.com/smartcard-go/iso7816"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv-gitsign/internal/gpgsm"
	"github.com/smartcard-go/piv-gitsign/internal/pinentry"
	"github.com/smartcard-go/piv-gitsign/internal/signer"
	"github.com/spf13/cobra"
)

type readerRow struct {
	index       int
	reader      string
	piv         string
	signer      string
	fingerprint string
	status      string
}

func listReaders() ([]string, error) {
	readers, err := pcsc.Readers()
	if errors.Is(err, pcsc.ErrNoReadersAvailable) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := make([]string, len(readers))
	for i, r := range readers {
		out[i] = string(r)
	}
	return out, nil
}

func (a *App) readersCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "readers",
		Short: "list attached smart card readers and PIV signing certificates",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			readers, err := pcsc.ReadersContext(cmd.Context())
			if errors.Is(err, pcsc.ErrNoReadersAvailable) || len(readers) == 0 {
				_, err := fmt.Fprintln(cmd.OutOrStdout(), "no readers attached")
				return err
			}
			if err != nil {
				return err
			}
			slot, err := parseSlot(a.Slot)
			if err != nil {
				return err
			}
			return writeReaders(cmd.OutOrStdout(), a.readerStatuses(cmd.Context(), readers, slot))
		},
	}
}

func writeReaders(w io.Writer, rows []readerRow) error {
	s := sheet.New(w)
	s.Header("#", "reader", "card", "signer")
	for _, r := range rows {
		card := "PIV (" + r.piv + ")"
		if r.piv == "" {
			card = r.status
		}
		s.Row(strconv.Itoa(r.index), r.reader, card, r.signer)
	}
	return s.Flush()
}

// pickReaderForUser selects the target PC/SC reader. If --reader is set, it is
// honored directly. Otherwise, if multiple PIV cards are present and userSelector
// (from Git's -u / user.signingKey) is non-empty, piv-gitsign matches across all
// readers by certificate fingerprint, email, or CN so multi-card setups work
// transparently without pinning a single global reader.
func (a *App) pickReaderForUser(ctx context.Context, slot piv.Slot, userSelector string) (pcsc.Reader, error) {
	readers, err := pcsc.ReadersContext(ctx)
	if errors.Is(err, pcsc.ErrNoReadersAvailable) || len(readers) == 0 {
		return "", clierr.Explain("no reader is attached", clierr.ErrNoCard)
	}
	if err != nil {
		return "", err
	}
	if name := strings.TrimSpace(a.Reader); name != "" {
		names := make([]string, len(readers))
		for i, r := range readers {
			names[i] = string(r)
		}
		selected, err := cobrax.SelectReader(names, name)
		if err != nil {
			return "", err
		}
		return pcsc.Reader(selected), nil
	}

	rows := a.readerStatuses(ctx, readers, slot)
	var withPIV []readerRow
	for _, r := range rows {
		if r.piv != "" {
			withPIV = append(withPIV, r)
		}
	}
	switch len(withPIV) {
	case 0:
		return "", clierr.Explain("no reader holds a card with a PIV application", clierr.ErrNoCard)
	case 1:
		return pcsc.Reader(withPIV[0].reader), nil
	}

	// Multiple PIV cards attached: try matching by user.signingKey / -u selector.
	if sel := strings.TrimSpace(userSelector); sel != "" {
		var matched []pcsc.Reader
		for _, row := range withPIV {
			r := pcsc.Reader(row.reader)
			_ = a.onReader(ctx, r, false, func(card *piv.Card) error {
				if cert, err := card.Certificate(ctx, slot); err == nil {
					if signer.MatchesUser(cert, sel) {
						matched = append(matched, r)
					}
				}
				return nil
			})
		}
		if len(matched) == 1 {
			return matched[0], nil
		}
	}

	var list strings.Builder
	_ = writeReaders(&list, rows)
	return "", clierr.Usage("%d readers hold a PIV card; choose one with --reader, PIV_GITSIGN_READER, or user.signingKey:\n  %s",
		len(withPIV), strings.ReplaceAll(strings.TrimSuffix(list.String(), "\n"), "\n", "\n  "))
}

func (a *App) readerStatuses(ctx context.Context, readers []pcsc.Reader, slot piv.Slot) []readerRow {
	rows := make([]readerRow, 0, len(readers))
	for i, r := range readers {
		if a.Trace && a.Err != nil {
			_, _ = fmt.Fprintf(a.Err, "# looking for a PIV application in %s\n", r)
		}
		var app piv.Application
		var signerLabel, fpr string
		err := a.onReader(ctx, r, false, func(card *piv.Card) error {
			app = card.Application()
			if cert, cerr := card.Certificate(ctx, slot); cerr == nil {
				signerLabel = gpgsm.SignerLabel(cert)
				fpr = gpgsm.CertFingerprintHex(cert)
			}
			return nil
		})
		row := readerRow{
			index:       i,
			reader:      string(r),
			piv:         app.Version.String(),
			signer:      signerLabel,
			fingerprint: fpr,
		}
		if err != nil {
			row.piv, row.status = "", explainReaderError(err)
		}
		rows = append(rows, row)
	}
	return rows
}

func explainReaderError(err error) string {
	switch {
	case errors.Is(err, pcsc.ErrNoSmartcard):
		return "no card"
	case errors.Is(err, clierr.ErrNoCard), errors.Is(err, piv.ErrNotFound):
		return "no PIV application"
	case errors.Is(err, pcsc.ErrSharingViolation):
		return "another application holds the card exclusively"
	case errors.Is(err, pcsc.ErrUnresponsiveCard):
		return "a card is in the reader but does not answer"
	}
	return err.Error()
}

func (a *App) withCard(ctx context.Context, slot piv.Slot, userSelector string, fn func(pcsc.Reader, *piv.Card) error) error {
	reader, err := a.pickReaderForUser(ctx, slot, userSelector)
	if err != nil {
		return err
	}
	return a.onReader(ctx, reader, true, func(card *piv.Card) error {
		card.SetPINPrompt(func(pctx context.Context, ref piv.Reference) ([]byte, error) {
			return a.obtainPIN(pctx, reader, ref)
		})
		return fn(reader, card)
	})
}

func (a *App) obtainPIN(ctx context.Context, reader pcsc.Reader, _ piv.Reference) ([]byte, error) {
	if v := os.Getenv("PIV_GITSIGN_PIN"); v != "" {
		return []byte(v), nil
	}
	if v := os.Getenv("PIV_PIN"); v != "" {
		return []byte(v), nil
	}
	// If an explicit askpass program is configured, use it first.
	if prog := strings.TrimSpace(a.Askpass); prog != "" {
		if resolved := termio.FindAskpass(prog); resolved != "" {
			prog = resolved
		}
		return termio.AskpassSecret(ctx, prog, fmt.Sprintf("Enter PIV PIN to sign with %s\nPIN:", reader))
	}
	// If an explicit pinentry program is configured, use it next.
	if prog := strings.TrimSpace(a.Pinentry); prog != "" {
		return pinentry.Ask(ctx, prog, "piv-gitsign", fmt.Sprintf("Enter PIV PIN to sign with %s", reader), "PIN:")
	}
	// Default: prompt on controlling TTY (/dev/tty or CONIN$).
	pin, err := a.Prompter.Secret("", fmt.Sprintf("PIV PIN (%s): ", reader))
	if err == nil {
		return pin, nil
	}
	// If no controlling terminal is available (e.g. VS Code / JetBrains GUI commit),
	// fall back automatically to pinentry if installed on PATH.
	if errors.Is(err, clierr.ErrNoTerminal) {
		for _, candidate := range []string{"pinentry-mac", "pinentry", "pinentry-gnome3", "pinentry-qt"} {
			if path, lookErr := exec.LookPath(candidate); lookErr == nil {
				return pinentry.Ask(ctx, path, "piv-gitsign", fmt.Sprintf("Enter PIV PIN to sign with %s", reader), "PIN:")
			}
		}
	}
	return nil, err
}

func (a *App) onReader(ctx context.Context, reader pcsc.Reader, reset bool, fn func(*piv.Card) error) error {
	var connectOpts []pcsc.Option
	if reset {
		// Reset the card on end and close so verified PIN state never outlives a single sign operation.
		connectOpts = []pcsc.Option{
			pcsc.WithEndDisposition(pcsc.Reset),
			pcsc.WithCloseDisposition(pcsc.Reset),
		}
	}
	conn, err := reader.Connect(ctx, connectOpts...)
	if err != nil {
		return fmt.Errorf("%s: %w", reader, err)
	}
	tr := cardTransport{conn: conn}
	if a.Trace {
		tr.trace = a.Err
	}
	ran := false
	_, err = piv.Do(ctx, tr, func(card *piv.Card) (struct{}, error) {
		ran = true
		return struct{}{}, fn(card)
	})
	if err != nil && !ran {
		if errors.Is(err, piv.ErrNotFound) {
			err = fmt.Errorf("%s: no PIV card: %w", reader, clierr.ErrNoCard)
		} else {
			err = fmt.Errorf("%s: no PIV card: %w", reader, err)
		}
	}
	return errors.Join(err, conn.Close())
}

type cardTransport struct {
	conn  *pcsc.Conn
	trace io.Writer
}

func (t cardTransport) Transact(ctx context.Context, fn func(piv.Transmitter) error) error {
	return t.conn.Transact(ctx, func(tx *pcsc.Tx) error {
		var tr piv.Transmitter = tx
		if t.trace != nil {
			tr = apdutrace.Wrap(tx, t.trace, pivSecretAPDU)
		}
		return fn(tr)
	})
}

func pivSecretAPDU(c iso7816.Command) (hideCmd, hideResp bool) {
	switch c.INS {
	case piv.INSVerify, piv.INSChangeReference, piv.INSResetRetryCounter:
		return true, false
	case piv.INSGetData:
		if isSensitivePIVObject(c.Data) {
			return false, true
		}
	case piv.INSPutData:
		if isSensitivePIVObject(c.Data) {
			return true, false
		}
	case piv.INSGeneralAuthenticate:
		switch s := piv.Slot(c.P2); {
		case s == piv.SlotAdministration:
			return true, true
		case s.KeyEstablishment():
			return false, true
		}
	}
	return false, false
}

func isSensitivePIVObject(data []byte) bool {
	if len(data) < 5 || data[0] != 0x5C || data[1] != 0x03 {
		return false
	}
	tag := piv.Tag(uint32(data[2])<<16 | uint32(data[3])<<8 | uint32(data[4]))
	return tag == piv.ObjectPairingCode || tag == piv.ObjectPrintedInformation
}

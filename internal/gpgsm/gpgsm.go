// Package gpgsm implements the gpgsm command-line flags, PEM armor framing,
// and [GNUPG:] status-fd output expected by Git's gpg.format = x509 interface.
package gpgsm

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // SHA-1 is required solely for gpgsm/Git 40-hex X.509 certificate fingerprint formatting
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// Mode identifies the operation requested by Git's gpg.x509.program invocation.
type Mode int

const (
	ModeNone Mode = iota
	ModeSign
	ModeVerify
)

// Request holds parsed gpgsm-compatible flags from Git.
type Request struct {
	Mode         Mode
	Armor        bool
	DetachSign   bool
	StatusFD     int // -1 when not set
	LocalUser    string
	KeyIDFormat  string
	SigFile      string
	DataFile     string
	IncludeCerts int
}

// ParseArgs inspects argv and returns (req, true, nil) when args represent a
// gpgsm-compatible invocation from Git (e.g., "--status-fd=2 -bsau <user>" or
// "--status-fd=1 --verify <sigfile> -"). It returns (nil, false, nil) when args
// belong to normal piv-gitsign Cobra subcommands.
func ParseArgs(args []string) (*Request, bool, error) {
	if len(args) == 0 {
		return nil, false, nil
	}
	if !looksLikeGPGSM(args) {
		return nil, false, nil
	}

	req := &Request{
		StatusFD:     -1,
		IncludeCerts: -1,
	}
	var positional []string

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		switch {
		case arg == "-":
			positional = append(positional, arg)

		case strings.HasPrefix(arg, "--status-fd="):
			fd, err := strconv.Atoi(strings.TrimPrefix(arg, "--status-fd="))
			if err != nil {
				return nil, true, fmt.Errorf("gpgsm: invalid --status-fd: %w", err)
			}
			req.StatusFD = fd

		case arg == "--status-fd":
			if i+1 >= len(args) {
				return nil, true, errors.New("gpgsm: --status-fd requires an argument")
			}
			i++
			fd, err := strconv.Atoi(args[i])
			if err != nil {
				return nil, true, fmt.Errorf("gpgsm: invalid --status-fd: %w", err)
			}
			req.StatusFD = fd

		case arg == "--verify":
			req.Mode = ModeVerify

		case arg == "--sign":
			req.Mode = ModeSign

		case arg == "--detach-sign":
			req.Mode = ModeSign
			req.DetachSign = true

		case arg == "--armor":
			req.Armor = true

		case arg == "--local-user":
			if i+1 >= len(args) {
				return nil, true, errors.New("gpgsm: --local-user requires an argument")
			}
			i++
			req.LocalUser = args[i]

		case strings.HasPrefix(arg, "--local-user="):
			req.LocalUser = strings.TrimPrefix(arg, "--local-user=")

		case strings.HasPrefix(arg, "--keyid-format="):
			req.KeyIDFormat = strings.TrimPrefix(arg, "--keyid-format=")

		case arg == "--keyid-format":
			if i+1 >= len(args) {
				return nil, true, errors.New("gpgsm: --keyid-format requires an argument")
			}
			i++
			req.KeyIDFormat = args[i]

		case strings.HasPrefix(arg, "--include-certs="):
			n, err := strconv.Atoi(strings.TrimPrefix(arg, "--include-certs="))
			if err != nil {
				return nil, true, fmt.Errorf("gpgsm: invalid --include-certs: %w", err)
			}
			req.IncludeCerts = n

		case arg == "--batch", arg == "--no-tty", arg == "--quiet", arg == "--verbose",
			strings.HasPrefix(arg, "--digest-algo="):
			// Accepted harmless gpgsm flags.

		case strings.HasPrefix(arg, "--"):
			return nil, true, fmt.Errorf("gpgsm: unsupported option %q", arg)

		case strings.HasPrefix(arg, "-") && len(arg) > 1:
			// Parse bundled short flags such as -bsau <user>.
			flags := arg[1:]
			for j := 0; j < len(flags); j++ {
				switch flags[j] {
				case 'b':
					req.DetachSign = true
					req.Mode = ModeSign
				case 's':
					req.Mode = ModeSign
				case 'a':
					req.Armor = true
				case 'u':
					rest := flags[j+1:]
					if rest != "" {
						req.LocalUser = rest
					} else {
						if i+1 >= len(args) {
							return nil, true, errors.New("gpgsm: -u requires an argument")
						}
						i++
						req.LocalUser = args[i]
					}
					j = len(flags) // consumed rest of bundle
				case 'v', 'q':
					// Ignore verbosity flags.
				default:
					return nil, true, fmt.Errorf("gpgsm: unsupported short option -%c", flags[j])
				}
			}

		default:
			positional = append(positional, arg)
		}
	}

	if req.Mode == ModeVerify {
		if len(positional) >= 1 {
			req.SigFile = positional[0]
		}
		if len(positional) >= 2 {
			req.DataFile = positional[1]
		}
	} else if len(positional) >= 1 {
		req.DataFile = positional[0]
	}

	if req.Mode == ModeNone {
		return nil, true, errors.New("gpgsm: expected signing (-b/-s) or verification (--verify) mode")
	}
	return req, true, nil
}

func looksLikeGPGSM(args []string) bool {
	for _, a := range args {
		switch {
		case a == "--verify", a == "--detach-sign", a == "--armor", a == "--local-user",
			strings.HasPrefix(a, "--status-fd"),
			strings.HasPrefix(a, "--keyid-format"),
			strings.HasPrefix(a, "--include-certs"),
			strings.HasPrefix(a, "--local-user="):
			return true
		case len(a) >= 2 && a[0] == '-' && a[1] != '-':
			// Only treat short flags as gpgsm if they include b, s, a, or u (not -r, -v, -h, -o).
			if strings.ContainsAny(a[1:], "bsau") {
				return true
			}
		}
	}
	return false
}

// ArmorSignature wraps DER CMS SignedData in the PEM header expected by Git's
// gpg.format = x509 parser ("-----BEGIN SIGNED MESSAGE-----").
func ArmorSignature(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{
		Type:  "SIGNED MESSAGE",
		Bytes: der,
	})
}

// DearmorSignature accepts PEM ("SIGNED MESSAGE", "PKCS7", "CMS") or raw DER
// CMS SignedData and returns the DER bytes.
func DearmorSignature(raw []byte) ([]byte, error) {
	if block, _ := pem.Decode(raw); block != nil {
		switch strings.ToUpper(strings.TrimSpace(block.Type)) {
		case "SIGNED MESSAGE", "PKCS7", "CMS":
			return block.Bytes, nil
		default:
			return nil, fmt.Errorf("gpgsm: unexpected PEM block type %q", block.Type)
		}
	}
	if len(raw) == 0 {
		return nil, errors.New("gpgsm: empty signature")
	}
	return raw, nil
}

// StatusWriter writes [GNUPG:] machine-readable status lines to Git's status-fd.
type StatusWriter struct {
	w io.Writer
}

// NewStatusWriter returns a StatusWriter targeting w (nil discards output).
func NewStatusWriter(w io.Writer) *StatusWriter {
	return &StatusWriter{w: w}
}

func (s *StatusWriter) writef(format string, args ...any) {
	if s == nil || s.w == nil {
		return
	}
	_, _ = fmt.Fprintf(s.w, "[GNUPG:] "+format+"\n", args...)
}

// NewSig emits [GNUPG:] NEWSIG, required by `git verify-commit` and `git verify-tag`.
func (s *StatusWriter) NewSig() {
	s.writef("NEWSIG")
}

// SigCreated emits [GNUPG:] SIG_CREATED after signing a Git commit or tag.
func (s *StatusWriter) SigCreated(cert *x509.Certificate, h crypto.Hash, sigTime time.Time) {
	if sigTime.IsZero() {
		sigTime = time.Now().UTC()
	}
	s.writef("SIG_CREATED D %d %d 00 %d %s",
		openPGPPKAlgo(cert), openPGPHashAlgo(h), sigTime.UTC().Unix(), CertFingerprintHex(cert))
}

// GoodSig emits [GNUPG:] GOODSIG for a cryptographically valid signature.
func (s *StatusWriter) GoodSig(cert *x509.Certificate) {
	s.writef("GOODSIG %s %s", CertKeyID(cert), SignerLabel(cert))
}

// ValidSig emits [GNUPG:] VALIDSIG with certificate fingerprint and timestamp.
func (s *StatusWriter) ValidSig(cert *x509.Certificate, sigTime time.Time, h crypto.Hash) {
	if sigTime.IsZero() {
		sigTime = time.Now().UTC()
	}
	fpr := CertFingerprintHex(cert)
	s.writef("VALIDSIG %s %s %d 0 0 0 %d %d 00 %s",
		fpr, sigTime.UTC().Format("2006-01-02"), sigTime.UTC().Unix(),
		openPGPPKAlgo(cert), openPGPHashAlgo(h), fpr)
}

// TrustFully emits [GNUPG:] TRUST_FULLY when X.509 chain validation succeeds.
func (s *StatusWriter) TrustFully() {
	s.writef("TRUST_FULLY 0 shell")
}

// TrustUndefined emits [GNUPG:] TRUST_UNDEFINED when trust was not verified.
func (s *StatusWriter) TrustUndefined() {
	s.writef("TRUST_UNDEFINED 0 shell")
}

// TrustNever emits [GNUPG:] TRUST_NEVER when trust validation explicitly fails.
func (s *StatusWriter) TrustNever() {
	s.writef("TRUST_NEVER 0 shell")
}

// BadSig emits [GNUPG:] BADSIG when cryptographic signature verification fails.
func (s *StatusWriter) BadSig(cert *x509.Certificate) {
	if cert == nil {
		s.writef("BADSIG 0000000000000000 unknown")
		return
	}
	s.writef("BADSIG %s %s", CertKeyID(cert), SignerLabel(cert))
}

// ExpKeySig emits [GNUPG:] EXPKEYSIG when the signing certificate is expired.
func (s *StatusWriter) ExpKeySig(cert *x509.Certificate) {
	s.writef("EXPKEYSIG %s %s", CertKeyID(cert), SignerLabel(cert))
}

// ErrSig emits [GNUPG:] ERRSIG when a signature cannot be verified or trusted.
func (s *StatusWriter) ErrSig(cert *x509.Certificate, h crypto.Hash, sigTime time.Time) {
	if sigTime.IsZero() {
		sigTime = time.Now().UTC()
	}
	keyID := "0000000000000000"
	if cert != nil {
		keyID = CertKeyID(cert)
	}
	s.writef("ERRSIG %s %d %d 00 %d 9", keyID, openPGPPKAlgo(cert), openPGPHashAlgo(h), sigTime.UTC().Unix())
}

// CertFingerprintHex returns the 40-character uppercase SHA-1 certificate
// fingerprint used by gpgsm and Git (%GF).
func CertFingerprintHex(cert *x509.Certificate) string {
	if cert == nil {
		return strings.Repeat("0", 40)
	}
	sum := sha1.Sum(cert.Raw) //nolint:gosec // matches gpgsm X.509 fingerprint format
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// CertSHA256Hex returns the 64-character uppercase SHA-256 certificate fingerprint.
func CertSHA256Hex(cert *x509.Certificate) string {
	if cert == nil {
		return strings.Repeat("0", 64)
	}
	sum := sha256.Sum256(cert.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// CertKeyID returns the 16-character long key ID (last 8 bytes of the SHA-1
// fingerprint, matching gpgsm's key ID convention for Git %GK).
func CertKeyID(cert *x509.Certificate) string {
	fpr := CertFingerprintHex(cert)
	if len(fpr) >= 16 {
		return fpr[len(fpr)-16:]
	}
	return fpr
}

var oidEmailAddress = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}

// CertEmails extracts all normalized lowercase email addresses from cert's SAN
// rfc822Name entries, falling back to Subject emailAddress when absent.
func CertEmails(cert *x509.Certificate) []string {
	if cert == nil {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	add := func(s string) {
		low := strings.ToLower(strings.TrimSpace(s))
		if low == "" {
			return
		}
		if _, ok := seen[low]; !ok {
			seen[low] = struct{}{}
			out = append(out, low)
		}
	}
	for _, e := range cert.EmailAddresses {
		add(e)
	}
	if len(out) == 0 {
		for _, attr := range cert.Subject.Names {
			if attr.Type.Equal(oidEmailAddress) {
				if s, ok := attr.Value.(string); ok {
					add(s)
				}
			}
		}
	}
	return out
}

// SignerLabel formats cert's identity for Git's GOODSIG/%GS display
// (e.g., "Alice <alice@example.com>" or the certificate Subject).
func SignerLabel(cert *x509.Certificate) string {
	if cert == nil {
		return "unknown"
	}
	emails := CertEmails(cert)
	cn := sanitizeLine(cert.Subject.CommonName)
	if cn != "" && len(emails) > 0 {
		return fmt.Sprintf("%s <%s>", cn, sanitizeLine(emails[0]))
	}
	if len(emails) > 0 {
		return fmt.Sprintf("<%s>", sanitizeLine(emails[0]))
	}
	if cn != "" {
		return cn
	}
	return sanitizeLine(cert.Subject.String())
}

func sanitizeLine(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' {
			return ' '
		}
		return r
	}, s))
}

func openPGPPKAlgo(cert *x509.Certificate) int {
	if cert == nil {
		return 0
	}
	switch cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return 1 // RSA
	case *ecdsa.PublicKey:
		return 19 // ECDSA
	case ed25519.PublicKey:
		return 22 // EdDSA
	default:
		return 0
	}
}

func openPGPHashAlgo(h crypto.Hash) int {
	switch h {
	case crypto.SHA256:
		return 8
	case crypto.SHA384:
		return 9
	case crypto.SHA512:
		return 10
	default:
		return 8
	}
}

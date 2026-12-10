// Package pinentry provides a minimal Assuan pinentry client for prompting for
// a PIV PIN when Git is invoked from a GUI or IDE without a controlling TTY.
package pinentry

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os/exec"
	"strings"
)

// ErrCanceled is returned when the user cancels the pinentry dialog.
var ErrCanceled = errors.New("pinentry: canceled by user")

// Ask invokes program (e.g. "pinentry", "pinentry-mac", "pinentry-curses")
// speaking the Assuan protocol and returns the entered PIN. Callers must clear
// the returned slice after use.
func Ask(ctx context.Context, program, title, desc, prompt string) ([]byte, error) {
	if strings.TrimSpace(program) == "" {
		return nil, errors.New("pinentry: program path is empty")
	}
	cmd := exec.CommandContext(ctx, program)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("pinentry: stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("pinentry: stdout pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("pinentry: start %q: %w", program, err)
	}
	defer func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	}()

	r := bufio.NewReader(stdout)
	if _, err := readResponse(r); err != nil {
		return nil, fmt.Errorf("pinentry: greeting: %w", err)
	}

	send := func(line string) ([]byte, error) {
		if _, err := fmt.Fprintf(stdin, "%s\n", line); err != nil {
			return nil, err
		}
		return readResponse(r)
	}

	if title != "" {
		if _, err := send("SETTITLE " + escapeAssuan(title)); err != nil {
			return nil, err
		}
	}
	if desc != "" {
		if _, err := send("SETDESC " + escapeAssuan(desc)); err != nil {
			return nil, err
		}
	}
	if prompt != "" {
		if _, err := send("SETPROMPT " + escapeAssuan(prompt)); err != nil {
			return nil, err
		}
	}

	pin, err := send("GETPIN")
	_, _ = fmt.Fprintln(stdin, "BYE")
	if err != nil {
		return nil, err
	}
	return pin, nil
}

func readResponse(r *bufio.Reader) ([]byte, error) {
	var data []byte
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		switch {
		case strings.HasPrefix(line, "OK"):
			return data, nil
		case strings.HasPrefix(line, "D "):
			decoded, err := unescapeAssuan(line[2:])
			if err != nil {
				return nil, err
			}
			data = append(data, decoded...)
		case strings.HasPrefix(line, "ERR "):
			if strings.Contains(strings.ToLower(line), "cancel") || strings.HasPrefix(line, "ERR 83886179") {
				return nil, ErrCanceled
			}
			return nil, fmt.Errorf("pinentry: %s", line)
		case strings.HasPrefix(line, "S "), strings.HasPrefix(line, "#"):
			// Status / comment line; continue reading until OK or ERR.
		}
	}
}

func escapeAssuan(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' || c == '\r' || c == '\n' {
			fmt.Fprintf(&b, "%%%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func unescapeAssuan(s string) ([]byte, error) {
	// Assuan uses %XX hex escapes (not '+' for space).
	if !strings.ContainsRune(s, '%') {
		return []byte(s), nil
	}
	out, err := url.PathUnescape(s)
	if err != nil {
		return nil, err
	}
	return []byte(out), nil
}

package pinentry_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/smartcard-go/piv-gitsign/internal/pinentry"
)

func TestPinentryAskAndCancel(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fixture requires Unix /bin/sh")
	}
	dir := t.TempDir()

	okScript := filepath.Join(dir, "fake-pinentry.sh")
	if err := os.WriteFile(okScript, []byte(`#!/bin/sh
echo "OK Pleased to meet you"
while read line; do
  case "$line" in
    GETPIN*)
      echo "D 12%253456"
      echo "OK"
      ;;
    BYE*)
      echo "OK closing"
      exit 0
      ;;
    *)
      echo "OK"
      ;;
  esac
done
`), 0o755); err != nil {
		t.Fatal(err)
	}

	pin, err := pinentry.Ask(context.Background(), okScript, "piv-gitsign", "Enter PIN", "PIN:")
	if err != nil {
		t.Fatalf("Ask: %v", err)
	}
	if string(pin) != "12%3456" {
		t.Fatalf("pin = %q, want 12%%3456", pin)
	}

	cancelScript := filepath.Join(dir, "cancel-pinentry.sh")
	if err := os.WriteFile(cancelScript, []byte(`#!/bin/sh
echo "OK ready"
while read line; do
  case "$line" in
    GETPIN*) echo "ERR 83886179 Operation cancelled"; exit 0 ;;
    *) echo "OK" ;;
  esac
done
`), 0o755); err != nil {
		t.Fatal(err)
	}

	if _, err := pinentry.Ask(context.Background(), cancelScript, "piv-gitsign", "Enter PIN", "PIN:"); !errors.Is(err, pinentry.ErrCanceled) {
		t.Fatalf("expected ErrCanceled, got %v", err)
	}
}

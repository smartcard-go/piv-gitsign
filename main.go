package main

import (
	"os"

	"github.com/smartcard-go/piv-gitsign/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:]))
}

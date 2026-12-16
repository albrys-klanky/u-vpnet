package main

import (
	"fmt"
	"os"

	"github.com/albrys-klanky/u-vpnet/internal/cli"
)

var (
	version = "dev"
	commit  = "none"
)

func main() {
	app := cli.NewApp(version, commit)
	cmd := app.NewRootCmd()
	if err := cmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

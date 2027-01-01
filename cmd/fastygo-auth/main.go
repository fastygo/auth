// Command fastygo-auth edits auth.config.json and exports the auth file tree.
// It is the command-line shell over the same library as the AdminitY auth
// constructor, so the same configuration produces byte-identical output.
package main

import (
	"os"

	"github.com/fastygo/auth/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

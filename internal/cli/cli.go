// Package cli implements the fastygo-auth command line.
package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strconv"
	"strings"

	"github.com/fastygo/auth/config"
	"github.com/fastygo/auth/examples"
	"github.com/fastygo/auth/schema"
)

const (
	exitOK         = 0
	exitValidation = 1
	exitUsage      = 2
)

const helpText = `fastygo-auth edits auth.config.json and exports the auth file tree.

Usage:
  fastygo-auth <command> [arguments]

Commands:
  init      Write a canonical auth.config.json from a profile
  validate  Check an auth.config.json and print its canonical form
  set       Change dotted keys and write the canonical form
  get       Print one dotted key
  schema    Print the auth.config.json JSON Schema
  export    Build the export tree as a directory, a zip, or JSON
  check     Verify a written export against auth.export.json
  version   Print the fastygo-auth version
  help      Show this help

Run "fastygo-auth help <command>" for the options of one command.
Use "-" as a file name to read the configuration from standard input.

Exit codes:
  0  success
  1  validation error, or a failed check
  2  usage error
`

var commandHelp = map[string]string{
	"init": `Usage: fastygo-auth init [--profile adminity|authfly|default] [-o auth.config.json] [--force]

Write a canonical auth.config.json. The default profile is "default", the
library defaults. "adminity" and "authfly" are the example profiles in
examples/. The output defaults to auth.config.json. An existing file is not
replaced unless --force is given.
`,
	"validate": `Usage: fastygo-auth validate [file]

Check an auth.config.json. The file defaults to auth.config.json. On success,
print the canonical form and exit 0. On a validation error, print the same
message the AdminitY auth constructor returns and exit 1.
`,
	"set": `Usage: fastygo-auth set [file] [-o file] [--dry-run] key=value [key=value ...]

Change one or more dotted keys and write the canonical form. The input file
defaults to auth.config.json, and the result is written back to that file
unless -o is given. --dry-run prints the result and writes nothing.

Keys are the fields of the constructor form, for example:
  login.identifier, remember.enabled, remember.lifetimeDays
  throttle.loginPerMinute, passwordConfirmation.withinMinutes
  idleTimeout.minutes, devSeed.enabled, twoFactor.enabled
  emailVerification.enabled, passwordReset.enabled
  apiTokens.enabled, apiTokens.defaultScopes, apiTokens.defaultExpiryDays
  apiTokens.tenantColumn, apiTokens.revokedColumn
  session.driver, session.lifetimeMinutes, session.expireOnClose
  hash.driver, hash.rounds, social.linkByVerifiedEmail
  social.providers, social.providers.N.field

Lists are comma-separated. social.providers accepts a JSON array, or the
value "[]" to remove every provider. version cannot be changed.
`,
	"get": `Usage: fastygo-auth get [file] key

Print one dotted key from an auth.config.json. The file defaults to
auth.config.json. Strings are printed as plain text. Other values are printed
as JSON.
`,
	"schema": `Usage: fastygo-auth schema

Print the JSON Schema of auth.config.json (schema.JSON).
`,
	"export": `Usage: fastygo-auth export [file] [--allow-loopback-http] --out dir | --zip file.zip | --json

Build the export tree with export.Build, or export.BuildWithOptions when options are given. The file defaults to
auth.config.json.

  --out dir     write the tree below dir
  --zip file    write the deterministic zip archive (Tree.Zip)
  --json        print the constructor export JSON: tree, paths, manifest, canonical
  --allow-loopback-http
                development only: allow http on localhost, 127.0.0.1 and ::1

Exactly one output option is required.
`,
	"check": `Usage: fastygo-auth check [file] [--allow-loopback-http] --dir dir

Verify a written export in dir against its auth.export.json. Every listed
file must exist with the recorded SHA-256 and size, no extra files may be
present, and the manifest configSha256 must match the canonical config.
When a config file is given, its canonical SHA-256 must match as well.
Exit 1 when the export has drifted.

Pass --allow-loopback-http for an export created with that flag (development only).
`,
	"version": `Usage: fastygo-auth version

Print the module version of this build.
`,
}

// Run executes the CLI and returns the process exit code.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, helpText)
		return exitUsage
	}
	switch args[0] {
	case "help", "-h", "--help":
		return cmdHelp(args[1:], stdout, stderr)
	case "init":
		return cmdInit(args[1:], stdout, stderr)
	case "validate":
		return cmdValidate(args[1:], stdin, stdout, stderr)
	case "set":
		return cmdSet(args[1:], stdin, stdout, stderr)
	case "get":
		return cmdGet(args[1:], stdin, stdout, stderr)
	case "schema":
		return cmdSchema(args[1:], stdout, stderr)
	case "export":
		return cmdExport(args[1:], stdin, stdout, stderr)
	case "check":
		return cmdCheck(args[1:], stdin, stdout, stderr)
	case "version", "--version":
		return cmdVersion(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "fastygo-auth: unknown command %q\n", args[0])
		fmt.Fprint(stderr, helpText)
		return exitUsage
	}
}

func cmdHelp(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stdout, helpText)
		return exitOK
	}
	if len(args) > 1 {
		fmt.Fprintln(stderr, "fastygo-auth: help takes at most one command")
		return exitUsage
	}
	text, ok := commandHelp[args[0]]
	if !ok {
		fmt.Fprintf(stderr, "fastygo-auth: unknown command %q\n", args[0])
		return exitUsage
	}
	fmt.Fprint(stdout, text)
	return exitOK
}

func usage(stderr io.Writer, msg string) int {
	fmt.Fprintln(stderr, "fastygo-auth: "+msg)
	return exitUsage
}

func fail(stderr io.Writer, err error) int {
	fmt.Fprintln(stderr, err.Error())
	return exitValidation
}

func readInput(name string, stdin io.Reader) ([]byte, error) {
	if name == "-" {
		return io.ReadAll(stdin)
	}
	return os.ReadFile(name)
}

func loadConfig(name string, stdin io.Reader) (config.Config, error) {
	return loadConfigWithOptions(name, stdin, config.Options{})
}

func loadConfigWithOptions(name string, stdin io.Reader, options config.Options) (config.Config, error) {
	b, err := readInput(name, stdin)
	if err != nil {
		return config.Config{}, err
	}
	return config.LoadWithOptions(b, options)
}

func splitFile(args []string) (file string, rest []string) {
	file = "auth.config.json"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return args[0], args[1:]
	}
	if len(args) > 0 && args[0] == "-" {
		return "-", args[1:]
	}
	return file, args
}

func cmdInit(args []string, stdout, stderr io.Writer) int {
	profile := "default"
	out := "auth.config.json"
	force := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--force":
			force = true
		case a == "--profile" || a == "-o" || a == "--out":
			if i+1 >= len(args) {
				return usage(stderr, a+" requires a value")
			}
			i++
			if a == "--profile" {
				profile = args[i]
			} else {
				out = args[i]
			}
		case strings.HasPrefix(a, "--profile="):
			profile = strings.TrimPrefix(a, "--profile=")
		case strings.HasPrefix(a, "-o="):
			out = strings.TrimPrefix(a, "-o=")
		case strings.HasPrefix(a, "--out="):
			out = strings.TrimPrefix(a, "--out=")
		case a == "-h" || a == "--help":
			fmt.Fprint(stdout, commandHelp["init"])
			return exitOK
		default:
			return usage(stderr, "unexpected argument "+strconv.Quote(a))
		}
	}
	var raw []byte
	switch profile {
	case "default":
		b, err := config.Marshal(config.Defaults())
		if err != nil {
			return fail(stderr, err)
		}
		raw = b
	case "adminity":
		raw = examples.Adminity
	case "authfly":
		raw = examples.Authfly
	default:
		return usage(stderr, "unknown profile "+strconv.Quote(profile)+" (want adminity, authfly or default)")
	}
	cfg, err := config.Load(raw)
	if err != nil {
		return fail(stderr, err)
	}
	canonical, err := config.Marshal(cfg)
	if err != nil {
		return fail(stderr, err)
	}
	if out == "-" {
		_, err := stdout.Write(canonical)
		if err != nil {
			return fail(stderr, err)
		}
		return exitOK
	}
	if !force {
		if _, err := os.Stat(out); err == nil {
			fmt.Fprintf(stderr, "fastygo-auth: %s already exists (use --force to overwrite)\n", out)
			return exitValidation
		} else if !errors.Is(err, os.ErrNotExist) {
			return fail(stderr, err)
		}
	}
	if err := os.WriteFile(out, canonical, 0o644); err != nil {
		return fail(stderr, err)
	}
	return exitOK
}

func cmdValidate(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprint(stdout, commandHelp["validate"])
		return exitOK
	}
	file, rest := splitFile(args)
	if len(rest) > 0 {
		return usage(stderr, "validate takes at most one file")
	}
	cfg, err := loadConfig(file, stdin)
	if err != nil {
		return fail(stderr, err)
	}
	canonical, err := config.Marshal(cfg)
	if err != nil {
		return fail(stderr, err)
	}
	if _, err := stdout.Write(canonical); err != nil {
		return fail(stderr, err)
	}
	return exitOK
}

func cmdSchema(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprint(stdout, commandHelp["schema"])
		return exitOK
	}
	if len(args) > 0 {
		return usage(stderr, "schema takes no arguments")
	}
	if _, err := stdout.Write(schema.JSON); err != nil {
		return fail(stderr, err)
	}
	return exitOK
}

func cmdVersion(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		return usage(stderr, "version takes no arguments")
	}
	v := "devel"
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		v = info.Main.Version
	}
	fmt.Fprintln(stdout, "fastygo-auth "+v)
	return exitOK
}

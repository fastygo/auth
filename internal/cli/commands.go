package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/fastygo/auth/config"
	"github.com/fastygo/auth/export"
)

func cmdSet(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprint(stdout, commandHelp["set"])
		return exitOK
	}
	file := "auth.config.json"
	out := ""
	dry := false
	var assigns []string
	fileSet := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--dry-run":
			dry = true
		case a == "-o" || a == "--out":
			if i+1 >= len(args) {
				return usage(stderr, a+" requires a value")
			}
			i++
			out = args[i]
		case strings.HasPrefix(a, "-o="):
			out = strings.TrimPrefix(a, "-o=")
		case strings.Contains(a, "=") && !strings.HasPrefix(a, "-"):
			assigns = append(assigns, a)
		case a == "-" || !strings.HasPrefix(a, "-"):
			if fileSet {
				return usage(stderr, "unexpected argument "+strconv.Quote(a))
			}
			file = a
			fileSet = true
		default:
			return usage(stderr, "unknown option "+strconv.Quote(a))
		}
	}
	if len(assigns) == 0 {
		return usage(stderr, "set requires at least one key=value")
	}
	cfg, err := loadConfig(file, stdin)
	if err != nil {
		return fail(stderr, err)
	}
	canonical, err := config.Marshal(cfg)
	if err != nil {
		return fail(stderr, err)
	}
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(canonical))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return fail(stderr, err)
	}
	for _, a := range assigns {
		key, value, _ := strings.Cut(a, "=")
		if err := setKey(doc, key, value); err != nil {
			return fail(stderr, err)
		}
	}
	edited, err := json.Marshal(doc)
	if err != nil {
		return fail(stderr, err)
	}
	cfg, err = config.Load(edited)
	if err != nil {
		return fail(stderr, err)
	}
	canonical, err = config.Marshal(cfg)
	if err != nil {
		return fail(stderr, err)
	}
	if dry {
		_, err := stdout.Write(canonical)
		if err != nil {
			return fail(stderr, err)
		}
		return exitOK
	}
	dest := out
	if dest == "" {
		if file == "-" {
			_, err := stdout.Write(canonical)
			if err != nil {
				return fail(stderr, err)
			}
			return exitOK
		}
		dest = file
	}
	if dest == "-" {
		_, err := stdout.Write(canonical)
		if err != nil {
			return fail(stderr, err)
		}
		return exitOK
	}
	if err := os.WriteFile(dest, canonical, 0o644); err != nil {
		return fail(stderr, err)
	}
	return exitOK
}

func setKey(doc map[string]any, key, value string) error {
	if key == "" {
		return fmt.Errorf("config: empty key")
	}
	if key == "version" {
		return fmt.Errorf("config: version cannot be changed")
	}
	parts := strings.Split(key, ".")
	if parts[0] == "social" && len(parts) >= 2 && parts[1] == "providers" {
		return setProvider(doc, parts, value)
	}
	if len(parts) != 2 {
		return fmt.Errorf("config: unknown key %q", key)
	}
	section, ok := doc[parts[0]].(map[string]any)
	if !ok {
		return fmt.Errorf("config: unknown key %q", key)
	}
	cur, ok := section[parts[1]]
	if !ok {
		return fmt.Errorf("config: unknown key %q", key)
	}
	v, err := parseValue(cur, value)
	if err != nil {
		return fmt.Errorf("config: %s: %w", key, err)
	}
	section[parts[1]] = v
	return nil
}

func setProvider(doc map[string]any, parts []string, value string) error {
	social, ok := doc["social"].(map[string]any)
	if !ok {
		return fmt.Errorf("config: social must be an object")
	}
	if len(parts) == 2 {
		var list []any
		if err := json.Unmarshal([]byte(value), &list); err != nil {
			return fmt.Errorf("config: social.providers must be a JSON array")
		}
		social["providers"] = list
		return nil
	}
	idx, err := strconv.Atoi(parts[2])
	if err != nil || idx < 0 {
		return fmt.Errorf("config: unknown key %q", strings.Join(parts, "."))
	}
	list, _ := social["providers"].([]any)
	if idx >= len(list) {
		return fmt.Errorf("config: social.providers[%d] does not exist", idx)
	}
	prov, ok := list[idx].(map[string]any)
	if !ok {
		return fmt.Errorf("config: social.providers[%d] must be an object", idx)
	}
	if len(parts) == 3 {
		var obj map[string]any
		if err := json.Unmarshal([]byte(value), &obj); err != nil {
			return fmt.Errorf("config: social.providers[%d] must be a JSON object", idx)
		}
		list[idx] = obj
		social["providers"] = list
		return nil
	}
	if len(parts) != 4 {
		return fmt.Errorf("config: unknown key %q", strings.Join(parts, "."))
	}
	cur, ok := prov[parts[3]]
	if !ok {
		// Optional provider fields may be absent before defaults are filled.
		switch parts[3] {
		case "name", "kind", "clientIdEnv", "clientSecretEnv", "redirectUrl", "issuer", "authorizeUrl", "tokenUrl", "userinfoUrl":
			cur = ""
		case "scopes":
			cur = []any{}
		default:
			return fmt.Errorf("config: unknown key %q", strings.Join(parts, "."))
		}
	}
	v, err := parseValue(cur, value)
	if err != nil {
		return fmt.Errorf("config: %s: %w", strings.Join(parts, "."), err)
	}
	prov[parts[3]] = v
	return nil
}

func parseValue(cur any, value string) (any, error) {
	switch cur.(type) {
	case bool:
		switch value {
		case "true":
			return true, nil
		case "false":
			return false, nil
		default:
			return nil, fmt.Errorf("must be true or false")
		}
	case json.Number, float64:
		n, err := strconv.Atoi(value)
		if err != nil {
			return nil, fmt.Errorf("must be an integer")
		}
		return n, nil
	case []any:
		if strings.HasPrefix(strings.TrimSpace(value), "[") {
			var list []any
			if err := json.Unmarshal([]byte(value), &list); err != nil {
				return nil, fmt.Errorf("must be a JSON array or a comma-separated list")
			}
			return list, nil
		}
		if strings.TrimSpace(value) == "" {
			return []any{}, nil
		}
		parts := strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == '\n' })
		out := make([]any, 0, len(parts))
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p != "" {
				out = append(out, p)
			}
		}
		return out, nil
	default:
		return value, nil
	}
}

func cmdGet(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprint(stdout, commandHelp["get"])
		return exitOK
	}
	file, rest := splitFile(args)
	if len(rest) != 1 {
		return usage(stderr, "get requires exactly one key")
	}
	cfg, err := loadConfig(file, stdin)
	if err != nil {
		return fail(stderr, err)
	}
	canonical, err := config.Marshal(cfg)
	if err != nil {
		return fail(stderr, err)
	}
	var doc any
	if err := json.Unmarshal(canonical, &doc); err != nil {
		return fail(stderr, err)
	}
	v, err := lookup(doc, rest[0])
	if err != nil {
		return fail(stderr, err)
	}
	switch s := v.(type) {
	case string:
		fmt.Fprintln(stdout, s)
	default:
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return fail(stderr, err)
		}
		fmt.Fprintln(stdout, string(b))
	}
	return exitOK
}

func lookup(doc any, key string) (any, error) {
	cur := doc
	for _, part := range strings.Split(key, ".") {
		switch node := cur.(type) {
		case map[string]any:
			next, ok := node[part]
			if !ok {
				return nil, fmt.Errorf("config: unknown key %q", key)
			}
			cur = next
		case []any:
			idx, err := strconv.Atoi(part)
			if err != nil || idx < 0 || idx >= len(node) {
				return nil, fmt.Errorf("config: unknown key %q", key)
			}
			cur = node[idx]
		default:
			return nil, fmt.Errorf("config: unknown key %q", key)
		}
	}
	return cur, nil
}

func cmdExport(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprint(stdout, commandHelp["export"])
		return exitOK
	}
	file := "auth.config.json"
	fileSet := false
	outDir := ""
	zipPath := ""
	asJSON := false
	var options config.Options
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--json":
			asJSON = true
		case a == "--allow-loopback-http":
			options.AllowLoopbackHTTP = true
		case a == "--out" || a == "--zip":
			if i+1 >= len(args) {
				return usage(stderr, a+" requires a value")
			}
			i++
			if a == "--out" {
				outDir = args[i]
			} else {
				zipPath = args[i]
			}
		case strings.HasPrefix(a, "--out="):
			outDir = strings.TrimPrefix(a, "--out=")
		case strings.HasPrefix(a, "--zip="):
			zipPath = strings.TrimPrefix(a, "--zip=")
		case a == "-" || !strings.HasPrefix(a, "-"):
			if fileSet {
				return usage(stderr, "unexpected argument "+strconv.Quote(a))
			}
			file = a
			fileSet = true
		default:
			return usage(stderr, "unknown option "+strconv.Quote(a))
		}
	}
	n := 0
	if outDir != "" {
		n++
	}
	if zipPath != "" {
		n++
	}
	if asJSON {
		n++
	}
	if n != 1 {
		return usage(stderr, "export requires exactly one of --out, --zip or --json")
	}
	cfg, err := loadConfigWithOptions(file, stdin, options)
	if err != nil {
		return fail(stderr, err)
	}
	tree, err := export.BuildWithOptions(cfg, options)
	if err != nil {
		return fail(stderr, err)
	}
	switch {
	case outDir != "":
		if err := tree.WriteDir(outDir); err != nil {
			return fail(stderr, err)
		}
	case zipPath != "":
		archive, err := tree.Zip()
		if err != nil {
			return fail(stderr, err)
		}
		if zipPath == "-" {
			if _, err := stdout.Write(archive); err != nil {
				return fail(stderr, err)
			}
			return exitOK
		}
		if err := os.WriteFile(zipPath, archive, 0o644); err != nil {
			return fail(stderr, err)
		}
	case asJSON:
		canonical, err := config.MarshalWithOptions(cfg, options)
		if err != nil {
			return fail(stderr, err)
		}
		body, err := export.ConstructorJSON(tree, canonical)
		if err != nil {
			return fail(stderr, err)
		}
		if _, err := stdout.Write(body); err != nil {
			return fail(stderr, err)
		}
	}
	return exitOK
}

func cmdCheck(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprint(stdout, commandHelp["check"])
		return exitOK
	}
	file := ""
	dir := ""
	var options config.Options
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--allow-loopback-http":
			options.AllowLoopbackHTTP = true
		case a == "--dir":
			if i+1 >= len(args) {
				return usage(stderr, "--dir requires a value")
			}
			i++
			dir = args[i]
		case strings.HasPrefix(a, "--dir="):
			dir = strings.TrimPrefix(a, "--dir=")
		case a == "-" || !strings.HasPrefix(a, "-"):
			if file != "" {
				return usage(stderr, "unexpected argument "+strconv.Quote(a))
			}
			file = a
		default:
			return usage(stderr, "unknown option "+strconv.Quote(a))
		}
	}
	if dir == "" {
		return usage(stderr, "check requires --dir")
	}
	manifestBytes, err := os.ReadFile(filepath.Join(dir, export.ManifestName))
	if err != nil {
		return fail(stderr, err)
	}
	var manifest export.Manifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return fail(stderr, fmt.Errorf("check: %s: %w", export.ManifestName, err))
	}
	listed := map[string]bool{export.ManifestName: true}
	var problems []string
	for _, f := range manifest.Files {
		listed[f.Path] = true
		body, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(f.Path)))
		if err != nil {
			problems = append(problems, "missing "+f.Path)
			continue
		}
		sum := sha256.Sum256(body)
		if hex.EncodeToString(sum[:]) != f.SHA256 || len(body) != f.Bytes {
			problems = append(problems, "changed "+f.Path)
		}
	}
	err = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if !listed[rel] {
			problems = append(problems, "extra "+rel)
		}
		return nil
	})
	if err != nil {
		return fail(stderr, err)
	}
	stored, err := os.ReadFile(filepath.Join(dir, "auth.config.json"))
	if err != nil {
		problems = append(problems, "missing auth.config.json")
	} else {
		cfg, err := config.LoadWithOptions(stored, options)
		if err != nil {
			problems = append(problems, err.Error())
		} else {
			canonical, err := config.MarshalWithOptions(cfg, options)
			if err != nil {
				problems = append(problems, err.Error())
			} else {
				sum := sha256.Sum256(canonical)
				if hex.EncodeToString(sum[:]) != manifest.ConfigSHA256 {
					problems = append(problems, "config hash does not match auth.export.json")
				}
			}
		}
	}
	if file != "" {
		cfg, err := loadConfigWithOptions(file, stdin, options)
		if err != nil {
			return fail(stderr, err)
		}
		canonical, err := config.MarshalWithOptions(cfg, options)
		if err != nil {
			return fail(stderr, err)
		}
		sum := sha256.Sum256(canonical)
		if hex.EncodeToString(sum[:]) != manifest.ConfigSHA256 {
			problems = append(problems, "config file does not match auth.export.json")
		}
	}
	if len(problems) > 0 {
		for _, p := range problems {
			fmt.Fprintln(stderr, "check: "+p)
		}
		return exitValidation
	}
	fmt.Fprintln(stdout, "ok")
	return exitOK
}

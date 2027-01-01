package cli_test

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestExportAllowLoopbackHTTP(t *testing.T) {
	input := strings.ReplaceAll(`{"version":1,"social":{"providers":[{"name":"dev",
"clientIdEnv":"FASTYGO_AUTH_SOCIAL_ID","clientSecretEnv":"FASTYGO_AUTH_SOCIAL_SECRET",
"authorizeUrl":"BASE/authorize","tokenUrl":"BASE/token","userinfoUrl":"BASE/userinfo"}]}}`,
		"BASE", "http://localhost:8080")
	dir := filepath.Join(t.TempDir(), "export")
	if code, _, _ := run(t, input, "export", "-", "--json"); code != 1 {
		t.Fatalf("default export exit %d, want 1", code)
	}
	if code, out, errOut := run(t, input, "export", "-", "--allow-loopback-http", "--json"); code != 0 || !strings.Contains(out, "localhost:8080") {
		t.Fatalf("JSON export: %d %s", code, errOut)
	}
	zip := filepath.Join(t.TempDir(), "export.zip")
	if code, _, errOut := run(t, input, "export", "-", "--allow-loopback-http", "--zip", zip); code != 0 {
		t.Fatalf("zip export: %d %s", code, errOut)
	}
	if code, _, errOut := run(t, input, "export", "--allow-loopback-http", "-", "--out", dir); code != 0 {
		t.Fatalf("directory export: %d %s", code, errOut)
	}
	if code, _, _ := run(t, input, "check", "-", "--dir", dir); code != 1 {
		t.Fatalf("default check exit %d, want 1", code)
	}
	if code, out, errOut := run(t, input, "check", "-", "--allow-loopback-http", "--dir", dir); code != 0 || out != "ok\n" {
		t.Fatalf("development check: %d %q %s", code, out, errOut)
	}
	remote := strings.ReplaceAll(input, "http://localhost:8080", "http://idp.example.com")
	if code, _, _ := run(t, remote, "export", "-", "--allow-loopback-http", "--json"); code != 1 {
		t.Fatalf("remote HTTP export exit %d, want 1", code)
	}
	code, out, _ := run(t, "", "export", "--help")
	if code != 0 || !strings.Contains(out, "--allow-loopback-http") {
		t.Fatalf("export help does not document the flag: %d %s", code, out)
	}
}

package schema_test

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/fastygo/auth/schema"
)

func TestEmbeddedSchemaMatchesFile(t *testing.T) {
	want, err := os.ReadFile("auth.config.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(schema.JSON, want) {
		t.Fatalf("schema.JSON (%d bytes) differs from auth.config.schema.json (%d bytes)", len(schema.JSON), len(want))
	}
	if !json.Valid(schema.JSON) {
		t.Fatal("schema.JSON is not valid JSON")
	}
}

package export_test

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"testing"
	"time"

	"github.com/fastygo/auth/config"
	"github.com/fastygo/auth/export"
)

func TestZipDeterministic(t *testing.T) {
	for _, name := range []string{"adminity", "authfly"} {
		cfg := loadExample(t, name)
		tree, err := export.Build(cfg)
		if err != nil {
			t.Fatal(err)
		}
		a, err := tree.Zip()
		if err != nil {
			t.Fatal(err)
		}
		b, err := tree.Zip()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(a, b) {
			t.Fatalf("%s zip is not deterministic", name)
		}
		zr, err := zip.NewReader(bytes.NewReader(a), int64(len(a)))
		if err != nil {
			t.Fatal(err)
		}
		if len(zr.File) != len(tree) {
			t.Fatalf("%s zip has %d entries, tree has %d", name, len(zr.File), len(tree))
		}
		wantTime := time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)
		prev := ""
		for i, f := range zr.File {
			if i > 0 && f.Name <= prev {
				t.Fatalf("%s zip entries are not sorted at %s", name, f.Name)
			}
			prev = f.Name
			if f.Method != zip.Deflate {
				t.Errorf("%s %s method %d", name, f.Name, f.Method)
			}
			if !f.Modified.Equal(wantTime) {
				t.Errorf("%s %s modified %s", name, f.Name, f.Modified)
			}
			if len(f.Extra) != 0 && !bytes.Equal(f.Extra, zr.File[0].Extra) {
				t.Errorf("%s %s has unexpected extra fields", name, f.Name)
			}
			rc, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(rc)
			rc.Close()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(body, tree[f.Name]) {
				t.Errorf("%s %s differs from tree", name, f.Name)
			}
		}
	}
}

func TestConstructorJSONShape(t *testing.T) {
	cfg := loadExample(t, "adminity")
	body, err := export.ConstructorJSONFor(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(body) == 0 || body[len(body)-1] != '\n' {
		t.Fatal("constructor JSON must end with a newline")
	}
	canonical, err := config.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tree, err := export.Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	again, err := export.ConstructorJSON(tree, canonical)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(body, again) {
		t.Fatal("constructor JSON differs between calls")
	}
}

func constructorZip(t *testing.T, tree export.Tree) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, p := range tree.Paths() {
		h := &zip.FileHeader{Name: p, Method: zip.Deflate, Modified: time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)}
		fw, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(tree[p]); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func constructorExportJSON(t *testing.T, tree export.Tree, canonical []byte) []byte {
	t.Helper()
	treeJSON, err := json.Marshal(tree)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	if err := enc.Encode(map[string]any{
		"tree":      json.RawMessage(treeJSON),
		"paths":     tree.Paths(),
		"manifest":  json.RawMessage(tree[export.ManifestName]),
		"canonical": string(canonical),
	}); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestConstructorContractBytes(t *testing.T) {
	for _, name := range []string{"adminity", "authfly"} {
		cfg := loadExample(t, name)
		tree, err := export.Build(cfg)
		if err != nil {
			t.Fatal(err)
		}
		got, err := tree.Zip()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, constructorZip(t, tree)) {
			t.Fatalf("%s Tree.Zip differs from the constructor zip writer", name)
		}
		canonical, err := config.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		body, err := export.ConstructorJSON(tree, canonical)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(body, constructorExportJSON(t, tree, canonical)) {
			t.Fatalf("%s ConstructorJSON differs from the constructor export response", name)
		}
	}
}

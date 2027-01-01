package export

import (
	"bytes"
	"encoding/json"

	"github.com/fastygo/auth/config"
)

// ConstructorJSON returns the JSON body of the AdminitY auth constructor
// export response for tree, which was built from the canonical config.
// The object has the keys canonical, manifest, paths and tree, encoded the
// way encoding/json encodes a map, followed by a newline.
func ConstructorJSON(tree Tree, canonical []byte) ([]byte, error) {
	treeJSON, err := json.Marshal(tree)
	if err != nil {
		return nil, err
	}
	payload := map[string]any{
		"tree":      json.RawMessage(treeJSON),
		"paths":     tree.Paths(),
		"manifest":  json.RawMessage(tree[ManifestName]),
		"canonical": string(canonical),
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	if err := enc.Encode(payload); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ConstructorJSONFor builds the tree for cfg and returns ConstructorJSON.
func ConstructorJSONFor(cfg config.Config) ([]byte, error) {
	tree, err := Build(cfg)
	if err != nil {
		return nil, err
	}
	canonical, err := config.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	return ConstructorJSON(tree, canonical)
}

// Package schema embeds the JSON Schema for auth.config.json so callers do not
// need to maintain a copy of schema/auth.config.schema.json.
package schema

import _ "embed"

// JSON holds the raw bytes of auth.config.schema.json.
//
//go:embed auth.config.schema.json
var JSON []byte

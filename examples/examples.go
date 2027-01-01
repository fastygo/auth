// Package examples embeds the example auth.config.json profiles used by the
// AdminitY auth constructor parity tests and by the fastygo-auth CLI.
package examples

import _ "embed"

// Adminity is examples/adminity.auth.config.json.
//
//go:embed adminity.auth.config.json
var Adminity []byte

// Authfly is examples/authfly.auth.config.json.
//
//go:embed authfly.auth.config.json
var Authfly []byte

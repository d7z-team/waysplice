// Package logos embeds the Waysplice application icon.
package logos

import _ "embed"

// SVG is the full-color Waysplice icon.
//
//go:embed waysplice.svg
var SVG []byte

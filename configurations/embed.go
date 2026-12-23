// Package configurations provides embedded access to the example services and
// the decoy content pack, so that the scaffold and infra commands work from the
// binary alone.
package configurations

import "embed"

// Services contains services/*.yaml (the examples, loaded by default) and
// services/decoys/*.yaml (the content pack, loaded only when selected).
//
//go:embed services/*.yaml services/decoys/*.yaml
var Services embed.FS

// Package failclosed holds end-to-end tests for LLM-backed decoys (fixtures in
// testdata/services): with the LLM gateway down, slow, failing or rate
// limiting, every decoy still answers with a canned, protocol-plausible reply
// and never shows the attacker the gateway URL, model, key or error.
package failclosed

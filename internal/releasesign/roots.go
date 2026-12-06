package releasesign

import _ "embed"

// stableRoot is the production (stable channel) trust root, epoch 1: the
// online CI Ed25519 publisher key and the offline ML-DSA-65 co-signer key.
// Rotating either key needs a new epoch shipped in a release that verifies
// under this root.
//
//go:embed roots/stable.json
var stableRoot []byte

// StableRoot returns the embedded production trust root.
func StableRoot() (*Root, error) { return ParseRoot(stableRoot) }

// StableRootJSON returns the exact embedded root bytes.
func StableRootJSON() []byte { return append([]byte(nil), stableRoot...) }

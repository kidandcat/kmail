package interop

import (
	"crypto/ed25519"
)

func verifyEd25519Digest(pub32, digest32, sig64 []byte) bool {
	if len(pub32) != ed25519.PublicKeySize || len(sig64) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub32), digest32, sig64)
}

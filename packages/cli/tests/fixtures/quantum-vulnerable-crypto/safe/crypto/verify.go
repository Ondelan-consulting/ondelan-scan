package crypto

import (
	"crypto/ed25519"
)

func Check(pub ed25519.PublicKey, msg, sig []byte) bool {
	return ed25519.Verify(pub, msg, sig)
}

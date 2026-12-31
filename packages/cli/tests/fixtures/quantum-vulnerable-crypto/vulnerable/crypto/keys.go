package crypto

import (
	"crypto/dsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/ecdsa"
	"crypto/rand"
)

func DSAKey() (*dsa.PrivateKey, error) {
	var priv dsa.PrivateKey
	err := dsa.GenerateKey(&priv, rand.Reader)
	return &priv, err
}

func P256Key() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

func Ed25519Key() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

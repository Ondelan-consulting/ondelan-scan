from cryptography.hazmat.primitives.asymmetric import ed25519

# dsa.generate_private_key(key_size=1024) is comment-only
def check_sig(pub: bytes, sig: bytes, msg: bytes) -> None:
    ed25519.Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)

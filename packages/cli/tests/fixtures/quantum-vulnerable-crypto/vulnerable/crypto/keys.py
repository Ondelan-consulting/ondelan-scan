from cryptography.hazmat.primitives.asymmetric import dsa, ed25519, x25519

def make_dsa():
    return dsa.generate_private_key(key_size=1024)

def make_ed25519():
    return ed25519.Ed25519PrivateKey.generate()

def make_x25519():
    return x25519.X25519PrivateKey.generate()

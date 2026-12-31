#!/bin/sh
# ssh-keygen -t ed25519 is comment-only
openssl genpkey -algorithm ML-KEM-768 -out kem.pem
openssl genpkey -algorithm ML-DSA-65 -out sig.pem

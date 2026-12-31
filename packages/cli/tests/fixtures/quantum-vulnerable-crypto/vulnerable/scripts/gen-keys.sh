#!/bin/sh
ssh-keygen -t ed25519 -f ./id_ed25519 -N ""
ssh-keygen -t ecdsa -f ./id_ecdsa -N ""
openssl ecparam -name prime256v1 -genkey -out p256.pem
ssh-keygen -t dsa -f ./id_dsa -N ""

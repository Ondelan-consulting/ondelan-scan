import { generateKeyPairSync } from "node:crypto";

export function p256Keys() {
  return generateKeyPairSync("ec", { namedCurve: "prime256v1" });
}

export function ed25519Keys() {
  return generateKeyPairSync("ed25519");
}

export function x25519Alone() {
  return generateKeyPairSync("x25519");
}

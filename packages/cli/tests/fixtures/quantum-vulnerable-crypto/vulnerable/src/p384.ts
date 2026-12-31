import { generateKeyPairSync } from "node:crypto";
import jwt from "jsonwebtoken";

export function p384Keys() {
  return generateKeyPairSync("ec", { namedCurve: "secp384r1" });
}

export function mintEs384(payload: object, key: string) {
  return jwt.sign(payload, key, { algorithm: "ES384" });
}

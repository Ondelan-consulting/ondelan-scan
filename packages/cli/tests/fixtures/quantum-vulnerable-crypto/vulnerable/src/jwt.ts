import jwt from "jsonwebtoken";
import { SignJWT } from "jose";

export function mintEs256(payload: object, key: string) {
  return jwt.sign(payload, key, { algorithm: "ES256" });
}

export async function mintJose(payload: object, key: CryptoKey) {
  return new SignJWT(payload as Record<string, unknown>)
    .setProtectedHeader({ alg: "ES256" })
    .sign(key);
}

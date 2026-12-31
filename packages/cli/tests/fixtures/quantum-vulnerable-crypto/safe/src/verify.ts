import { verify as cryptoVerify } from "node:crypto";
import { jwtVerify, createRemoteJWKSet } from "jose";
import jwt from "jsonwebtoken";

const JWKS = createRemoteJWKSet(new URL("https://idp.example/.well-known/jwks.json"));

export async function checkJose(token: string) {
  return jwtVerify(token, JWKS, { algorithms: ["ES256"] });
}

export function checkJwt(token: string, key: string) {
  return jwt.verify(token, key, { algorithms: ["ES256"] });
}

export function checkDsaSig(data: Buffer, key: string, sig: Buffer) {
  return cryptoVerify("sha256", data, key, sig);
}

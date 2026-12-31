import { generateKeyPairSync } from "node:crypto";

export function issuerKeys() {
  return generateKeyPairSync("dsa", { modulusLength: 2048, divisorLength: 256 });
}

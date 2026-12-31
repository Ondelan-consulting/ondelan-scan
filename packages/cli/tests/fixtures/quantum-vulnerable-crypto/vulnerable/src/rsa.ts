import { generateKeyPairSync } from "node:crypto";

export function rsa2048() {
  return generateKeyPairSync("rsa", { modulusLength: 2048 });
}

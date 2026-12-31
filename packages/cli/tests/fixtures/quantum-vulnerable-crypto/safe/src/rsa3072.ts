import { generateKeyPairSync } from "node:crypto";

export function rsa3072() {
  return generateKeyPairSync("rsa", { modulusLength: 3072 });
}

export function rsa4096() {
  return generateKeyPairSync("rsa", { modulusLength: 4096 });
}

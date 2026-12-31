import { generateKeyPairSync } from "node:crypto";

export function testOnlyDsa() {
  return generateKeyPairSync("dsa", { modulusLength: 2048, divisorLength: 256 });
}

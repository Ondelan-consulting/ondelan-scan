import { generateKeyPairSync } from "node:crypto";

// generateKeyPairSync("dsa", { modulusLength: 2048 }) is not live code
/* namedCurve: "prime256v1" and ssh-dss belong in comments only */

export function pqcKEM() {
  return generateKeyPairSync("x448");
}

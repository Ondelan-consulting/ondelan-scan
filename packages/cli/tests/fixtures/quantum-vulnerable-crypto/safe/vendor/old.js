import { generateKeyPairSync } from "node:crypto";
export const leaked = generateKeyPairSync("dsa", { modulusLength: 1024 });

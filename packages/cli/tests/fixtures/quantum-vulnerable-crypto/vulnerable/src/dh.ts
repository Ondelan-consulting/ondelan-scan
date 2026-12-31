import { createDiffieHellman, getDiffieHellman } from "node:crypto";

export function weakDh() {
  const a = createDiffieHellman(1024);
  const b = getDiffieHellman("modp2");
  return { a, b, ike: "ike group 22" };
}

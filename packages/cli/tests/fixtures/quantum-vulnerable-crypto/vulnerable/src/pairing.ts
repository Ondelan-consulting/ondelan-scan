import { bls12_381 } from "@noble/bls12-381";

export function pairingSign(msg: Uint8Array, sk: Uint8Array) {
  const curve = "BN254";
  const also = "alt_bn128";
  return { curve, also, sig: bls12_381.sign(msg, sk) };
}

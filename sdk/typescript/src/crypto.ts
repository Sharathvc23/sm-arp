import {
  createHash,
  createPrivateKey,
  createPublicKey,
  randomBytes,
  sign,
  verify,
  KeyObject,
} from "node:crypto";
import { canonical, need, snapshot } from "./json.js";
const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const SMALL = new Set([
  "00".repeat(32),
  "01" + "00".repeat(31),
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  ...["ec", "ed", "ee"].map((x) => x + "ff".repeat(30) + "7f"),
]);
function base58(bytes: Uint8Array): string {
  let n = BigInt("0x" + Buffer.from(bytes).toString("hex")),
    result = "";
  while (n) {
    result = ALPHABET[Number(n % 58n)] + result;
    n /= 58n;
  }
  for (const b of bytes) {
    if (b) break;
    result = "1" + result;
  }
  return result;
}
export function publicKey(raw: Uint8Array): KeyObject {
  need(raw.length === 32, "invalid_key");
  const y = Buffer.from(raw);
  y[31] &= 127;
  need(!SMALL.has(y.toString("hex")), "invalid_key");
  need(
    BigInt("0x" + Buffer.from(y).reverse().toString("hex")) < 2n ** 255n - 19n,
    "invalid_key",
  );
  return createPublicKey({
    key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), raw]),
    format: "der",
    type: "spki",
  });
}
export function keyFromDid(did: string): KeyObject {
  need(
    typeof did === "string" && did.length <= 64 && did.startsWith("did:key:z"),
    "invalid_did",
  );
  const s = did.slice(9);
  let n = 0n;
  for (const c of s) {
    const v = ALPHABET.indexOf(c);
    need(v >= 0, "invalid_did");
    n = n * 58n + BigInt(v);
  }
  let hex = n.toString(16);
  if (hex.length % 2) hex = "0" + hex;
  const leading = s.match(/^1*/)?.[0].length ?? 0;
  const raw = Buffer.concat([
    Buffer.alloc(leading),
    n ? Buffer.from(hex, "hex") : Buffer.alloc(0),
  ]);
  need(
    raw.length === 34 && raw[0] === 237 && raw[1] === 1 && base58(raw) === s,
    "invalid_did",
  );
  return publicKey(raw.subarray(2));
}
export interface Signer {
  readonly did: string;
  sign(data: Uint8Array): Uint8Array;
}
export class Identity implements Signer {
  readonly did: string;
  #key: KeyObject;
  constructor(seed: Uint8Array = randomBytes(32)) {
    need(seed instanceof Uint8Array && seed.length === 32, "invalid_seed");
    this.#key = createPrivateKey({
      key: Buffer.concat([
        Buffer.from("302e020100300506032b657004220420", "hex"),
        seed,
      ]),
      format: "der",
      type: "pkcs8",
    });
    const pub = createPublicKey(this.#key)
      .export({ format: "der", type: "spki" })
      .subarray(-32);
    this.did =
      "did:key:z" + base58(Buffer.concat([Buffer.from([237, 1]), pub]));
  }
  sign(data: Uint8Array): Buffer {
    return sign(null, data, this.#key);
  }
}
export function digest(data: Uint8Array): string {
  return "sha256:" + createHash("sha256").update(data).digest("hex");
}
export function canonicalReceipt(
  receipt: any,
  includeSignature = false,
): Buffer {
  const r = snapshot(receipt, true);
  if (r.evidence && Object.hasOwn(r.evidence, "witness_signatures")) {
    delete r.evidence.witness_signatures;
    if (!Object.keys(r.evidence).length) delete r.evidence;
  }
  if (!includeSignature) delete r.signature;
  return canonical(r, true);
}
export function chainLink(receipt: any): string {
  return digest(canonicalReceipt(receipt, true));
}
export function verifyBytes(
  key: KeyObject,
  bytes: Uint8Array,
  signature: unknown,
): boolean {
  if (typeof signature !== "string" || signature.length !== 88) return false;
  const raw = Buffer.from(signature, "base64");
  return (
    raw.length === 64 &&
    raw.toString("base64") === signature &&
    verify(null, bytes, key, raw)
  );
}
export function verifySignature(receipt: any): boolean {
  try {
    return verifyBytes(
      keyFromDid(receipt.issuer_did),
      canonicalReceipt(receipt),
      receipt.signature,
    );
  } catch {
    return false;
  }
}

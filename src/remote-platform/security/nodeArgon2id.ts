import { randomBytes, timingSafeEqual } from "node:crypto";
import * as nodeCrypto from "node:crypto";

const POLICY = {
  memory: 65_536,
  passes: 3,
  parallelism: 1,
  tagLength: 32,
  version: 19,
} as const;

type Argon2Callback = (
  algorithm: "argon2id",
  parameters: {
    readonly message: Buffer;
    readonly nonce: Buffer;
    readonly parallelism: number;
    readonly tagLength: number;
    readonly memory: number;
    readonly passes: number;
  },
  callback: (error: Error | null, derivedKey: Buffer) => void,
) => void;

const nativeArgon2 = (
  nodeCrypto as typeof nodeCrypto & { argon2?: Argon2Callback }
).argon2;

const encodeBase64 = (value: Buffer): string =>
  value.toString("base64").replace(/=/gu, "").replace(/\+/gu, ".").replace(/\//gu, "_");

const decodeBase64 = (value: string): Buffer => {
  if (!/^[A-Za-z0-9._-]+$/u.test(value)) {
    throw new Error("Invalid Argon2id PHC encoding");
  }
  const normalized = value.replace(/\./gu, "+").replace(/_/gu, "/");
  const decoded = Buffer.from(normalized, "base64");
  if (encodeBase64(decoded) !== value) {
    throw new Error("Non-canonical Argon2id PHC encoding");
  }
  return decoded;
};

const derive = (password: string, nonce: Buffer): Promise<Buffer> => {
  if (!nativeArgon2) {
    throw new Error(
      "Remote platform requires Node.js 24.7+ with native crypto.argon2 support; no weaker password-hash fallback is permitted",
    );
  }
  return new Promise((resolve, reject) => {
    nativeArgon2(
      "argon2id",
      {
        message: Buffer.from(password, "utf8"),
        nonce,
        parallelism: POLICY.parallelism,
        tagLength: POLICY.tagLength,
        memory: POLICY.memory,
        passes: POLICY.passes,
      },
      (error, derivedKey) => {
        if (error) reject(error);
        else resolve(derivedKey);
      },
    );
  });
};

export const supportsNativeArgon2id = (): boolean =>
  typeof nativeArgon2 === "function";

/**
 * Uses Node's native Argon2id implementation and stores standard PHC strings.
 * Requires Node 24.7+; deliberately has no PBKDF2/scrypt compatibility fallback.
 */
export const createNodeArgon2idPort = () => ({
  async hash(password: string): Promise<string> {
    if (password.length === 0 || Buffer.byteLength(password, "utf8") > 1024) {
      throw new Error("Password input must contain 1-1024 UTF-8 bytes");
    }
    const nonce = randomBytes(16);
    const digest = await derive(password, nonce);
    return `$argon2id$v=${POLICY.version}$m=${POLICY.memory},t=${POLICY.passes},p=${POLICY.parallelism}$${encodeBase64(nonce)}$${encodeBase64(digest)}`;
  },

  async verify(encodedHash: string, password: string): Promise<boolean> {
    if (password.length === 0 || Buffer.byteLength(password, "utf8") > 1024) {
      return false;
    }
    const match = /^\$argon2id\$v=19\$m=65536,t=3,p=1\$([A-Za-z0-9._-]{22})\$([A-Za-z0-9._-]{43})$/u.exec(encodedHash);
    if (!match) return false;
    const nonce = decodeBase64(match[1]!);
    const expected = decodeBase64(match[2]!);
    if (nonce.length !== 16 || expected.length !== POLICY.tagLength) return false;
    const actual = await derive(password, nonce);
    return actual.length === expected.length && timingSafeEqual(actual, expected);
  },
});

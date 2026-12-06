import { randomInt } from "node:crypto";
import { mkdir, readFile, stat, unlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { jwtVerify, SignJWT } from "jose";

// JWT signing key handling + HS256 tokens, mirroring server/auth.go. The key is
// persisted at keyDir/jwt.key (next to the app, never in the browsable workspace);
// a legacy dataDir/jwt.key is migrated on first run. Tokens are valid for 7 days.

export const JWT_KEY_FILENAME = "jwt.key";
export const JWT_SUBJECT = "artex-x";
export const JWT_TTL = "7d"; // mirror 7 * 24h
export const TOKEN_COOKIE = "artex-x_token";

const KEY_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

function randomKey(len: number): string {
  let out = "";
  for (let i = 0; i < len; i++) out += KEY_CHARS[randomInt(KEY_CHARS.length)];
  return out;
}

async function exists(path: string): Promise<boolean> {
  try {
    await stat(path);
    return true;
  } catch {
    return false;
  }
}

/** Loads or creates the 32+ char signing key, migrating the legacy location. */
export async function loadOrCreateJWTKey(keyDir: string, dataDir: string): Promise<Uint8Array> {
  await mkdir(keyDir, { recursive: true });
  const path = join(keyDir, JWT_KEY_FILENAME);

  // One-time migration out of the old in-workspace (dataDir) location.
  const legacy = join(dataDir, JWT_KEY_FILENAME);
  if (legacy !== path && !(await exists(path)) && (await exists(legacy))) {
    try {
      const data = await readFile(legacy, "utf8");
      await writeFile(path, data.trim(), { mode: 0o600 });
      await unlink(legacy).catch(() => {});
      console.log(`[auth] JWT key 已从 ${legacy} 迁移到 ${path}`);
    } catch {
      /* fall through to generate */
    }
  }

  try {
    const data = (await readFile(path, "utf8")).trim();
    if (data.length >= 32) return new TextEncoder().encode(data);
  } catch {
    /* not present yet */
  }

  const buf = randomKey(32);
  await writeFile(path, buf, { mode: 0o600 });
  console.log(`[auth] 新 JWT key 已写入 ${path}`);
  return new TextEncoder().encode(buf);
}

/** Issues a 7-day HS256 token for the admin subject. */
export async function signJWT(key: Uint8Array): Promise<string> {
  return new SignJWT({})
    .setProtectedHeader({ alg: "HS256" })
    .setSubject(JWT_SUBJECT)
    .setIssuedAt()
    .setExpirationTime(JWT_TTL)
    .sign(key);
}

/** Returns true when the token is a valid, non-expired HS256 token. */
export async function verifyJWT(token: string, key: Uint8Array): Promise<boolean> {
  if (!token) return false;
  try {
    await jwtVerify(token, key, { algorithms: ["HS256"] });
    return true;
  } catch {
    return false;
  }
}

import bcrypt from "bcryptjs";

// Password validation + hashing, mirroring server/auth.go. Bounds match the setup
// page's client-side checks so the API cannot be bypassed, and the 72-byte cap is
// bcrypt's hard limit (longer inputs would be silently truncated/errored).

export const MIN_PASSWORD_RUNES = 8;
export const MAX_PASSWORD_BYTES = 72;
const BCRYPT_COST = 10; // matches Go bcrypt.DefaultCost

/** Returns "" when valid, otherwise a user-facing Chinese reason. */
export function validatePassword(pw: string): string {
  if ([...pw].length < MIN_PASSWORD_RUNES) return `密码长度至少 ${MIN_PASSWORD_RUNES} 位`;
  if (Buffer.byteLength(pw, "utf8") > MAX_PASSWORD_BYTES) return `密码长度不能超过 ${MAX_PASSWORD_BYTES} 字节`;
  return "";
}

/** Stable error code + params for password validation failures. */
export function passwordValidationCode(pw: string): { code: string; params: Record<string, unknown> } {
  if ([...pw].length < MIN_PASSWORD_RUNES) return { code: "password_too_short", params: { min: MIN_PASSWORD_RUNES } };
  return { code: "password_too_long", params: { max: MAX_PASSWORD_BYTES } };
}

export async function hashPassword(pw: string): Promise<string> {
  return bcrypt.hash(pw, BCRYPT_COST);
}

export async function comparePassword(hash: string, pw: string): Promise<boolean> {
  if (!hash) return false;
  try {
    return await bcrypt.compare(pw, hash);
  } catch {
    return false;
  }
}

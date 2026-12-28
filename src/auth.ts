import { createHash, randomBytes, randomUUID } from "node:crypto";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import type { PoolClient } from "pg";
import { pool, transaction, USER_COLUMNS } from "./db.ts";
import type { UserRow } from "./db.ts";

const BCRYPT_ROUNDS = 12;
const ACCESS_TTL = "15m";
const REFRESH_TTL_DAYS = 7;

// Для неіснуючих email, щоб вхід тривав стільки ж, скільки для існуючих.
const DUMMY_HASH = bcrypt.hashSync(randomBytes(32).toString("hex"), BCRYPT_ROUNDS);

export interface Tokens {
  accessToken: string;
  refreshToken: string;
}

export function hashPassword(password: string): Promise<string> {
  return bcrypt.hash(password, BCRYPT_ROUNDS);
}

async function verifyPassword(password: string, hash: string | undefined): Promise<boolean> {
  const matches = await bcrypt.compare(password, hash ?? DUMMY_HASH);
  return hash !== undefined && matches;
}

export function jwtSecret(): string {
  const secret = process.env.JWT_SECRET;
  if (!secret || secret.length < 32) {
    throw new Error("JWT_SECRET має містити щонайменше 32 символи");
  }
  return secret;
}

export function verifyAccessToken(token: string): string | null {
  const secret = jwtSecret();
  try {
    const payload = jwt.verify(token, secret, { algorithms: ["HS256"] });
    return typeof payload === "object" && typeof payload.sub === "string" ? payload.sub : null;
  } catch {
    return null;
  }
}

// Токен випадковий і довгий, тому швидкого SHA-256 достатньо.
function hashToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

async function issueTokens(client: PoolClient, userId: string): Promise<Tokens> {
  const refreshToken = randomBytes(32).toString("base64url");
  await client.query(
    `INSERT INTO refresh_tokens (token_hash, user_id, expires_at)
     VALUES ($1, $2, now() + make_interval(days => $3))`,
    [hashToken(refreshToken), userId, REFRESH_TTL_DAYS],
  );
  const accessToken = jwt.sign({}, jwtSecret(), {
    algorithm: "HS256",
    expiresIn: ACCESS_TTL,
    subject: userId,
    jwtid: randomUUID(),
  });
  return { accessToken, refreshToken };
}

// Блокування рядка користувача впорядковує всі операції з його токенами:
// паралельний refresh чи login не «переживе» відкликання або зміну пароля.
async function lockUser(client: PoolClient, userId: string): Promise<UserRow | undefined> {
  const { rows } = await client.query<UserRow>(
    `SELECT ${USER_COLUMNS} FROM users WHERE id = $1 FOR UPDATE`,
    [userId],
  );
  return rows[0];
}

async function revokeAll(client: PoolClient, userId: string): Promise<void> {
  await client.query("DELETE FROM refresh_tokens WHERE user_id = $1", [userId]);
}

export async function login(email: string, password: string): Promise<Tokens | null> {
  const { rows } = await pool.query<UserRow>(
    `SELECT ${USER_COLUMNS} FROM users WHERE email = $1`,
    [email],
  );
  const user = rows[0];
  const valid = await verifyPassword(password, user?.passwordHash);
  if (!user || !valid) return null;

  return transaction(async (client) => {
    const current = await lockUser(client, user.id);
    // Пароль могли змінити, поки тривала перевірка bcrypt.
    if (current?.passwordHash !== user.passwordHash) return null;
    await client.query(
      "DELETE FROM refresh_tokens WHERE user_id = $1 AND expires_at <= now()",
      [user.id],
    );
    return issueTokens(client, user.id);
  });
}

interface StoredToken {
  userId: string;
  tokenHash: string;
  used: boolean;
  expired: boolean;
}

async function withRefreshToken<T>(
  token: string,
  work: (client: PoolClient, stored: StoredToken) => Promise<T>,
): Promise<T | null> {
  const tokenHash = hashToken(token);
  const found = await pool.query<{ userId: string }>(
    `SELECT user_id AS "userId" FROM refresh_tokens WHERE token_hash = $1`,
    [tokenHash],
  );
  const userId = found.rows[0]?.userId;
  if (!userId) return null;

  return transaction(async (client) => {
    await lockUser(client, userId);
    // Перечитуємо вже під блокуванням.
    const { rows } = await client.query<{ used: boolean; expired: boolean }>(
      `SELECT used_at IS NOT NULL AS used, expires_at <= now() AS expired
       FROM refresh_tokens WHERE token_hash = $1`,
      [tokenHash],
    );
    const row = rows[0];
    return row ? work(client, { userId, tokenHash, ...row }) : null;
  });
}

export function rotateRefreshToken(token: string): Promise<Tokens | null> {
  return withRefreshToken(token, async (client, stored) => {
    if (stored.used) {
      // Повертаємо null, а не кидаємо помилку, щоб відкликання закомітилось.
      await revokeAll(client, stored.userId);
      return null;
    }
    if (stored.expired) return null;
    await client.query("UPDATE refresh_tokens SET used_at = now() WHERE token_hash = $1", [
      stored.tokenHash,
    ]);
    return issueTokens(client, stored.userId);
  });
}

export async function logout(token: string): Promise<void> {
  await withRefreshToken(token, async (client, stored) => {
    if (stored.used) {
      await revokeAll(client, stored.userId);
    } else {
      await client.query("DELETE FROM refresh_tokens WHERE token_hash = $1", [stored.tokenHash]);
    }
  });
}

export async function changePassword(
  user: UserRow,
  oldPassword: string,
  newPassword: string,
): Promise<boolean> {
  if (!(await verifyPassword(oldPassword, user.passwordHash))) return false;
  const newHash = await hashPassword(newPassword);

  return transaction(async (client) => {
    const current = await lockUser(client, user.id);
    if (current?.passwordHash !== user.passwordHash) return false;
    await client.query("UPDATE users SET password_hash = $1 WHERE id = $2", [newHash, user.id]);
    await revokeAll(client, user.id);
    return true;
  });
}

import pg from "pg";
import type { PoolClient } from "pg";
import type { Role } from "./validation.ts";

export const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });

pool.on("error", (error) => {
  console.error("Помилка з'єднання з БД:", error.message);
});

export interface UserRow {
  id: string;
  email: string;
  passwordHash: string;
  role: Role;
  bio: string | null;
  avatarUrl: string | null;
  createdAt: Date;
}

// Константа без даних від користувача, тому її безпечно вставляти в SQL.
export const USER_COLUMNS = `
  id, email, password_hash AS "passwordHash", role, bio,
  avatar_url AS "avatarUrl", created_at AS "createdAt"
`;

export function toPublicUser(user: UserRow) {
  const { id, email, role, bio, avatarUrl, createdAt } = user;
  return { id, email, role, bio, avatarUrl, createdAt };
}

export async function findUserById(id: string): Promise<UserRow | undefined> {
  const { rows } = await pool.query<UserRow>(
    `SELECT ${USER_COLUMNS} FROM users WHERE id = $1`,
    [id],
  );
  return rows[0];
}

export interface ArticleRow {
  id: string;
  authorId: string;
  title: string;
  content: string;
  status: "draft" | "published";
  createdAt: Date;
  updatedAt: Date;
  publishedAt: Date | null;
}

export const ARTICLE_COLUMNS = `
  id, author_id AS "authorId", title, content, status,
  created_at AS "createdAt", updated_at AS "updatedAt", published_at AS "publishedAt"
`;

export const ARTICLE_BY_ID = `SELECT ${ARTICLE_COLUMNS} FROM articles WHERE id = $1`;

export async function transaction<T>(work: (client: PoolClient) => Promise<T>): Promise<T> {
  const client = await pool.connect();
  let broken = false;
  try {
    await client.query("BEGIN");
    const result = await work(client);
    await client.query("COMMIT");
    return result;
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {
      broken = true;
    });
    throw error;
  } finally {
    client.release(broken);
  }
}

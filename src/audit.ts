import type { Request, Response } from "express";
import type { PoolClient } from "pg";
import { pool } from "./db.ts";
import type { UserRow } from "./db.ts";

const PAGE_SIZE = 100;

// Без query-рядка; довгі сегменти (схожі на токени) приховуються. UUID має 36 символів.
function safePath(path: string): string {
  return path.replace(/[^/]{40,}/g, "***").slice(0, 200);
}

// Заголовки й тіло запиту не записуються.
async function insertEntry(
  db: Pick<PoolClient, "query">,
  req: Request,
  res: Response,
  status: number,
  reason: string,
): Promise<void> {
  const user = res.locals.user as UserRow | undefined;
  await db.query(
    `INSERT INTO audit_log (user_id, ip, method, path, status, reason)
     VALUES ($1, $2, $3, $4, $5, $6)`,
    [user?.id ?? null, req.ip ?? null, req.method, safePath(req.path), status, reason],
  );
}

// Записується в тій самій транзакції: без запису роль не зміниться.
export function recordRoleChange(
  client: PoolClient,
  req: Request,
  res: Response,
  from: string,
  to: string,
): Promise<void> {
  return insertEntry(client, req, res, 200, `Роль змінено: ${from} → ${to}`);
}

// Ніколи не кидає помилку: збій журналу не має змінювати відповідь клієнтові.
export async function recordDenial(
  req: Request,
  res: Response,
  status: number,
  reason: string,
): Promise<void> {
  try {
    await insertEntry(pool, req, res, status, reason);
  } catch (error) {
    console.error("Не вдалося записати в журнал:", error instanceof Error ? error.message : error);
  }
}

export async function listAudit(page: number) {
  const { rows } = await pool.query(
    `SELECT id, created_at AS "createdAt", user_id AS "userId", ip, method, path, status, reason
     FROM audit_log
     ORDER BY id DESC
     LIMIT $1 OFFSET $2`,
    [PAGE_SIZE, (page - 1) * PAGE_SIZE],
  );
  return rows;
}

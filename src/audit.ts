import type { Request, Response } from "express";
import { pool } from "./db.ts";
import type { UserRow } from "./db.ts";

// Без query-рядка; довгі сегменти (схожі на токени) приховуються. UUID має 36 символів.
function safePath(path: string): string {
  return path.replace(/[^/]{40,}/g, "***").slice(0, 200);
}

// Ніколи не кидає помилку: збій журналу не має змінювати відповідь клієнтові.
// Заголовки й тіло запиту не записуються.
export async function recordDenial(
  req: Request,
  res: Response,
  status: number,
  reason: string,
): Promise<void> {
  try {
    const user = res.locals.user as UserRow | undefined;
    await pool.query(
      `INSERT INTO audit_log (user_id, ip, method, path, status, reason)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [user?.id ?? null, req.ip ?? null, req.method, safePath(req.path), status, reason],
    );
  } catch (error) {
    console.error("Не вдалося записати в журнал:", error instanceof Error ? error.message : error);
  }
}

export async function listAudit() {
  const { rows } = await pool.query(
    `SELECT id, created_at AS "createdAt", user_id AS "userId", ip, method, path, status, reason
     FROM audit_log
     ORDER BY id DESC
     LIMIT 100`,
  );
  return rows;
}

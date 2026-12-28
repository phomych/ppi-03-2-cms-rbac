import express from "express";
import type { ErrorRequestHandler, Request, Response } from "express";
import { ipKeyGenerator, rateLimit } from "express-rate-limit";
import { articlesRouter } from "./articles.ts";
import { listAudit, recordDenial, recordRoleChange } from "./audit.ts";
import { changePassword, hashPassword, login, logout, rotateRefreshToken } from "./auth.ts";
import { pool, toPublicUser, transaction, USER_COLUMNS } from "./db.ts";
import type { UserRow } from "./db.ts";
import { authenticate, authorize, currentUser, forbidden, hasPermission } from "./rbac.ts";
import {
  HttpError,
  parseChangePassword,
  parseEmail,
  parseLogin,
  parsePage,
  parseProfile,
  parseRefreshToken,
  parseRegister,
  parseRole,
  parseUserId,
} from "./validation.ts";
import type { Role } from "./validation.ts";

function limitAttempts(limit: number, message: string, key?: (req: Request, res: Response) => string) {
  return rateLimit({
    windowMs: 15 * 60 * 1000,
    limit,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    handler: (req, res) => {
      res.status(429).json({ error: message });
      void recordDenial(req, res, 429, "Перевищено ліміт спроб");
    },
    ...(key && { keyGenerator: key }),
  });
}

const errorHandler: ErrorRequestHandler = (error, req, res, next) => {
  if (res.headersSent) {
    next(error);
    return;
  }
  if (error instanceof HttpError) {
    res.status(error.status).json({ error: error.message });
    // reason є у відмовах, які треба журналювати, зокрема в прихованих 404.
    // Запис робиться після відповіді, щоб її час не видавав приховану статтю.
    if (error.status === 401 || error.status === 403 || error.reason) {
      void recordDenial(req, res, error.status, error.reason ?? error.message);
    }
    return;
  }
  // Помилки express.json(): зламаний JSON, завелике тіло тощо.
  const status = (error as { status?: unknown } | null)?.status;
  if (typeof status === "number" && status >= 400 && status < 500) {
    res.status(400).json({ error: "Неправильний запит" });
    return;
  }
  console.error(error);
  res.status(500).json({ error: "Внутрішня помилка сервера" });
};

export function createApp() {
  const app = express();
  app.disable("x-powered-by");
  app.use((_req, res, next) => {
    res.set({ "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" });
    next();
  });
  // До загального парсера: у статей власний, більший ліміт тіла.
  app.use("/articles", articlesRouter());
  app.use(express.json({ limit: "10kb" }));

  // Створюються тут, щоб кожен застосунок у тестах мав власні лічильники.
  const registerLimiter = limitAttempts(20, "Забагато реєстрацій. Спробуйте пізніше");
  // IP разом з email: спроби однієї людини не блокують вхід іншим.
  const loginLimiter = limitAttempts(
    5,
    "Забагато спроб входу. Спробуйте пізніше",
    (req) => `${ipKeyGenerator(req.ip ?? "")} ${parseEmail(req.body?.email)}`,
  );
  // Без цього ліміту викрадений access token дає змогу підбирати пароль.
  const changePasswordLimiter = limitAttempts(
    5,
    "Забагато спроб змінити пароль. Спробуйте пізніше",
    (_req, res) => currentUser(res).id,
  );

  app.get("/health", (_req, res) => {
    res.json({ status: "ok" });
  });

  app.post("/auth/register", registerLimiter, async (req, res) => {
    const { email, password, bio, avatarUrl } = parseRegister(req.body);
    const { rows } = await pool.query<UserRow>(
      `INSERT INTO users (email, password_hash, bio, avatar_url)
       VALUES ($1, $2, $3, $4)
       ON CONFLICT (email) DO NOTHING
       RETURNING ${USER_COLUMNS}`,
      [email, await hashPassword(password), bio, avatarUrl],
    );
    const user = rows[0];
    if (!user) throw new HttpError(409, "Цей email уже зайнятий");
    res.status(201).json(toPublicUser(user));
  });

  app.post("/auth/login", loginLimiter, async (req, res) => {
    const { email, password } = parseLogin(req.body);
    const tokens = await login(email, password);
    if (!tokens) throw new HttpError(401, "Неправильний email або пароль");
    res.json(tokens);
  });

  app.post("/auth/refresh", async (req, res) => {
    const tokens = await rotateRefreshToken(parseRefreshToken(req.body));
    if (!tokens) throw new HttpError(401, "Недійсний refresh token");
    res.json(tokens);
  });

  app.post("/auth/logout", async (req, res) => {
    await logout(parseRefreshToken(req.body));
    res.status(204).end();
  });

  app.get("/auth/me", authenticate, (_req, res) => {
    res.json(toPublicUser(currentUser(res)));
  });

  app.put("/auth/profile", authenticate, async (req, res) => {
    const { bio, avatarUrl } = parseProfile(req.body);
    const { rows } = await pool.query<UserRow>(
      `UPDATE users SET bio = $1, avatar_url = $2 WHERE id = $3 RETURNING ${USER_COLUMNS}`,
      [bio, avatarUrl, currentUser(res).id],
    );
    const user = rows[0];
    if (!user) throw new HttpError(404, "Користувача не знайдено");
    res.json(toPublicUser(user));
  });

  app.post("/auth/change-password", authenticate, changePasswordLimiter, async (req, res) => {
    const { oldPassword, newPassword } = parseChangePassword(req.body);
    const changed = await changePassword(currentUser(res), oldPassword, newPassword);
    if (!changed) {
      throw new HttpError(400, "Неправильний поточний пароль", "Неправильний поточний пароль");
    }
    res.status(204).end();
  });

  app.get("/admin/users", authenticate, authorize("user:manage"), async (_req, res) => {
    const { rows } = await pool.query<UserRow>(
      `SELECT ${USER_COLUMNS} FROM users ORDER BY created_at, id`,
    );
    res.json(rows.map(toPublicUser));
  });

  app.patch("/admin/users/:id/role", authenticate, authorize("user:manage"), async (req, res) => {
    const id = parseUserId(req.params.id);
    const role = parseRole(req.body);
    const actorId = currentUser(res).id;
    if (id === actorId) throw new HttpError(403, "Не можна змінювати власну роль");

    const user = await transaction(async (client) => {
      // Обидва рядки блокуються: інакше два адміністратори можуть одночасно
      // забрати роль один в одного. Однаковий порядок не дає їм чекати взаємно.
      const { rows } = await client.query<{ id: string; role: Role }>(
        "SELECT id, role FROM users WHERE id = ANY($1::uuid[]) ORDER BY id FOR NO KEY UPDATE",
        [[actorId, id]],
      );
      const actor = rows.find((row) => row.id === actorId);
      const target = rows.find((row) => row.id === id);
      if (!actor || !hasPermission(actor.role, "user:manage")) throw forbidden("user:manage");
      if (!target) throw new HttpError(404, "Користувача не знайдено");

      const updated = await client.query<UserRow>(
        `UPDATE users SET role = $1 WHERE id = $2 RETURNING ${USER_COLUMNS}`,
        [role, id],
      );
      await recordRoleChange(client, req, res, target.role, role);
      return updated.rows[0]!;
    });
    res.json(toPublicUser(user));
  });

  app.get("/admin/audit", authenticate, authorize("audit:read"), async (req, res) => {
    res.json(await listAudit(parsePage(req.query.page)));
  });

  app.use((_req, res) => {
    res.status(404).json({ error: "Не знайдено" });
  });
  app.use(errorHandler);

  return app;
}

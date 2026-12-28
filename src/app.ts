import express from "express";
import type { ErrorRequestHandler, Request, RequestHandler, Response } from "express";
import { ipKeyGenerator, rateLimit } from "express-rate-limit";
import {
  changePassword,
  hashPassword,
  login,
  logout,
  rotateRefreshToken,
  verifyAccessToken,
} from "./auth.ts";
import { findUserById, pool, toPublicUser, USER_COLUMNS } from "./db.ts";
import type { UserRow } from "./db.ts";
import {
  HttpError,
  parseChangePassword,
  parseEmail,
  parseLogin,
  parseProfile,
  parseRefreshToken,
  parseRegister,
  parseRole,
  parseUserId,
} from "./validation.ts";

function currentUser(res: Response): UserRow {
  return res.locals.user as UserRow;
}

const requireAuth: RequestHandler = async (req, res, next) => {
  const token = /^Bearer (\S+)$/i.exec(req.headers.authorization ?? "")?.[1];
  const userId = token ? verifyAccessToken(token) : null;
  // Користувача й роль беремо з БД, щоб зміна ролі діяла одразу.
  const user = userId ? await findUserById(userId) : undefined;
  if (!user) throw new HttpError(401, "Потрібна авторизація");
  res.locals.user = user;
  next();
};

const requireAdmin: RequestHandler = (_req, res, next) => {
  if (currentUser(res).role !== "admin") throw new HttpError(403, "Недостатньо прав");
  next();
};

function limitAttempts(limit: number, message: string, key?: (req: Request, res: Response) => string) {
  return rateLimit({
    windowMs: 15 * 60 * 1000,
    limit,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    message: { error: message },
    ...(key && { keyGenerator: key }),
  });
}

const errorHandler: ErrorRequestHandler = (error, _req, res, next) => {
  if (res.headersSent) {
    next(error);
    return;
  }
  if (error instanceof HttpError) {
    res.status(error.status).json({ error: error.message });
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
    const { email, password, role, bio, avatarUrl } = parseRegister(req.body);
    const { rows } = await pool.query<UserRow>(
      `INSERT INTO users (email, password_hash, role, bio, avatar_url)
       VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (email) DO NOTHING
       RETURNING ${USER_COLUMNS}`,
      [email, await hashPassword(password), role, bio, avatarUrl],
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

  app.get("/auth/me", requireAuth, (_req, res) => {
    res.json(toPublicUser(currentUser(res)));
  });

  app.put("/auth/profile", requireAuth, async (req, res) => {
    const { bio, avatarUrl } = parseProfile(req.body);
    const { rows } = await pool.query<UserRow>(
      `UPDATE users SET bio = $1, avatar_url = $2 WHERE id = $3 RETURNING ${USER_COLUMNS}`,
      [bio, avatarUrl, currentUser(res).id],
    );
    const user = rows[0];
    if (!user) throw new HttpError(404, "Користувача не знайдено");
    res.json(toPublicUser(user));
  });

  app.post("/auth/change-password", requireAuth, changePasswordLimiter, async (req, res) => {
    const { oldPassword, newPassword } = parseChangePassword(req.body);
    const changed = await changePassword(currentUser(res), oldPassword, newPassword);
    if (!changed) throw new HttpError(400, "Неправильний поточний пароль");
    res.status(204).end();
  });

  app.use("/admin", requireAuth, requireAdmin);

  app.get("/admin/users", async (_req, res) => {
    const { rows } = await pool.query<UserRow>(
      `SELECT ${USER_COLUMNS} FROM users ORDER BY created_at, id`,
    );
    res.json(rows.map(toPublicUser));
  });

  app.patch("/admin/users/:id/role", async (req, res) => {
    const id = parseUserId(req.params.id);
    const role = parseRole(req.body);
    if (id === currentUser(res).id) throw new HttpError(403, "Не можна змінювати власну роль");
    const { rows } = await pool.query<UserRow>(
      `UPDATE users SET role = $1 WHERE id = $2 RETURNING ${USER_COLUMNS}`,
      [role, id],
    );
    const user = rows[0];
    if (!user) throw new HttpError(404, "Користувача не знайдено");
    res.json(toPublicUser(user));
  });

  app.use((_req, res) => {
    res.status(404).json({ error: "Не знайдено" });
  });
  app.use(errorHandler);

  return app;
}

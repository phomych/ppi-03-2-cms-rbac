# Сесії роботи з ШІ

Промпти й відповіді скопійовано без змін. Обидві сесії виконано окремо в Claude Sonnet 5.6. Тести й перевірку на запущеному сервісі виконав агент Claude Code (Opus 5.6).

| № | Завдання | Результат |
|---|---|---|
| 1 | Додати до сервісу з практичної 3.1 статті, ролі та журнал | `src/rbac.ts`, `src/articles.ts`, `src/audit.ts`, другий коміт |
| 2 | Аудит безпеки готового коду | 8 зауважень, усі перевірено запуском |

## Сесія 1. Ролі, статті, журнал

### Промпт

~~~~text
[РОЛЬ] Ти досвідчений Node.js/TypeScript розробник, який проєктує системи доступу.

[КОНТЕКСТ] Навчальна система управління статтями (CMS). Автентифікація вже готова, її код наведено нижче. Потрібно додати статті, ролі з дозволами та журнал спроб несанкціонованого доступу. Node.js 24, Express 5, TypeScript strict (erasableSyntaxOnly, імпорти з розширенням .ts), pg, PostgreSQL 16.

Матриця дозволів від викладача:

| Операція | admin | editor | author | reader |
|---|---|---|---|---|
| Читати опубліковані статті | так | так | так | так |
| Читати всі статті, включно з чернетками | так | так | тільки свої | ні |
| Створити статтю | так | так | так | ні |
| Редагувати статтю | так | так | тільки свою | ні |
| Публікувати статтю | так | так | ні | ні |
| Видалити статтю | так | ні | тільки свою чернетку | ні |
| Управляти користувачами | так | ні | ні | ні |

Домовленість про API (усі маршрути потребують access token, помилки мають вигляд { "error": "текст українською" }):

| Запит | Тіло | Успіх |
|---|---|---|
| GET /articles | | 200, масив статей, які роль може читати, нові спочатку |
| GET /articles/:id | | 200, стаття |
| POST /articles | title, content | 201, чернетка, автором стає поточний користувач |
| PUT /articles/:id | title, content (повна заміна) | 200, стаття |
| POST /articles/:id/publish | | 200, стаття (повторний виклик нічого не змінює) |
| DELETE /articles/:id | | 204 |
| GET /admin/users, PATCH /admin/users/:id/role | як зараз, додається роль editor | |
| GET /admin/audit | | 200, останні 100 записів журналу, нові спочатку, лише admin |

Стаття у відповіді: { id, authorId, title, content, status, createdAt, updatedAt, publishedAt }, status: draft або published.
Запис журналу у відповіді: { id, createdAt, userId, ip, method, path, status, reason }.

[ЗАВДАННЯ] Напиши зміни до наявного коду:
- db/init.sql і db/app-role.sql: таблиці articles та audit_log, права ролі cms_app;
- src/rbac.ts: матриця дозволів і middleware authorize(permission);
- src/articles.ts: маршрути статей;
- src/audit.ts: запис у журнал;
- src/app.ts, src/validation.ts та інші файли, які треба змінити.

[ВИМОГИ]
- Матриця дозволів описана даними в одному місці. У маршрутах немає перевірок на кшталт role === "admin".
- authenticate і authorize(permission): окремі middleware. Кожен маршрут, крім /auth і /health, проходить через обидва.
- Захист від IDOR: право «тільки свою» перевіряється за author_id у базі, а не за даними запиту.
- Стаття, яку роль не може бачити, дає 404, щоб не розкривати її існування. Стаття, яку можна бачити, але не можна змінити, дає 403.
- status, authorId та інші службові поля з тіла запиту не можуть вплинути на статтю.
- Перевірка прав і зміна не можуть розійтися через одночасні запити (наприклад, автор видаляє чернетку в ту мить, коли редактор її публікує).
- У журнал потрапляють усі відмови 401 і 403, а також 404 для прихованої статті. Помилка запису в журнал не змінює відповідь клієнтові. Токени й паролі в журнал не потрапляють.
- Редактора призначає лише адміністратор, під час реєстрації цю роль вибрати не можна.
- 400 для неправильних даних, 404 для невідомого або неправильного id.

[ОБМЕЖЕННЯ] SQL лише з параметрами. Без нових бібліотек. Наявна поведінка /auth не змінюється.

[ФОРМАТ ВІДПОВІДІ] Кожен змінений або новий файл повністю, в окремому блоці коду з назвою. Наприкінці короткий список рішень, які варто перевірити.

Наявний код:

db/init.sql
~~~
CREATE TABLE IF NOT EXISTS users (
  id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  email         text        NOT NULL UNIQUE CHECK (email = lower(email)),
  password_hash text        NOT NULL,
  role          text        NOT NULL DEFAULT 'reader'
                            CHECK (role IN ('author', 'reader', 'admin')),
  bio           text,
  avatar_url    text,
  created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS refresh_tokens (
  token_hash text        PRIMARY KEY,
  user_id    uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  expires_at timestamptz NOT NULL,
  -- заповнюється під час ротації; повторне пред'явлення означає крадіжку
  used_at    timestamptz
);

CREATE INDEX IF NOT EXISTS refresh_tokens_user_id_idx ON refresh_tokens (user_id);
~~~

db/app-role.sql
~~~
-- Застосунок працює під цією роллю, а не під суперкористувачем
\getenv app_password APP_DB_PASSWORD
CREATE ROLE cms_app LOGIN PASSWORD :'app_password';
GRANT SELECT, INSERT, UPDATE ON users TO cms_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON refresh_tokens TO cms_app;
~~~

src/db.ts
~~~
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
~~~

src/validation.ts
~~~
export const ROLES = ["author", "reader", "admin"] as const;
export type Role = (typeof ROLES)[number];

export class HttpError extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

const EMAIL_PATTERN = /^[a-z0-9._%+'-]+@(?:[a-z0-9-]+\.)+[a-z]{2,}$/i;
const BCRYPT_MAX_BYTES = 72;

function invalid(message: string): never {
  throw new HttpError(400, message);
}

function asObject(body: unknown): Record<string, unknown> {
  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    invalid("Тіло запиту має бути JSON-об'єктом");
  }
  return body as Record<string, unknown>;
}

// PostgreSQL не приймає нульовий символ у text, тому відхиляємо його тут.
function requireString(value: unknown, field: string): string {
  if (typeof value !== "string" || value === "" || value.includes("\0")) {
    invalid(`Поле ${field} обов'язкове і має бути рядком`);
  }
  return value;
}

export function parseEmail(value: unknown): string {
  const email = requireString(value, "email").trim();
  if (email.length > 254 || !EMAIL_PATTERN.test(email)) invalid("Неправильний формат email");
  return email.toLowerCase();
}

function parsePassword(value: unknown, field: string): string {
  const password = requireString(value, field);
  // bcrypt мовчки відкидає все після 72 байтів.
  if (Buffer.byteLength(password) > BCRYPT_MAX_BYTES) invalid("Пароль задовгий");
  return password;
}

export function parseNewPassword(value: unknown, field = "password"): string {
  const password = parsePassword(value, field);
  if (
    [...password].length < 8 ||
    !/\p{Lu}/u.test(password) ||
    !/\p{Ll}/u.test(password) ||
    !/\p{Nd}/u.test(password)
  ) {
    invalid("Пароль має містити щонайменше 8 символів, велику й малу літери та цифру");
  }
  return password;
}

function parseBio(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string" || value.includes("\0") || [...value].length > 1000) {
    invalid("bio має бути рядком до 1000 символів");
  }
  return value;
}

// Лише http(s), щоб не зберегти посилання на кшталт javascript:
function parseAvatarUrl(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (
    typeof value !== "string" ||
    value.includes("\0") ||
    value.length > 2048 ||
    !/^https?:\/\/\S+$/i.test(value) ||
    !URL.canParse(value)
  ) {
    invalid("avatarUrl має бути посиланням http або https");
  }
  return value;
}

export function parseRegister(body: unknown) {
  const data = asObject(body);
  const role = data.role === undefined ? "reader" : data.role;
  if (role !== "author" && role !== "reader") invalid("Роль має бути author або reader");
  return {
    email: parseEmail(data.email),
    password: parseNewPassword(data.password),
    role,
    bio: parseBio(data.bio),
    avatarUrl: parseAvatarUrl(data.avatarUrl),
  };
}

export function parseLogin(body: unknown) {
  const data = asObject(body);
  return {
    email: parseEmail(data.email),
    password: parsePassword(data.password, "password"),
  };
}

export function parseRefreshToken(body: unknown): string {
  return requireString(asObject(body).refreshToken, "refreshToken");
}

export function parseProfile(body: unknown) {
  const data = asObject(body);
  return { bio: parseBio(data.bio), avatarUrl: parseAvatarUrl(data.avatarUrl) };
}

export function parseChangePassword(body: unknown) {
  const data = asObject(body);
  return {
    oldPassword: parsePassword(data.oldPassword, "oldPassword"),
    newPassword: parseNewPassword(data.newPassword, "newPassword"),
  };
}

export function parseRole(body: unknown): Role {
  const value = asObject(body).role;
  const role = ROLES.find((item) => item === value);
  if (!role) invalid("Роль має бути author, reader або admin");
  return role;
}

export function parseUserId(value: unknown): string {
  const pattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  if (typeof value !== "string" || !pattern.test(value)) {
    throw new HttpError(404, "Користувача не знайдено");
  }
  return value.toLowerCase();
}
~~~

src/app.ts
~~~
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
~~~

Файл src/auth.ts експортує changePassword, hashPassword, login, logout, rotateRefreshToken, verifyAccessToken(token): string | null (id користувача). Файл src/server.ts створює першого адміністратора й запускає createApp(). Обидва змінювати не потрібно.
~~~~

### Відповідь ШІ (без змін)

~~~~markdown
Нижче зміни для статей, ролей і журналу. `src/auth.ts` і `src/server.ts` не змінюються. Код я не запускав і не компілював.

### db/init.sql
```sql
CREATE TABLE IF NOT EXISTS users (
  id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  email         text        NOT NULL UNIQUE CHECK (email = lower(email)),
  password_hash text        NOT NULL,
  role          text        NOT NULL DEFAULT 'reader'
                            CHECK (role IN ('admin', 'editor', 'author', 'reader')),
  bio           text,
  avatar_url    text,
  created_at    timestamptz NOT NULL DEFAULT now()
);

-- Для вже наявної таблиці: CREATE TABLE IF NOT EXISTS не оновлює обмеження.
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_role_check;
ALTER TABLE users ADD CONSTRAINT users_role_check
  CHECK (role IN ('admin', 'editor', 'author', 'reader'));

CREATE TABLE IF NOT EXISTS refresh_tokens (
  token_hash text        PRIMARY KEY,
  user_id    uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  expires_at timestamptz NOT NULL,
  -- заповнюється під час ротації; повторне пред'явлення означає крадіжку
  used_at    timestamptz
);

CREATE INDEX IF NOT EXISTS refresh_tokens_user_id_idx ON refresh_tokens (user_id);

CREATE TABLE IF NOT EXISTS articles (
  id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  author_id    uuid        NOT NULL REFERENCES users (id),
  title        text        NOT NULL CHECK (char_length(title) BETWEEN 1 AND 200),
  content      text        NOT NULL CHECK (char_length(content) BETWEEN 1 AND 50000),
  status       text        NOT NULL DEFAULT 'draft'
                           CHECK (status IN ('draft', 'published')),
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now(),
  published_at timestamptz,
  CHECK ((status = 'published') = (published_at IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS articles_created_at_idx ON articles (created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS articles_author_id_idx ON articles (author_id);

CREATE TABLE IF NOT EXISTS audit_log (
  id         bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  created_at timestamptz NOT NULL DEFAULT now(),
  user_id    uuid        REFERENCES users (id) ON DELETE SET NULL,
  ip         text,
  method     text        NOT NULL,
  path       text        NOT NULL,
  status     smallint    NOT NULL,
  reason     text        NOT NULL
);
```

### db/app-role.sql
```sql
-- Застосунок працює під цією роллю, а не під суперкористувачем
\getenv app_password APP_DB_PASSWORD
CREATE ROLE cms_app LOGIN PASSWORD :'app_password';
GRANT SELECT, INSERT, UPDATE ON users TO cms_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON refresh_tokens TO cms_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON articles TO cms_app;
-- Журнал лише доповнюється: застосунок не може змінити чи стерти записи.
GRANT SELECT, INSERT ON audit_log TO cms_app;
```

### src/db.ts
```ts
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
```

### src/rbac.ts
```ts
import type { RequestHandler, Response } from "express";
import { verifyAccessToken } from "./auth.ts";
import { ARTICLE_BY_ID, findUserById, pool } from "./db.ts";
import type { ArticleRow, UserRow } from "./db.ts";
import { HttpError, parseArticleId } from "./validation.ts";
import type { Role } from "./validation.ts";

export type Permission =
  | "article:read"
  | "article:create"
  | "article:update"
  | "article:publish"
  | "article:delete"
  | "user:manage"
  | "audit:read";

// На які ресурси поширюється дозвіл. Кілька значень об'єднуються через "або".
type Scope = "any" | "published" | "own" | "ownDraft";

// Єдине місце, де описано, хто що може.
const MATRIX: Record<Role, Partial<Record<Permission, readonly Scope[]>>> = {
  admin: {
    "article:read": ["any"],
    "article:create": ["any"],
    "article:update": ["any"],
    "article:publish": ["any"],
    "article:delete": ["any"],
    "user:manage": ["any"],
    "audit:read": ["any"],
  },
  editor: {
    "article:read": ["any"],
    "article:create": ["any"],
    "article:update": ["any"],
    "article:publish": ["any"],
  },
  author: {
    "article:read": ["published", "own"],
    "article:create": ["any"],
    "article:update": ["own"],
    "article:delete": ["ownDraft"],
  },
  reader: {
    "article:read": ["published"],
  },
};

const SCOPE_RULES: Record<Scope, (article: ArticleRow, userId: string) => boolean> = {
  any: () => true,
  published: (article) => article.status === "published",
  own: (article, userId) => article.authorId === userId,
  ownDraft: (article, userId) => article.authorId === userId && article.status === "draft",
};

function scopesOf(role: Role, permission: Permission): readonly Scope[] {
  return MATRIX[role][permission] ?? [];
}

export function hasPermission(role: Role, permission: Permission): boolean {
  return scopesOf(role, permission).length > 0;
}

// Прапорці для фільтра списку в SQL: any, published, own, ownDraft.
export function scopeFlags(role: Role, permission: Permission): boolean[] {
  const scopes = scopesOf(role, permission);
  return (["any", "published", "own", "ownDraft"] as const).map((scope) => scopes.includes(scope));
}

export function forbidden(permission: Permission): HttpError {
  return new HttpError(403, "Недостатньо прав", `Немає дозволу ${permission}`);
}

// Невидима стаття дає 404, видима без права на дію дає 403.
export function assertArticleAccess(
  user: { id: string; role: Role },
  permission: Permission,
  article: ArticleRow | undefined,
): asserts article is ArticleRow {
  const allows = (wanted: Permission, target: ArticleRow) =>
    scopesOf(user.role, wanted).some((scope) => SCOPE_RULES[scope](target, user.id));

  if (!article) throw new HttpError(404, "Статтю не знайдено");
  if (!allows("article:read", article)) {
    throw new HttpError(404, "Статтю не знайдено", "Спроба доступу до прихованої статті");
  }
  if (!allows(permission, article)) throw forbidden(permission);
}

export function currentUser(res: Response): UserRow {
  return res.locals.user as UserRow;
}

export const authenticate: RequestHandler = async (req, res, next) => {
  const token = /^Bearer (\S+)$/i.exec(req.headers.authorization ?? "")?.[1];
  const userId = token ? verifyAccessToken(token) : null;
  // Користувача й роль беремо з БД, щоб зміна ролі діяла одразу.
  const user = userId ? await findUserById(userId) : undefined;
  if (!user) throw new HttpError(401, "Потрібна авторизація");
  res.locals.user = user;
  next();
};

// Перевіряє, чи має роль дозвіл узагалі. Права на конкретну статтю
// перевіряє assertArticleAccess за даними з БД.
export function authorize(permission: Permission): RequestHandler {
  return async (req, res, next) => {
    const user = currentUser(res);
    if (!hasPermission(user.role, permission)) {
      // Навіть без дозволу не можна відповісти 403 на приховану статтю.
      if (permission.startsWith("article:") && req.params.id !== undefined) {
        const { rows } = await pool.query<ArticleRow>(ARTICLE_BY_ID, [
          parseArticleId(req.params.id),
        ]);
        assertArticleAccess(user, permission, rows[0]);
      }
      throw forbidden(permission);
    }
    next();
  };
}
```

### src/articles.ts
```ts
import express, { Router } from "express";
import type { PoolClient } from "pg";
import { ARTICLE_BY_ID, ARTICLE_COLUMNS, pool, transaction } from "./db.ts";
import type { ArticleRow, UserRow } from "./db.ts";
import {
  assertArticleAccess,
  authenticate,
  authorize,
  currentUser,
  forbidden,
  hasPermission,
  scopeFlags,
} from "./rbac.ts";
import type { Permission } from "./rbac.ts";
import { HttpError, parseArticle, parseArticleId } from "./validation.ts";
import type { Role } from "./validation.ts";

// Блокує рядок користувача до COMMIT, щоб роль не змінилася під час операції.
async function lockRole(client: PoolClient, userId: string): Promise<Role> {
  const { rows } = await client.query<{ role: Role }>(
    "SELECT role FROM users WHERE id = $1 FOR SHARE",
    [userId],
  );
  const role = rows[0]?.role;
  if (!role) throw new HttpError(401, "Потрібна авторизація");
  return role;
}

// Перевірка прав і зміна відбуваються в одній транзакції над заблокованим рядком.
function changeArticle<T>(
  user: UserRow,
  rawId: unknown,
  permission: Permission,
  work: (client: PoolClient, article: ArticleRow) => Promise<T>,
): Promise<T> {
  const id = parseArticleId(rawId);
  return transaction(async (client) => {
    const role = await lockRole(client, user.id);
    const { rows } = await client.query<ArticleRow>(`${ARTICLE_BY_ID} FOR UPDATE`, [id]);
    const article = rows[0];
    assertArticleAccess({ id: user.id, role }, permission, article);
    return work(client, article);
  });
}

export function articlesRouter() {
  const router = Router();
  // Статті більші за решту запитів. Тіло читається лише після перевірки прав.
  const articleBody = express.json({ limit: "400kb" });

  router.get("/", authenticate, authorize("article:read"), async (_req, res) => {
    const user = currentUser(res);
    const { rows } = await pool.query<ArticleRow>(
      `SELECT ${ARTICLE_COLUMNS} FROM articles
       WHERE $1::boolean
          OR ($2::boolean AND status = 'published')
          OR ($3::boolean AND author_id = $5)
          OR ($4::boolean AND author_id = $5 AND status = 'draft')
       ORDER BY created_at DESC, id DESC`,
      [...scopeFlags(user.role, "article:read"), user.id],
    );
    res.json(rows);
  });

  router.get("/:id", authenticate, authorize("article:read"), async (req, res) => {
    const id = parseArticleId(req.params.id);
    const { rows } = await pool.query<ArticleRow>(ARTICLE_BY_ID, [id]);
    const article = rows[0];
    assertArticleAccess(currentUser(res), "article:read", article);
    res.json(article);
  });

  router.post("/", authenticate, authorize("article:create"), articleBody, async (req, res) => {
    const { title, content } = parseArticle(req.body);
    const userId = currentUser(res).id;
    const article = await transaction(async (client) => {
      const role = await lockRole(client, userId);
      if (!hasPermission(role, "article:create")) throw forbidden("article:create");
      const { rows } = await client.query<ArticleRow>(
        `INSERT INTO articles (author_id, title, content)
         VALUES ($1, $2, $3)
         RETURNING ${ARTICLE_COLUMNS}`,
        [userId, title, content],
      );
      return rows[0];
    });
    res.status(201).json(article);
  });

  router.put("/:id", authenticate, authorize("article:update"), articleBody, async (req, res) => {
    const { title, content } = parseArticle(req.body);
    const updated = await changeArticle(
      currentUser(res),
      req.params.id,
      "article:update",
      async (client, article) => {
        const { rows } = await client.query<ArticleRow>(
          `UPDATE articles SET title = $1, content = $2, updated_at = now()
           WHERE id = $3
           RETURNING ${ARTICLE_COLUMNS}`,
          [title, content, article.id],
        );
        return rows[0];
      },
    );
    res.json(updated);
  });

  router.post("/:id/publish", authenticate, authorize("article:publish"), async (req, res) => {
    const published = await changeArticle(
      currentUser(res),
      req.params.id,
      "article:publish",
      async (client, article) => {
        if (article.status === "published") return article;
        const { rows } = await client.query<ArticleRow>(
          `UPDATE articles SET status = 'published', published_at = now(), updated_at = now()
           WHERE id = $1
           RETURNING ${ARTICLE_COLUMNS}`,
          [article.id],
        );
        return rows[0];
      },
    );
    res.json(published);
  });

  router.delete("/:id", authenticate, authorize("article:delete"), async (req, res) => {
    await changeArticle(currentUser(res), req.params.id, "article:delete", async (client, article) => {
      await client.query("DELETE FROM articles WHERE id = $1", [article.id]);
    });
    res.status(204).end();
  });

  return router;
}
```

### src/audit.ts
```ts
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
```

### src/validation.ts
```ts
export const ROLES = ["admin", "editor", "author", "reader"] as const;
export type Role = (typeof ROLES)[number];

export class HttpError extends Error {
  status: number;
  // Причина для журналу. Не повинна містити даних із запиту.
  reason: string | undefined;

  constructor(status: number, message: string, reason?: string) {
    super(message);
    this.status = status;
    this.reason = reason;
  }
}

const EMAIL_PATTERN = /^[a-z0-9._%+'-]+@(?:[a-z0-9-]+\.)+[a-z]{2,}$/i;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const BCRYPT_MAX_BYTES = 72;

function invalid(message: string): never {
  throw new HttpError(400, message);
}

function asObject(body: unknown): Record<string, unknown> {
  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    invalid("Тіло запиту має бути JSON-об'єктом");
  }
  return body as Record<string, unknown>;
}

// PostgreSQL не приймає нульовий символ у text, тому відхиляємо його тут.
function requireString(value: unknown, field: string): string {
  if (typeof value !== "string" || value === "" || value.includes("\0")) {
    invalid(`Поле ${field} обов'язкове і має бути рядком`);
  }
  return value;
}

export function parseEmail(value: unknown): string {
  const email = requireString(value, "email").trim();
  if (email.length > 254 || !EMAIL_PATTERN.test(email)) invalid("Неправильний формат email");
  return email.toLowerCase();
}

function parsePassword(value: unknown, field: string): string {
  const password = requireString(value, field);
  // bcrypt мовчки відкидає все після 72 байтів.
  if (Buffer.byteLength(password) > BCRYPT_MAX_BYTES) invalid("Пароль задовгий");
  return password;
}

export function parseNewPassword(value: unknown, field = "password"): string {
  const password = parsePassword(value, field);
  if (
    [...password].length < 8 ||
    !/\p{Lu}/u.test(password) ||
    !/\p{Ll}/u.test(password) ||
    !/\p{Nd}/u.test(password)
  ) {
    invalid("Пароль має містити щонайменше 8 символів, велику й малу літери та цифру");
  }
  return password;
}

function parseBio(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string" || value.includes("\0") || [...value].length > 1000) {
    invalid("bio має бути рядком до 1000 символів");
  }
  return value;
}

// Лише http(s), щоб не зберегти посилання на кшталт javascript:
function parseAvatarUrl(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (
    typeof value !== "string" ||
    value.includes("\0") ||
    value.length > 2048 ||
    !/^https?:\/\/\S+$/i.test(value) ||
    !URL.canParse(value)
  ) {
    invalid("avatarUrl має бути посиланням http або https");
  }
  return value;
}

export function parseRegister(body: unknown) {
  const data = asObject(body);
  const role = data.role === undefined ? "reader" : data.role;
  if (role !== "author" && role !== "reader") invalid("Роль має бути author або reader");
  return {
    email: parseEmail(data.email),
    password: parseNewPassword(data.password),
    role,
    bio: parseBio(data.bio),
    avatarUrl: parseAvatarUrl(data.avatarUrl),
  };
}

export function parseLogin(body: unknown) {
  const data = asObject(body);
  return {
    email: parseEmail(data.email),
    password: parsePassword(data.password, "password"),
  };
}

export function parseRefreshToken(body: unknown): string {
  return requireString(asObject(body).refreshToken, "refreshToken");
}

export function parseProfile(body: unknown) {
  const data = asObject(body);
  return { bio: parseBio(data.bio), avatarUrl: parseAvatarUrl(data.avatarUrl) };
}

export function parseChangePassword(body: unknown) {
  const data = asObject(body);
  return {
    oldPassword: parsePassword(data.oldPassword, "oldPassword"),
    newPassword: parseNewPassword(data.newPassword, "newPassword"),
  };
}

export function parseRole(body: unknown): Role {
  const value = asObject(body).role;
  const role = ROLES.find((item) => item === value);
  if (!role) invalid("Роль має бути admin, editor, author або reader");
  return role;
}

function requireText(value: unknown, field: string, maxLength: number): string {
  const text = requireString(value, field);
  if (text.trim() === "" || [...text].length > maxLength) {
    invalid(`Поле ${field} не може бути порожнім чи довшим за ${maxLength} символів`);
  }
  return text;
}

// Повертає лише title і content: службові поля з тіла відкидаються.
export function parseArticle(body: unknown) {
  const data = asObject(body);
  return {
    title: requireText(data.title, "title", 200),
    content: requireText(data.content, "content", 50_000),
  };
}

function parseId(value: unknown, notFoundMessage: string): string {
  if (typeof value !== "string" || !UUID_PATTERN.test(value)) {
    throw new HttpError(404, notFoundMessage);
  }
  return value.toLowerCase();
}

export function parseUserId(value: unknown): string {
  return parseId(value, "Користувача не знайдено");
}

export function parseArticleId(value: unknown): string {
  return parseId(value, "Статтю не знайдено");
}
```

### src/app.ts
```ts
import express from "express";
import type { ErrorRequestHandler, Request, Response } from "express";
import { ipKeyGenerator, rateLimit } from "express-rate-limit";
import { articlesRouter } from "./articles.ts";
import { listAudit, recordDenial } from "./audit.ts";
import { changePassword, hashPassword, login, logout, rotateRefreshToken } from "./auth.ts";
import { pool, toPublicUser, USER_COLUMNS } from "./db.ts";
import type { UserRow } from "./db.ts";
import { authenticate, authorize, currentUser } from "./rbac.ts";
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

const errorHandler: ErrorRequestHandler = async (error, req, res, next) => {
  if (res.headersSent) {
    next(error);
    return;
  }
  if (error instanceof HttpError) {
    // reason є у відмовах, які треба журналювати, зокрема в прихованих 404.
    if (error.status === 401 || error.status === 403 || error.reason) {
      await recordDenial(req, res, error.status, error.reason ?? error.message);
    }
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
    if (!changed) throw new HttpError(400, "Неправильний поточний пароль");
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
    if (id === currentUser(res).id) throw new HttpError(403, "Не можна змінювати власну роль");
    const { rows } = await pool.query<UserRow>(
      `UPDATE users SET role = $1 WHERE id = $2 RETURNING ${USER_COLUMNS}`,
      [role, id],
    );
    const user = rows[0];
    if (!user) throw new HttpError(404, "Користувача не знайдено");
    res.json(toPublicUser(user));
  });

  app.get("/admin/audit", authenticate, authorize("audit:read"), async (_req, res) => {
    res.json(await listAudit());
  });

  app.use((_req, res) => {
    res.status(404).json({ error: "Не знайдено" });
  });
  app.use(errorHandler);

  return app;
}
```

### Рішення, які варто перевірити

1. **Автор редагує свою опубліковану статтю.** Матриця це дозволяє ("тільки свою"), тому зміни з'являються без перевірки редактором. Якщо це небажано, потрібен окремий scope `ownDraft` для `article:update`.
2. **404 має пріоритет над 403.** Reader, який редагує чужу чернетку, отримує 404. Editor, який видаляє неіснуючу статтю, теж отримує 404, а наявну 403.
3. **Наявна база.** Якщо скрипти з `db/` запускаються лише під час створення тому Docker, виконайте вручну `init.sql` і два нові `GRANT`. Увесь `app-role.sql` повторно не запуститься, бо роль уже існує.
4. **Обсяг журналу.** Невдалі входи й анонімні 401 теж записуються, без обмеження частоти. Відповіді 429 не записуються. Для реальної системи потрібне очищення старих записів.
5. **Ліміти статей** (заголовок 200 символів, текст 50 000, тіло 400 КБ) я обрав сам.
6. **Одночасна зміна ролей.** Операції зі статтями блокують роль користувача, а `/admin` ні. Два адміністратори, які одночасно понижують один одного, можуть залишити систему без адміністратора.
~~~~

### Що прийнято

Код скомпілювався з першого разу й пройшов усі перевірки за таблицею викладача, тому потрапив у коміт без змін. Найважливіше:

- усі дозволи описано однією таблицею `MATRIX`, у маршрутах перевірок ролі немає;
- право «тільки свою» перевіряється за автором статті в базі;
- перевірка прав і зміна статті виконуються в одній транзакції, тому автор не видалить чернетку, яку саме публікує редактор;
- роль бази може лише додавати записи в журнал, але не змінювати їх.

## Сесія 2. Аудит безпеки

### Промпт

~~~~text
[РОЛЬ] Ти фахівець з безпеки вебзастосунків, який проводить аудит системи доступу.

[КОНТЕКСТ] Навчальна CMS: Node.js 24, TypeScript, Express 5, PostgreSQL 16. Чотири ролі: admin, editor, author, reader. Сервіс запускається одним екземпляром у Docker і доступний лише на 127.0.0.1. Автентифікацію (bcrypt, JWT на 15 хвилин, refresh token, ліміти входу) вже перевірено окремим аудитом, повторювати його не треба.

Матриця дозволів від викладача, змінювати її не можна:

| Операція | admin | editor | author | reader |
|---|---|---|---|---|
| Читати опубліковані статті | так | так | так | так |
| Читати всі статті, включно з чернетками | так | так | тільки свої | ні |
| Створити статтю | так | так | так | ні |
| Редагувати статтю | так | так | тільки свою | ні |
| Публікувати статтю | так | так | ні | ні |
| Видалити статтю | так | ні | тільки свою чернетку | ні |
| Управляти користувачами | так | ні | ні | ні |

Стаття, яку роль не може бачити, навмисно дає 404, а не 403.

[ЗАВДАННЯ] Знайди вразливості та слабкі місця в коді нижче. Окремо перевір:
1. IDOR: чи можна прочитати або змінити чужу статтю, підставивши її id.
2. Підвищення привілеїв: через реєстрацію, профіль, тіло запиту, токен, зміну ролей.
3. Відповідність коду матриці: зайві або пропущені права.
4. Маршрути, які можуть лишитися без перевірки.
5. Одночасні запити: перевірка прав окремо від дії.
6. Непрямий витік: чи видно існування чужої чернетки за кодом відповіді, текстом помилки, часом або списком.
7. Журнал: чи повний він, чи можна його обійти, підробити, переповнити, чи не потрапляють туди секрети.
8. SQL-ін'єкції та збережений XSS у тексті статті.
9. Права ролі бази даних.

db/init.sql
~~~
CREATE TABLE IF NOT EXISTS users (
  id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  email         text        NOT NULL UNIQUE CHECK (email = lower(email)),
  password_hash text        NOT NULL,
  role          text        NOT NULL DEFAULT 'reader'
                            CHECK (role IN ('admin', 'editor', 'author', 'reader')),
  bio           text,
  avatar_url    text,
  created_at    timestamptz NOT NULL DEFAULT now()
);

-- Для вже наявної таблиці: CREATE TABLE IF NOT EXISTS не оновлює обмеження.
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_role_check;
ALTER TABLE users ADD CONSTRAINT users_role_check
  CHECK (role IN ('admin', 'editor', 'author', 'reader'));

CREATE TABLE IF NOT EXISTS refresh_tokens (
  token_hash text        PRIMARY KEY,
  user_id    uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  expires_at timestamptz NOT NULL,
  -- заповнюється під час ротації; повторне пред'явлення означає крадіжку
  used_at    timestamptz
);

CREATE INDEX IF NOT EXISTS refresh_tokens_user_id_idx ON refresh_tokens (user_id);

CREATE TABLE IF NOT EXISTS articles (
  id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  author_id    uuid        NOT NULL REFERENCES users (id),
  title        text        NOT NULL CHECK (char_length(title) BETWEEN 1 AND 200),
  content      text        NOT NULL CHECK (char_length(content) BETWEEN 1 AND 50000),
  status       text        NOT NULL DEFAULT 'draft'
                           CHECK (status IN ('draft', 'published')),
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now(),
  published_at timestamptz,
  CHECK ((status = 'published') = (published_at IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS articles_created_at_idx ON articles (created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS articles_author_id_idx ON articles (author_id);

CREATE TABLE IF NOT EXISTS audit_log (
  id         bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  created_at timestamptz NOT NULL DEFAULT now(),
  user_id    uuid        REFERENCES users (id) ON DELETE SET NULL,
  ip         text,
  method     text        NOT NULL,
  path       text        NOT NULL,
  status     smallint    NOT NULL,
  reason     text        NOT NULL
);
~~~

db/app-role.sql
~~~
-- Застосунок працює під цією роллю, а не під суперкористувачем
\getenv app_password APP_DB_PASSWORD
CREATE ROLE cms_app LOGIN PASSWORD :'app_password';
GRANT SELECT, INSERT, UPDATE ON users TO cms_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON refresh_tokens TO cms_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON articles TO cms_app;
-- Журнал лише доповнюється: застосунок не може змінити чи стерти записи.
GRANT SELECT, INSERT ON audit_log TO cms_app;
~~~

src/rbac.ts
~~~
import type { RequestHandler, Response } from "express";
import { verifyAccessToken } from "./auth.ts";
import { ARTICLE_BY_ID, findUserById, pool } from "./db.ts";
import type { ArticleRow, UserRow } from "./db.ts";
import { HttpError, parseArticleId } from "./validation.ts";
import type { Role } from "./validation.ts";

export type Permission =
  | "article:read"
  | "article:create"
  | "article:update"
  | "article:publish"
  | "article:delete"
  | "user:manage"
  | "audit:read";

// На які ресурси поширюється дозвіл. Кілька значень об'єднуються через "або".
type Scope = "any" | "published" | "own" | "ownDraft";

// Єдине місце, де описано, хто що може.
const MATRIX: Record<Role, Partial<Record<Permission, readonly Scope[]>>> = {
  admin: {
    "article:read": ["any"],
    "article:create": ["any"],
    "article:update": ["any"],
    "article:publish": ["any"],
    "article:delete": ["any"],
    "user:manage": ["any"],
    "audit:read": ["any"],
  },
  editor: {
    "article:read": ["any"],
    "article:create": ["any"],
    "article:update": ["any"],
    "article:publish": ["any"],
  },
  author: {
    "article:read": ["published", "own"],
    "article:create": ["any"],
    "article:update": ["own"],
    "article:delete": ["ownDraft"],
  },
  reader: {
    "article:read": ["published"],
  },
};

const SCOPE_RULES: Record<Scope, (article: ArticleRow, userId: string) => boolean> = {
  any: () => true,
  published: (article) => article.status === "published",
  own: (article, userId) => article.authorId === userId,
  ownDraft: (article, userId) => article.authorId === userId && article.status === "draft",
};

function scopesOf(role: Role, permission: Permission): readonly Scope[] {
  return MATRIX[role][permission] ?? [];
}

export function hasPermission(role: Role, permission: Permission): boolean {
  return scopesOf(role, permission).length > 0;
}

// Прапорці для фільтра списку в SQL: any, published, own, ownDraft.
export function scopeFlags(role: Role, permission: Permission): boolean[] {
  const scopes = scopesOf(role, permission);
  return (["any", "published", "own", "ownDraft"] as const).map((scope) => scopes.includes(scope));
}

export function forbidden(permission: Permission): HttpError {
  return new HttpError(403, "Недостатньо прав", `Немає дозволу ${permission}`);
}

// Невидима стаття дає 404, видима без права на дію дає 403.
export function assertArticleAccess(
  user: { id: string; role: Role },
  permission: Permission,
  article: ArticleRow | undefined,
): asserts article is ArticleRow {
  const allows = (wanted: Permission, target: ArticleRow) =>
    scopesOf(user.role, wanted).some((scope) => SCOPE_RULES[scope](target, user.id));

  if (!article) throw new HttpError(404, "Статтю не знайдено");
  if (!allows("article:read", article)) {
    throw new HttpError(404, "Статтю не знайдено", "Спроба доступу до прихованої статті");
  }
  if (!allows(permission, article)) throw forbidden(permission);
}

export function currentUser(res: Response): UserRow {
  return res.locals.user as UserRow;
}

export const authenticate: RequestHandler = async (req, res, next) => {
  const token = /^Bearer (\S+)$/i.exec(req.headers.authorization ?? "")?.[1];
  const userId = token ? verifyAccessToken(token) : null;
  // Користувача й роль беремо з БД, щоб зміна ролі діяла одразу.
  const user = userId ? await findUserById(userId) : undefined;
  if (!user) throw new HttpError(401, "Потрібна авторизація");
  res.locals.user = user;
  next();
};

// Перевіряє, чи має роль дозвіл узагалі. Права на конкретну статтю
// перевіряє assertArticleAccess за даними з БД.
export function authorize(permission: Permission): RequestHandler {
  return async (req, res, next) => {
    const user = currentUser(res);
    if (!hasPermission(user.role, permission)) {
      // Навіть без дозволу не можна відповісти 403 на приховану статтю.
      if (permission.startsWith("article:") && req.params.id !== undefined) {
        const { rows } = await pool.query<ArticleRow>(ARTICLE_BY_ID, [
          parseArticleId(req.params.id),
        ]);
        assertArticleAccess(user, permission, rows[0]);
      }
      throw forbidden(permission);
    }
    next();
  };
}
~~~

src/articles.ts
~~~
import express, { Router } from "express";
import type { PoolClient } from "pg";
import { ARTICLE_BY_ID, ARTICLE_COLUMNS, pool, transaction } from "./db.ts";
import type { ArticleRow, UserRow } from "./db.ts";
import {
  assertArticleAccess,
  authenticate,
  authorize,
  currentUser,
  forbidden,
  hasPermission,
  scopeFlags,
} from "./rbac.ts";
import type { Permission } from "./rbac.ts";
import { HttpError, parseArticle, parseArticleId } from "./validation.ts";
import type { Role } from "./validation.ts";

// Блокує рядок користувача до COMMIT, щоб роль не змінилася під час операції.
async function lockRole(client: PoolClient, userId: string): Promise<Role> {
  const { rows } = await client.query<{ role: Role }>(
    "SELECT role FROM users WHERE id = $1 FOR SHARE",
    [userId],
  );
  const role = rows[0]?.role;
  if (!role) throw new HttpError(401, "Потрібна авторизація");
  return role;
}

// Перевірка прав і зміна відбуваються в одній транзакції над заблокованим рядком.
function changeArticle<T>(
  user: UserRow,
  rawId: unknown,
  permission: Permission,
  work: (client: PoolClient, article: ArticleRow) => Promise<T>,
): Promise<T> {
  const id = parseArticleId(rawId);
  return transaction(async (client) => {
    const role = await lockRole(client, user.id);
    const { rows } = await client.query<ArticleRow>(`${ARTICLE_BY_ID} FOR UPDATE`, [id]);
    const article = rows[0];
    assertArticleAccess({ id: user.id, role }, permission, article);
    return work(client, article);
  });
}

export function articlesRouter() {
  const router = Router();
  // Статті більші за решту запитів. Тіло читається лише після перевірки прав.
  const articleBody = express.json({ limit: "400kb" });

  router.get("/", authenticate, authorize("article:read"), async (_req, res) => {
    const user = currentUser(res);
    const { rows } = await pool.query<ArticleRow>(
      `SELECT ${ARTICLE_COLUMNS} FROM articles
       WHERE $1::boolean
          OR ($2::boolean AND status = 'published')
          OR ($3::boolean AND author_id = $5)
          OR ($4::boolean AND author_id = $5 AND status = 'draft')
       ORDER BY created_at DESC, id DESC`,
      [...scopeFlags(user.role, "article:read"), user.id],
    );
    res.json(rows);
  });

  router.get("/:id", authenticate, authorize("article:read"), async (req, res) => {
    const id = parseArticleId(req.params.id);
    const { rows } = await pool.query<ArticleRow>(ARTICLE_BY_ID, [id]);
    const article = rows[0];
    assertArticleAccess(currentUser(res), "article:read", article);
    res.json(article);
  });

  router.post("/", authenticate, authorize("article:create"), articleBody, async (req, res) => {
    const { title, content } = parseArticle(req.body);
    const userId = currentUser(res).id;
    const article = await transaction(async (client) => {
      const role = await lockRole(client, userId);
      if (!hasPermission(role, "article:create")) throw forbidden("article:create");
      const { rows } = await client.query<ArticleRow>(
        `INSERT INTO articles (author_id, title, content)
         VALUES ($1, $2, $3)
         RETURNING ${ARTICLE_COLUMNS}`,
        [userId, title, content],
      );
      return rows[0];
    });
    res.status(201).json(article);
  });

  router.put("/:id", authenticate, authorize("article:update"), articleBody, async (req, res) => {
    const { title, content } = parseArticle(req.body);
    const updated = await changeArticle(
      currentUser(res),
      req.params.id,
      "article:update",
      async (client, article) => {
        const { rows } = await client.query<ArticleRow>(
          `UPDATE articles SET title = $1, content = $2, updated_at = now()
           WHERE id = $3
           RETURNING ${ARTICLE_COLUMNS}`,
          [title, content, article.id],
        );
        return rows[0];
      },
    );
    res.json(updated);
  });

  router.post("/:id/publish", authenticate, authorize("article:publish"), async (req, res) => {
    const published = await changeArticle(
      currentUser(res),
      req.params.id,
      "article:publish",
      async (client, article) => {
        if (article.status === "published") return article;
        const { rows } = await client.query<ArticleRow>(
          `UPDATE articles SET status = 'published', published_at = now(), updated_at = now()
           WHERE id = $1
           RETURNING ${ARTICLE_COLUMNS}`,
          [article.id],
        );
        return rows[0];
      },
    );
    res.json(published);
  });

  router.delete("/:id", authenticate, authorize("article:delete"), async (req, res) => {
    await changeArticle(currentUser(res), req.params.id, "article:delete", async (client, article) => {
      await client.query("DELETE FROM articles WHERE id = $1", [article.id]);
    });
    res.status(204).end();
  });

  return router;
}
~~~

src/audit.ts
~~~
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
~~~

src/app.ts
~~~
import express from "express";
import type { ErrorRequestHandler, Request, Response } from "express";
import { ipKeyGenerator, rateLimit } from "express-rate-limit";
import { articlesRouter } from "./articles.ts";
import { listAudit, recordDenial } from "./audit.ts";
import { changePassword, hashPassword, login, logout, rotateRefreshToken } from "./auth.ts";
import { pool, toPublicUser, USER_COLUMNS } from "./db.ts";
import type { UserRow } from "./db.ts";
import { authenticate, authorize, currentUser } from "./rbac.ts";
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

const errorHandler: ErrorRequestHandler = async (error, req, res, next) => {
  if (res.headersSent) {
    next(error);
    return;
  }
  if (error instanceof HttpError) {
    // reason є у відмовах, які треба журналювати, зокрема в прихованих 404.
    if (error.status === 401 || error.status === 403 || error.reason) {
      await recordDenial(req, res, error.status, error.reason ?? error.message);
    }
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
    if (!changed) throw new HttpError(400, "Неправильний поточний пароль");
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
    if (id === currentUser(res).id) throw new HttpError(403, "Не можна змінювати власну роль");
    const { rows } = await pool.query<UserRow>(
      `UPDATE users SET role = $1 WHERE id = $2 RETURNING ${USER_COLUMNS}`,
      [role, id],
    );
    const user = rows[0];
    if (!user) throw new HttpError(404, "Користувача не знайдено");
    res.json(toPublicUser(user));
  });

  app.get("/admin/audit", authenticate, authorize("audit:read"), async (_req, res) => {
    res.json(await listAudit());
  });

  app.use((_req, res) => {
    res.status(404).json({ error: "Не знайдено" });
  });
  app.use(errorHandler);

  return app;
}
~~~

src/validation.ts
~~~
export const ROLES = ["admin", "editor", "author", "reader"] as const;
export type Role = (typeof ROLES)[number];

export class HttpError extends Error {
  status: number;
  // Причина для журналу. Не повинна містити даних із запиту.
  reason: string | undefined;

  constructor(status: number, message: string, reason?: string) {
    super(message);
    this.status = status;
    this.reason = reason;
  }
}

const EMAIL_PATTERN = /^[a-z0-9._%+'-]+@(?:[a-z0-9-]+\.)+[a-z]{2,}$/i;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const BCRYPT_MAX_BYTES = 72;

function invalid(message: string): never {
  throw new HttpError(400, message);
}

function asObject(body: unknown): Record<string, unknown> {
  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    invalid("Тіло запиту має бути JSON-об'єктом");
  }
  return body as Record<string, unknown>;
}

// PostgreSQL не приймає нульовий символ у text, тому відхиляємо його тут.
function requireString(value: unknown, field: string): string {
  if (typeof value !== "string" || value === "" || value.includes("\0")) {
    invalid(`Поле ${field} обов'язкове і має бути рядком`);
  }
  return value;
}

export function parseEmail(value: unknown): string {
  const email = requireString(value, "email").trim();
  if (email.length > 254 || !EMAIL_PATTERN.test(email)) invalid("Неправильний формат email");
  return email.toLowerCase();
}

function parsePassword(value: unknown, field: string): string {
  const password = requireString(value, field);
  // bcrypt мовчки відкидає все після 72 байтів.
  if (Buffer.byteLength(password) > BCRYPT_MAX_BYTES) invalid("Пароль задовгий");
  return password;
}

export function parseNewPassword(value: unknown, field = "password"): string {
  const password = parsePassword(value, field);
  if (
    [...password].length < 8 ||
    !/\p{Lu}/u.test(password) ||
    !/\p{Ll}/u.test(password) ||
    !/\p{Nd}/u.test(password)
  ) {
    invalid("Пароль має містити щонайменше 8 символів, велику й малу літери та цифру");
  }
  return password;
}

function parseBio(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string" || value.includes("\0") || [...value].length > 1000) {
    invalid("bio має бути рядком до 1000 символів");
  }
  return value;
}

// Лише http(s), щоб не зберегти посилання на кшталт javascript:
function parseAvatarUrl(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (
    typeof value !== "string" ||
    value.includes("\0") ||
    value.length > 2048 ||
    !/^https?:\/\/\S+$/i.test(value) ||
    !URL.canParse(value)
  ) {
    invalid("avatarUrl має бути посиланням http або https");
  }
  return value;
}

export function parseRegister(body: unknown) {
  const data = asObject(body);
  const role = data.role === undefined ? "reader" : data.role;
  if (role !== "author" && role !== "reader") invalid("Роль має бути author або reader");
  return {
    email: parseEmail(data.email),
    password: parseNewPassword(data.password),
    role,
    bio: parseBio(data.bio),
    avatarUrl: parseAvatarUrl(data.avatarUrl),
  };
}

export function parseLogin(body: unknown) {
  const data = asObject(body);
  return {
    email: parseEmail(data.email),
    password: parsePassword(data.password, "password"),
  };
}

export function parseRefreshToken(body: unknown): string {
  return requireString(asObject(body).refreshToken, "refreshToken");
}

export function parseProfile(body: unknown) {
  const data = asObject(body);
  return { bio: parseBio(data.bio), avatarUrl: parseAvatarUrl(data.avatarUrl) };
}

export function parseChangePassword(body: unknown) {
  const data = asObject(body);
  return {
    oldPassword: parsePassword(data.oldPassword, "oldPassword"),
    newPassword: parseNewPassword(data.newPassword, "newPassword"),
  };
}

export function parseRole(body: unknown): Role {
  const value = asObject(body).role;
  const role = ROLES.find((item) => item === value);
  if (!role) invalid("Роль має бути admin, editor, author або reader");
  return role;
}

function requireText(value: unknown, field: string, maxLength: number): string {
  const text = requireString(value, field);
  if (text.trim() === "" || [...text].length > maxLength) {
    invalid(`Поле ${field} не може бути порожнім чи довшим за ${maxLength} символів`);
  }
  return text;
}

// Повертає лише title і content: службові поля з тіла відкидаються.
export function parseArticle(body: unknown) {
  const data = asObject(body);
  return {
    title: requireText(data.title, "title", 200),
    content: requireText(data.content, "content", 50_000),
  };
}

function parseId(value: unknown, notFoundMessage: string): string {
  if (typeof value !== "string" || !UUID_PATTERN.test(value)) {
    throw new HttpError(404, notFoundMessage);
  }
  return value.toLowerCase();
}

export function parseUserId(value: unknown): string {
  return parseId(value, "Користувача не знайдено");
}

export function parseArticleId(value: unknown): string {
  return parseId(value, "Статтю не знайдено");
}
~~~

src/db.ts
~~~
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
~~~

[ВИМОГИ]
- Кожне зауваження має бути таким, що його можна перевірити запуском: опиши конкретні запити й очікуваний результат.
- Для кожного зауваження вкажи серйозність (критична, висока, середня, низька), сценарій атаки та виправлення з кодом.

[ОБМЕЖЕННЯ]
- Не вигадуй проблем. Якщо пункт зі списку реалізовано правильно, так і напиши, одним реченням.
- Не пропонуй нових сервісів і не змінюй матрицю.

[ФОРМАТ ВІДПОВІДІ] Спершу таблиця: №, зауваження, серйозність, файл. Потім кожне зауваження окремо. Наприкінці список того, що перевірено й зроблено правильно.
~~~~

### Відповідь ШІ (без змін)

~~~~markdown
| № | Зауваження | Серйозність | Файл |
|---|---|---|---|
| 1 | Зміна ролі без блокування: понижений адмін може завершити дію, і можна лишитися без жодного адміна | Середня | `src/app.ts` |
| 2 | Журнал можна заповнити без авторизації й витіснити з нього потрібні записи | Середня | `src/audit.ts` |
| 3 | Успішні привілейовані дії не журналюються | Середня | `src/app.ts`, `src/articles.ts` |
| 4 | Список статей без пагінації, створення статей без ліміту | Середня | `src/articles.ts` |
| 5 | Частина невдалих спроб (429, неправильний поточний пароль) не потрапляє в журнал | Низька | `src/app.ts` |
| 6 | За часом відповіді можна відрізнити приховану чернетку від неіснуючої | Низька | `src/app.ts` |
| 7 | Будь-хто може зареєструватися одразу як `author` | Низька (якщо це не задум) | `src/validation.ts` |
| 8 | Права ролі БД ширші, ніж потрібно | Низька | `db/app-role.sql` |

Критичних і високих проблем я не знайшов, IDOR теж. Це статичний аналіз: **код і наведені перевірки я не запускав**, тому результати в них очікувані. `auth.ts` і конфігурацію Docker мені не надано.

Для перевірок: `BASE=http://127.0.0.1:3000` (порт підставте свій), а `$ADMIN_A`, `$ADMIN_B`, `$AUTHOR`, `$READER` це access token відповідних користувачів.

---

## 1. Гонка під час зміни ролі (середня)

`PATCH /admin/users/:id/role` перевіряє роль в `authenticate`, а `UPDATE` виконує окремо. Статті захищені через `lockRole`, а цей маршрут ні.

**Сценарії**
- Адмін B, якого саме понижують, паралельно робить спільника C адміном. Запит B завершується вже після пониження.
- Два адміни одночасно понижують один одного. Обидва запити успішні, адмінів не лишається, хоча заборона змінювати власну роль мала б цьому запобігати.

**Перевірка** (другий сценарій, у системі лише два адміни). У psql під власником БД:
```sql
BEGIN;
SELECT 1 FROM users WHERE id IN ('<id A>', '<id B>') FOR UPDATE;
```
Поки транзакція відкрита, у двох терміналах:
```bash
curl -i -X PATCH $BASE/admin/users/$ID_B/role -H "Authorization: Bearer $ADMIN_A" \
  -H 'Content-Type: application/json' -d '{"role":"reader"}'
curl -i -X PATCH $BASE/admin/users/$ID_A/role -H "Authorization: Bearer $ADMIN_B" \
  -H 'Content-Type: application/json' -d '{"role":"reader"}'
```
Потім `COMMIT;`. Зараз очікується два `200`, а `SELECT count(*) FROM users WHERE role='admin'` поверне `0`. Після виправлення буде один `200`, один `403` і `1` адмін.

**Виправлення**
```ts
app.patch("/admin/users/:id/role", authenticate, authorize("user:manage"), async (req, res) => {
  const id = parseUserId(req.params.id);
  const role = parseRole(req.body);
  const actorId = currentUser(res).id;
  if (id === actorId) throw new HttpError(403, "Не можна змінювати власну роль");

  const user = await transaction(async (client) => {
    // Обидва рядки блокуються в одному порядку, щоб не було взаємного блокування.
    const locked = await client.query<{ id: string; role: Role }>(
      "SELECT id, role FROM users WHERE id = ANY($1::uuid[]) ORDER BY id FOR NO KEY UPDATE",
      [[actorId, id]],
    );
    const actorRole = locked.rows.find((row) => row.id === actorId)?.role;
    if (!actorRole || !hasPermission(actorRole, "user:manage")) throw forbidden("user:manage");

    const { rows } = await client.query<UserRow>(
      `UPDATE users SET role = $1 WHERE id = $2 RETURNING ${USER_COLUMNS}`,
      [role, id],
    );
    if (!rows[0]) throw new HttpError(404, "Користувача не знайдено");
    await recordAction(client, req, actorId, 200, `Роль змінено на ${role}`); // див. №3
    return rows[0];
  });
  res.json(toPublicUser(user));
});
```

## 2. Заповнення та витіснення журналу (середня)

Кожен анонімний `401` дає `INSERT` без жодного ліміту. `listAudit` показує лише 100 останніх записів, і старіші через API недоступні.

**Сценарій:** зловмисник після своїх спроб надсилає 100 порожніх запитів, і адмін їх більше не бачить. Тривалий потік запитів також заповнює диск і займає пул з'єднань. Доступ лише з `127.0.0.1` звужує коло нападників, але не усуває проблему.

**Перевірка**
```bash
curl -i $BASE/admin/users -H "Authorization: Bearer $READER"   # 403, записано
for i in $(seq 100); do curl -s -o /dev/null $BASE/auth/me; done
curl $BASE/admin/audit -H "Authorization: Bearer $ADMIN_A"
```
Очікується 100 записів `401 /auth/me`, а запису про `403` серед них немає.

**Виправлення:** пагінація та обмеження записів про відмови.
```ts
// audit.ts
export async function listAudit(before: string | null) {
  const { rows } = await pool.query(
    `SELECT id, created_at AS "createdAt", user_id AS "userId", ip, method, path, status, reason
     FROM audit_log
     WHERE $1::bigint IS NULL OR id < $1
     ORDER BY id DESC
     LIMIT 100`,
    [before],
  );
  return rows;
}

const MAX_PER_MINUTE = 30;
const written = new Map<string, number>();
setInterval(() => written.clear(), 60_000).unref();

// у recordDenial, всередині try, після визначення user
const key = user?.id ?? req.ip ?? "";
const count = (written.get(key) ?? 0) + 1;
written.set(key, count);
if (count > MAX_PER_MINUTE + 1) return;
if (count === MAX_PER_MINUTE + 1) reason = "Ліміт журналу: подальші відмови цієї хвилини пропущено";

// app.ts
app.get("/admin/audit", authenticate, authorize("audit:read"), async (req, res) => {
  const { before } = req.query;
  res.json(await listAudit(typeof before === "string" && /^\d{1,18}$/.test(before) ? before : null));
});
```
Компроміс: пропущені записи втрачаються, а за Docker усі анонімні клієнти можуть мати одну IP-адресу. Старі записи варто періодично чистити під власником БД, а не під `cms_app`.

## 3. Успішні дії не журналюються (середня)

Записуються лише відмови. Зміна ролі, публікація, редагування чужої статті та видалення не лишають сліду.

**Сценарій:** власник викраденого токена адміна видає права або видаляє статті, і встановити це потім неможливо.

**Перевірка:** змініть роль або видаліть статтю, потім виконайте `SELECT * FROM audit_log ORDER BY id DESC;`. Запису про дію не буде.

**Виправлення:** запис у тій самій транзакції, щоб дія без запису не відбулася.
```ts
// audit.ts
export async function recordAction(
  client: PoolClient, req: Request, userId: string, status: number, reason: string,
) {
  await client.query(
    `INSERT INTO audit_log (user_id, ip, method, path, status, reason)
     VALUES ($1, $2, $3, $4, $5, $6)`,
    // baseUrl потрібен: усередині роутера req.path не містить /articles
    [userId, req.ip ?? null, req.method, safePath(req.baseUrl + req.path), status, reason],
  );
}

// articles.ts, видалення
router.delete("/:id", authenticate, authorize("article:delete"), async (req, res) => {
  const user = currentUser(res);
  await changeArticle(user, req.params.id, "article:delete", async (client, article) => {
    await client.query("DELETE FROM articles WHERE id = $1", [article.id]);
    await recordAction(client, req, user.id, 204, "Статтю видалено");
  });
  res.status(204).end();
});
```
Так само додайте виклик у створення, редагування та публікацію.

## 4. Необмежений список і створення статей (середня)

`GET /articles` повертає всі доступні статті з повним `content`, а `POST /articles` не має ліміту.

**Сценарій:** зловмисник реєструється як `author` (№7) і створює тисячі великих чернеток. Кожне відкриття списку адміном або редактором вантажить їх усі в пам'ять єдиного екземпляра.

**Перевірка** (`AUTHOR=... node flood.mjs`):
```js
const url = "http://127.0.0.1:3000/articles";
const headers = { Authorization: `Bearer ${process.env.AUTHOR}`, "Content-Type": "application/json" };
const body = JSON.stringify({ title: "x", content: "я".repeat(50000) });
for (let i = 0; i < 200; i++) await (await fetch(url, { method: "POST", headers, body })).text();
const res = await fetch(url, { headers });
console.log(res.status, (await res.arrayBuffer()).byteLength);
```
Очікується `200` і відповідь приблизно 20 МБ.

**Виправлення**
```ts
// GET "/": у наявний запит додати LIMIT та OFFSET
const page = /^\d{1,4}$/.test(String(req.query.page)) ? Number(req.query.page) : 0;
// ... ORDER BY created_at DESC, id DESC LIMIT 20 OFFSET $6
// параметри: [...scopeFlags(user.role, "article:read"), user.id, page * 20]

// в articlesRouter()
const createLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 30,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  keyGenerator: (_req, res) => currentUser(res).id,
  message: { error: "Забагато статей. Спробуйте пізніше" },
});
router.post("/", authenticate, authorize("article:create"), createLimiter, articleBody, /* ... */);
```
Якщо робитимете курсорну пагінацію за id статті, перевіряйте видимість статті-курсора, інакше з'явиться витік існування чернеток.

## 5. Невдалі спроби поза журналом (низька)

Ліміти відповідають `429` самі, оминаючи `errorHandler`. Неправильний поточний пароль дає `400` без `reason`.

**Сценарій:** підбір пароля з викраденим access token не лишає слідів.

**Перевірка**
```bash
for i in $(seq 6); do curl -s -o /dev/null -w '%{http_code}\n' -X POST $BASE/auth/change-password \
  -H "Authorization: Bearer $READER" -H 'Content-Type: application/json' \
  -d '{"oldPassword":"Wrong-pass1","newPassword":"Another-pass1"}'; done
```
Очікується п'ять `400`, один `429` і жодного запису в `audit_log`.

**Виправлення**
```ts
// маршрут change-password
if (!changed) {
  throw new HttpError(400, "Неправильний поточний пароль", "Невдала спроба зміни пароля");
}

// у параметрах rateLimit замість message
handler: async (req, res) => {
  await recordDenial(req, res, 429, "Перевищено ліміт спроб");
  res.status(429).json({ error: message });
},
```
Робіть це разом із №2, інакше `429` стане ще одним способом заповнити журнал. Для `createLimiter` з №4 додайте такий самий `handler`.

## 6. Витік через час відповіді (низька)

Коди й тексти однакові, але для прихованої чернетки відповідь чекає на `INSERT` у журнал, а для неіснуючої ні.

**Сценарій:** той, хто знає id (наприклад, із пересланого посилання), може дізнатися, чи існує чернетка. Підібрати випадковий UUID нереально, тому серйозність низька.

**Перевірка** (`READER=... DRAFT_ID=... node timing.mjs`):
```js
const headers = { Authorization: `Bearer ${process.env.READER}` };
const times = { hidden: [], missing: [] };
for (let i = 0; i < 500; i++) {
  for (const [name, id] of [["hidden", process.env.DRAFT_ID], ["missing", crypto.randomUUID()]]) {
    const start = performance.now();
    await (await fetch(`http://127.0.0.1:3000/articles/${id}`, { headers })).text();
    times[name].push(performance.now() - start);
  }
}
for (const [name, list] of Object.entries(times)) console.log(name, list.sort((a, b) => a - b)[250]);
```
Очікується помітно більша медіана для `hidden`.

**Виправлення:** спочатку відповісти, потім писати в журнал.
```ts
if (error instanceof HttpError) {
  res.status(error.status).json({ error: error.message });
  if (error.status === 401 || error.status === 403 || error.reason) {
    void recordDenial(req, res, error.status, error.reason ?? error.message);
  }
  return;
}
```
Тести, які читають журнал одразу після відповіді, доведеться навчити чекати на запис.

## 7. Самореєстрація як `author` (низька)

**Сценарій:** анонім сам отримує право створювати статті. Матриця не визначає, хто призначає ролі, тож якщо такий вибір передбачено завданням, залиште його й обмежтеся №4.

**Перевірка**
```bash
curl -i -X POST $BASE/auth/register -H 'Content-Type: application/json' \
  -d '{"email":"x@example.com","password":"Passw0rdX","role":"author"}'
```
Очікується `201` з `"role":"author"`.

**Виправлення** (`parseRegister`):
```ts
if (data.role !== undefined && data.role !== "reader") invalid("Роль призначає адміністратор");
const role = "reader";
```

## 8. Зайві права ролі БД (низька)

**Сценарій:** у разі компрометації застосунку можна додати записи журналу заднім числом, змінити автора статті чи email користувача.

**Перевірка** (під `cms_app`):
```sql
BEGIN;
INSERT INTO audit_log (created_at, method, path, status, reason)
VALUES ('2000-01-01', 'GET', '/x', 200, 'підроблено');
UPDATE articles SET author_id = author_id;
UPDATE users SET email = email;
ROLLBACK;
```
Зараз усе виконується. Після виправлення кожна з трьох команд (перевіряйте окремо) дасть `permission denied`.

**Виправлення** (для наявної БД; `auth.ts` я не бачив, тож перевірте, які ще стовпці `users` він оновлює):
```sql
REVOKE INSERT ON audit_log FROM cms_app;
GRANT INSERT (user_id, ip, method, path, status, reason) ON audit_log TO cms_app;
REVOKE UPDATE ON users, articles FROM cms_app;
GRANT UPDATE (role, password_hash, bio, avatar_url) ON users TO cms_app;
GRANT UPDATE (title, content, status, updated_at, published_at) ON articles TO cms_app;
```

---

## Перевірено й зроблено правильно

- **IDOR:** читання, редагування, публікація та видалення за id перевіряють власника й статус за даними з БД, а профіль змінюється лише свій.
- **Підвищення привілеїв:** роль береться з БД, а не з токена; `admin` і `editor` не можна отримати через реєстрацію, профіль чи тіло статті.
- **Матриця:** дозволи для статей і користувачів у `MATRIX` їй відповідають, а `audit:read` (якого в матриці немає) має лише адмін.
- **Маршрути:** усі захищені маршрути мають перевірку, без неї лише `/health`, `register`, `login`, `refresh`, `logout`.
- **Гонки для статей:** `FOR SHARE` на користувачі та `FOR UPDATE` на статті в одній транзакції реалізовані правильно.
- **Витік через відповіді:** прихована й неіснуюча статті дають однакові `404` і текст, список фільтрується в SQL (виняток лише час, №6).
- **Секрети й підробка журналу:** тіло, заголовки та query не записуються, а `trust proxy` вимкнено, тож IP не підробити через `X-Forwarded-For`.
- **SQL-ін'єкції:** значення передаються параметрами, а в текст запитів вставляються лише константи.
- **XSS:** сервер віддає текст статті як JSON з `nosniff` і не рендерить HTML, але клієнт має виводити `content`, `title` та `avatarUrl` з екрануванням.
- **Роль БД:** вона не суперкористувач за визначенням у `app-role.sql`, не видаляє користувачів і не може змінювати чи стирати журнал (чи застосунок справді під нею підключається, з наданого коду не видно).

**Зауваження щодо матриці (не дефект коду):** `author` може редагувати свою вже опубліковану статтю, тобто змінити опублікований текст без редактора. Це відповідає рядку «тільки свою», але варто уточнити у викладача, чи так задумано.
~~~~

## Моя оцінка

ШІ попередив, що код не запускав. Тому кожне зауваження перевірено на запущеному сервісі до виправлення і після нього. Можливості прочитати чи змінити чужу статтю (IDOR) не знайшли ні ШІ, ні тести.

| № | Зауваження | Що показала перевірка | Рішення | Після виправлення |
|---|---|---|---|---|
| 1 | Два адміністратори можуть одночасно забрати роль один в одного | Так: обидва запити успішні, адміністраторів 0 | Прийнято | Один запит успішний, другий отримує 403, адміністратор лишається |
| 2 | Справжню спробу можна витіснити з журналу | Так: після 100 порожніх запитів адміністратор її не бачив | Прийнято інакше: додано сторінки, кількість записів не обмежено | Спробу видно на другій сторінці |
| 3 | Успішні дії не записуються | Так: публікація, видалення і зміна ролі не лишили слідів | Прийнято частково: записуються лише зміни ролей | Видно, хто, кому і яку роль змінив |
| 4 | Список статей без сторінок, створення без ліміту | Так: 200 великих статей дали відповідь на 20 МБ | Прийнято сторінки, ліміт відхилено: авторів тепер призначає адміністратор | До 20 статей за раз |
| 5 | Підбір старого пароля не видно в журналі | Так: 6 спроб, 0 записів | Прийнято | 6 спроб, 6 записів |
| 6 | Приховану чернетку можна впізнати за часом відповіді | Так: 11,2 мс проти 7,5 мс для неіснуючої | Прийнято: запис у журнал робиться після відповіді | 6,8 мс проти 6,6 мс |
| 7 | Будь-хто може зареєструватися як `author` | Так | Прийнято | Під час реєстрації всі стають `reader` |
| 8 | Зайві права ролі бази | Так: вдалося змінити автора статті й додати запис із 2000 роком | Прийнято | `permission denied` |

### Рішення, які я прийняв сам

Варіанти з поясненнями підготував Claude Code, вибір зробив я.

**Роль `author` призначає адміністратор (№ 7).** За умовою користувачами керує лише `admin`. Якщо людина сама обирає роль, вона сама видає собі права.

**Чужа чернетка дає 404, а не 403.** Відповідь «немає прав» показала б, що стаття з таким номером існує. Спробу все одно видно в журналі.

**У журнал записуються відмови та зміни ролей (№ 3).** Зміна ролі дає людині нові права, тому важливо знати, хто її зробив. Якщо записувати ще й звичайну роботу зі статтями, відмови серед неї загубляться.

**Журнал гортається сторінками (№ 2).** ШІ пропонував ще й записувати не більше 30 відмов за хвилину, але тоді частина спроб губиться. Мінус мого варіанта: журнал може сильно вирости.

### Чи помічають тести поломки

Код навмисно зіпсовано 27 способами: зайві права в таблиці, пропущена перевірка автора, маршрут без `authorize`, відмова без запису в журнал тощо. Тести виявили 26. Ще одна поломка нічого не змінює: права на публікацію перевіряються двічі, і друга перевірка спрацьовує.

Під час цієї перевірки знайшлася помилка в самих тестах. Після виправлення № 6 сервіс пише в журнал уже після відповіді, і наступний тест міг очистити базу посеред запису. Під навантаженням падали 4 запуски з 6. Тепер тести чекають завершення запису: 12 запусків із 12 успішні.

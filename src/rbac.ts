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

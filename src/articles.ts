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
import { HttpError, parseArticle, parseArticleId, parsePage } from "./validation.ts";
import type { Role } from "./validation.ts";

const PAGE_SIZE = 20;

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

  router.get("/", authenticate, authorize("article:read"), async (req, res) => {
    const user = currentUser(res);
    const offset = (parsePage(req.query.page) - 1) * PAGE_SIZE;
    const { rows } = await pool.query<ArticleRow>(
      `SELECT ${ARTICLE_COLUMNS} FROM articles
       WHERE $1::boolean
          OR ($2::boolean AND status = 'published')
          OR ($3::boolean AND author_id = $5)
          OR ($4::boolean AND author_id = $5 AND status = 'draft')
       ORDER BY created_at DESC, id DESC
       LIMIT $6 OFFSET $7`,
      [...scopeFlags(user.role, "article:read"), user.id, PAGE_SIZE, offset],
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

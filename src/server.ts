import { createApp } from "./app.ts";
import { hashPassword, jwtSecret } from "./auth.ts";
import { pool } from "./db.ts";
import { parseEmail, parseNewPassword } from "./validation.ts";

async function hasAdmin(): Promise<boolean> {
  const { rows } = await pool.query("SELECT 1 FROM users WHERE role = $1 LIMIT 1", ["admin"]);
  return rows.length > 0;
}

async function ensureAdmin(): Promise<void> {
  if (await hasAdmin()) return;
  if (!process.env.ADMIN_EMAIL || !process.env.ADMIN_PASSWORD) {
    throw new Error("Адміністратора ще немає: задайте ADMIN_EMAIL і ADMIN_PASSWORD");
  }

  const email = parseEmail(process.env.ADMIN_EMAIL);
  const password = parseNewPassword(process.env.ADMIN_PASSWORD);
  const result = await pool.query(
    `INSERT INTO users (email, password_hash, role) VALUES ($1, $2, $3)
     ON CONFLICT (email) DO NOTHING`,
    [email, await hashPassword(password), "admin"],
  );
  // Чужий обліковий запис із цим email мовчки не підвищуємо.
  if (result.rowCount === 0 && !(await hasAdmin())) {
    throw new Error("ADMIN_EMAIL уже зайнятий користувачем без ролі admin");
  }
}

if (!process.env.DATABASE_URL) throw new Error("Не задано DATABASE_URL");
jwtSecret();
await ensureAdmin();

const port = Number(process.env.PORT ?? 3000);
const server = createApp().listen(port, (error) => {
  if (error) throw error;
  console.log(`Auth-сервіс слухає порт ${port}`);
});

for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.once(signal, () => {
    server.close(() => void pool.end());
  });
}

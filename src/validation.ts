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
  if (data.role !== undefined && data.role !== "reader") invalid("Роль призначає адміністратор");
  return {
    email: parseEmail(data.email),
    password: parseNewPassword(data.password),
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

export function parsePage(value: unknown): number {
  if (value === undefined) return 1;
  if (typeof value !== "string" || !/^[1-9]\d{0,5}$/.test(value)) {
    invalid("Параметр page має бути додатним числом");
  }
  return Number(value);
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

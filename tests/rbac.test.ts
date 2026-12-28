// Потребує порожньої бази з db/init.sql: docker compose run --build --rm test
import type { AddressInfo } from 'node:net';
import jwt from 'jsonwebtoken';
import { createApp } from '../src/app.ts';
import { pool } from '../src/db.ts';

const ROLES = ['admin', 'editor', 'author', 'reader'] as const;
type Role = (typeof ROLES)[number];
type Owner = 'own' | 'foreign';
type Status = 'draft' | 'published';

const secret = process.env.JWT_SECRET!;
const NOBODY = '00000000-0000-4000-8000-000000000000';
const TEXT = { title: 'Заголовок', content: 'Текст' };
const users = {} as Record<Role | 'other', string>;
let server: ReturnType<ReturnType<typeof createApp>['listen']>;

const tokenFor = (userId: string) => jwt.sign({}, secret, { subject: userId, expiresIn: '15m' });

async function request(method: string, path: string, authorization?: string, body?: unknown) {
  const { port } = server.address() as AddressInfo;
  const response = await fetch(`http://127.0.0.1:${port}${path}`, {
    method,
    headers: { 'content-type': 'application/json', ...(authorization && { authorization }) },
    ...(body !== undefined && method !== 'GET' && { body: JSON.stringify(body) }),
  });
  const text = await response.text();
  return { status: response.status, body: text ? JSON.parse(text) : undefined };
}

const as = (user: Role | 'other', method: string, path: string, body?: unknown) =>
  request(method, path, `Bearer ${tokenFor(users[user])}`, body);

async function addArticle(authorId: string, status: Status): Promise<string> {
  const { rows } = await pool.query(
    `INSERT INTO articles (author_id, title, content, status, published_at)
     VALUES ($1, 'Стара назва', 'Старий текст', $2, CASE WHEN $2 = 'published' THEN now() END)
     RETURNING id`,
    [authorId, status],
  );
  return rows[0].id;
}

const findArticle = async (id: string) =>
  (await pool.query('SELECT * FROM articles WHERE id = $1', [id])).rows[0];

// Запис у журнал робиться вже після відповіді, тому на нього треба трохи зачекати
async function audit(count: number) {
  for (let i = 0; i < 100; i++) {
    const { rows } = await pool.query('SELECT user_id, method, path, status FROM audit_log ORDER BY id');
    if (count > 0 && rows.length >= count) return rows;
    await new Promise((resolve) => setTimeout(resolve, 20));
    if (count === 0 && i === 10) return rows;
  }
  throw new Error(`У журналі немає ${count} записів`);
}

beforeAll(() => {
  if (!process.env.DATABASE_URL?.endsWith('_test')) {
    throw new Error('Тести видаляють усі дані, тому потрібна база з назвою …_test');
  }
});
beforeEach(async () => {
  await pool.query('TRUNCATE users, articles, audit_log CASCADE');
  for (const name of [...ROLES, 'other'] as const) {
    const { rows } = await pool.query(
      'INSERT INTO users (email, password_hash, role) VALUES ($1, $2, $3) RETURNING id',
      [`${name}@example.com`, 'x', name === 'other' ? 'author' : name],
    );
    users[name] = rows[0].id;
  }
  server?.close();
  server = createApp().listen(0);
  await new Promise((resolve) => server.once('listening', resolve));
});
afterAll(async () => {
  server.close();
  await pool.end();
});

// Очікувані відповіді виписано з таблиці в умові, а не з коду.
// 404 означає, що роль не бачить статтю взагалі.
describe('матриця дозволів: статті', () => {
  const read = (id: string) => ['GET', `/articles/${id}`] as const;
  const update = (id: string) => ['PUT', `/articles/${id}`, TEXT] as const;
  const publish = (id: string) => ['POST', `/articles/${id}/publish`] as const;
  const remove = (id: string) => ['DELETE', `/articles/${id}`] as const;

  const table: [string, typeof read | typeof update, Owner, Status, number[]][] = [
    //                                             admin editor author reader
    ['читати чужу опубліковану', read, 'foreign', 'published', [200, 200, 200, 200]],
    ['читати чужу чернетку', read, 'foreign', 'draft', [200, 200, 404, 404]],
    ['читати свою чернетку', read, 'own', 'draft', [200, 200, 200, 404]],
    ['редагувати чужу опубліковану', update, 'foreign', 'published', [200, 200, 403, 403]],
    ['редагувати чужу чернетку', update, 'foreign', 'draft', [200, 200, 404, 404]],
    ['редагувати свою опубліковану', update, 'own', 'published', [200, 200, 200, 403]],
    ['редагувати свою чернетку', update, 'own', 'draft', [200, 200, 200, 404]],
    ['публікувати чужу чернетку', publish, 'foreign', 'draft', [200, 200, 404, 404]],
    ['публікувати свою чернетку', publish, 'own', 'draft', [200, 200, 403, 404]],
    ['видалити чужу опубліковану', remove, 'foreign', 'published', [204, 403, 403, 403]],
    ['видалити чужу чернетку', remove, 'foreign', 'draft', [204, 403, 404, 404]],
    ['видалити свою опубліковану', remove, 'own', 'published', [204, 403, 403, 403]],
    ['видалити свою чернетку', remove, 'own', 'draft', [204, 403, 204, 404]],
  ];
  const cases = table.flatMap(([name, action, owner, status, expected]) =>
    ROLES.map((role, i) => ({ name, action, owner, status, role, expected: expected[i]! })),
  );

  it.each(cases)('$role, $name: $expected', async ({ action, owner, status, role, expected }) => {
    const id = await addArticle(users[owner === 'own' ? role : 'other'], status);
    const before = await findArticle(id);
    const [method, path, body] = action(id) as [string, string, unknown?];
    expect((await as(role, method, path, body)).status).toBe(expected);

    const after = await findArticle(id);
    if (expected >= 400 || method === 'GET') expect(after).toEqual(before);
    else if (method === 'DELETE') expect(after).toBeUndefined();
    else if (method === 'PUT') expect(after).toMatchObject(TEXT);
    else expect(after.status).toBe('published');
  });
});

describe('матриця дозволів: решта операцій', () => {
  const table: [string, string, string, unknown, number[]][] = [
    ['створити статтю', 'POST', '/articles', TEXT, [201, 201, 201, 403]],
    ['список користувачів', 'GET', '/admin/users', undefined, [200, 403, 403, 403]],
    ['змінити роль', 'PATCH', '/admin/users/:other/role', { role: 'editor' }, [200, 403, 403, 403]],
    ['журнал відмов', 'GET', '/admin/audit', undefined, [200, 403, 403, 403]],
  ];
  const cases = table.flatMap(([name, method, path, body, expected]) =>
    ROLES.map((role, i) => ({ name, method, path, body, role, expected: expected[i]! })),
  );

  it.each(cases)('$role, $name: $expected', async ({ method, path, body, role, expected }) => {
    const { status } = await as(role, method, path.replace(':other', users.other), body);
    expect(status).toBe(expected);
  });

  it.each([
    ['admin', 4],
    ['editor', 4],
    ['author', 3],
    ['reader', 2],
  ] as const)('%s бачить у списку статей: %i', async (role, count) => {
    await addArticle(users.other, 'draft');
    await addArticle(users.other, 'published');
    await addArticle(users[role], 'draft');
    await addArticle(users[role], 'published');
    expect((await as(role, 'GET', '/articles')).body).toHaveLength(count);
  });
});

describe('authenticate', () => {
  const sign = (options: jwt.SignOptions, key = secret) => jwt.sign({}, key, options);

  it.each<[string, () => string | undefined]>([
    ['без заголовка', () => undefined],
    ['схема Basic', () => `Basic ${tokenFor(users.admin)}`],
    ['порожній токен', () => 'Bearer '],
    ['випадковий рядок', () => 'Bearer abc.def.ghi'],
    ['прострочений токен', () => `Bearer ${sign({ subject: users.admin, expiresIn: -1 })}`],
    ['чужий секрет', () => `Bearer ${sign({ subject: users.admin }, 'інший секрет')}`],
    ['без підпису', () => `Bearer ${sign({ subject: users.admin, algorithm: 'none' }, '')}`],
    ['неіснуючий користувач', () => `Bearer ${tokenFor(NOBODY)}`],
  ])('401: %s', async (_name, header) => {
    expect((await request('GET', '/articles', header())).status).toBe(401);
  });

  it.each([
    ['GET', '/articles'],
    ['POST', '/articles'],
    ['GET', `/articles/${NOBODY}`],
    ['PUT', `/articles/${NOBODY}`],
    ['DELETE', `/articles/${NOBODY}`],
    ['POST', `/articles/${NOBODY}/publish`],
    ['GET', '/admin/users'],
    ['PATCH', `/admin/users/${NOBODY}/role`],
    ['GET', '/admin/audit'],
  ])('без токена закрито: %s %s', async (method, path) => {
    expect((await request(method, path, undefined, {})).status).toBe(401);
  });
});

describe('спроби обійти дозволи', () => {
  it('службові поля з тіла запиту не діють', async () => {
    const extra = { ...TEXT, id: NOBODY, status: 'published', authorId: users.other, author_id: users.other };
    const { body: created } = await as('author', 'POST', '/articles', extra);
    expect(created).toMatchObject({ ...TEXT, status: 'draft', authorId: users.author, publishedAt: null });
    expect(created.id).not.toBe(NOBODY);
    const { body: updated } = await as('author', 'PUT', `/articles/${created.id}`, extra);
    expect(updated).toMatchObject({ status: 'draft', authorId: users.author, publishedAt: null });
  });

  it('роль у токені ігнорується, діє роль із бази', async () => {
    const token = jwt.sign({ role: 'admin' }, secret, { subject: users.reader, expiresIn: '15m' });
    expect((await request('GET', '/admin/users', `Bearer ${token}`)).status).toBe(403);
  });

  it('нова роль діє одразу, зі старим токеном', async () => {
    const id = await addArticle(users.other, 'draft');
    const path = `/admin/users/${users.editor}/role`;
    expect((await as('editor', 'GET', `/articles/${id}`)).status).toBe(200);
    expect((await as('admin', 'PATCH', path, { role: 'reader' })).status).toBe(200);
    expect((await as('editor', 'GET', `/articles/${id}`)).status).toBe(404);
  });

  it.each(['author', 'editor', 'admin'])('під час реєстрації не можна стати %s', async (role) => {
    const data = { email: 'new@example.com', password: 'Passw0rd', role };
    expect((await request('POST', '/auth/register', undefined, data)).status).toBe(400);
  });

  it('прихована стаття й неіснуюча дають однакову відповідь', async () => {
    const id = await addArticle(users.other, 'draft');
    for (const [method, suffix] of [['GET', ''], ['PUT', ''], ['DELETE', ''], ['POST', '/publish']]) {
      const hidden = await as('author', method!, `/articles/${id}${suffix}`, TEXT);
      expect(hidden).toEqual(await as('author', method!, `/articles/${NOBODY}${suffix}`, TEXT));
    }
  });

  it('два адміністратори не можуть одночасно забрати роль один в одного', async () => {
    await pool.query("UPDATE users SET role = 'admin' WHERE id = $1", [users.other]);
    const client = await pool.connect();
    try {
      await client.query("BEGIN; SELECT 1 FROM users WHERE role = 'admin' FOR UPDATE");
      const demote = (from: 'admin' | 'other', to: 'admin' | 'other') =>
        as(from, 'PATCH', `/admin/users/${users[to]}/role`, { role: 'reader' });
      const both = Promise.all([demote('admin', 'other'), demote('other', 'admin')]);
      await new Promise((resolve) => setTimeout(resolve, 300));
      await client.query('COMMIT');
      expect((await both).map((response) => response.status).sort()).toEqual([200, 403]);
    } finally {
      client.release();
    }
    const { rows } = await pool.query("SELECT id FROM users WHERE role = 'admin'");
    expect(rows).toHaveLength(1);
  });

  it('автор не видаляє статтю, яку саме публікує редактор', async () => {
    for (let i = 0; i < 25; i++) {
      const id = await addArticle(users.author, 'draft');
      const [publish, remove] = await Promise.all([
        as('editor', 'POST', `/articles/${id}/publish`),
        as('author', 'DELETE', `/articles/${id}`),
      ]);
      expect([[200, 403], [404, 204]]).toContainEqual([publish.status, remove.status]);
    }
  });
});

describe('журнал', () => {
  it('записує 401, 403 і спробу відкрити приховану статтю', async () => {
    const id = await addArticle(users.other, 'draft');
    await request('GET', '/articles?token=secret', 'Bearer secret');
    await as('reader', 'POST', '/articles', TEXT);
    await as('author', 'GET', `/articles/${id}`);
    const entries = await audit(3);
    expect(entries).toHaveLength(3);
    expect(entries).toEqual(expect.arrayContaining([
      { user_id: null, method: 'GET', path: '/articles', status: 401 },
      { user_id: users.reader, method: 'POST', path: '/articles', status: 403 },
      { user_id: users.author, method: 'GET', path: `/articles/${id}`, status: 404 },
    ]));
    const { rows } = await pool.query('SELECT * FROM audit_log');
    expect(JSON.stringify(rows)).not.toContain('secret');
  });

  it('не записує дозволені дії та звичайні помилки', async () => {
    await as('author', 'POST', '/articles', TEXT);
    await as('author', 'POST', '/articles', {});
    await as('author', 'GET', `/articles/${NOBODY}`);
    expect(await audit(0)).toEqual([]);
  });

  it('адміністратор бачить нові записи першими', async () => {
    await as('reader', 'POST', '/articles', TEXT);
    await audit(1);
    await as('editor', 'GET', '/admin/users');
    await audit(2);
    const { body } = await as('admin', 'GET', '/admin/audit');
    expect(body.map((entry: any) => entry.path)).toEqual(['/admin/users', '/articles']);
    expect(Object.keys(body[0]).sort()).toEqual(
      ['createdAt', 'id', 'ip', 'method', 'path', 'reason', 'status', 'userId'],
    );
  });

  it('записує, хто й кому змінив роль', async () => {
    const path = `/admin/users/${users.reader}/role`;
    await as('admin', 'PATCH', path, { role: 'author' });
    expect(await audit(1)).toEqual([{ user_id: users.admin, method: 'PATCH', path, status: 200 }]);
    const { rows } = await pool.query('SELECT reason FROM audit_log');
    expect(rows[0].reason).toBe('Роль змінено: reader → author');
  });

  it('записує підбір старого пароля й перевищення ліміту', async () => {
    const data = { oldPassword: 'Wrong0000', newPassword: 'NewPassw0rd' };
    for (let i = 0; i < 6; i++) await as('reader', 'POST', '/auth/change-password', data);
    const statuses = (await audit(6)).map((entry) => entry.status).sort();
    expect(statuses).toEqual([400, 400, 400, 400, 400, 429]);
  });

  it('старі записи доступні на наступних сторінках', async () => {
    await pool.query(`INSERT INTO audit_log (method, path, status, reason)
      SELECT 'GET', '/' || n, 401, 'тест' FROM generate_series(1, 101) AS n`);
    expect((await as('admin', 'GET', '/admin/audit')).body).toHaveLength(100);
    const { body } = await as('admin', 'GET', '/admin/audit?page=2');
    expect(body.map((entry: any) => entry.path)).toEqual(['/1']);
  });

  it('збій журналу не змінює відповідь', async () => {
    const errors = jest.spyOn(console, 'error').mockImplementation(() => {});
    await pool.query('ALTER TABLE audit_log RENAME TO audit_log_off');
    try {
      expect((await as('reader', 'POST', '/articles', TEXT)).status).toBe(403);
      await new Promise((resolve) => setTimeout(resolve, 200));
      expect(errors).toHaveBeenCalled();
    } finally {
      await pool.query('ALTER TABLE audit_log_off RENAME TO audit_log');
      errors.mockRestore();
    }
  });
});

describe('перевірка даних', () => {
  it.each([
    ['без тексту', { title: 'Заголовок' }],
    ['порожній заголовок', { title: '  ', content: 'Текст' }],
    ['задовгий заголовок', { title: 'а'.repeat(201), content: 'Текст' }],
    ['текст не рядок', { title: 'Заголовок', content: { a: 1 } }],
    ['не об’єкт', []],
  ])('400: %s', async (_name, body) => {
    expect((await as('author', 'POST', '/articles', body)).status).toBe(400);
  });

  it('список статей віддається сторінками по 20', async () => {
    for (let i = 0; i < 21; i++) await addArticle(users.author, 'published');
    expect((await as('reader', 'GET', '/articles')).body).toHaveLength(20);
    expect((await as('reader', 'GET', '/articles?page=2')).body).toHaveLength(1);
    for (const page of ['0', '-1', 'abc', '1e3']) {
      expect((await as('reader', 'GET', `/articles?page=${page}`)).status).toBe(400);
    }
  });

  it('404 для неправильного id', async () => {
    expect((await as('admin', 'GET', "/articles/1'--")).status).toBe(404);
  });

  it('повторна публікація не змінює дату', async () => {
    const id = await addArticle(users.author, 'draft');
    const first = await as('editor', 'POST', `/articles/${id}/publish`);
    expect(await as('editor', 'POST', `/articles/${id}/publish`)).toEqual(first);
  });
});

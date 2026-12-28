// Потребує порожньої бази з db/init.sql: docker compose run --build --rm test
import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import jwt from 'jsonwebtoken';
import { createApp } from '../src/app.ts';
import { pool } from '../src/db.ts';

const PASSWORD = 'Passw0rd';
let server: ReturnType<ReturnType<typeof createApp>['listen']>;

async function api(method: string, path: string, body?: unknown, token?: string) {
  const { port } = server.address() as AddressInfo;
  const response = await fetch(`http://127.0.0.1:${port}${path}`, {
    method,
    headers: {
      'content-type': 'application/json',
      ...(token && { authorization: `Bearer ${token}` }),
    },
    ...(body !== undefined && { body: JSON.stringify(body) }),
  });
  const text = await response.text();
  return { status: response.status, body: text ? JSON.parse(text) : undefined };
}

const register = (email: string, extra = {}) =>
  api('POST', '/auth/register', { email, password: PASSWORD, ...extra });
const login = (email: string, password = PASSWORD) =>
  api('POST', '/auth/login', { email, password });

async function signIn(email: string, extra = {}) {
  const { body: user } = await register(email, extra);
  const { body: tokens } = await login(email);
  return { user, ...tokens } as { user: any; accessToken: string; refreshToken: string };
}

async function signInAdmin() {
  const session = await signIn('admin@example.com');
  await pool.query("UPDATE users SET role = 'admin' WHERE id = $1", [session.user.id]);
  return session;
}

beforeAll(() => {
  if (!process.env.DATABASE_URL?.endsWith('_test')) {
    throw new Error('Тести видаляють усіх користувачів, тому потрібна база з назвою …_test');
  }
});
// Новий застосунок для кожного тесту: лічильник спроб входу починається з нуля
beforeEach(async () => {
  await pool.query('TRUNCATE users CASCADE');
  server?.close();
  server = createApp().listen(0);
  await new Promise((resolve) => server.once('listening', resolve));
});
afterAll(async () => {
  server.close();
  await pool.end();
});

describe('реєстрація', () => {
  it('створює читача й не повертає хеш пароля', async () => {
    const { status, body } = await register('Reader@Example.com');
    assert.equal(status, 201);
    assert.deepEqual(Object.keys(body).sort(), ['avatarUrl', 'bio', 'createdAt', 'email', 'id', 'role']);
    assert.deepEqual([body.email, body.role], ['reader@example.com', 'reader']);
  });

  it('дозволяє роль author, але не admin', async () => {
    assert.equal((await register('a@example.com', { role: 'author' })).body.role, 'author');
    assert.equal((await register('b@example.com', { role: 'admin' })).status, 400);
  });

  it('409, якщо email зайнятий, навіть в іншому регістрі', async () => {
    await register('a@example.com');
    assert.equal((await register('A@EXAMPLE.COM')).status, 409);
  });

  for (const [name, data] of [
    ['короткий пароль', { password: 'Pass0rd' }],
    ['без великої літери', { password: 'passw0rd' }],
    ['без малої літери', { password: 'PASSW0RD' }],
    ['без цифри', { password: 'Password' }],
    ['понад 72 байти', { password: PASSWORD + 'a'.repeat(65) }],
    ['email без домену', { email: 'user@' }],
    ['avatarUrl з кодом', { avatarUrl: 'javascript:alert(1)' }],
  ] as const) {
    it(`400: ${name}`, async () => {
      assert.equal((await register('a@example.com', data)).status, 400);
    });
  }

  it('двадцять перша реєстрація з однієї адреси дає 429', async () => {
    for (let i = 0; i < 20; i++) assert.equal((await register('не email')).status, 400);
    assert.equal((await register('a@example.com')).status, 429);
  });

  it('зберігає пароль як bcrypt із 12 раундами', async () => {
    await register('a@example.com');
    const { rows } = await pool.query('SELECT password_hash FROM users');
    assert.match(rows[0].password_hash, /^\$2b\$12\$/);
  });
});

describe('вхід і access token', () => {
  it('діє 15 хвилин і відкриває /auth/me', async () => {
    const { accessToken, user } = await signIn('a@example.com');
    const payload = jwt.decode(accessToken) as jwt.JwtPayload;
    assert.equal(payload.exp! - payload.iat!, 15 * 60);
    assert.deepEqual(await api('GET', '/auth/me', undefined, accessToken), { status: 200, body: user });
  });

  it('однакова відповідь для невідомого email і неправильного пароля', async () => {
    await register('a@example.com');
    const wrongPassword = await login('a@example.com', 'Wrong0000');
    assert.equal(wrongPassword.status, 401);
    assert.deepEqual(await login('nobody@example.com'), wrongPassword);
  });

  it('шоста спроба входу дає 429', async () => {
    await register('a@example.com');
    for (let i = 0; i < 5; i++) assert.equal((await login('a@example.com', 'Wrong0000')).status, 401);
    assert.equal((await login('A@example.com')).status, 429);
  });

  it('чужі спроби з тієї самої адреси не блокують вхід іншому', async () => {
    await register('a@example.com');
    for (let i = 0; i < 6; i++) {
      assert.equal((await api('POST', '/auth/login', {})).status, 400);
      await login('other@example.com');
    }
    assert.equal((await login('a@example.com')).status, 200);
  });

  it('401 без токена, з простроченим, підробленим і без підпису', async () => {
    const { user } = await signIn('a@example.com');
    const secret = process.env.JWT_SECRET!;
    const none = jwt.sign({}, '', { algorithm: 'none', subject: user.id });
    for (const token of [
      undefined,
      jwt.sign({}, secret, { subject: user.id, expiresIn: -1 }),
      jwt.sign({}, 'інший секрет', { subject: user.id }),
      none,
    ]) {
      assert.equal((await api('GET', '/auth/me', undefined, token)).status, 401);
    }
  });
});

describe('refresh і logout', () => {
  const refresh = (refreshToken: string) => api('POST', '/auth/refresh', { refreshToken });

  it('видає нову пару, а в базі лежить лише хеш', async () => {
    const { refreshToken } = await signIn('a@example.com');
    const { status, body } = await refresh(refreshToken);
    assert.equal(status, 200);
    assert.notEqual(body.refreshToken, refreshToken);
    assert.equal((await api('GET', '/auth/me', undefined, body.accessToken)).status, 200);

    const { rows } = await pool.query('SELECT * FROM refresh_tokens');
    assert.ok(!JSON.stringify(rows).includes(body.refreshToken));
  });

  it('повторне використання старого токена відкликає всі', async () => {
    const { refreshToken } = await signIn('a@example.com');
    const { body } = await refresh(refreshToken);
    assert.equal((await refresh(refreshToken)).status, 401);
    assert.equal((await refresh(body.refreshToken)).status, 401);
  });

  it('прострочений токен не діє', async () => {
    const { refreshToken } = await signIn('a@example.com');
    const { rows } = await pool.query(
      "UPDATE refresh_tokens SET expires_at = expires_at - interval '7 days' RETURNING expires_at",
    );
    assert.ok(rows[0].expires_at <= new Date(), 'строк дії має бути 7 днів');
    assert.equal((await refresh(refreshToken)).status, 401);
  });

  it('після logout токен не діє, інша сесія працює', async () => {
    const first = await signIn('a@example.com');
    const { body: second } = await login('a@example.com');
    assert.equal((await api('POST', '/auth/logout', { refreshToken: first.refreshToken })).status, 204);
    assert.equal((await refresh(first.refreshToken)).status, 401);
    assert.equal((await refresh(second.refreshToken)).status, 200);
  });
});

describe('профіль і пароль', () => {
  it('PUT /auth/profile замінює bio та avatarUrl', async () => {
    const { accessToken } = await signIn('a@example.com', { bio: 'Старе' });
    const avatarUrl = 'https://example.com/a.png';
    const { body } = await api('PUT', '/auth/profile', { avatarUrl }, accessToken);
    assert.deepEqual([body.bio, body.avatarUrl], [null, avatarUrl]);
    assert.equal((await api('PUT', '/auth/profile', {})).status, 401);
  });

  it('зміна пароля потребує старого й відкликає refresh token', async () => {
    const { accessToken, refreshToken } = await signIn('a@example.com');
    const change = (oldPassword: string, newPassword: string) =>
      api('POST', '/auth/change-password', { oldPassword, newPassword }, accessToken);

    assert.equal((await change('Wrong0000', 'NewPassw0rd')).status, 400);
    assert.equal((await change(PASSWORD, 'weak')).status, 400);
    assert.equal((await change(PASSWORD, 'NewPassw0rd')).status, 204);
    assert.equal((await api('POST', '/auth/refresh', { refreshToken })).status, 401);
    assert.equal((await login('a@example.com')).status, 401);
    assert.equal((await login('a@example.com', 'NewPassw0rd')).status, 200);
  });
});

it('шоста спроба вгадати старий пароль дає 429', async () => {
  const { accessToken } = await signIn('a@example.com');
  const guess = () =>
    api('POST', '/auth/change-password', { oldPassword: 'Wrong0000', newPassword: 'NewPassw0rd' }, accessToken);
  for (let i = 0; i < 5; i++) assert.equal((await guess()).status, 400);
  assert.equal((await guess()).status, 429);
});

it('відповіді не кешуються', async () => {
  const { port } = server.address() as AddressInfo;
  const { headers } = await fetch(`http://127.0.0.1:${port}/auth/me`);
  assert.equal(headers.get('cache-control'), 'no-store');
  assert.equal(headers.get('x-content-type-options'), 'nosniff');
});

describe('адміністратор', () => {
  it('бачить користувачів, інші ролі отримують 403', async () => {
    const admin = await signInAdmin();
    const author = await signIn('a@example.com', { role: 'author' });
    const { status, body } = await api('GET', '/admin/users', undefined, admin.accessToken);
    assert.equal(status, 200);
    assert.deepEqual(body.map((user: any) => user.email), ['admin@example.com', 'a@example.com']);
    assert.ok(!JSON.stringify(body).includes('$2b$'));
    assert.equal((await api('GET', '/admin/users', undefined, author.accessToken)).status, 403);
    assert.equal((await api('GET', '/admin/users')).status, 401);
  });

  it('змінює роль, і вона діє одразу', async () => {
    const admin = await signInAdmin();
    const reader = await signIn('a@example.com');
    const path = `/admin/users/${reader.user.id}/role`;
    assert.equal((await api('PATCH', path, { role: 'admin' }, reader.accessToken)).status, 403);
    assert.equal((await api('PATCH', path, { role: 'admin' }, admin.accessToken)).body.role, 'admin');
    assert.equal((await api('GET', '/admin/users', undefined, reader.accessToken)).status, 200);
    assert.equal((await api('PATCH', path, { role: 'owner' }, admin.accessToken)).status, 400);
  });

  it('не може змінити власну роль', async () => {
    const { user, accessToken } = await signInAdmin();
    const path = `/admin/users/${user.id}/role`;
    assert.equal((await api('PATCH', path, { role: 'reader' }, accessToken)).status, 403);
  });
});

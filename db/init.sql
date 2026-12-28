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

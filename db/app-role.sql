-- Застосунок працює під цією роллю, а не під суперкористувачем
\getenv app_password APP_DB_PASSWORD
CREATE ROLE cms_app LOGIN PASSWORD :'app_password';
GRANT SELECT, INSERT, UPDATE (password_hash, role, bio, avatar_url) ON users TO cms_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON refresh_tokens TO cms_app;
GRANT SELECT, INSERT, DELETE, UPDATE (title, content, status, updated_at, published_at)
  ON articles TO cms_app;
-- Журнал лише доповнюється: змінити чи стерти запис або підробити його час не можна.
GRANT SELECT, INSERT (user_id, ip, method, path, status, reason) ON audit_log TO cms_app;

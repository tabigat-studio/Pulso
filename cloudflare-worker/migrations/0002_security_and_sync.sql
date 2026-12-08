-- PULSO 1.1: безопасность (сессии, коды из писем, лимиты) и синхронизация.
-- Данные не удаляются: изменённые таблицы пересоздаются с копированием строк.

-- 1) Новые таблицы
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,                       -- HMAC токена (сам токен в базе не хранится)
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  expires_at TEXT NOT NULL,
  user_agent TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions(user_id);
CREATE INDEX IF NOT EXISTS sessions_exp_idx ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS email_codes (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL CHECK (purpose IN ('verify','reset')),
  code_hash TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE INDEX IF NOT EXISTS email_codes_user_idx ON email_codes(user_id, purpose);

CREATE TABLE IF NOT EXISTS rate_limits (
  k TEXT PRIMARY KEY,
  n INTEGER NOT NULL,
  exp INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS rate_limits_exp_idx ON rate_limits(exp);

CREATE TABLE IF NOT EXISTS collection_rev (
  name TEXT PRIMARY KEY,
  rev INTEGER NOT NULL DEFAULT 0
);

-- 2) Новые столбцы в users
ALTER TABLE users ADD COLUMN password_iter INTEGER NOT NULL DEFAULT 100000;
ALTER TABLE users ADD COLUMN recovery_hash TEXT;
-- Старый Worker ставил email_verified=1 без проверки почты. Это было неправдой.
UPDATE users SET email_verified = 0;

-- 3) user_roles: добавить роль 'admin' (в приложении есть «Администратор»)
ALTER TABLE user_roles RENAME TO user_roles_old;
DROP INDEX IF EXISTS one_pulso_owner;
CREATE TABLE user_roles (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL DEFAULT 'user'
    CHECK (role IN ('owner','admin','senior_moderator','moderator','junior_moderator','user')),
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
INSERT INTO user_roles(user_id,role,created_at,updated_at) SELECT user_id,role,created_at,updated_at FROM user_roles_old;
DROP TABLE user_roles_old;
CREATE UNIQUE INDEX one_pulso_owner ON user_roles(role) WHERE role = 'owner';

-- 4) reports: разрешить жалобы на сообщения
ALTER TABLE reports RENAME TO reports_old;
DROP INDEX IF EXISTS reports_status_idx;
CREATE TABLE reports (
  id TEXT PRIMARY KEY,
  reporter_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  target_type TEXT NOT NULL CHECK (target_type IN ('post','profile','comment','message')),
  target_id TEXT NOT NULL,
  reason TEXT NOT NULL CHECK (reason IN ('spam','harassment','hate','nudity','impersonation','other')),
  details TEXT NOT NULL DEFAULT '' CHECK (length(details) <= 500),
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','resolved','dismissed')),
  reviewed_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  moderation_note TEXT NOT NULL DEFAULT '' CHECK (length(moderation_note) <= 500),
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  reviewed_at TEXT
);
INSERT INTO reports SELECT id,reporter_id,target_type,target_id,reason,details,status,reviewed_by,moderation_note,created_at,reviewed_at FROM reports_old;
DROP TABLE reports_old;
CREATE INDEX reports_status_idx ON reports(status, created_at DESC);

-- 5) pulso_docs: старый лимит 200 КБ мал для постов с фото
ALTER TABLE pulso_docs RENAME TO pulso_docs_old;
DROP INDEX IF EXISTS pulso_docs_parent_idx;
CREATE TABLE pulso_docs (
  path TEXT PRIMARY KEY,
  parent TEXT NOT NULL,
  data TEXT NOT NULL CHECK (length(data) <= 1000000),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
INSERT INTO pulso_docs SELECT path,parent,data,updated_at FROM pulso_docs_old;
DROP TABLE pulso_docs_old;
CREATE INDEX pulso_docs_parent_idx ON pulso_docs(parent);

-- 6) Номера версий коллекций для быстрой синхронизации
INSERT OR IGNORE INTO collection_rev(name,rev) SELECT DISTINCT parent,1 FROM pulso_docs;

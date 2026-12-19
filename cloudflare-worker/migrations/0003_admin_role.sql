-- PULSO 1.1.1: align production D1 constraints with Worker features.
-- Preserve all existing rows and timestamps. No user/account/post data is deleted.
-- This migration was applied to the production database as an equivalent D1 SQL batch.

-- 1) Allow the admin role used by Worker syncRoles().
CREATE TABLE user_roles_new (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL DEFAULT 'user'
    CHECK (role IN ('owner','admin','senior_moderator','moderator','junior_moderator','user')),
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
INSERT INTO user_roles_new(user_id,role,created_at,updated_at)
SELECT user_id,role,created_at,updated_at FROM user_roles;
DROP TABLE user_roles;
ALTER TABLE user_roles_new RENAME TO user_roles;
CREATE UNIQUE INDEX one_pulso_owner ON user_roles(role) WHERE role='owner';

-- 2) Allow reports on messages, as supported by POST /api/reports.
CREATE TABLE reports_new (
  id TEXT PRIMARY KEY,
  reporter_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  target_type TEXT NOT NULL CHECK (target_type IN ('post','profile','comment','message')),
  target_id TEXT NOT NULL,
  reason TEXT NOT NULL CHECK (reason IN ('spam','harassment','hate','nudity','impersonation','other')),
  details TEXT NOT NULL DEFAULT '' CHECK (length(details)<=500),
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','resolved','dismissed')),
  reviewed_by TEXT REFERENCES users(id) ON DELETE SET NULL,
  moderation_note TEXT NOT NULL DEFAULT '' CHECK (length(moderation_note)<=500),
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  reviewed_at TEXT
);
INSERT INTO reports_new(id,reporter_id,target_type,target_id,reason,details,status,reviewed_by,moderation_note,created_at,reviewed_at)
SELECT id,reporter_id,target_type,target_id,reason,details,status,reviewed_by,moderation_note,created_at,reviewed_at FROM reports;
DROP TABLE reports;
ALTER TABLE reports_new RENAME TO reports;
CREATE INDEX reports_status_idx ON reports(status,created_at DESC);

-- 3) Increase generic document capacity for image-heavy posts.
CREATE TABLE pulso_docs_new (
  path TEXT PRIMARY KEY,
  parent TEXT NOT NULL,
  data TEXT NOT NULL CHECK(length(data)<=1000000),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
INSERT INTO pulso_docs_new(path,parent,data,updated_at)
SELECT path,parent,data,updated_at FROM pulso_docs;
DROP TABLE pulso_docs;
ALTER TABLE pulso_docs_new RENAME TO pulso_docs;
CREATE INDEX pulso_docs_parent_idx ON pulso_docs(parent);

-- PULSO 1.1.1: allow the server-supported admin role in D1.
-- Safe for existing installations: preserves every user_roles row and timestamps.
-- Does not modify users, sessions, posts, profiles, or ownership assignments.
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

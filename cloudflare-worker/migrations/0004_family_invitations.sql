-- PULSO 1.2: one-time invitations for the private family network.
-- Safe to apply once; does not modify existing users, roles, posts, or sessions.
CREATE TABLE IF NOT EXISTS family_invitations (
  token_hash TEXT PRIMARY KEY,
  email TEXT,
  created_by TEXT NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  expires_at TEXT NOT NULL,
  used_at TEXT,
  used_by TEXT REFERENCES users(id)
);
CREATE INDEX IF NOT EXISTS family_invites_exp_idx ON family_invitations(expires_at,used_at);

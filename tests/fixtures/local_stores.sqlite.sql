CREATE TABLE items (key TEXT PRIMARY KEY, payload TEXT NOT NULL, sha TEXT NOT NULL);
CREATE TABLE ingress (id TEXT PRIMARY KEY, sha TEXT NOT NULL, source_key TEXT NOT NULL, outcome TEXT NOT NULL);
CREATE TABLE journal (seq INTEGER PRIMARY KEY AUTOINCREMENT, source_key TEXT NOT NULL, action TEXT NOT NULL, payload TEXT NOT NULL, sha TEXT NOT NULL);
CREATE TABLE scan_verdicts_v1(path TEXT, scope TEXT, body BLOB, tag BLOB, PRIMARY KEY(path,scope));
CREATE TABLE brief_bytes (session TEXT PRIMARY KEY, at_ms INTEGER, original INTEGER, brief INTEGER);
CREATE TABLE threads(id TEXT, cwd TEXT, tokens_used INTEGER, updated_at INTEGER, rollout_path TEXT);

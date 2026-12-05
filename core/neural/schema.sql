PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS evidence (
    id TEXT PRIMARY KEY NOT NULL,
    sha256 TEXT NOT NULL
        CHECK(length(sha256) = 64),
    source TEXT NOT NULL
        CHECK(length(source) > 0),
    stance INTEGER NOT NULL
        CHECK(stance IN (-1, 0, 1)),
    registered_at TEXT NOT NULL
        DEFAULT CURRENT_TIMESTAMP
) STRICT;

CREATE TABLE IF NOT EXISTS relations (
    origin TEXT NOT NULL,
    target TEXT NOT NULL,
    kind TEXT NOT NULL
        CHECK(kind IN (
            'supports',
            'contradicts',
            'depends_on'
        )),
    CHECK(origin != target),
    PRIMARY KEY(origin, target, kind),
    FOREIGN KEY(origin) REFERENCES evidence(id),
    FOREIGN KEY(target) REFERENCES evidence(id)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_hash
ON evidence(sha256);

CREATE INDEX IF NOT EXISTS idx_source
ON evidence(source);

CREATE TABLE IF NOT EXISTS temporal_events (
    evidence_id TEXT PRIMARY KEY NOT NULL,
    event_start TEXT,
    event_end TEXT,
    observed_at TEXT,
    CHECK (
      (event_start IS NULL) =
      (event_end IS NULL)
    ),
    FOREIGN KEY(evidence_id)
      REFERENCES evidence(id)
) STRICT;

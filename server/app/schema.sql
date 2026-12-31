-- Applied at every start. Later changes don't go in here but into numbered files next to this one: schema_001.sql ...
-- They say IF NOT EXISTS too: after an older backup was brought back, a file can run a second time.

CREATE TABLE IF NOT EXISTS cases (           -- what phones sent. No name, no address, no time
    id char(32) PRIMARY KEY, received date NOT NULL, day date, app text, library int,
    brand text, family text, model text,
    signs text[] NOT NULL, card text, who text, sure text,
    tried jsonb NOT NULL, ai jsonb, result text NOT NULL, solved_by text,
    situation char(64) NOT NULL);
CREATE INDEX IF NOT EXISTS cases_situation ON cases (situation);
CREATE INDEX IF NOT EXISTS cases_received ON cases (received);

CREATE TABLE IF NOT EXISTS situations (      -- cases with the same signs belong together
    key char(64) PRIMARY KEY, signs text[] NOT NULL, first_seen date,
    state text NOT NULL DEFAULT 'new' CHECK (state IN ('new', 'later', 'done', 'ignored')),
    note text NOT NULL DEFAULT '', presort jsonb);

CREATE TABLE IF NOT EXISTS tests (           -- "these signs must give this card"
    id serial PRIMARY KEY, name text UNIQUE NOT NULL, signs text[] NOT NULL, card text,
    source text NOT NULL CHECK (source IN ('repo', 'owner')),
    changed date NOT NULL, why text NOT NULL DEFAULT '');

CREATE TABLE IF NOT EXISTS draft (           -- the cards as the owner is changing them. One row
    one boolean PRIMARY KEY DEFAULT true CHECK (one), body jsonb NOT NULL, changed_at timestamptz NOT NULL);

CREATE TABLE IF NOT EXISTS releases (        -- `library`: the exact bytes that were checked and get signed
    version int PRIMARY KEY, library bytea NOT NULL, signed bytea, checked jsonb,
    state text NOT NULL CHECK (state IN ('ready', 'published', 'stopped')),
    why text NOT NULL, made_at timestamptz NOT NULL, published_at timestamptz);

CREATE TABLE IF NOT EXISTS sessions (token_hash char(64) PRIMARY KEY, until timestamptz NOT NULL);

CREATE TABLE IF NOT EXISTS log (id serial PRIMARY KEY, at timestamptz NOT NULL DEFAULT now(), what text NOT NULL);

CREATE TABLE IF NOT EXISTS schema_changes (number int PRIMARY KEY);

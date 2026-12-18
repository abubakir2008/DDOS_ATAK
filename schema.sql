-- Схема БД симулятора. Идемпотентна (можно выполнять много раз).
-- Эта БД хранит состояние ВИРТУАЛЬНЫХ серверов и историю симуляций.

CREATE TABLE IF NOT EXISTS servers (
    id          SERIAL PRIMARY KEY,
    position    INT NOT NULL DEFAULT 0,
    name        TEXT UNIQUE NOT NULL,
    role        TEXT NOT NULL,
    ip          TEXT NOT NULL,
    capacity    DOUBLE PRECISION NOT NULL,   -- условных запросов/с без защиты
    db_max      INT NOT NULL,                -- макс. подключений к БД сервера
    db_qps_max  DOUBLE PRECISION NOT NULL,   -- макс. QPS БД сервера
    db_exposure DOUBLE PRECISION NOT NULL,   -- зависимость сервиса от БД
    base_cpu    DOUBLE PRECISION NOT NULL,
    base_ram    DOUBLE PRECISION NOT NULL,
    base_net    DOUBLE PRECISION NOT NULL,
    base_conn   DOUBLE PRECISION NOT NULL,
    base_db     DOUBLE PRECISION NOT NULL,
    -- последствия атак
    compromised BOOLEAN NOT NULL DEFAULT FALSE,
    comp_type   TEXT NOT NULL DEFAULT '',
    infected    BOOLEAN NOT NULL DEFAULT FALSE,
    encrypted   DOUBLE PRECISION NOT NULL DEFAULT 0,
    mitm_active BOOLEAN NOT NULL DEFAULT FALSE,
    stolen      BIGINT NOT NULL DEFAULT 0,
    accounts    INT NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS defenses (
    server_id   INT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    attack_code TEXT NOT NULL,
    level       INT NOT NULL CHECK (level BETWEEN 0 AND 99),
    PRIMARY KEY (server_id, attack_code)
);

CREATE TABLE IF NOT EXISTS attack_runs (
    id          SERIAL PRIMARY KEY,
    started_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    attack_code TEXT NOT NULL,
    attack_name TEXT NOT NULL,
    bots        BIGINT NOT NULL,
    ticks       INT NOT NULL,
    targets     TEXT NOT NULL
);

-- построчный лог каждого сервера во время атаки
CREATE TABLE IF NOT EXISTS attack_ticks (
    id        BIGSERIAL PRIMARY KEY,
    run_id    INT NOT NULL REFERENCES attack_runs(id) ON DELETE CASCADE,
    server_id INT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    tick      INT NOT NULL,
    cpu       REAL, ram REAL, net REAL, conn REAL,
    db_load   REAL,
    db_harm   REAL,          -- ущерб БД именно от этой атаки, %
    avail     REAL,
    latency   REAL,
    status    TEXT,
    message   TEXT NOT NULL DEFAULT ''   -- текст события (взлом, шифрование...)
);
CREATE INDEX IF NOT EXISTS idx_ticks_run ON attack_ticks(run_id, server_id, tick);

CREATE TABLE IF NOT EXISTS attack_results (
    run_id        INT NOT NULL REFERENCES attack_runs(id) ON DELETE CASCADE,
    server_id     INT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    min_avail     REAL, avg_avail REAL,
    peak_cpu      REAL, peak_db REAL,
    peak_db_harm  REAL, avg_db_harm REAL,
    down_ticks    INT,
    blocked_pct   REAL,
    result        TEXT,
    PRIMARY KEY (run_id, server_id)
);

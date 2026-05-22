-- NetSniff Traffic Database Schema

CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- Services registry
CREATE TABLE IF NOT EXISTS services (
    id          SERIAL PRIMARY KEY,
    name        VARCHAR(100) NOT NULL UNIQUE,
    ip_address  INET NOT NULL,
    description TEXT,
    color       VARCHAR(7) DEFAULT '#4ade80',
    created_at  TIMESTAMPTZ DEFAULT NOW()
);

-- Traffic captures
CREATE TABLE IF NOT EXISTS traffic_captures (
    id              BIGSERIAL PRIMARY KEY,
    src_ip          INET NOT NULL,
    dst_ip          INET NOT NULL,
    src_port        INTEGER NOT NULL,
    dst_port        INTEGER NOT NULL,
    src_service_id  INTEGER REFERENCES services(id),
    dst_service_id  INTEGER REFERENCES services(id),
    protocol        VARCHAR(20) NOT NULL DEFAULT 'TCP',
    app_protocol    VARCHAR(30),           -- HTTP, HTTPS, DNS, etc.
    encrypted       BOOLEAN NOT NULL DEFAULT false,
    payload_preview TEXT,                  -- first 512 bytes of payload (unencrypted only)
    payload_size    BIGINT DEFAULT 0,
    tcp_flags       VARCHAR(30),
    tags            TEXT[],
    direction       VARCHAR(10),           -- 'A_TO_B' or 'B_TO_A'
    sniff_mode      VARCHAR(10) DEFAULT 'passive', -- 'passive' or 'mitm'
    captured_at     TIMESTAMPTZ DEFAULT NOW()
);

-- Tags for quick search/autocomplete
CREATE TABLE IF NOT EXISTS capture_tags (
    id          SERIAL PRIMARY KEY,
    tag         VARCHAR(100) NOT NULL UNIQUE,
    count       INTEGER DEFAULT 1,
    last_seen   TIMESTAMPTZ DEFAULT NOW()
);

-- Indexes
CREATE INDEX IF NOT EXISTS idx_traffic_src_ip      ON traffic_captures(src_ip);
CREATE INDEX IF NOT EXISTS idx_traffic_dst_ip      ON traffic_captures(dst_ip);
CREATE INDEX IF NOT EXISTS idx_traffic_captured_at ON traffic_captures(captured_at DESC);
CREATE INDEX IF NOT EXISTS idx_traffic_protocol    ON traffic_captures(app_protocol);
CREATE INDEX IF NOT EXISTS idx_traffic_encrypted   ON traffic_captures(encrypted);
CREATE INDEX IF NOT EXISTS idx_traffic_sniff_mode  ON traffic_captures(sniff_mode);
CREATE INDEX IF NOT EXISTS idx_traffic_tags        ON traffic_captures USING GIN(tags);
CREATE INDEX IF NOT EXISTS idx_tags_trgm           ON capture_tags USING GIN(tag gin_trgm_ops);

-- Seed some example services
INSERT INTO services (name, ip_address, description, color) VALUES
    ('ServiceA', '192.168.1.100', 'Primary API service', '#4ade80'),
    ('ServiceB', '10.0.0.50',    'Database backend',    '#60a5fa')
ON CONFLICT (name) DO NOTHING;

-- Seed demo data (mixed passive/mitm for realism)
INSERT INTO traffic_captures (src_ip, dst_ip, src_port, dst_port, src_service_id, dst_service_id, protocol, app_protocol, encrypted, payload_preview, payload_size, tcp_flags, tags, direction, sniff_mode, captured_at)
SELECT
    CASE WHEN i % 2 = 0 THEN '192.168.1.100'::inet ELSE '10.0.0.50'::inet END,
    CASE WHEN i % 2 = 0 THEN '10.0.0.50'::inet    ELSE '192.168.1.100'::inet END,
    CASE WHEN i % 2 = 0 THEN 49000 + (i % 1000) ELSE 8080 END,
    CASE WHEN i % 2 = 0 THEN 8080                  ELSE 49000 + (i % 1000) END,
    CASE WHEN i % 2 = 0 THEN 1 ELSE 2 END,
    CASE WHEN i % 2 = 0 THEN 2 ELSE 1 END,
    'TCP',
    CASE (i % 5) WHEN 0 THEN 'HTTP' WHEN 1 THEN 'HTTPS' WHEN 2 THEN 'gRPC' WHEN 3 THEN 'DNS' ELSE 'TCP' END,
    (i % 3 != 0),
    CASE WHEN i % 3 = 0 THEN 'GET /api/v1/health HTTP/1.1\r\nHost: service-b\r\n' ELSE NULL END,
    (512 + (i * 37 % 8192)),
    CASE (i % 4) WHEN 0 THEN 'SYNACK' WHEN 1 THEN 'ACK' WHEN 2 THEN 'FINACK' ELSE 'PSH' END,
    ARRAY[
        CASE (i % 6) WHEN 0 THEN 'health-check' WHEN 1 THEN 'auth' WHEN 2 THEN 'api-call' WHEN 3 THEN 'db-query' WHEN 4 THEN 'cache-hit' ELSE 'error' END,
        CASE (i % 3) WHEN 0 THEN 'prod' WHEN 1 THEN 'staging' ELSE 'dev' END
    ],
    CASE WHEN i % 2 = 0 THEN 'A_TO_B' ELSE 'B_TO_A' END,
    CASE WHEN i % 4 < 3 THEN 'passive' ELSE 'mitm' END,
    NOW() - (interval '1 second' * (1000 - i))
FROM generate_series(1, 200) AS i;

-- Populate tags from existing data
INSERT INTO capture_tags (tag, count, last_seen)
SELECT unnest(tags) as tag, COUNT(*) as count, MAX(captured_at) as last_seen
FROM traffic_captures
GROUP BY tag
ON CONFLICT (tag) DO UPDATE SET count = EXCLUDED.count, last_seen = EXCLUDED.last_seen;

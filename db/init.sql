-- 教材用の架空データだけを入れる（実在の人・会社・サービスのデータは含まない）
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE lab_tenants (
    tenant_id  INT PRIMARY KEY,
    site_code  TEXT UNIQUE NOT NULL,
    site_name  TEXT NOT NULL
);

CREATE TABLE lab_users (
    user_id          INT PRIMARY KEY,
    tenant_id        INT NOT NULL REFERENCES lab_tenants(tenant_id),
    email            TEXT UNIQUE NOT NULL,
    display_name     TEXT NOT NULL,
    password_hash    TEXT NOT NULL,
    mfa_enabled      BOOLEAN NOT NULL DEFAULT TRUE,
    mfa_seed         TEXT NOT NULL,
    last_totp_step   BIGINT,
    failed_attempts  INT NOT NULL DEFAULT 0,
    locked_until     TIMESTAMPTZ
);

CREATE TABLE lab_sessions (
    token       TEXT PRIMARY KEY,
    user_id     INT NOT NULL REFERENCES lab_users(user_id),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE lab_login_challenges (
    challenge_id  TEXT PRIMARY KEY,
    user_id       INT NOT NULL REFERENCES lab_users(user_id),
    expires_at    TIMESTAMPTZ NOT NULL,
    used          BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE lab_operators (
    operator_id   SERIAL PRIMARY KEY,
    email         TEXT UNIQUE NOT NULL,
    display_name  TEXT NOT NULL,
    api_token     TEXT UNIQUE NOT NULL,
    created_via   TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE lab_batch_jobs (
    job_id       INT PRIMARY KEY,
    job_name     TEXT NOT NULL,
    schedule     TEXT NOT NULL,
    last_status  TEXT NOT NULL
);

CREATE TABLE lab_inquiries (
    inquiry_id     INT PRIMARY KEY,
    tenant_id      INT NOT NULL REFERENCES lab_tenants(tenant_id),
    contact_name   TEXT NOT NULL,
    contact_email  TEXT NOT NULL,
    contact_phone  TEXT NOT NULL,
    message        TEXT NOT NULL,
    received_at    DATE NOT NULL
);

CREATE TABLE lab_pages (
    page_id    INT PRIMARY KEY,
    tenant_id  INT NOT NULL REFERENCES lab_tenants(tenant_id),
    slug       TEXT NOT NULL,
    title      TEXT NOT NULL,
    status     TEXT NOT NULL CHECK (status IN ('published', 'draft', 'private')),
    body       TEXT NOT NULL,
    UNIQUE (tenant_id, slug)
);

INSERT INTO lab_tenants VALUES
    (1, 'site-a', 'デモ商会サンプル店'),
    (2, 'site-b', 'サンプル工房デモ'),
    (3, 'site-c', 'デモ製作所サンプル');

-- パスワードは pgcrypto の bcrypt で保存する（平文は README の演習手順にだけ書く）
INSERT INTO lab_users (user_id, tenant_id, email, display_name, password_hash, mfa_enabled, mfa_seed) VALUES
    (11, 1, 'taro.yamada@example.invalid',    '山田 太郎', crypt('demo-pass-yamada',   gen_salt('bf', 8)), TRUE,  'demo-mfa-seed-yamada'),
    (12, 2, 'hanako.sato@example.invalid',    '佐藤 花子', crypt('demo-pass-sato',     gen_salt('bf', 8)), TRUE,  'demo-mfa-seed-sato'),
    (13, 3, 'ichiro.suzuki@example.invalid',  '鈴木 一郎', crypt('demo-pass-suzuki',   gen_salt('bf', 8)), TRUE,  'demo-mfa-seed-suzuki'),
    (14, 1, 'kenta.watanabe@example.invalid', '渡辺 健太', crypt('demo-pass-watanabe', gen_salt('bf', 8)), TRUE,  'demo-mfa-seed-watanabe');

INSERT INTO lab_operators (email, display_name, api_token, created_via) VALUES
    ('ops.lead@example.invalid', '運用担当 デモ', 'opk_demo_root', 'seed');

INSERT INTO lab_batch_jobs VALUES
    (1, 'nightly_form_export', '0 3 * * *', 'succeeded'),
    (2, 'weekly_sitemap_build', '0 4 * * 1', 'succeeded'),
    (3, 'hourly_mail_queue', '0 * * * *', 'running');

INSERT INTO lab_inquiries VALUES
    (101, 1, '中村 彩',   'aya.nakamura@example.invalid',   '090-0000-0011', '資料請求（東京都サンプル区）', '2026-10-01'),
    (102, 1, '小林 翔',   'sho.kobayashi@example.invalid',  '090-0000-0012', 'デモ相談の希望',               '2026-10-02'),
    (201, 2, '伊藤 美咲', 'misaki.ito@example.invalid',     '090-0000-0021', '見積もり依頼（東京都サンプル区）', '2026-10-03'),
    (202, 2, '加藤 大輔', 'daisuke.kato@example.invalid',   '090-0000-0022', '採用についての問い合わせ',     '2026-10-04'),
    (301, 3, '吉田 陽子', 'yoko.yoshida@example.invalid',   '090-0000-0031', 'セミナー参加の申し込み',       '2026-10-05');

INSERT INTO lab_pages VALUES
    (1001, 1, 'about',         '会社案内',             'published', '公開ページ本文 PUB-A-ABOUT'),
    (1002, 1, 'campaign-2027', '公開前キャンペーン',   'draft',     '公開前の価格表 DRAFT-A-CAMPAIGN'),
    (2001, 2, 'news',          'お知らせ',             'published', '公開ページ本文 PUB-B-NEWS'),
    (2002, 2, 'members-only',  '会員限定資料',         'private',   '会員限定の資料 PRIVATE-B-MEMBERS'),
    (3001, 3, 'price-plan',    '料金改定の下書き',     'draft',     '改定前の下書き DRAFT-C-PRICE');

-- アプリの接続ロール（スーパーユーザーではない。列単位の最小権限は教材の対象外）
CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass';
GRANT USAGE ON SCHEMA public TO lab_app;
GRANT SELECT ON lab_tenants, lab_batch_jobs, lab_inquiries, lab_pages TO lab_app;
GRANT SELECT, UPDATE ON lab_users TO lab_app;
GRANT SELECT, INSERT ON lab_sessions, lab_operators TO lab_app;
GRANT SELECT, INSERT, UPDATE ON lab_login_challenges TO lab_app;
GRANT USAGE ON SEQUENCE lab_operators_operator_id_seq TO lab_app;

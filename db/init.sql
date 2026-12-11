-- 教材用の架空データだけを入れる（実在の人・会社・サイトのデータは入れない）
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1つの CMS で預かっている複数の架空サイト
CREATE TABLE lab_sites (
    site_id     SERIAL PRIMARY KEY,
    slug        TEXT NOT NULL UNIQUE,
    title       TEXT NOT NULL,
    owner_label TEXT NOT NULL
);

INSERT INTO lab_sites (slug, title, owner_label) VALUES
    ('sample-clinic-a', 'サンプル内科クリニック（架空）', '東京都サンプル区の架空の医院A'),
    ('sample-dental-b', 'サンプル歯科医院（架空）',       '東京都サンプル区の架空の医院B'),
    ('sample-care-c',   'サンプル訪問看護ステーション（架空）', '東京都サンプル区の架空の事業所C');

-- CMS の管理アカウント（パスワードは pgcrypto の bcrypt で保存）
CREATE TABLE cms_users (
    user_id       SERIAL PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    display_name  TEXT NOT NULL DEFAULT '',
    email         TEXT NOT NULL DEFAULT '',
    role          TEXT NOT NULL CHECK (role IN ('administrator', 'editor')),
    password_hash TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO cms_users (username, display_name, email, role, password_hash) VALUES
    ('lab_admin',  '山田 太郎', 'taro.yamada@example.invalid',  'administrator', crypt('lab-admin-demo-pass',  gen_salt('bf', 8))),
    ('lab_editor', '佐藤 花子', 'hanako.sato@example.invalid', 'editor',        crypt('lab-editor-demo-pass', gen_salt('bf', 8)));

CREATE TABLE cms_sessions (
    token      TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES cms_users(user_id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 各サイトの問い合わせフォームの受付内容（架空）
CREATE TABLE lab_inquiries (
    inquiry_id   SERIAL PRIMARY KEY,
    site_id      INTEGER NOT NULL REFERENCES lab_sites(site_id),
    sender_name  TEXT NOT NULL,
    sender_email TEXT NOT NULL,
    sender_phone TEXT NOT NULL DEFAULT '',
    message      TEXT NOT NULL,
    received_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO lab_inquiries (site_id, sender_name, sender_email, sender_phone, message) VALUES
    (1, '鈴木 一郎', 'ichiro.suzuki@example.invalid', '090-0000-0031', '初診の予約について相談したいです（架空の問い合わせ）'),
    (2, '伊藤 美咲', 'misaki.ito@example.invalid',    '090-0000-0032', '矯正の費用の目安を知りたいです（架空の問い合わせ）'),
    (3, '渡辺 健太', 'kenta.watanabe@example.invalid', '090-0000-0033', '家族の訪問看護の利用を検討しています（架空の問い合わせ）');

-- アカウント操作の記録用（main では何も書かれない）
CREATE TABLE cms_audit_logs (
    log_id          BIGSERIAL PRIMARY KEY,
    logged_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_username  TEXT,
    event_kind      TEXT NOT NULL,
    target_username TEXT,
    outcome         TEXT NOT NULL
);

-- 修正：アプリの接続ロールは非スーパーユーザーで、使う列と操作だけを許す
CREATE ROLE cms_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD 'cms_app_demo_pass';

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO cms_app;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;

-- 公開ページ
GRANT SELECT ON lab_sites TO cms_app;

-- アカウント：ログインの照合・一覧・作成・パスワードの変更に要る列だけ（email は読めない、role は変えられない、削除できない）
GRANT SELECT (user_id, username, display_name, role, password_hash) ON cms_users TO cms_app;
GRANT INSERT (username, display_name, email, role, password_hash) ON cms_users TO cms_app;
GRANT UPDATE (password_hash, updated_at) ON cms_users TO cms_app;
GRANT USAGE ON SEQUENCE cms_users_user_id_seq TO cms_app;

-- セッション：発行・照合・パスワード変更時の失効
GRANT SELECT, INSERT, DELETE ON cms_sessions TO cms_app;

-- 問い合わせ：受け付け（INSERT）はできるが、氏名・連絡先・本文は読めない（件数の集計に使う列だけ読める）
GRANT INSERT (site_id, sender_name, sender_email, sender_phone, message) ON lab_inquiries TO cms_app;
GRANT SELECT (inquiry_id, site_id) ON lab_inquiries TO cms_app;
GRANT USAGE ON SEQUENCE lab_inquiries_inquiry_id_seq TO cms_app;

-- 記録：追記だけ（読めない・書き換えられない・消せない）
GRANT INSERT (actor_username, event_kind, target_username, outcome) ON cms_audit_logs TO cms_app;
GRANT USAGE ON SEQUENCE cms_audit_logs_log_id_seq TO cms_app;

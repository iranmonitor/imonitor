use crate::app_types::{
    AdminUser, AppSettings, BackupJob, BackupJobTargetLink, BackupRecord, BackupTarget,
    FreeReportRecord, HistoryPoint, MonitorCheckRow, MonitorFolder, PortForwardRule,
    SourceIpRule, SpeedLimitRule, StoredSnapshot, SystemSample, TcpConnLimitPolicy, TrafficWatcher,
    UiLanguage,
};
use crate::types::CheckResult;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::{Condvar, Mutex};
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_STORED_SNAPSHOTS: u64 = 100_000;
const SQLITE_BUSY_TIMEOUT_MS: &str = "15000";

// Random session cookies are bearer secrets. Keep only their digests at rest.
pub(crate) fn session_hash(token: &str) -> String {
    use base64::Engine;
    let digest = ring::digest::digest(&ring::digest::SHA256, token.as_bytes());
    format!("sha256:{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest.as_ref()))
}

pub struct Database {
    path: PathBuf,
}

impl Database {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    // Create the file privately before sqlite can create a journal. Tighten
    // legacy files by descriptor, never through a symlink or shared hard link.
    fn secure_files(&self) -> Result<(), String> {
        #[cfg(unix)]
        {
            use std::fs::{self, OpenOptions, Permissions};
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
            for suffix in ["", "-wal", "-shm", "-journal"] {
                let mut path = self.path.as_os_str().to_owned();
                path.push(suffix);
                let mut options = OpenOptions::new();
                options.read(true).write(true).mode(0o600);
                let original = match fs::symlink_metadata(&path) {
                    Ok(meta) if meta.is_file() && meta.nlink() == 1 => Some(meta),
                    Ok(_) => return Err("Database and journal paths must be unlinked regular files".into()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        if !suffix.is_empty() { continue; }
                        options.create_new(true);
                        None
                    }
                    Err(e) => return Err(format!("Cannot inspect database permissions: {e}")),
                };
                let file = options.open(&path).map_err(|e| format!("Cannot open database file: {e}"))?;
                let meta = file.metadata().map_err(|e| format!("Cannot inspect database file: {e}"))?;
                if !meta.is_file() || meta.nlink() != 1 ||
                    original.is_some_and(|m| m.dev() != meta.dev() || m.ino() != meta.ino()) {
                    return Err("Database file changed during startup".into());
                }
                if meta.mode() & 0o7777 != 0o600 {
                    file.set_permissions(Permissions::from_mode(0o600))
                        .map_err(|e| format!("Cannot secure database file: {e}"))?;
                }
            }
        }
        Ok(())
    }

    pub fn init(&self) -> Result<(), String> {
        self.secure_files()?;
        // WAL lets dashboard reads continue while the monitor cycle writes.
        self.exec("PRAGMA journal_mode=WAL;")?;
        let schema = r#"
BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    expires_at_unix INTEGER NOT NULL,
    created_at_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    check_id TEXT NOT NULL UNIQUE,
    label TEXT NOT NULL,
    kind TEXT NOT NULL,
    plan_required TEXT NOT NULL DEFAULT 'unrestricted',
    enabled INTEGER NOT NULL,
    public_visible INTEGER NOT NULL,
    display_group TEXT NOT NULL DEFAULT '',
    group_logo_url TEXT NOT NULL DEFAULT '',
    group_logo_shape TEXT NOT NULL DEFAULT 'rounded',
    check_json TEXT NOT NULL,
    created_at_unix INTEGER NOT NULL,
    updated_at_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS monitor_folders (
    name TEXT PRIMARY KEY,
    logo_url TEXT NOT NULL DEFAULT '',
    logo_shape TEXT NOT NULL DEFAULT 'rounded',
    created_at_unix INTEGER NOT NULL,
    updated_at_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at_unix INTEGER NOT NULL,
    plan_mode TEXT NOT NULL DEFAULT 'unrestricted',
    overall_status TEXT NOT NULL,
    system_json TEXT NOT NULL,
    results_json TEXT NOT NULL,
    summary_json TEXT NOT NULL,
    result_slots TEXT
);

CREATE TABLE IF NOT EXISTS speed_job_results (
    job_id TEXT PRIMARY KEY,
    finished_at_unix INTEGER NOT NULL,
    payload TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_speed_job_results_finished
    ON speed_job_results(finished_at_unix, job_id);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires
    ON admin_sessions(expires_at_unix);
CREATE INDEX IF NOT EXISTS idx_checks_created
    ON checks(created_at_unix, id);

CREATE TABLE IF NOT EXISTS system_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    observed_at_unix INTEGER NOT NULL,
    cpu_percent REAL NOT NULL,
    ram_percent REAL NOT NULL,
    swap_percent REAL NOT NULL,
    disk_percent REAL NOT NULL,
    rx_bps INTEGER NOT NULL,
    tx_bps INTEGER NOT NULL,
    load1 REAL NOT NULL,
    load5 REAL NOT NULL,
    load15 REAL NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_snapshots_created_at
    ON snapshots(created_at_unix, id);
CREATE INDEX IF NOT EXISTS idx_system_samples_observed_at
    ON system_samples(observed_at_unix, id);

CREATE TABLE IF NOT EXISTS free_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at_unix INTEGER NOT NULL,
    status TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    response_text TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS traffic_watchers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    label TEXT NOT NULL,
    family TEXT NOT NULL,
    direction TEXT NOT NULL,
    protocol TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    target_port INTEGER NOT NULL,
    enabled INTEGER NOT NULL,
    last_packets INTEGER NOT NULL,
    last_bytes INTEGER NOT NULL,
    total_packets INTEGER NOT NULL,
    total_bytes INTEGER NOT NULL,
    current_bps INTEGER NOT NULL,
    created_at_unix INTEGER NOT NULL,
    updated_at_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS speed_limits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    interface_name TEXT NOT NULL,
    protocol TEXT NOT NULL,
    port INTEGER NOT NULL,
    rate_value INTEGER NOT NULL,
    rate_unit TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    applied INTEGER NOT NULL,
    last_status TEXT NOT NULL,
    created_at_unix INTEGER NOT NULL,
    updated_at_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS tcp_conn_limit (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    enabled INTEGER NOT NULL,
    target_port INTEGER NOT NULL DEFAULT 443,
    limit_per_ip INTEGER NOT NULL,
    last_status TEXT NOT NULL,
    updated_at_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS port_forward_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    label TEXT NOT NULL,
    family TEXT NOT NULL,
    protocol TEXT NOT NULL,
    interface_name TEXT NOT NULL DEFAULT '',
    source_ip TEXT NOT NULL DEFAULT '',
    listen_port INTEGER NOT NULL,
    target_host TEXT NOT NULL,
    target_port INTEGER NOT NULL,
    enabled INTEGER NOT NULL,
    last_status TEXT NOT NULL,
    created_at_unix INTEGER NOT NULL,
    updated_at_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS source_ip_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    label TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'paired',
    family TEXT NOT NULL,
    protocol TEXT NOT NULL DEFAULT 'all',
    match_port INTEGER NOT NULL DEFAULT 0,
    interface_name TEXT NOT NULL DEFAULT '',
    destination_ip TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    translate_ip TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL,
    last_status TEXT NOT NULL,
    created_at_unix INTEGER NOT NULL,
    updated_at_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS backup_targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    label TEXT NOT NULL,
    protocol TEXT NOT NULL,
    endpoint TEXT NOT NULL DEFAULT '',
    port INTEGER NOT NULL DEFAULT 0,
    username TEXT NOT NULL DEFAULT '',
    password TEXT NOT NULL DEFAULT '',
    remote_path TEXT NOT NULL DEFAULT '',
    s3_bucket TEXT NOT NULL DEFAULT '',
    s3_region TEXT NOT NULL DEFAULT '',
    s3_endpoint TEXT NOT NULL DEFAULT '',
    s3_access_key TEXT NOT NULL DEFAULT '',
    s3_secret_key TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    last_status TEXT NOT NULL DEFAULT 'pending',
    created_at_unix INTEGER NOT NULL,
    updated_at_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS backup_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    label TEXT NOT NULL,
    source_paths_json TEXT NOT NULL,
    include_hidden INTEGER NOT NULL DEFAULT 0,
    compression_format TEXT NOT NULL DEFAULT 'tar.gz',
    schedule_kind TEXT NOT NULL DEFAULT 'daily',
    schedule_value INTEGER NOT NULL DEFAULT 1,
    retention_count INTEGER NOT NULL DEFAULT 8,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_status TEXT NOT NULL DEFAULT 'pending',
    last_run_at_unix INTEGER NOT NULL DEFAULT 0,
    next_run_at_unix INTEGER NOT NULL DEFAULT 0,
    created_at_unix INTEGER NOT NULL,
    updated_at_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS backup_job_targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id INTEGER NOT NULL,
    target_id INTEGER NOT NULL,
    created_at_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS backup_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id INTEGER NOT NULL,
    target_id INTEGER NOT NULL,
    archive_name TEXT NOT NULL,
    archive_size_bytes INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    remote_locator TEXT NOT NULL DEFAULT '',
    created_at_unix INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_backup_records_job_target
    ON backup_records(job_id, target_id, created_at_unix, id);
CREATE INDEX IF NOT EXISTS idx_backup_records_created
    ON backup_records(created_at_unix, id);
"#;
        // Inspect once, before writing. Missing tables are created at the current
        // schema by the same transaction. A conflicting concurrent migration
        // fails closed with -bail and rolls back the entire transaction.
        let columns = self.query_json(
            "SELECT m.name AS tbl, p.name AS col FROM sqlite_master AS m
             JOIN pragma_table_info(m.name) AS p WHERE m.type = 'table';"
        )?;
        let exists = |table: &str| columns.iter().any(|r| r["tbl"] == table);
        let mut migration = schema.to_string();
        for (table, column, definition) in [
            ("tcp_conn_limit", "target_port", "INTEGER NOT NULL DEFAULT 443"),
            ("checks", "display_group", "TEXT NOT NULL DEFAULT ''"),
            ("checks", "group_logo_url", "TEXT NOT NULL DEFAULT ''"),
            ("checks", "group_logo_shape", "TEXT NOT NULL DEFAULT 'rounded'"),
            ("port_forward_rules", "interface_name", "TEXT NOT NULL DEFAULT ''"),
            ("port_forward_rules", "source_ip", "TEXT NOT NULL DEFAULT ''"),
            ("source_ip_rules", "protocol", "TEXT NOT NULL DEFAULT 'all'"),
            ("source_ip_rules", "mode", "TEXT NOT NULL DEFAULT 'paired'"),
            ("source_ip_rules", "match_port", "INTEGER NOT NULL DEFAULT 0"),
            ("source_ip_rules", "interface_name", "TEXT NOT NULL DEFAULT ''"),
            ("source_ip_rules", "translate_ip", "TEXT NOT NULL DEFAULT ''"),
            ("backup_targets", "endpoint", "TEXT NOT NULL DEFAULT ''"),
            ("backup_jobs", "next_run_at_unix", "INTEGER NOT NULL DEFAULT 0"),
            ("snapshots", "result_slots", "TEXT"),
        ] {
            if exists(table) && !columns.iter().any(|r| r["tbl"] == table && r["col"] == column) {
                migration.push_str(&format!("ALTER TABLE {table} ADD COLUMN {column} {definition};\n"));
            }
        }
        let now = unix_now();
        if exists("admin_sessions") {
            let legacy = self.query_json(&format!(
                "SELECT token FROM admin_sessions WHERE expires_at_unix > {now}
                 AND token NOT GLOB 'sha256:*';"
            ))?;
            for row in legacy {
                let token = row["token"].as_str().ok_or("Invalid legacy session")?;
                migration.push_str(&format!(
                    "UPDATE admin_sessions SET token = {} WHERE token = {};\n",
                    sql_quote(&session_hash(token)), sql_quote(token)
                ));
            }
        }
        // Retain the inert historical plan columns and all checks and history.
        migration.push_str(&format!(
            "DELETE FROM settings WHERE key = 'plan_mode' OR substr(key, 1, 8) = 'license_';
             DELETE FROM admin_sessions WHERE expires_at_unix <= {now};
             INSERT OR IGNORE INTO tcp_conn_limit (id, enabled, target_port, limit_per_ip, last_status, updated_at_unix)
             VALUES (1, 0, 443, 150, 'not_applied', 0);
             COMMIT;"
        ));
        self.exec(&migration)
    }

    pub fn count_rows(&self, table: &str) -> Result<u64, String> {
        let sql = format!("SELECT COUNT(*) AS count FROM {table};");
        let rows = self.query_json(&sql)?;
        let count = rows
            .first()
            .and_then(|row| row.get("count"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        Ok(count)
    }

    pub fn load_settings(&self) -> Result<AppSettings, String> {
        let rows = self.query_json("SELECT key, value FROM settings;")?;
        let mut settings = AppSettings::default();
        for row in rows {
            let key = row.get("key").and_then(Value::as_str).unwrap_or("");
            let value = row.get("value").and_then(Value::as_str).unwrap_or("");
            match key {
                "app_name" => settings.app_name = value.to_string(),
                "bind_addr" => settings.bind_addr = value.to_string(),
                "agent_id" => settings.agent_id = value.to_string(),
                "interval_secs" => settings.interval_secs = value.parse::<u64>().unwrap_or(60),
                "default_language" => settings.default_language = UiLanguage::from_str(value),
                "public_title" => settings.public_title = value.to_string(),
                "public_subtitle" => settings.public_subtitle = value.to_string(),
                "public_share_enabled" => settings.public_share_enabled = parse_bool(value),
                "public_history_points" => {
                    settings.public_history_points = value.parse::<usize>().unwrap_or(48)
                }
                "primary_color" => settings.primary_color = value.to_string(),
                "secondary_color" => settings.secondary_color = value.to_string(),
                "background_color" => settings.background_color = value.to_string(),
                "dark_mode_default" => settings.dark_mode_default = parse_bool(value),
                "logo_url" => settings.logo_url = value.to_string(),
                "favicon_url" => settings.favicon_url = value.to_string(),
                "contact_email" => settings.contact_email = value.to_string(),
                "contact_telegram" => settings.contact_telegram = value.to_string(),
                "contact_phone" => settings.contact_phone = value.to_string(),
                "telegram_bot_token" => settings.telegram_bot_token = value.to_string(),
                "telegram_admin_chat_id" => settings.telegram_admin_chat_id = value.to_string(),
                "telegram_failure_threshold" => {
                    settings.telegram_failure_threshold = value.parse::<u32>().unwrap_or(3).max(1)
                }
                "telegram_socks5_host" => settings.telegram_socks5_host = value.to_string(),
                "telegram_socks5_port" => {
                    settings.telegram_socks5_port = value.parse::<u16>().unwrap_or(1080)
                }
                "telegram_socks5_username" => settings.telegram_socks5_username = value.to_string(),
                "telegram_socks5_password" => settings.telegram_socks5_password = value.to_string(),
                "public_base_url" => settings.public_base_url = value.to_string(),
                "admin_base_url" => settings.admin_base_url = value.to_string(),
                "ssl_mode" => settings.ssl_mode = value.to_string(),
                "ssl_cert_path" => settings.ssl_cert_path = value.to_string(),
                "ssl_key_path" => settings.ssl_key_path = value.to_string(),
                "reverse_proxy_server_name" => settings.reverse_proxy_server_name = value.to_string(),
                "reverse_proxy_enabled" => settings.reverse_proxy_enabled = parse_bool(value),
                "free_report_enabled" => settings.free_report_enabled = parse_bool(value),
                "free_report_endpoint" => settings.free_report_endpoint = value.to_string(),
                "free_report_token" => settings.free_report_token = value.to_string(),
                "free_report_websites" => settings.free_report_websites = value.to_string(),
                "notes" => settings.notes = value.to_string(),
                _ => {}
            }
        }
        Ok(settings)
    }

    pub fn save_settings(&self, settings: &AppSettings) -> Result<(), String> {
        let mut transaction = String::from(
            "BEGIN IMMEDIATE; DELETE FROM settings WHERE key = 'plan_mode' OR substr(key, 1, 8) = 'license_';\n"
        );
        let entries = vec![
            ("app_name", settings.app_name.clone()),
            ("bind_addr", settings.bind_addr.clone()),
            ("agent_id", settings.agent_id.clone()),
            ("interval_secs", settings.interval_secs.to_string()),
            ("default_language", settings.default_language.as_str().to_string()),
            ("public_title", settings.public_title.clone()),
            ("public_subtitle", settings.public_subtitle.clone()),
            (
                "public_share_enabled",
                bool_to_sql_string(settings.public_share_enabled),
            ),
            (
                "public_history_points",
                settings.public_history_points.to_string(),
            ),
            ("primary_color", settings.primary_color.clone()),
            ("secondary_color", settings.secondary_color.clone()),
            ("background_color", settings.background_color.clone()),
            (
                "dark_mode_default",
                bool_to_sql_string(settings.dark_mode_default),
            ),
            ("logo_url", settings.logo_url.clone()),
            ("favicon_url", settings.favicon_url.clone()),
            ("contact_email", settings.contact_email.clone()),
            ("contact_telegram", settings.contact_telegram.clone()),
            ("contact_phone", settings.contact_phone.clone()),
            ("telegram_bot_token", settings.telegram_bot_token.clone()),
            (
                "telegram_admin_chat_id",
                settings.telegram_admin_chat_id.clone(),
            ),
            (
                "telegram_failure_threshold",
                settings.telegram_failure_threshold.to_string(),
            ),
            ("telegram_socks5_host", settings.telegram_socks5_host.clone()),
            (
                "telegram_socks5_port",
                settings.telegram_socks5_port.to_string(),
            ),
            (
                "telegram_socks5_username",
                settings.telegram_socks5_username.clone(),
            ),
            (
                "telegram_socks5_password",
                settings.telegram_socks5_password.clone(),
            ),
            ("public_base_url", settings.public_base_url.clone()),
            ("admin_base_url", settings.admin_base_url.clone()),
            ("ssl_mode", settings.ssl_mode.clone()),
            ("ssl_cert_path", settings.ssl_cert_path.clone()),
            ("ssl_key_path", settings.ssl_key_path.clone()),
            (
                "reverse_proxy_server_name",
                settings.reverse_proxy_server_name.clone(),
            ),
            (
                "reverse_proxy_enabled",
                bool_to_sql_string(settings.reverse_proxy_enabled),
            ),
            (
                "free_report_enabled",
                bool_to_sql_string(settings.free_report_enabled),
            ),
            ("free_report_endpoint", settings.free_report_endpoint.clone()),
            ("free_report_token", settings.free_report_token.clone()),
            ("free_report_websites", settings.free_report_websites.clone()),
            ("notes", settings.notes.clone()),
        ];

        for (key, value) in entries {
            let sql = format!(
                "INSERT INTO settings (key, value) VALUES ({}, {})
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
                sql_quote(key),
                sql_quote(&value)
            );
            transaction.push_str(&sql);
            transaction.push('\n');
        }
        transaction.push_str("COMMIT;");
        self.exec(&transaction)
    }

    pub fn ensure_admin_user(
        &self,
        username: &str,
        password_hash: &str,
    ) -> Result<bool, String> {
        let sql = format!(
            "INSERT OR IGNORE INTO admin_users (username, password_hash, created_at_unix)
             VALUES ({}, {}, {});",
            sql_quote(username),
            sql_quote(password_hash),
            unix_now()
        );
        let rows = self.query_json(&format!("{sql} SELECT changes() AS inserted;"))?;
        Ok(rows.first().is_some_and(|row| row["inserted"] == 1))
    }

    pub fn get_admin_user_hash(&self, username: &str) -> Result<Option<(i64, String)>, String> {
        let sql = format!(
            "SELECT id, password_hash FROM admin_users WHERE username = {} LIMIT 1;",
            sql_quote(username)
        );
        let rows = self.query_json(&sql)?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        let user_id = row.get("id").and_then(Value::as_i64).unwrap_or(0);
        let password_hash = row
            .get("password_hash")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        Ok(Some((user_id, password_hash)))
    }

    pub fn first_admin_user(&self) -> Result<Option<AdminUser>, String> {
        let sql = "SELECT id, username, password_hash, created_at_unix
                   FROM admin_users
                   ORDER BY id ASC
                   LIMIT 1;";
        let rows = self.query_json(sql)?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        Ok(Some(AdminUser {
            id: row.get("id").and_then(Value::as_i64).unwrap_or(0),
            username: row
                .get("username")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            password_hash: row
                .get("password_hash")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            created_at_unix: row
                .get("created_at_unix")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        }))
    }

    pub fn update_admin_user(
        &self,
        user_id: i64,
        username: &str,
        password_hash: &str,
    ) -> Result<(), String> {
        let sql = format!(
            "UPDATE admin_users
             SET username = {username},
                 password_hash = {password_hash}
             WHERE id = {user_id};",
            username = sql_quote(username),
            password_hash = sql_quote(password_hash),
            user_id = user_id,
        );
        self.exec(&sql)
    }

    pub fn create_session(&self, user_id: i64, token: &str, expires_at_unix: u64) -> Result<(), String> {
        let sql = format!(
            "BEGIN IMMEDIATE;
             DELETE FROM admin_sessions WHERE expires_at_unix <= {now};
             INSERT INTO admin_sessions (token, user_id, expires_at_unix, created_at_unix)
             VALUES ({}, {}, {}, {now}); COMMIT;",
            sql_quote(&session_hash(token)),
            user_id,
            expires_at_unix,
            now = unix_now()
        );
        self.exec(&sql)
    }

    pub fn session_user_id(&self, token: &str) -> Result<Option<i64>, String> {
        let sql = format!(
            "SELECT user_id FROM admin_sessions
             WHERE token = {} AND expires_at_unix > {}
             LIMIT 1;",
            sql_quote(&session_hash(token)),
            unix_now()
        );
        let rows = self.query_json(&sql)?;
        Ok(rows
            .first()
            .and_then(|row| row.get("user_id"))
            .and_then(Value::as_i64))
    }

    pub fn delete_session(&self, token: &str) -> Result<(), String> {
        let sql = format!("DELETE FROM admin_sessions WHERE token = {};", sql_quote(&session_hash(token)));
        self.exec(&sql)
    }

    pub fn clear_all_sessions(&self) -> Result<(), String> {
        self.exec("DELETE FROM admin_sessions;")
    }

    pub fn upsert_check(&self, row: &MonitorCheckRow) -> Result<(), String> {
        let sql = format!(
            "INSERT INTO checks
                (check_id, label, kind, plan_required, enabled, public_visible, display_group, group_logo_url, group_logo_shape, check_json, created_at_unix, updated_at_unix)
             VALUES
                ({check_id}, {label}, {kind}, 'unrestricted', {enabled}, {public_visible}, {display_group}, {group_logo_url}, {group_logo_shape}, {check_json}, {created_at}, {updated_at})
             ON CONFLICT(check_id) DO UPDATE SET
                label = excluded.label,
                kind = excluded.kind,
                enabled = excluded.enabled,
                public_visible = excluded.public_visible,
                display_group = excluded.display_group,
                group_logo_url = excluded.group_logo_url,
                group_logo_shape = excluded.group_logo_shape,
                check_json = excluded.check_json,
                updated_at_unix = excluded.updated_at_unix;",
            check_id = sql_quote(&row.check_id),
            label = sql_quote(&row.label),
            kind = sql_quote(&row.kind),
            enabled = bool_to_sql_int(row.enabled),
            public_visible = bool_to_sql_int(row.public_visible),
            display_group = sql_quote(&row.display_group),
            group_logo_url = sql_quote(&row.group_logo_url),
            group_logo_shape = sql_quote(&row.group_logo_shape),
            check_json = sql_quote(&row.check_json),
            created_at = row.created_at_unix,
            updated_at = row.updated_at_unix,
        );
        self.exec(&sql)
    }

    pub fn list_checks(&self) -> Result<Vec<MonitorCheckRow>, String> {
        let sql = "SELECT
                id AS db_id,
                check_id,
                label,
                kind,
                plan_required,
                enabled,
                public_visible,
                display_group,
                group_logo_url,
                group_logo_shape,
                check_json,
                created_at_unix,
                updated_at_unix
            FROM checks
            ORDER BY created_at_unix ASC, id ASC;";
        let rows = self.query_json(sql)?;
        Ok(rows
            .into_iter()
            .map(|row| MonitorCheckRow {
                db_id: row.get("db_id").and_then(Value::as_i64).unwrap_or(0),
                check_id: row
                    .get("check_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                label: row
                    .get("label")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                kind: row
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                enabled: row.get("enabled").and_then(Value::as_i64).unwrap_or(0) != 0,
                public_visible: row
                    .get("public_visible")
                    .and_then(Value::as_i64)
                    .unwrap_or(0)
                    != 0,
                display_group: row
                    .get("display_group")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                group_logo_url: row
                    .get("group_logo_url")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                group_logo_shape: row
                    .get("group_logo_shape")
                    .and_then(Value::as_str)
                    .unwrap_or("rounded")
                    .to_string(),
                check_json: row
                    .get("check_json")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                created_at_unix: row
                    .get("created_at_unix")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                updated_at_unix: row
                    .get("updated_at_unix")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
            })
            .collect())
    }

    pub fn delete_check(&self, check_id: &str) -> Result<(), String> {
        let sql = format!("DELETE FROM checks WHERE check_id = {};", sql_quote(check_id));
        self.exec(&sql)
    }

    pub fn get_check(&self, check_id: &str) -> Result<Option<MonitorCheckRow>, String> {
        let sql = format!(
            "SELECT
                id AS db_id,
                check_id,
                label,
                kind,
                plan_required,
                enabled,
                public_visible,
                display_group,
                group_logo_url,
                group_logo_shape,
                check_json,
                created_at_unix,
                updated_at_unix
             FROM checks
             WHERE check_id = {}
             LIMIT 1;",
            sql_quote(check_id)
        );
        let rows = self.query_json(&sql)?;
        let Some(row) = rows.first() else {
            return Ok(None);
        };
        Ok(Some(MonitorCheckRow {
            db_id: row.get("db_id").and_then(Value::as_i64).unwrap_or(0),
            check_id: row
                .get("check_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            label: row
                .get("label")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            kind: row
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            enabled: row.get("enabled").and_then(Value::as_i64).unwrap_or(0) != 0,
            public_visible: row
                .get("public_visible")
                .and_then(Value::as_i64)
                .unwrap_or(0)
                != 0,
            display_group: row
                .get("display_group")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            group_logo_url: row
                .get("group_logo_url")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            group_logo_shape: row
                .get("group_logo_shape")
                .and_then(Value::as_str)
                .unwrap_or("rounded")
                .to_string(),
            check_json: row
                .get("check_json")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            created_at_unix: row
                .get("created_at_unix")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            updated_at_unix: row
                .get("updated_at_unix")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        }))
    }

    pub fn list_monitor_folders(&self) -> Result<Vec<MonitorFolder>, String> {
        let sql = "SELECT
                name,
                logo_url,
                logo_shape,
                created_at_unix,
                updated_at_unix
            FROM monitor_folders
            ORDER BY created_at_unix ASC, name ASC;";
        let rows = self.query_json(sql)?;
        Ok(rows
            .into_iter()
            .map(|row| MonitorFolder {
                name: row
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                logo_url: row
                    .get("logo_url")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                logo_shape: row
                    .get("logo_shape")
                    .and_then(Value::as_str)
                    .unwrap_or("rounded")
                    .to_string(),
                created_at_unix: row
                    .get("created_at_unix")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                updated_at_unix: row
                    .get("updated_at_unix")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
            })
            .collect())
    }

    pub fn save_monitor_folder(&self, folder: &MonitorFolder) -> Result<(), String> {
        let sql = format!(
            "INSERT INTO monitor_folders
                (name, logo_url, logo_shape, created_at_unix, updated_at_unix)
             VALUES
                ({name}, {logo_url}, {logo_shape}, {created_at}, {updated_at})
             ON CONFLICT(name) DO UPDATE SET
                logo_url = excluded.logo_url,
                logo_shape = excluded.logo_shape,
                updated_at_unix = excluded.updated_at_unix;",
            name = sql_quote(&folder.name),
            logo_url = sql_quote(&folder.logo_url),
            logo_shape = sql_quote(&folder.logo_shape),
            created_at = folder.created_at_unix,
            updated_at = folder.updated_at_unix,
        );
        self.exec(&sql)
    }

    pub fn delete_monitor_folder(&self, name: &str) -> Result<(), String> {
        let sql = format!(
            "DELETE FROM monitor_folders WHERE name = {};",
            sql_quote(name)
        );
        self.exec(&sql)
    }

    pub fn save_snapshot(
        &self,
        overall_status: &str,
        system_sample: Option<&SystemSample>,
        results: &[CheckResult],
        summary_json: &str,
    ) -> Result<(), String> {
        let created_at_unix = unix_now();
        let system_json = if let Some(sample) = system_sample {
            serde_json::to_string(sample)
                .map_err(|error| format!("failed to serialize system sample: {error}"))?
        } else {
            "{}".to_string()
        };
        // Keep explicitly typed measurements and redacted watchdog evidence.
        // Never archive raw commands, arbitrary diagnostic blobs or secrets.
        let mut compact_results = results.to_vec();
        for result in &mut compact_results {
            result.details.retain(|key, value| match key.as_str() {
                "rx_bytes" | "tx_bytes" | "esp_failed_repairs" | "esp_watchdog_retry_secs" | "esp_watchdog_retry_at_unix" => value.is_u64(),
                "packet_loss_percent" => value.as_f64().is_some_and(|n| (0.0..=100.0).contains(&n)),
                "jitter_ms" => value.as_f64().is_some_and(|n| n >= 0.0),
                "esp_underlay_ready" => value.is_boolean(),
                "esp_failure_group" | "esp_watchdog_status" | "esp_watchdog_reason"
                | "esp_local_status" | "esp_peer_status" => value.as_str().is_some_and(|s| s.len() <= 512),
                "esp_repairs" => value.as_array().is_some_and(|items| {
                    items.len() <= 32 && items.iter().all(|v| v.as_str().is_some_and(|s| s.len() <= 64))
                }),
                _ => false,
            });
        }
        // A compact array of IDs lets a single-monitor lookup find its slot
        // without parsing every other result object. Older rows stay untouched.
        let slots = results.iter().map(|r| r.id.as_str()).collect::<Vec<_>>();
        let result_slots = serde_json::to_string(&slots).map_err(|e| e.to_string())?;
        let results_json = serde_json::to_string(&compact_results)
            .map_err(|error| format!("failed to serialize check results: {error}"))?;
        let mut sql = format!(
            "BEGIN IMMEDIATE;
             INSERT INTO snapshots
                (created_at_unix, plan_mode, overall_status, system_json, results_json, summary_json, result_slots)
             VALUES
                ({created_at}, 'unrestricted', {overall_status}, {system_json}, {results_json}, {summary_json}, {result_slots});",
            created_at = created_at_unix,
            result_slots = sql_quote(&result_slots),
            overall_status = sql_quote(overall_status),
            system_json = sql_quote(&system_json),
            results_json = sql_quote(&results_json),
            summary_json = sql_quote(summary_json)
        );
        if let Some(sample) = system_sample {
            let payload_json = serde_json::to_string(sample)
                .map_err(|error| format!("failed to serialize system sample payload: {error}"))?;
            sql.push_str(&format!(
                "INSERT INTO system_samples
                    (observed_at_unix, cpu_percent, ram_percent, swap_percent, disk_percent, rx_bps, tx_bps, load1, load5, load15, payload_json)
                 VALUES
                    ({observed_at}, {cpu}, {ram}, {swap}, {disk}, {rx_bps}, {tx_bps}, {load1}, {load5}, {load15}, {payload});",
                observed_at = sample.observed_at_unix,
                cpu = sample.cpu_percent,
                ram = sample.ram_percent,
                swap = sample.swap_percent,
                disk = sample.disk_percent,
                rx_bps = sample.rx_bps,
                tx_bps = sample.tx_bps,
                load1 = sample.load1,
                load5 = sample.load5,
                load15 = sample.load15,
                payload = sql_quote(&payload_json)
            ));
        }
        sql.push_str(&format!(
            "DELETE FROM snapshots
               WHERE id <= (SELECT COALESCE(MAX(id), 0) - {MAX_STORED_SNAPSHOTS} FROM snapshots);
             DELETE FROM system_samples
               WHERE id <= (SELECT COALESCE(MAX(id), 0) - {MAX_STORED_SNAPSHOTS} FROM system_samples);
             COMMIT;"
        ));
        self.exec(&sql)
    }

    pub fn latest_snapshot(&self) -> Result<Option<StoredSnapshot>, String> {
        let sql = "SELECT id, created_at_unix, plan_mode, overall_status, system_json, results_json, summary_json
            FROM snapshots
            ORDER BY created_at_unix DESC, id DESC
            LIMIT 1;";
        let rows = self.query_json(sql)?;
        Ok(rows.into_iter().next().map(|row| StoredSnapshot {
            id: row.get("id").and_then(Value::as_i64).unwrap_or(0),
            created_at_unix: row
                .get("created_at_unix")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            overall_status: row
                .get("overall_status")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            system_json: row
                .get("system_json")
                .and_then(Value::as_str)
                .unwrap_or("{}")
                .to_string(),
            results_json: row
                .get("results_json")
                .and_then(Value::as_str)
                .unwrap_or("[]")
                .to_string(),
            summary_json: row
                .get("summary_json")
                .and_then(Value::as_str)
                .unwrap_or("{}")
                .to_string(),
        }))
    }

    pub fn recent_snapshots(&self, limit: usize) -> Result<Vec<StoredSnapshot>, String> {
        let sql = format!(
            "SELECT id, created_at_unix, plan_mode, overall_status, system_json, results_json, summary_json
             FROM snapshots
             ORDER BY created_at_unix DESC, id DESC
             LIMIT {};",
            limit.max(1)
        );
        let rows = self.query_json(&sql)?;
        let mut snapshots = rows
            .into_iter()
            .map(|row| StoredSnapshot {
                id: row.get("id").and_then(Value::as_i64).unwrap_or(0),
                created_at_unix: row
                    .get("created_at_unix")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                overall_status: row
                    .get("overall_status")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                system_json: row
                    .get("system_json")
                    .and_then(Value::as_str)
                    .unwrap_or("{}")
                    .to_string(),
                results_json: row
                    .get("results_json")
                    .and_then(Value::as_str)
                    .unwrap_or("[]")
                    .to_string(),
                summary_json: row
                    .get("summary_json")
                    .and_then(Value::as_str)
                    .unwrap_or("{}")
                    .to_string(),
            })
            .collect::<Vec<_>>();
        snapshots.reverse();
        Ok(snapshots)
    }

    pub fn snapshots_between(
        &self,
        from_unix: Option<u64>,
        to_unix: Option<u64>,
        limit: usize,
    ) -> Result<Vec<StoredSnapshot>, String> {
        let mut conditions = Vec::new();
        if let Some(from_unix) = from_unix {
            conditions.push(format!("created_at_unix >= {from_unix}"));
        }
        if let Some(to_unix) = to_unix {
            conditions.push(format!("created_at_unix <= {to_unix}"));
        }

        let where_clause = if conditions.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", conditions.join(" AND "))
        };

        let sql = format!(
            "SELECT id, created_at_unix, plan_mode, overall_status, system_json, results_json, summary_json
             FROM snapshots
             {where_clause}
             ORDER BY created_at_unix ASC, id ASC
             LIMIT {};",
            limit.max(1)
        );
        let rows = self.query_json(&sql)?;
        Ok(rows
            .into_iter()
            .map(|row| StoredSnapshot {
                id: row.get("id").and_then(Value::as_i64).unwrap_or(0),
                created_at_unix: row
                    .get("created_at_unix")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                overall_status: row
                    .get("overall_status")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                system_json: row
                    .get("system_json")
                    .and_then(Value::as_str)
                    .unwrap_or("{}")
                    .to_string(),
                results_json: row
                    .get("results_json")
                    .and_then(Value::as_str)
                    .unwrap_or("[]")
                    .to_string(),
                summary_json: row
                    .get("summary_json")
                    .and_then(Value::as_str)
                    .unwrap_or("{}")
                    .to_string(),
            })
            .collect())
    }

    pub fn check_snapshots_between(
        &self,
        check_id: &str,
        from_unix: Option<u64>,
        to_unix: Option<u64>,
        limit: usize,
    ) -> Result<Vec<StoredSnapshot>, String> {
        let mut time_conditions = Vec::new();
        if let Some(from_unix) = from_unix {
            time_conditions.push(format!("created_at_unix >= {from_unix}"));
        }
        if let Some(to_unix) = to_unix {
            time_conditions.push(format!("created_at_unix <= {to_unix}"));
        }
        let where_clause = if time_conditions.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", time_conditions.join(" AND "))
        };
        let row_limit = limit.clamp(1, 2_000);
        // Select only row IDs first. Materializing full snapshot JSON would
        // spill large ranges into SQLite's temporary storage. Legacy snapshots
        // have NULL slots and may have unfiltered diagnostic details.
        let sql = format!(
            "WITH selected AS (
                 SELECT id FROM snapshots {where_clause}
                  ORDER BY created_at_unix DESC, id DESC LIMIT {row_limit}
             )
             SELECT s.id, s.created_at_unix, s.plan_mode, s.overall_status, s.system_json,
                    '[' || CASE WHEN s.result_slots IS NULL
                        THEN json_set(result.value, '$.details', json('{{}}'))
                        ELSE json_extract(s.results_json, '$[' || result.key || ']')
                    END || ']' AS results_json,
                    s.summary_json
               FROM selected
               JOIN snapshots AS s ON s.id = selected.id
               JOIN json_each(COALESCE(s.result_slots, s.results_json)) AS result
              WHERE CASE WHEN s.result_slots IS NULL
                         THEN json_extract(result.value, '$.id')
                         ELSE result.value END = {}
              ORDER BY s.created_at_unix ASC, s.id ASC;",
            sql_quote(check_id),
        );
        let rows = self.query_json(&sql)?;
        Ok(rows
            .into_iter()
            .map(|row| StoredSnapshot {
                id: row.get("id").and_then(Value::as_i64).unwrap_or(0),
                created_at_unix: row
                    .get("created_at_unix")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                overall_status: row
                    .get("overall_status")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                system_json: row
                    .get("system_json")
                    .and_then(Value::as_str)
                    .unwrap_or("{}")
                    .to_string(),
                results_json: row
                    .get("results_json")
                    .and_then(Value::as_str)
                    .unwrap_or("[]")
                    .to_string(),
                summary_json: row
                    .get("summary_json")
                    .and_then(Value::as_str)
                    .unwrap_or("{}")
                    .to_string(),
            })
            .collect())
    }

    pub fn recent_history(&self, limit: usize) -> Result<Vec<HistoryPoint>, String> {
        let sql = format!(
            "SELECT summary_json FROM snapshots
             ORDER BY created_at_unix DESC, id DESC
             LIMIT {};",
            limit.max(1)
        );
        let rows = self.query_json(&sql)?;
        let mut points = Vec::new();
        for row in rows {
            let summary_json = row
                .get("summary_json")
                .and_then(Value::as_str)
                .unwrap_or("{}");
            if let Ok(value) = serde_json::from_str::<Value>(summary_json) {
                points.push(HistoryPoint {
                    observed_at_unix: value
                        .get("observed_at_unix")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                    up_checks: value
                        .get("up_checks")
                        .and_then(Value::as_u64)
                        .unwrap_or(0) as usize,
                    degraded_checks: value
                        .get("degraded_checks")
                        .and_then(Value::as_u64)
                        .unwrap_or(0) as usize,
                    down_checks: value
                        .get("down_checks")
                        .and_then(Value::as_u64)
                        .unwrap_or(0) as usize,
                });
            }
        }
        points.reverse();
        Ok(points)
    }

    pub fn recent_system_samples(&self, limit: usize) -> Result<Vec<SystemSample>, String> {
        let sql = format!(
            "SELECT payload_json FROM system_samples
             ORDER BY observed_at_unix DESC, id DESC
             LIMIT {};",
            limit.max(1)
        );
        let rows = self.query_json(&sql)?;
        let mut samples = Vec::new();
        for row in rows {
            let payload_json = row
                .get("payload_json")
                .and_then(Value::as_str)
                .unwrap_or("{}");
            if let Ok(sample) = serde_json::from_str::<SystemSample>(payload_json) {
                samples.push(sample);
            }
        }
        samples.reverse();
        Ok(samples)
    }

    pub fn add_traffic_watcher(
        &self,
        label: &str,
        family: &str,
        direction: &str,
        protocol: &str,
        source_ip: &str,
        target_port: u16,
    ) -> Result<(), String> {
        let now = unix_now();
        let sql = format!(
            "INSERT INTO traffic_watchers
                (label, family, direction, protocol, source_ip, target_port, enabled, last_packets, last_bytes, total_packets, total_bytes, current_bps, created_at_unix, updated_at_unix)
             VALUES
                ({label}, {family}, {direction}, {protocol}, {source_ip}, {target_port}, 1, 0, 0, 0, 0, 0, {now}, {now});",
            label = sql_quote(label),
            family = sql_quote(family),
            direction = sql_quote(direction),
            protocol = sql_quote(protocol),
            source_ip = sql_quote(source_ip),
            target_port = target_port,
            now = now
        );
        self.exec(&sql)
    }

    pub fn list_traffic_watchers(&self) -> Result<Vec<TrafficWatcher>, String> {
        let sql = "SELECT * FROM traffic_watchers ORDER BY created_at_unix DESC, id DESC;";
        let rows = self.query_json(sql)?;
        Ok(rows
            .into_iter()
            .map(|row| TrafficWatcher {
                id: row.get("id").and_then(Value::as_i64).unwrap_or(0),
                label: row
                    .get("label")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                family: row
                    .get("family")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                direction: row
                    .get("direction")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                protocol: row
                    .get("protocol")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                source_ip: row
                    .get("source_ip")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                target_port: row
                    .get("target_port")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as u16,
                enabled: row.get("enabled").and_then(Value::as_i64).unwrap_or(0) != 0,
                last_packets: row
                    .get("last_packets")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                last_bytes: row.get("last_bytes").and_then(Value::as_u64).unwrap_or(0),
                total_packets: row
                    .get("total_packets")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                total_bytes: row
                    .get("total_bytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                current_bps: row.get("current_bps").and_then(Value::as_u64).unwrap_or(0),
                created_at_unix: row
                    .get("created_at_unix")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                updated_at_unix: row
                    .get("updated_at_unix")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
            })
            .collect())
    }

    pub fn update_traffic_watcher_stats(
        &self,
        watcher_id: i64,
        packets: u64,
        bytes: u64,
        current_bps: u64,
    ) -> Result<(), String> {
        let now = unix_now();
        let sql = format!(
            "UPDATE traffic_watchers
             SET last_packets = {packets},
                 last_bytes = {bytes},
                 total_packets = {packets},
                 total_bytes = {bytes},
                 current_bps = {current_bps},
                 updated_at_unix = {now}
             WHERE id = {watcher_id};",
            packets = packets,
            bytes = bytes,
            current_bps = current_bps,
            now = now,
            watcher_id = watcher_id
        );
        self.exec(&sql)
    }

    pub fn delete_traffic_watcher(&self, watcher_id: i64) -> Result<(), String> {
        let sql = format!("DELETE FROM traffic_watchers WHERE id = {};", watcher_id);
        self.exec(&sql)
    }

    pub fn add_speed_limit(
        &self,
        interface_name: &str,
        protocol: &str,
        port: u16,
        rate_value: u64,
        rate_unit: &str,
    ) -> Result<(), String> {
        let now = unix_now();
        let sql = format!(
            "INSERT INTO speed_limits
                (interface_name, protocol, port, rate_value, rate_unit, enabled, applied, last_status, created_at_unix, updated_at_unix)
             VALUES
                ({interface_name}, {protocol}, {port}, {rate_value}, {rate_unit}, 1, 0, 'pending', {now}, {now});",
            interface_name = sql_quote(interface_name),
            protocol = sql_quote(protocol),
            port = port,
            rate_value = rate_value,
            rate_unit = sql_quote(rate_unit),
            now = now
        );
        self.exec(&sql)
    }

    pub fn list_speed_limits(&self) -> Result<Vec<SpeedLimitRule>, String> {
        let sql = "SELECT * FROM speed_limits ORDER BY created_at_unix DESC, id DESC;";
        let rows = self.query_json(sql)?;
        Ok(rows
            .into_iter()
            .map(|row| SpeedLimitRule {
                id: row.get("id").and_then(Value::as_i64).unwrap_or(0),
                interface_name: row
                    .get("interface_name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                protocol: row
                    .get("protocol")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                port: row.get("port").and_then(Value::as_u64).unwrap_or(0) as u16,
                rate_value: row
                    .get("rate_value")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                rate_unit: row
                    .get("rate_unit")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                enabled: row.get("enabled").and_then(Value::as_i64).unwrap_or(0) != 0,
                applied: row.get("applied").and_then(Value::as_i64).unwrap_or(0) != 0,
                last_status: row
                    .get("last_status")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                created_at_unix: row
                    .get("created_at_unix")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                updated_at_unix: row
                    .get("updated_at_unix")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
            })
            .collect())
    }

    pub fn update_speed_limit_status(
        &self,
        rule_id: i64,
        applied: bool,
        last_status: &str,
    ) -> Result<(), String> {
        let sql = format!(
            "UPDATE speed_limits
             SET applied = {applied},
                 last_status = {last_status},
                 updated_at_unix = {updated_at}
             WHERE id = {rule_id};",
            applied = bool_to_sql_int(applied),
            last_status = sql_quote(last_status),
            updated_at = unix_now(),
            rule_id = rule_id
        );
        self.exec(&sql)
    }

    pub fn delete_speed_limit(&self, rule_id: i64) -> Result<(), String> {
        let sql = format!("DELETE FROM speed_limits WHERE id = {};", rule_id);
        self.exec(&sql)
    }

    pub fn load_tcp_conn_limit(&self) -> Result<TcpConnLimitPolicy, String> {
        let rows = self.query_json(
            "SELECT id, enabled, target_port, limit_per_ip, last_status, updated_at_unix
             FROM tcp_conn_limit
             WHERE id = 1
             LIMIT 1;",
        )?;
        if let Some(row) = rows.first() {
            Ok(TcpConnLimitPolicy {
                id: row.get("id").and_then(Value::as_i64).unwrap_or(1),
                enabled: row.get("enabled").and_then(Value::as_i64).unwrap_or(0) != 0,
                target_port: row
                    .get("target_port")
                    .and_then(Value::as_u64)
                    .unwrap_or(443) as u16,
                limit_per_ip: row
                    .get("limit_per_ip")
                    .and_then(Value::as_u64)
                    .unwrap_or(150) as u32,
                last_status: row
                    .get("last_status")
                    .and_then(Value::as_str)
                    .unwrap_or("not_applied")
                    .to_string(),
                updated_at_unix: row
                    .get("updated_at_unix")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
            })
        } else {
            Ok(TcpConnLimitPolicy::default())
        }
    }

    pub fn save_tcp_conn_limit(&self, policy: &TcpConnLimitPolicy) -> Result<(), String> {
        let sql = format!(
            "INSERT INTO tcp_conn_limit (id, enabled, target_port, limit_per_ip, last_status, updated_at_unix)
             VALUES (1, {enabled}, {target_port}, {limit_per_ip}, {last_status}, {updated_at})
             ON CONFLICT(id) DO UPDATE SET
                enabled = excluded.enabled,
                target_port = excluded.target_port,
                limit_per_ip = excluded.limit_per_ip,
                last_status = excluded.last_status,
                updated_at_unix = excluded.updated_at_unix;",
            enabled = bool_to_sql_int(policy.enabled),
            target_port = policy.target_port,
            limit_per_ip = policy.limit_per_ip,
            last_status = sql_quote(&policy.last_status),
            updated_at = policy.updated_at_unix
        );
        self.exec(&sql)
    }

    pub fn add_port_forward_rule(
        &self,
        label: &str,
        protocol: &str,
        family: &str,
        interface_name: &str,
        source_ip: &str,
        listen_port: u16,
        target_host: &str,
        target_port: u16,
        enabled: bool,
    ) -> Result<(), String> {
        let now = unix_now();
        let sql = format!(
            "INSERT INTO port_forward_rules
                (label, family, protocol, interface_name, source_ip, listen_port, target_host, target_port, enabled, last_status, created_at_unix, updated_at_unix)
             VALUES
                ({label}, {family}, {protocol}, {interface_name}, {source_ip}, {listen_port}, {target_host}, {target_port}, {enabled}, 'pending', {now}, {now});",
            label = sql_quote(label),
            family = sql_quote(family),
            protocol = sql_quote(protocol),
            interface_name = sql_quote(interface_name),
            source_ip = sql_quote(source_ip),
            listen_port = listen_port,
            target_host = sql_quote(target_host),
            target_port = target_port,
            enabled = bool_to_sql_int(enabled),
            now = now
        );
        self.exec(&sql)
    }

    pub fn list_port_forward_rules(&self) -> Result<Vec<PortForwardRule>, String> {
        let sql = "SELECT * FROM port_forward_rules ORDER BY created_at_unix DESC, id DESC;";
        let rows = self.query_json(sql)?;
        Ok(rows
            .into_iter()
            .map(|row| PortForwardRule {
                id: row.get("id").and_then(Value::as_i64).unwrap_or(0),
                label: row
                    .get("label")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                protocol: row
                    .get("protocol")
                    .and_then(Value::as_str)
                    .unwrap_or("tcp")
                    .to_string(),
                family: row
                    .get("family")
                    .and_then(Value::as_str)
                    .unwrap_or("ipv4")
                    .to_string(),
                interface_name: row
                    .get("interface_name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                source_ip: row
                    .get("source_ip")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                listen_port: row
                    .get("listen_port")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as u16,
                target_host: row
                    .get("target_host")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                target_port: row
                    .get("target_port")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as u16,
                enabled: row.get("enabled").and_then(Value::as_i64).unwrap_or(0) != 0,
                last_status: row
                    .get("last_status")
                    .and_then(Value::as_str)
                    .unwrap_or("pending")
                    .to_string(),
                created_at_unix: row
                    .get("created_at_unix")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                updated_at_unix: row
                    .get("updated_at_unix")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
            })
            .collect())
    }

    pub fn add_source_ip_rule(
        &self,
        label: &str,
        mode: &str,
        family: &str,
        protocol: &str,
        match_port: u16,
        interface_name: &str,
        destination_ip: &str,
        source_ip: &str,
        translate_ip: &str,
        enabled: bool,
    ) -> Result<(), String> {
        let now = unix_now();
        let sql = format!(
            "INSERT INTO source_ip_rules
                (label, mode, family, protocol, match_port, interface_name, destination_ip, source_ip, translate_ip, enabled, last_status, created_at_unix, updated_at_unix)
             VALUES
                ({label}, {mode}, {family}, {protocol}, {match_port}, {interface_name}, {destination_ip}, {source_ip}, {translate_ip}, {enabled}, 'pending', {now}, {now});",
            label = sql_quote(label),
            mode = sql_quote(mode),
            family = sql_quote(family),
            protocol = sql_quote(protocol),
            match_port = match_port,
            interface_name = sql_quote(interface_name),
            destination_ip = sql_quote(destination_ip),
            source_ip = sql_quote(source_ip),
            translate_ip = sql_quote(translate_ip),
            enabled = if enabled { 1 } else { 0 },
            now = now
        );
        self.exec(&sql)
    }

    pub fn list_source_ip_rules(&self) -> Result<Vec<SourceIpRule>, String> {
        let sql = "SELECT * FROM source_ip_rules ORDER BY created_at_unix DESC, id DESC;";
        let rows = self.query_json(sql)?;
        let mut results = Vec::new();
        for row in rows {
            results.push(SourceIpRule {
                id: row.get("id").and_then(Value::as_i64).unwrap_or(0),
                mode: row.get("mode").and_then(Value::as_str).unwrap_or("paired").to_string(),
                label: row
                    .get("label")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                family: row
                    .get("family")
                    .and_then(Value::as_str)
                    .unwrap_or("ipv4")
                    .to_string(),
                protocol: row
                    .get("protocol")
                    .and_then(Value::as_str)
                    .unwrap_or("all")
                    .to_string(),
                match_port: row
                    .get("match_port")
                    .and_then(Value::as_u64)
                    .unwrap_or(0) as u16,
                interface_name: row
                    .get("interface_name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                destination_ip: row
                    .get("destination_ip")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                source_ip: row
                    .get("source_ip")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                translate_ip: row
                    .get("translate_ip")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                enabled: row
                    .get("enabled")
                    .and_then(Value::as_i64)
                    .unwrap_or(0)
                    == 1,
                last_status: row
                    .get("last_status")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                created_at_unix: row
                    .get("created_at_unix")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                updated_at_unix: row
                    .get("updated_at_unix")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
            });
        }
        Ok(results)
    }

    pub fn update_source_ip_rule_status(
        &self,
        rule_id: i64,
        last_status: &str,
    ) -> Result<(), String> {
        let now = unix_now();
        let sql = format!(
            "UPDATE source_ip_rules
             SET last_status = {last_status}, updated_at_unix = {now}
             WHERE id = {rule_id};",
            last_status = sql_quote(last_status),
            now = now,
            rule_id = rule_id
        );
        self.exec(&sql)
    }

    pub fn delete_source_ip_rule(&self, rule_id: i64) -> Result<(), String> {
        let sql = format!("DELETE FROM source_ip_rules WHERE id = {};", rule_id);
        self.exec(&sql)
    }

    pub fn update_port_forward_rule_status(
        &self,
        rule_id: i64,
        enabled: bool,
        last_status: &str,
    ) -> Result<(), String> {
        let sql = format!(
            "UPDATE port_forward_rules
             SET enabled = {enabled},
                 last_status = {last_status},
                 updated_at_unix = {updated_at}
             WHERE id = {rule_id};",
            enabled = bool_to_sql_int(enabled),
            last_status = sql_quote(last_status),
            updated_at = unix_now(),
            rule_id = rule_id
        );
        self.exec(&sql)
    }

    pub fn delete_port_forward_rule(&self, rule_id: i64) -> Result<(), String> {
        let sql = format!("DELETE FROM port_forward_rules WHERE id = {};", rule_id);
        self.exec(&sql)
    }

    pub fn add_backup_target(
        &self,
        label: &str,
        protocol: &str,
        endpoint: &str,
        port: u16,
        username: &str,
        password: &str,
        remote_path: &str,
        s3_bucket: &str,
        s3_region: &str,
        s3_endpoint: &str,
        s3_access_key: &str,
        s3_secret_key: &str,
        enabled: bool,
    ) -> Result<(), String> {
        let now = unix_now();
        let sql = format!(
            "INSERT INTO backup_targets
                (label, protocol, endpoint, port, username, password, remote_path, s3_bucket, s3_region, s3_endpoint, s3_access_key, s3_secret_key, enabled, last_status, created_at_unix, updated_at_unix)
             VALUES
                ({label}, {protocol}, {endpoint}, {port}, {username}, {password}, {remote_path}, {s3_bucket}, {s3_region}, {s3_endpoint}, {s3_access_key}, {s3_secret_key}, {enabled}, 'pending', {now}, {now});",
            label = sql_quote(label),
            protocol = sql_quote(protocol),
            endpoint = sql_quote(endpoint),
            port = port,
            username = sql_quote(username),
            password = sql_quote(password),
            remote_path = sql_quote(remote_path),
            s3_bucket = sql_quote(s3_bucket),
            s3_region = sql_quote(s3_region),
            s3_endpoint = sql_quote(s3_endpoint),
            s3_access_key = sql_quote(s3_access_key),
            s3_secret_key = sql_quote(s3_secret_key),
            enabled = bool_to_sql_int(enabled),
            now = now
        );
        self.exec(&sql)
    }

    pub fn list_backup_targets(&self) -> Result<Vec<BackupTarget>, String> {
        let rows = self.query_json("SELECT * FROM backup_targets ORDER BY created_at_unix DESC, id DESC;")?;
        Ok(rows
            .into_iter()
            .map(|row| BackupTarget {
                id: row.get("id").and_then(Value::as_i64).unwrap_or(0),
                label: row.get("label").and_then(Value::as_str).unwrap_or("").to_string(),
                protocol: row.get("protocol").and_then(Value::as_str).unwrap_or("").to_string(),
                endpoint: row.get("endpoint").and_then(Value::as_str).unwrap_or("").to_string(),
                port: row.get("port").and_then(Value::as_u64).unwrap_or(0) as u16,
                username: row.get("username").and_then(Value::as_str).unwrap_or("").to_string(),
                password: row.get("password").and_then(Value::as_str).unwrap_or("").to_string(),
                remote_path: row.get("remote_path").and_then(Value::as_str).unwrap_or("").to_string(),
                s3_bucket: row.get("s3_bucket").and_then(Value::as_str).unwrap_or("").to_string(),
                s3_region: row.get("s3_region").and_then(Value::as_str).unwrap_or("").to_string(),
                s3_endpoint: row.get("s3_endpoint").and_then(Value::as_str).unwrap_or("").to_string(),
                s3_access_key: row.get("s3_access_key").and_then(Value::as_str).unwrap_or("").to_string(),
                s3_secret_key: row.get("s3_secret_key").and_then(Value::as_str).unwrap_or("").to_string(),
                enabled: row.get("enabled").and_then(Value::as_i64).unwrap_or(0) == 1,
                last_status: row.get("last_status").and_then(Value::as_str).unwrap_or("").to_string(),
                created_at_unix: row.get("created_at_unix").and_then(Value::as_u64).unwrap_or(0),
                updated_at_unix: row.get("updated_at_unix").and_then(Value::as_u64).unwrap_or(0),
            })
            .collect())
    }

    pub fn update_backup_target_status(&self, target_id: i64, enabled: bool, last_status: &str) -> Result<(), String> {
        let sql = format!(
            "UPDATE backup_targets SET enabled = {enabled}, last_status = {last_status}, updated_at_unix = {updated_at} WHERE id = {target_id};",
            enabled = bool_to_sql_int(enabled),
            last_status = sql_quote(last_status),
            updated_at = unix_now(),
            target_id = target_id
        );
        self.exec(&sql)
    }

    pub fn delete_backup_target(&self, target_id: i64) -> Result<(), String> {
        self.exec(&format!(
            "BEGIN IMMEDIATE; DELETE FROM backup_job_targets WHERE target_id = {target_id};
             DELETE FROM backup_targets WHERE id = {target_id}; COMMIT;"
        ))
    }

    pub fn add_backup_job(
        &self,
        label: &str,
        source_paths_json: &str,
        include_hidden: bool,
        compression_format: &str,
        schedule_kind: &str,
        schedule_value: u32,
        retention_count: u32,
        enabled: bool,
        next_run_at_unix: u64,
    ) -> Result<i64, String> {
        let now = unix_now();
        let sql = format!(
            "INSERT INTO backup_jobs
                (label, source_paths_json, include_hidden, compression_format, schedule_kind, schedule_value, retention_count, enabled, last_status, last_run_at_unix, next_run_at_unix, created_at_unix, updated_at_unix)
             VALUES
                ({label}, {source_paths_json}, {include_hidden}, {compression_format}, {schedule_kind}, {schedule_value}, {retention_count}, {enabled}, 'pending', 0, {next_run_at_unix}, {now}, {now});",
            label = sql_quote(label),
            source_paths_json = sql_quote(source_paths_json),
            include_hidden = bool_to_sql_int(include_hidden),
            compression_format = sql_quote(compression_format),
            schedule_kind = sql_quote(schedule_kind),
            schedule_value = schedule_value.max(1),
            retention_count = retention_count.max(1),
            enabled = bool_to_sql_int(enabled),
            next_run_at_unix = next_run_at_unix,
            now = now
        );
        // SQLite insert IDs are connection-local.
        self.query_json(&format!("{sql} SELECT last_insert_rowid() AS id;"))?
            .first()
            .and_then(|row| row.get("id"))
            .and_then(Value::as_i64)
            .filter(|id| *id > 0)
            .ok_or_else(|| "Missing inserted backup job ID".to_string())
    }

    pub fn list_backup_jobs(&self) -> Result<Vec<BackupJob>, String> {
        let rows = self.query_json("SELECT * FROM backup_jobs ORDER BY created_at_unix DESC, id DESC;")?;
        Ok(rows
            .into_iter()
            .map(|row| {
                let source_paths = row
                    .get("source_paths_json")
                    .and_then(Value::as_str)
                    .and_then(|raw| serde_json::from_str::<Vec<String>>(raw).ok())
                    .unwrap_or_default();
                BackupJob {
                    id: row.get("id").and_then(Value::as_i64).unwrap_or(0),
                    label: row.get("label").and_then(Value::as_str).unwrap_or("").to_string(),
                    source_paths,
                    include_hidden: row.get("include_hidden").and_then(Value::as_i64).unwrap_or(0) == 1,
                    compression_format: row.get("compression_format").and_then(Value::as_str).unwrap_or("tar.gz").to_string(),
                    schedule_kind: row.get("schedule_kind").and_then(Value::as_str).unwrap_or("daily").to_string(),
                    schedule_value: row.get("schedule_value").and_then(Value::as_u64).unwrap_or(1) as u32,
                    retention_count: row.get("retention_count").and_then(Value::as_u64).unwrap_or(8) as u32,
                    enabled: row.get("enabled").and_then(Value::as_i64).unwrap_or(0) == 1,
                    last_status: row.get("last_status").and_then(Value::as_str).unwrap_or("").to_string(),
                    last_run_at_unix: row.get("last_run_at_unix").and_then(Value::as_u64).unwrap_or(0),
                    next_run_at_unix: row.get("next_run_at_unix").and_then(Value::as_u64).unwrap_or(0),
                    created_at_unix: row.get("created_at_unix").and_then(Value::as_u64).unwrap_or(0),
                    updated_at_unix: row.get("updated_at_unix").and_then(Value::as_u64).unwrap_or(0),
                }
            })
            .collect())
    }

    pub fn update_backup_job_status(
        &self,
        job_id: i64,
        enabled: bool,
        last_status: &str,
        last_run_at_unix: u64,
        next_run_at_unix: u64,
    ) -> Result<(), String> {
        let sql = format!(
            "UPDATE backup_jobs
             SET enabled = {enabled},
                 last_status = {last_status},
                 last_run_at_unix = {last_run_at_unix},
                 next_run_at_unix = {next_run_at_unix},
                 updated_at_unix = {updated_at_unix}
             WHERE id = {job_id};",
            enabled = bool_to_sql_int(enabled),
            last_status = sql_quote(last_status),
            last_run_at_unix = last_run_at_unix,
            next_run_at_unix = next_run_at_unix,
            updated_at_unix = unix_now(),
            job_id = job_id
        );
        self.exec(&sql)
    }

    pub fn delete_backup_job(&self, job_id: i64) -> Result<(), String> {
        self.exec(&format!(
            "BEGIN IMMEDIATE; DELETE FROM backup_job_targets WHERE job_id = {job_id};
             DELETE FROM backup_records WHERE job_id = {job_id};
             DELETE FROM backup_jobs WHERE id = {job_id}; COMMIT;"
        ))
    }

    pub fn replace_backup_job_targets(&self, job_id: i64, target_ids: &[i64]) -> Result<(), String> {
        let now = unix_now();
        let mut sql = format!("BEGIN IMMEDIATE; DELETE FROM backup_job_targets WHERE job_id = {job_id};");
        for target_id in target_ids {
            sql.push_str(&format!(
                "INSERT INTO backup_job_targets (job_id, target_id, created_at_unix) VALUES ({job_id}, {target_id}, {now});"
            ));
        }
        sql.push_str("COMMIT;");
        self.exec(&sql)
    }

    pub fn list_backup_job_targets(&self) -> Result<Vec<BackupJobTargetLink>, String> {
        let rows = self.query_json("SELECT * FROM backup_job_targets ORDER BY id ASC;")?;
        Ok(rows
            .into_iter()
            .map(|row| BackupJobTargetLink {
                id: row.get("id").and_then(Value::as_i64).unwrap_or(0),
                job_id: row.get("job_id").and_then(Value::as_i64).unwrap_or(0),
                target_id: row.get("target_id").and_then(Value::as_i64).unwrap_or(0),
                created_at_unix: row.get("created_at_unix").and_then(Value::as_u64).unwrap_or(0),
            })
            .collect())
    }

    pub fn add_backup_record(
        &self,
        job_id: i64,
        target_id: i64,
        archive_name: &str,
        archive_size_bytes: u64,
        status: &str,
        remote_locator: &str,
    ) -> Result<(), String> {
        let sql = format!(
            "INSERT INTO backup_records
                (job_id, target_id, archive_name, archive_size_bytes, status, remote_locator, created_at_unix)
             VALUES
                ({job_id}, {target_id}, {archive_name}, {archive_size_bytes}, {status}, {remote_locator}, {created_at_unix});",
            job_id = job_id,
            target_id = target_id,
            archive_name = sql_quote(archive_name),
            archive_size_bytes = archive_size_bytes,
            status = sql_quote(status),
            remote_locator = sql_quote(remote_locator),
            created_at_unix = unix_now()
        );
        self.exec(&sql)
    }

    pub fn list_backup_records(&self, limit: usize) -> Result<Vec<BackupRecord>, String> {
        let rows = self.query_json(&format!(
            "SELECT * FROM backup_records ORDER BY created_at_unix DESC, id DESC LIMIT {};",
            limit.max(1)
        ))?;
        Ok(rows
            .into_iter()
            .map(|row| BackupRecord {
                id: row.get("id").and_then(Value::as_i64).unwrap_or(0),
                job_id: row.get("job_id").and_then(Value::as_i64).unwrap_or(0),
                target_id: row.get("target_id").and_then(Value::as_i64).unwrap_or(0),
                archive_name: row.get("archive_name").and_then(Value::as_str).unwrap_or("").to_string(),
                archive_size_bytes: row.get("archive_size_bytes").and_then(Value::as_u64).unwrap_or(0),
                status: row.get("status").and_then(Value::as_str).unwrap_or("").to_string(),
                remote_locator: row.get("remote_locator").and_then(Value::as_str).unwrap_or("").to_string(),
                created_at_unix: row.get("created_at_unix").and_then(Value::as_u64).unwrap_or(0),
            })
            .collect())
    }

    pub fn list_backup_records_for_job_target(
        &self,
        job_id: i64,
        target_id: i64,
    ) -> Result<Vec<BackupRecord>, String> {
        let rows = self.query_json(&format!(
            "SELECT * FROM backup_records WHERE job_id = {} AND target_id = {} ORDER BY created_at_unix ASC, id ASC;",
            job_id, target_id
        ))?;
        Ok(rows
            .into_iter()
            .map(|row| BackupRecord {
                id: row.get("id").and_then(Value::as_i64).unwrap_or(0),
                job_id: row.get("job_id").and_then(Value::as_i64).unwrap_or(0),
                target_id: row.get("target_id").and_then(Value::as_i64).unwrap_or(0),
                archive_name: row.get("archive_name").and_then(Value::as_str).unwrap_or("").to_string(),
                archive_size_bytes: row.get("archive_size_bytes").and_then(Value::as_u64).unwrap_or(0),
                status: row.get("status").and_then(Value::as_str).unwrap_or("").to_string(),
                remote_locator: row.get("remote_locator").and_then(Value::as_str).unwrap_or("").to_string(),
                created_at_unix: row.get("created_at_unix").and_then(Value::as_u64).unwrap_or(0),
            })
            .collect())
    }

    pub fn delete_backup_record(&self, record_id: i64) -> Result<(), String> {
        self.exec(&format!("DELETE FROM backup_records WHERE id = {};", record_id))
    }

    pub fn add_free_report(
        &self,
        status: &str,
        payload_json: &str,
        response_text: &str,
    ) -> Result<(), String> {
        let sql = format!(
            "INSERT INTO free_reports (created_at_unix, status, payload_json, response_text)
             VALUES ({created_at}, {status}, {payload_json}, {response_text});",
            created_at = unix_now(),
            status = sql_quote(status),
            payload_json = sql_quote(payload_json),
            response_text = sql_quote(response_text)
        );
        self.exec(&sql)
    }

    pub fn recent_free_reports(&self, limit: usize) -> Result<Vec<FreeReportRecord>, String> {
        let sql = format!(
            "SELECT id, created_at_unix, status, payload_json, response_text
             FROM free_reports
             ORDER BY created_at_unix DESC, id DESC
             LIMIT {};",
            limit.max(1)
        );
        let rows = self.query_json(&sql)?;
        Ok(rows
            .into_iter()
            .map(|row| FreeReportRecord {
                id: row.get("id").and_then(Value::as_i64).unwrap_or(0),
                created_at_unix: row
                    .get("created_at_unix")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                status: row
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                payload_json: row
                    .get("payload_json")
                    .and_then(Value::as_str)
                    .unwrap_or("{}")
                    .to_string(),
                response_text: row
                    .get("response_text")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            })
            .collect())
    }

    pub fn exec(&self, sql: &str) -> Result<(), String> {
        self.run_sql(sql, false).map(|_| ())
    }

    pub fn query_json(&self, sql: &str) -> Result<Vec<Value>, String> {
        let bytes = self.run_sql(sql, true)?;
        if bytes.iter().all(u8::is_ascii_whitespace) {
            return Ok(Vec::new());
        }
        serde_json::from_slice(&bytes)
            .map_err(|_| "Invalid SQLite response. Check sqlite3 JSON support.".to_string())
    }

    // SQL may include private keys, session cookies or credentials. Pass it
    // only through a private pipe. The SQLite shell echoes SQL on many errors,
    // so never forward its stderr or return it to the dashboard.
    fn run_sql(&self, sql: &str, query: bool) -> Result<Vec<u8>, String> {
        const LIMIT: u64 = 64 * 1024 * 1024;
        let _slot = SqlSlot::acquire()?;
        let path = if self.path.is_absolute() {
            self.path.clone()
        } else {
            std::env::current_dir().map_err(|e| e.to_string())?.join(&self.path)
        };
        let mut cmd = Command::new("sqlite3");
        cmd.args(["-batch", "-bail", "-init", if cfg!(windows) { "NUL" } else { "/dev/null" }])
            .arg("-cmd").arg(format!(".timeout {SQLITE_BUSY_TIMEOUT_MS}"))
            .arg("-cmd").arg("PRAGMA synchronous=NORMAL; PRAGMA trusted_schema=OFF;")
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
        if query {
            cmd.arg("-json");
        }
        let mut child = cmd.arg(path).spawn().map_err(|e| format!("Cannot start sqlite3: {e}"))?;
        let mut input = child.stdin.take().expect("piped stdin");
        let output = child.stdout.take().expect("piped stdout");
        // Each call has at most one result-producing statement, at the end.
        // The timeout covers blocked pipes. Keep the permit until wait() reaps
        // the child even when it ignores termination during filesystem I/O.
        std::thread::scope(|scope| {
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            let worker = std::thread::Builder::new().name("sqlite-io".into()).spawn_scoped(scope, move || {
                let mut bytes = Vec::new();
                let result = input.write_all(sql.as_bytes()).and_then(|_| input.write_all(b"\n"));
                drop(input);
                let result = result.and_then(|_| output.take(LIMIT + 1).read_to_end(&mut bytes));
                let _ = tx.send(result.map(|_| bytes));
            });
            let result = if worker.is_err() {
                Err("Unable to start SQLite I/O worker".to_string())
            } else {
                match rx.recv_timeout(Duration::from_secs(30)) {
                    Ok(Ok(bytes)) if bytes.len() as u64 <= LIMIT => Ok(bytes),
                    Ok(Ok(_)) => Err("SQLite result exceeded 64 MiB. Narrow the requested range.".into()),
                    Ok(Err(_)) => Err("SQLite pipe failed. Check database permissions and storage.".into()),
                    Err(_) => Err("SQLite command exceeded its time budget. Check storage and locks.".into()),
                }
            };
            if result.is_err() {
                let _ = child.kill();
            }
            let status = child.wait().map_err(|e| format!("Cannot reap sqlite3: {e}"))?;
            let bytes = result?;
            if !status.success() {
                return Err("SQLite operation failed. Check schema, permissions, free space and locks.".into());
            }
            Ok(bytes)
        })
    }
}

static SQL_ACTIVE: Mutex<usize> = Mutex::new(0);
static SQL_AVAILABLE: Condvar = Condvar::new();
struct SqlSlot;

impl SqlSlot {
    fn acquire() -> Result<Self, String> {
        const MAX_PROCESSES: usize = 8;
        let active = SQL_ACTIVE.lock().unwrap_or_else(|p| p.into_inner());
        let (mut active, _) = SQL_AVAILABLE
            .wait_timeout_while(active, Duration::from_secs(3), |n| *n >= MAX_PROCESSES)
            .unwrap_or_else(|p| p.into_inner());
        if *active >= MAX_PROCESSES {
            return Err("SQLite is busy. Retry shortly.".into());
        }
        *active += 1;
        Ok(Self)
    }
}

impl Drop for SqlSlot {
    fn drop(&mut self) {
        *SQL_ACTIVE.lock().unwrap_or_else(|p| p.into_inner()) -= 1;
        SQL_AVAILABLE.notify_one();
    }
}

pub fn sql_quote(value: &str) -> String {
    // Control characters must not become shell input lines or truncate a
    // statement. Preserve their UTF-8 bytes exactly, including CRLF and NUL.
    if value.bytes().any(|b| b.is_ascii_control()) {
        use std::fmt::Write;
        let mut text = String::from("CAST(X'");
        for byte in value.bytes() {
            write!(&mut text, "{byte:02x}").expect("write to String");
        }
        text.push_str("' AS TEXT)");
        text
    } else {
        format!("'{}'", value.replace('\'', "''"))
    }
}

pub fn bool_to_sql_int(value: bool) -> i64 {
    if value {
        1
    } else {
        0
    }
}

pub fn bool_to_sql_string(value: bool) -> String {
    if value {
        "1".to_string()
    } else {
        "0".to_string()
    }
}

fn parse_bool(value: &str) -> bool {
    value == "1" || value.eq_ignore_ascii_case("true") || value.eq_ignore_ascii_case("yes")
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

pub fn active_check_count(rows: &[MonitorCheckRow]) -> usize {
    rows.iter().filter(|row| row.enabled).count()
}

pub fn serialize_summary(results: &[CheckResult]) -> Result<String, String> {
    let up_checks = results
        .iter()
        .filter(|result| matches!(result.status, crate::types::CheckStatus::Up))
        .count();
    let degraded_checks = results
        .iter()
        .filter(|result| matches!(result.status, crate::types::CheckStatus::Degraded))
        .count();
    let down_checks = results
        .iter()
        .filter(|result| matches!(result.status, crate::types::CheckStatus::Down))
        .count();
    serde_json::to_string(&json!({
        "observed_at_unix": unix_now(),
        "total_checks": results.len(),
        "up_checks": up_checks,
        "degraded_checks": degraded_checks,
        "down_checks": down_checks
    }))
    .map_err(|error| format!("failed to serialize summary: {error}"))
}

#[cfg(test)]
mod tests {
    use super::{Database, unix_now, SourceIpRule};
    use crate::types::{CheckResult, CheckStatus};
    use serde_json::json;
    use std::collections::BTreeMap;

    fn fixture(name: &str) -> Database {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        Database::new(std::env::temp_dir().join(format!(
            "imonitor-{name}-{}-{unique}.db", std::process::id()
        )))
    }

    #[test]
    fn migration_is_atomic_and_digesting_sessions_is_repeatable() {
        let db = fixture("migrate");
        db.exec(&format!(
            "CREATE TABLE admin_sessions(token TEXT PRIMARY KEY, user_id INTEGER NOT NULL,
                expires_at_unix INTEGER NOT NULL, created_at_unix INTEGER NOT NULL);
             INSERT INTO admin_sessions VALUES ('legacy-cookie', 7, {}, 1), ('expired-cookie', 8, 2, 1);
             CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
             INSERT INTO settings VALUES ('plan_mode', 'free');
             CREATE TRIGGER reject_upgrade BEFORE DELETE ON settings
                BEGIN SELECT RAISE(ABORT,'synthetic rollback'); END;", unix_now() + 600
        )).unwrap();
        assert!(db.init().is_err());
        assert!(db.query_json("SELECT name FROM sqlite_master WHERE name='speed_job_results';").unwrap().is_empty());
        assert_eq!(db.query_json("SELECT token FROM admin_sessions WHERE user_id=7;").unwrap()[0]["token"], "legacy-cookie");
        db.exec("DROP TRIGGER reject_upgrade;").unwrap();
        db.init().unwrap();
        db.create_session(9, "fresh-cookie", unix_now() + 600).unwrap();
        db.init().unwrap();
        assert_eq!(db.count_rows("admin_sessions").unwrap(), 2);
        assert_eq!(db.session_user_id("legacy-cookie").unwrap(), Some(7));
        assert_eq!(db.session_user_id("fresh-cookie").unwrap(), Some(9));
        assert_eq!(db.session_user_id(&super::session_hash("legacy-cookie")).unwrap(), None);
        let stored = db.query_json("SELECT token FROM admin_sessions;").unwrap();
        assert!(stored.iter().all(|r| r["token"].as_str().unwrap().starts_with("sha256:")));
        db.delete_session("fresh-cookie").unwrap();
        assert_eq!(db.session_user_id("fresh-cookie").unwrap(), None);
        assert_eq!(db.count_rows("speed_job_results").unwrap(), 0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&db.path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_file(&db.path).unwrap();
    }

    #[test]
    fn stdin_preserves_long_multiline_settings_and_never_echoes_failed_sql() {
        let db = fixture("stdin");
        db.init().unwrap();
        let mut settings = db.load_settings().unwrap();
        settings.notes = format!("O'Brien\r\n.quit\n' ;--\n{}", "z".repeat(140_000));
        db.save_settings(&settings).unwrap();
        assert_eq!(db.load_settings().unwrap().notes, settings.notes);
        let error = db.exec("BEGIN IMMEDIATE; DELETE FROM settings;
            INSERT INTO missing_table VALUES ('synthetic-private-value'); COMMIT;").unwrap_err();
        assert!(!error.contains("synthetic-private-value"));
        assert_eq!(db.load_settings().unwrap().notes, settings.notes);
        let id = db.add_backup_job("sample", "[]", false, "tar.gz", "daily", 1, 8, false, 0).unwrap();
        assert_eq!(db.list_backup_jobs().unwrap()[0].id, id);
        assert!(id > 0);
        std::fs::remove_file(&db.path).unwrap();
    }

    #[test]
    fn slot_lookup_preserves_safe_measurements_and_reads_legacy_rows() {
        let db = fixture("slots");
        db.init().unwrap();
        let mut result = CheckResult {
            id: "peer's tunnel".into(), kind: "tunnel".into(), status: CheckStatus::Degraded,
            message: "observing".into(), observed_at_unix: unix_now(), duration_ms: 9,
            latency_ms: Some(5), ip_version: None, endpoint: None,
            details: BTreeMap::from([
                ("rx_bytes".to_string(), json!(119)),
                ("tx_bytes".to_string(), json!(219)),
                ("esp_watchdog_status".to_string(), json!("suspended")),
                ("esp_repairs".to_string(), json!(["policy_out"])),
                ("private_key".to_string(), json!("synthetic-private-value")),
                ("jitter_ms".to_string(), json!("invalid")),
            ])
        };
        db.save_snapshot("degraded", None, &[result.clone()], "{}").unwrap();
        db.exec("UPDATE snapshots SET result_slots=NULL;").unwrap();
        let mut other = result.clone();
        other.id = "other".into();
        result.details.insert("rx_bytes".to_string(), json!(121));
        db.save_snapshot("degraded", None, &[other, result], "{}").unwrap();
        let rows = db.check_snapshots_between("peer's tunnel", None, None, 10).unwrap();
        assert_eq!(rows.len(), 2);
        let old: Vec<CheckResult> = serde_json::from_str(&rows[0].results_json).unwrap();
        assert!(old[0].details.is_empty());
        let new: Vec<CheckResult> = serde_json::from_str(&rows[1].results_json).unwrap();
        assert_eq!(new.len(), 1);
        assert_eq!(new[0].id, "peer's tunnel");
        assert_eq!(new[0].details.len(), 4);
        assert_eq!(new[0].details["rx_bytes"], 121);
        assert_eq!(new[0].details["esp_watchdog_status"], "suspended");
        assert!(!db.latest_snapshot().unwrap().unwrap().results_json.contains("synthetic-private-value"));
        assert!(db.check_snapshots_between("other", None, Some(1), 10).unwrap().is_empty());
        std::fs::remove_file(&db.path).unwrap();
    }

    #[test]
    fn upgrading_legacy_database_removes_credentials_and_retains_checks_and_history() {
        let path = std::env::temp_dir().join(format!(
            "imonitor-license-migration-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        let db = Database::new(&path);
        db.init().expect("initialize legacy fixture");
        db.exec("INSERT INTO settings (key, value) VALUES
            ('plan_mode', 'free'), ('license_key', 'legacy-key'),
            ('license_shared_secret', 'legacy-secret'), ('public_title', 'Keep this title');
            INSERT INTO checks
            (check_id, label, kind, plan_required, enabled, public_visible, check_json, created_at_unix, updated_at_unix)
            VALUES ('legacy-dns', 'Keep DNS', 'dns', 'premium', 1, 1,
            '{\"kind\":\"dns\",\"id\":\"legacy-dns\",\"server\":\"1.1.1.1\",\"record_name\":\"example.com\",\"record_type\":\"a\",\"expect_answers_min\":1,\"ip_version\":\"ipv4\"}', 1, 1);
            INSERT INTO snapshots
            (created_at_unix, plan_mode, overall_status, system_json, results_json, summary_json)
            VALUES (1, 'premium', 'up', '{}', '[]', '{}');")
            .expect("write legacy settings, premium check and history");
        db.init().expect("upgrade legacy database");
        assert_eq!(db.load_settings().unwrap().public_title, "Keep this title");
        assert!(db.query_json("SELECT key FROM settings WHERE key = 'plan_mode' OR substr(key, 1, 8) = 'license_';").unwrap().is_empty());
        let mut check = db.get_check("legacy-dns").unwrap().unwrap();
        assert!(check.enabled);
        assert_eq!(check.label, "Keep DNS");
        check.label = "DNS available to everyone".to_string();
        db.upsert_check(&check).expect("update an existing formerly premium check");
        assert_eq!(db.get_check("legacy-dns").unwrap().unwrap().label, "DNS available to everyone");
        assert_eq!(db.recent_snapshots(10).unwrap().len(), 1);
        assert!(serde_json::to_value(check).unwrap().get("plan_required").is_none());
        db.save_snapshot("up", None, &[], "{}").expect("write history after migration");
        assert_eq!(db.recent_snapshots(10).unwrap().len(), 2);

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
    }

    #[test]
    fn snapshot_storage_is_compact_and_check_query_is_filtered() {
        let path = std::env::temp_dir().join(format!(
            "imonitor-db-test-{}-{}.db",
            std::process::id(),
            crate::db::unix_now()
        ));
        let db = Database::new(&path);
        db.init().expect("initialize database");
        let mut details = BTreeMap::new();
        details.insert("large_runtime_detail".to_string(), json!("not historical"));
        let result = CheckResult {
            id: "test-monitor".to_string(),
            kind: "https".to_string(),
            status: CheckStatus::Up,
            message: "ok".to_string(),
            observed_at_unix: crate::db::unix_now(),
            duration_ms: 12,
            latency_ms: Some(12),
            ip_version: Some("ipv4".to_string()),
            endpoint: Some("example.com:443".to_string()),
            details,
        };
        db.save_snapshot("up", None, &[result], "{}")
            .expect("save snapshot");
        let snapshots = db
            .check_snapshots_between("test-monitor", None, None, 10)
            .expect("query filtered history");
        assert_eq!(snapshots.len(), 1);
        let stored: Vec<CheckResult> =
            serde_json::from_str(&snapshots[0].results_json).expect("stored results");
        assert_eq!(stored.len(), 1);
        assert!(stored[0].details.is_empty());
        let journal = db.query_json("PRAGMA journal_mode;").expect("journal mode");
        assert_eq!(
            journal
                .first()
                .and_then(|row| row.get("journal_mode"))
                .and_then(serde_json::Value::as_str),
            Some("wal")
        );

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
    }
    #[test]
    fn legacy_source_ip_mode_migrates_without_changing_existing_rules(){
        let path=std::env::temp_dir().join(format!("imonitor-source-mode-{}-{}.db",std::process::id(),unix_now()));let db=Database::new(&path);db.init().unwrap();
        db.exec("DROP TABLE source_ip_rules; CREATE TABLE source_ip_rules(id INTEGER PRIMARY KEY,label TEXT NOT NULL,family TEXT NOT NULL,protocol TEXT NOT NULL,match_port INTEGER NOT NULL,interface_name TEXT NOT NULL,destination_ip TEXT NOT NULL,source_ip TEXT NOT NULL,translate_ip TEXT NOT NULL,enabled INTEGER NOT NULL,last_status TEXT NOT NULL,created_at_unix INTEGER NOT NULL,updated_at_unix INTEGER NOT NULL); INSERT INTO source_ip_rules VALUES(1,'Keep pair','ipv4','esp',0,'eth0','198.51.100.2','203.0.113.9','',1,'active',10,20);").unwrap();
        db.init().unwrap();let rules=db.list_source_ip_rules().unwrap();assert_eq!(rules.len(),1);assert_eq!(rules[0].mode,"paired");assert_eq!(rules[0].protocol,"esp");assert_eq!(rules[0].source_ip,"203.0.113.9");assert_eq!(rules[0].created_at_unix,10);
        let mut old=serde_json::to_value(&rules[0]).unwrap();old.as_object_mut().unwrap().remove("mode");let restored:SourceIpRule=serde_json::from_value(old).unwrap();assert_eq!(restored.mode,"paired");
        db.add_source_ip_rule("New SNAT","snat","ipv6","50",0,"eth0","2001:db8:2::/64","2001:db8:1::5","",true).unwrap();assert!(db.list_source_ip_rules().unwrap().iter().any(|rule|rule.mode=="snat"&&rule.family=="ipv6"));let _=std::fs::remove_file(path);
    }

}

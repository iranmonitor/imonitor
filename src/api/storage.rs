//! Small additive schema. All user content is passed as SQL literals through
//! the application's SQLite transport. Never store raw tokens or POST bodies.
use super::*;
use crate::db::{sql_quote, unix_now};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS api_tokens (
    id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL UNIQUE,
    user_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('login','delegated')),
    scopes TEXT NOT NULL,
    created_at_unix INTEGER NOT NULL,
    expires_at_unix INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS api_token_expiry ON api_tokens(expires_at_unix);
CREATE INDEX IF NOT EXISTS api_token_owner ON api_tokens(user_id,kind);
CREATE TABLE IF NOT EXISTS api_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at_unix INTEGER NOT NULL,
    request_id TEXT NOT NULL,
    user_id INTEGER,
    method TEXT NOT NULL,
    route TEXT NOT NULL,
    status INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS api_audit_owner ON api_audit(user_id,id);
CREATE TABLE IF NOT EXISTS api_retries (
    lookup TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    request_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    expires_at_unix INTEGER NOT NULL,
    status INTEGER,
    result TEXT
);
CREATE INDEX IF NOT EXISTS api_retry_expiry ON api_retries(expires_at_unix);
CREATE TRIGGER IF NOT EXISTS api_credentials_changed
AFTER UPDATE OF password_hash ON admin_users
WHEN NEW.password_hash != OLD.password_hash
BEGIN
    DELETE FROM api_tokens WHERE user_id=OLD.id;
    DELETE FROM admin_sessions WHERE user_id=OLD.id;
    DELETE FROM api_retries WHERE user_id=OLD.id;
END;
CREATE TRIGGER IF NOT EXISTS api_user_removed
AFTER DELETE ON admin_users
BEGIN
    DELETE FROM api_tokens WHERE user_id=OLD.id;
    DELETE FROM admin_sessions WHERE user_id=OLD.id;
    DELETE FROM api_retries WHERE user_id=OLD.id;
END;
";

pub(in crate::app) fn init(db: &Database) -> Result<(), String> {
    db.exec(&format!(
        "BEGIN IMMEDIATE;\n{SCHEMA}\n{}\nDELETE FROM api_tokens WHERE expires_at_unix<={now};
         DELETE FROM api_retries WHERE expires_at_unix<={now};\nCOMMIT;",
        monitor::SCHEMA,
        now = unix_now()
    ))
}

pub(super) fn audit(
    db: &Database,
    request_id: &str,
    route: &Route,
    user_id: Option<i64>,
    status: u16,
) -> Result<(), String> {
    // Store template names only. A caller might put a secret in a URL or ID.
    db.exec(&format!(
        "BEGIN IMMEDIATE;
         INSERT INTO api_audit(created_at_unix,request_id,user_id,method,route,status)
         VALUES ({},{},{},{},{},{status});
         DELETE FROM api_audit WHERE id <= (SELECT MAX(id)-10000 FROM api_audit);
         COMMIT;",
        unix_now(),
        sql_quote(request_id),
        user_id
            .map(|id| id.to_string())
            .unwrap_or_else(|| "NULL".into()),
        sql_quote(route.method),
        sql_quote(route.path),
    ))
}

pub(super) fn list_audit(db: &Database, request: &Request, user_id: i64) -> ApiResult {
    let rows = db.query_json(&format!(
        "SELECT id,created_at_unix,request_id,user_id,method,route,status FROM api_audit
         WHERE user_id={user_id} OR user_id IS NULL ORDER BY id DESC LIMIT 10000;"
    ))?;
    paginate(
        request,
        rows,
        &["id", "created_at_unix", "method", "route", "status"],
    )
}

fn contains_secret(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(key, child)| {
            let key = key.to_lowercase();
            // Tunnel responses expose only a list of configured field names.
            if key == "configured_secrets"
                && child.as_array().is_some_and(|items| {
                    items.iter().all(|name| {
                        matches!(
                            name.as_str(),
                            Some(
                                "tunnel_key"
                                    | "wireguard_private_key"
                                    | "wireguard_preshared_key"
                                    | "ssh_password"
                                    | "ssh_private_key"
                                    | "speedtest_token"
                            )
                        )
                    })
                })
            {
                return false;
            }
            [
                "token",
                "credential",
                "password",
                "secret",
                "private_key",
                "psk",
                "shared_key",
                "tunnel_key",
            ]
            .iter()
            .any(|word| key.contains(word))
                || contains_secret(child)
        }),
        Value::Array(values) => values.iter().any(contains_secret),
        _ => false,
    }
}

// Reserve a key atomically, release the DB lock before network work, and
// default to conflict if the process died after a partially completed write.
// A credential cannot replay a response captured under a different token.
pub(super) fn idempotent(
    db: &Database,
    request: &Request,
    key: &str,
    identity: &Principal,
    request_id: &str,
    execute: impl FnOnce() -> ApiResult,
) -> ApiResult {
    if !(8..=128).contains(&key.len())
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ApiError::invalid(
            "Use an 8–128 character Idempotency-Key with letters, digits, dash, underscore or dot.",
        ));
    }
    let now = unix_now();
    let lookup = auth::digest(format!("{}:{key}", identity.fingerprint).as_bytes());
    let fingerprint = auth::digest(
        format!(
            "{}\n{}\n{}",
            request.method,
            request.raw_path,
            auth::digest(&request.body)
        )
        .as_bytes(),
    );
    let rows = db.query_json(&format!(
        "BEGIN IMMEDIATE;
         DELETE FROM api_retries WHERE expires_at_unix<={now};
         INSERT OR IGNORE INTO api_retries(lookup,user_id,request_id,fingerprint,expires_at_unix)
         SELECT {lookup},{uid},{id},{fingerprint},{expires} WHERE (SELECT COUNT(*) FROM api_retries)<4096;
         SELECT request_id,fingerprint,status,result FROM api_retries WHERE lookup={lookup};
         COMMIT;",
        uid=identity.user_id, lookup=sql_quote(&lookup), id=sql_quote(request_id),
        fingerprint=sql_quote(&fingerprint), expires=now + 86400
    ))?;
    let row = rows.first().ok_or_else(|| {
        ApiError::new(503, "retry_store_full", "Too many active idempotency keys.")
    })?;
    if row["fingerprint"].as_str() != Some(&fingerprint) {
        return Err(ApiError::new(
            409,
            "key_reused",
            "The key was already used with another request.",
        ));
    }
    if row["request_id"].as_str() != Some(request_id) {
        if let (Some(status), Some(result)) = (row["status"].as_u64(), row["result"].as_str()) {
            let data = serde_json::from_str(result).map_err(|_| ApiError::internal())?;
            return Ok((status as u16, data));
        }
        return Err(ApiError::new(
            409,
            "request_reserved",
            "Request pending or result unavailable. Inspect resource state before retrying.",
        ));
    }
    let result = execute();
    // Persist only small successful responses. Leave a tombstone on uncertain
    // completion, credential-bearing output or a partial failure.
    if let Ok((status, data)) = &result {
        let encoded = data.to_string();
        if encoded.len() <= 16 * 1024 && !contains_secret(data) {
            db.exec(&format!(
                "UPDATE api_retries SET status={status},result={} WHERE lookup={} AND request_id={};",
                sql_quote(&encoded), sql_quote(&lookup), sql_quote(request_id)
            ))?;
        }
    }
    result
}

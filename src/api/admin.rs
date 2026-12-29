//! Node administration, scoped inventory and diagnostics.
//!
//! Read projections are explicit where persisted records can contain
//! credentials, filesystem paths, external locators or diagnostic text.
use super::*;
use crate::db::sql_quote;
use serde_json::Map;

pub(super) const ROUTES: &[Route] = &[
    Route::new("GET", "/users", "users:read", "Access", "List node administrators"),
    Route::new("GET", "/users/{id}", "users:read", "Access", "Read an administrator profile"),
    Route::new("PATCH", "/users/{id}", "users:write", "Access", "Change your own account and revoke existing sessions")
        .example(r#"{"current_password":"","username":"operator","new_password":""}"#),
    Route::new("GET", "/roles", "users:read", "Access", "List administrator rights and delegable token scopes"),
    Route::new("GET", "/settings", "settings:read", "Settings", "Read public appearance and sharing settings"),
    Route::new("PATCH", "/settings", "settings:write", "Settings", "Update public appearance and sharing settings")
        .example(r##"{"default_language":"en","dark_mode_default":true,"public_title":"Status","public_subtitle":"Service health","public_share_enabled":false,"public_history_points":48,"primary_color":"#0D9488","secondary_color":"#2563EB","background_color":"#111827","contact_email":"","contact_phone":"","contact_telegram":""}"##),
    Route::new("GET", "/alerts/rules", "alerts:read", "Alerts", "Read the consecutive failure rule"),
    Route::new("PATCH", "/alerts/rules", "alerts:write", "Alerts", "Notify after 1 to 100 consecutive failures")
        .example(r#"{"telegram_failure_threshold":3}"#),
    Route::new("GET", "/notifications", "notifications:read", "Notifications", "Inspect Telegram configuration without secrets"),
    Route::new("PATCH", "/notifications", "notifications:write", "Notifications", "Change Telegram settings and rotate write-only credentials")
        .example(r#"{"telegram_admin_chat_id":"123456789","telegram_socks5_port":1080}"#),
    Route::new("POST", "/notifications/test", "notifications:test", "Notifications", "Test bot, proxy or delivery to configured chats")
        .example(r#"{"mode":"bot"}"#),
    Route::new("GET", "/updates", "updates:read", "Updates", "Inspect installed version and API update state"),
    Route::new("POST", "/updates/check", "updates:read", "Updates", "Check the configured release channel"),
    Route::new("POST", "/updates/install", "updates:install", "Updates", "Confirm the current version to install the latest release and restart")
        .example(r#"{"confirm_current_version":""}"#),
    Route::new("GET", "/folders", "folders:read", "Folders", "List monitor folders"),
    Route::new("POST", "/folders", "folders:write", "Folders", "Create a monitor folder")
        .example(r#"{"name":"Edge","logo_shape":"rounded"}"#),
    Route::new("PATCH", "/folders/{name}", "folders:write", "Folders", "Rename a folder or change its logo shape")
        .example(r#"{"name":"Regional","logo_shape":"circle"}"#),
    Route::new("DELETE", "/folders/{name}", "folders:write", "Folders", "Remove a folder and ungroup its monitors"),
    Route::new("PUT", "/folders/{name}/members", "folders:write", "Folders", "Set exact folder membership, leaving other monitors unchanged")
        .example(r#"{"check_ids":["office","gateway"]}"#),
    Route::new("GET", "/backups/targets", "backups:read", "Backups", "List destinations without credentials or remote paths"),
    Route::new("GET", "/backups/jobs", "backups:read", "Backups", "Inspect schedules, retention and assigned destinations"),
    Route::new("POST", "/backups/jobs/{id}/run", "backups:run", "Backups", "Run one enabled backup with its configured retention policy")
        .example(r#"{"confirm":true}"#),
    Route::new("GET", "/backups/records", "backups:read", "Backups", "List the latest 500 backup records"),
    Route::new("GET", "/reports", "reports:read", "Reports", "Review the latest 500 report outcomes without raw payloads"),
    Route::new("GET", "/network/sockets", "network:read", "Network", "List up to 256 active sockets"),
    Route::new("GET", "/network/watchers", "network:read", "Network", "Inspect traffic watcher counters"),
    Route::new("GET", "/network/speed-limits", "network:read", "Network", "List configured traffic limits"),
    Route::new("GET", "/network/tcp-limit", "network:read", "Network", "Inspect the per-address TCP policy"),
    Route::new("GET", "/network/forwards", "network:read", "Network", "List port forwarding rules"),
    Route::new("GET", "/network/source-ip", "network:read", "Network", "List source address policies"),
    Route::new("POST", "/network/apply", "network:apply", "Network", "Reconcile one existing network ruleset")
        .example(r#"{"ruleset":"speed-limits","confirm":true}"#),
    Route::new("GET", "/speed-tests", "speed:read", "Speed tests", "List recorded diagnostics"),
    Route::new("POST", "/speed-tests", "speed:run", "Speed tests", "Start bounded diagnostics against a configured peer")
        .example(r#"{"check_id":"office","duration":5,"streams":2,"direction":"both","bandwidth_mbps":100,"path":"tunnel","transport":"tcp"}"#),
    Route::new("GET", "/speed-tests/compare", "speed:read", "Speed tests", "Compare jobs by left and right ID"),
    Route::new("GET", "/speed-tests/{id}", "speed:read", "Speed tests", "Read progress or a final result"),
    Route::new("POST", "/speed-tests/{id}/cancel", "speed:run", "Speed tests", "Cancel an active transfer"),
    Route::new("DELETE", "/speed-tests/{id}", "speed:delete", "Speed tests", "Delete a finished result"),
];

pub(super) fn handle(
    context: &Arc<AppContext>,
    request: &Request,
    principal: &Principal,
    route: &Route,
    params: &Params,
    body: &Value,
) -> ApiResult {
    let db = &context.db;
    let id = params.get("id").map(String::as_str).unwrap_or("");
    let name = params.get("name").map(String::as_str).unwrap_or("");
    match (route.method, route.path) {
        ("GET", "/users") => paginate(request, db.query_json(
            "SELECT id, username, created_at_unix, 'administrator' AS role FROM admin_users ORDER BY id;"
        )?, &["id", "username", "created_at_unix"]),
        ("GET", "/users/{id}") => {
            let user = db.query_json(&format!(
                "SELECT id, username, created_at_unix, 'administrator' AS role FROM admin_users WHERE id={};",
                numeric_id(id)?
            ))?.into_iter().next().ok_or_else(missing)?;
            Ok((200, user))
        }
        ("PATCH", "/users/{id}") => {
            let _permit = admit_login(request)?;
            change_access(db, principal, numeric_id(id)?, body)
        }
        ("GET", "/roles") => paginate(request, vec![
            json!({"name":"administrator","scopes":all_scopes()}),
            json!({"name":"delegated_token","allowed_scopes":delegable_scopes()}),
        ], &["name"]),
        ("GET" | "PATCH", "/settings" | "/notifications" | "/alerts/rules") => {
            if route.method == "PATCH" {
                let fields = validate_patch(route.path, body)?;
                write_settings(db, fields)?;
            }
            Ok((200, settings_view(route.path, &db.load_settings()?)))
        }
        ("POST", "/notifications/test") => test_notification(&db.load_settings()?, body),
        (_, "/updates" | "/updates/check" | "/updates/install") => update(route.path, principal, body),
        ("GET", "/folders") => paginate(request, db.query_json(
            "SELECT f.name, f.logo_shape, f.created_at_unix, f.updated_at_unix, COUNT(c.id) AS members
             FROM monitor_folders f LEFT JOIN checks c ON c.display_group=f.name GROUP BY f.name ORDER BY f.name;"
        )?, &["name", "members", "created_at_unix", "updated_at_unix"]),
        (_, "/folders" | "/folders/{name}" | "/folders/{name}/members") => {
            edit_folder(db, route.method, name, body)
        }
        ("POST", "/backups/jobs/{id}/run") => run_backup(context, numeric_id(id)?, body),
        ("POST", "/network/apply") => apply_network(context, body),
        (_, path) if path.starts_with("/speed-tests") => speed(context, request, route, id, body),
        ("GET", _) => inventory(db, request, route.path),
        _ => Err(missing()),
    }
}

fn missing() -> ApiError {
    ApiError::new(404, "not_found", "The requested resource does not exist.")
}

fn conflict(message: &'static str) -> ApiError {
    ApiError::new(409, "conflict", message)
}

fn numeric_id(raw: &str) -> Result<i64, ApiError> {
    raw.parse::<i64>()
        .ok()
        .filter(|&id| id > 0)
        .ok_or_else(|| ApiError::invalid("Use a positive integer ID."))
}

fn fields<'a>(body: &'a Value, allowed: &[&str]) -> Result<&'a Map<String, Value>, ApiError> {
    let data = body
        .as_object()
        .ok_or_else(|| ApiError::invalid("Expected an object."))?;
    if data.is_empty() || data.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err(ApiError::invalid(format!(
            "Supply only supported fields: {}.",
            allowed.join(", ")
        )));
    }
    Ok(data)
}

fn plain(value: &Value, max_bytes: usize) -> Result<&str, ApiError> {
    value
        .as_str()
        .filter(|s| s.len() <= max_bytes && !s.chars().any(char::is_control))
        .ok_or_else(|| {
            ApiError::invalid("Use text within the allowed size and without control characters.")
        })
}

fn change_access(db: &Database, principal: &Principal, id: i64, body: &Value) -> ApiResult {
    if !principal.is_admin() || principal.user_id != id {
        return Err(ApiError::new(
            403,
            "forbidden",
            "Only your own administrator credentials can be changed.",
        ));
    }
    fields(body, &["current_password", "username", "new_password"])?;
    let current = body["current_password"]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 4096)
        .ok_or_else(|| ApiError::invalid("Supply the current password."))?;
    let existing = db
        .query_json(&format!(
            "SELECT username,password_hash FROM admin_users WHERE id={id};"
        ))?
        .into_iter()
        .next()
        .ok_or_else(missing)?;
    let hash = existing["password_hash"]
        .as_str()
        .ok_or_else(ApiError::internal)?;
    if !verify_password(current, hash)? {
        return Err(ApiError::new(
            403,
            "verification_failed",
            "Current password was not accepted.",
        ));
    }
    let old_name = existing["username"]
        .as_str()
        .ok_or_else(ApiError::internal)?;
    let username = if let Some(value) = body.get("username") {
        let name = plain(value, 128)?;
        if name.trim().is_empty() || name.trim() != name {
            return Err(ApiError::invalid(
                "Use a nonempty username without leading or trailing spaces.",
            ));
        }
        name
    } else {
        old_name
    };
    let next_hash = if let Some(value) = body.get("new_password") {
        let next = plain(value, 1024)?;
        if next.trim().chars().count() < 12 || next == current {
            return Err(ApiError::invalid(
                "Choose a different password with at least 12 characters.",
            ));
        }
        create_password_hash(next)?
    } else if username != old_name {
        hash.to_owned()
    } else {
        return Err(ApiError::invalid("Supply a new username or password."));
    };

    // Compare and swap after password verification. An intervening credential
    // change must invalidate this request, even across independent processes.
    let changed = db.query_json(&format!(
        "BEGIN IMMEDIATE;
         UPDATE OR IGNORE admin_users SET username={},password_hash={}
             WHERE id={id} AND username={} AND password_hash={};
         CREATE TEMP TABLE changed AS SELECT changes() AS n;
         DELETE FROM admin_sessions WHERE user_id={id} AND (SELECT n FROM changed)=1;
         DELETE FROM api_tokens WHERE user_id={id} AND (SELECT n FROM changed)=1;
         SELECT n FROM changed;
         COMMIT;",
        sql_quote(username),
        sql_quote(&next_hash),
        sql_quote(old_name),
        sql_quote(hash)
    ))?;
    if changed.first().and_then(|r| r["n"].as_i64()) != Some(1) {
        return Err(conflict(
            "The username is in use or the credentials changed. Sign in again.",
        ));
    }
    Ok((
        200,
        json!({"id":id,"username":username,"sign_in_required":true}),
    ))
}

const PUBLIC_FIELDS: &[&str] = &[
    "default_language",
    "dark_mode_default",
    "public_title",
    "public_subtitle",
    "public_share_enabled",
    "public_history_points",
    "primary_color",
    "secondary_color",
    "background_color",
    "contact_email",
    "contact_phone",
    "contact_telegram",
];
const NOTIFY_FIELDS: &[&str] = &[
    "telegram_bot_token",
    "telegram_admin_chat_id",
    "telegram_socks5_host",
    "telegram_socks5_port",
    "telegram_socks5_username",
    "telegram_socks5_password",
];

fn settings_view(path: &str, s: &AppSettings) -> Value {
    match path {
        "/alerts/rules" => json!({"telegram_failure_threshold":s.telegram_failure_threshold}),
        "/notifications" => json!({
            "bot_configured":!s.telegram_bot_token.is_empty(),
            "recipient_count":parse_telegram_admin_chat_ids(s).len(),
            "proxy_configured":!s.telegram_socks5_host.is_empty(),
            "proxy_auth_configured":!s.telegram_socks5_username.is_empty() || !s.telegram_socks5_password.is_empty(),
            "telegram_socks5_port":s.telegram_socks5_port,
        }),
        _ => json!({
            "default_language":s.default_language, "dark_mode_default":s.dark_mode_default,
            "public_title":s.public_title, "public_subtitle":s.public_subtitle,
            "public_share_enabled":s.public_share_enabled, "public_history_points":s.public_history_points,
            "primary_color":s.primary_color, "secondary_color":s.secondary_color,
            "background_color":s.background_color, "contact_email":s.contact_email,
            "contact_phone":s.contact_phone, "contact_telegram":s.contact_telegram,
        }),
    }
}

fn validate_patch(path: &str, body: &Value) -> Result<BTreeMap<String, String>, ApiError> {
    let allowed = match path {
        "/settings" => PUBLIC_FIELDS,
        "/notifications" => NOTIFY_FIELDS,
        "/alerts/rules" => &["telegram_failure_threshold"][..],
        _ => return Err(missing()),
    };
    let mut updates = BTreeMap::new();
    for (key, value) in fields(body, allowed)? {
        let bounded = |lo: u64, hi: u64| {
            value
                .as_u64()
                .filter(|n| (lo..=hi).contains(n))
                .map(|n| n.to_string())
                .ok_or_else(|| ApiError::invalid(format!("Use {lo} to {hi} for {key}.")))
        };
        let string = match key.as_str() {
            "telegram_failure_threshold" => bounded(1, 100)?,
            "telegram_socks5_port" => bounded(1, 65535)?,
            "public_history_points" => bounded(1, 720)?,
            "dark_mode_default" | "public_share_enabled" => db::bool_to_sql_string(
                value
                    .as_bool()
                    .ok_or_else(|| ApiError::invalid("Expected a boolean."))?,
            ),
            "default_language" if matches!(value.as_str(), Some("fa" | "en")) => {
                value.as_str().unwrap().to_owned()
            }
            "default_language" => return Err(ApiError::invalid("Use en or fa.")),
            "primary_color" | "secondary_color" | "background_color" => {
                let color = plain(value, 7)?;
                if !(color.len() == 7
                    && color.starts_with('#')
                    && color[1..].bytes().all(|c| c.is_ascii_hexdigit()))
                {
                    return Err(ApiError::invalid(
                        "Use a six-digit hexadecimal color such as #0D9488.",
                    ));
                }
                color.to_owned()
            }
            "telegram_bot_token" => {
                let token = plain(value, 256)?;
                if !token.is_empty()
                    && !token.split_once(':').is_some_and(|(bot, secret)| {
                        !bot.is_empty()
                            && bot.bytes().all(|c| c.is_ascii_digit())
                            && secret.len() >= 16
                            && secret
                                .bytes()
                                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
                    })
                {
                    return Err(ApiError::invalid("Invalid Telegram bot token."));
                }
                token.to_owned()
            }
            "telegram_admin_chat_id" => {
                let s = plain(value, 512)?;
                let ids = s
                    .split([',', ';', ' '])
                    .filter(|v| !v.is_empty())
                    .collect::<Vec<_>>();
                if ids.len() > 16
                    || ids.iter().any(|id| id.parse::<i64>().unwrap_or(0) == 0)
                    || (!s.is_empty() && ids.is_empty())
                {
                    return Err(ApiError::invalid(
                        "Use up to 16 comma-separated numeric chat IDs.",
                    ));
                }
                ids.join(",")
            }
            "telegram_socks5_host" => {
                let host = plain(value, 253)?;
                if !host.is_empty()
                    && host.parse::<IpAddr>().is_err()
                    && !host.split('.').all(|label| {
                        !label.is_empty()
                            && label.len() <= 63
                            && !label.starts_with('-')
                            && !label.ends_with('-')
                            && label
                                .bytes()
                                .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                    })
                {
                    return Err(ApiError::invalid(
                        "Use an IP address or hostname without a URL or port.",
                    ));
                }
                host.to_owned()
            }
            "public_subtitle" => plain(value, 1024)?.to_owned(),
            _ => plain(value, 256)?.to_owned(),
        };
        updates.insert(key.to_owned(), string);
    }
    Ok(updates)
}

fn write_settings(db: &Database, updates: BTreeMap<String, String>) -> Result<(), ApiError> {
    let mut sql = String::from("BEGIN IMMEDIATE;\n");
    // A proxy destination change must never send the old password to the
    // new proxy. A same-value PATCH preserves both credentials.
    for key in [
        "telegram_socks5_host",
        "telegram_socks5_port",
        "telegram_socks5_username",
    ] {
        if let Some(next) = updates.get(key) {
            let default = if key == "telegram_socks5_port" {
                "1080"
            } else {
                ""
            };
            let reset = if key == "telegram_socks5_username" {
                "key='telegram_socks5_password'"
            } else {
                "key IN ('telegram_socks5_username','telegram_socks5_password')"
            };
            sql.push_str(&format!(
                "DELETE FROM settings WHERE {reset} AND COALESCE((SELECT value FROM settings WHERE key={}), '{}') <> {};\n",
                sql_quote(key), default, sql_quote(next)
            ));
        }
    }
    for (key, value) in updates {
        sql.push_str(&format!(
            "INSERT INTO settings(key,value) VALUES({},{}) ON CONFLICT(key) DO UPDATE SET value=excluded.value;\n",
            sql_quote(&key), sql_quote(&value)
        ));
    }
    sql.push_str("COMMIT;");
    db.exec(&sql)?;
    Ok(())
}

fn test_notification(s: &AppSettings, body: &Value) -> ApiResult {
    static TEST: Mutex<()> = Mutex::new(());
    let _lock = TEST
        .try_lock()
        .map_err(|_| conflict("A notification test is already running."))?;
    fields(body, &["mode"])?;
    if s.telegram_bot_token.is_empty() {
        return Err(conflict("Configure the bot first."));
    }
    let failure = |_| {
        ApiError::new(
            502,
            "notification_failed",
            "Check the bot token, outbound HTTPS and proxy configuration.",
        )
    };
    match body["mode"].as_str() {
        Some("bot") => {
            telegram_api_request(s, "getMe", &json!({})).map_err(failure)?;
        }
        Some("proxy") => {
            if s.telegram_socks5_host.is_empty() {
                return Err(conflict("Configure the Telegram SOCKS5 proxy first."));
            }
            telegram_api_request_force_socks(s, "getMe", &json!({})).map_err(failure)?;
        }
        Some("delivery") => {
            let ids = parse_telegram_admin_chat_ids(s);
            if ids.is_empty() || ids.len() > 16 {
                return Err(conflict(
                    "Configure between one and sixteen notification recipients.",
                ));
            }
            let delivered = ids
                .iter()
                .filter(|id| {
                    send_telegram_message_to_chat(s, id, "iMonitor notification delivery test")
                        .is_ok()
                })
                .count();
            if delivered == 0 {
                return Err(ApiError::new(
                    502,
                    "delivery_failed",
                    "Check bot access to the configured chats.",
                ));
            }
            return Ok((
                200,
                json!({"delivered":delivered,"failed":ids.len()-delivered}),
            ));
        }
        _ => return Err(ApiError::invalid("Mode must be bot, proxy or delivery.")),
    }
    Ok((200, json!({"verified":true,"mode":body["mode"]})))
}

fn update(path: &str, principal: &Principal, body: &Value) -> ApiResult {
    static STATE: Mutex<&str> = Mutex::new("idle");
    let current = IMONITOR_RELEASE_VERSION;
    match path {
        "/updates/check" => {
            let latest = fetch_latest_release_version()
                .ok()
                .filter(|v| release_version_tuple(v).is_some())
                .ok_or_else(|| {
                    ApiError::new(
                        502,
                        "update_unavailable",
                        "Unable to verify the latest version marker.",
                    )
                })?;
            let available = release_version_tuple(&latest) > release_version_tuple(current);
            Ok((
                200,
                json!({"current":current,"latest":latest,"available":available}),
            ))
        }
        "/updates/install" => {
            if !principal.is_admin() {
                return Err(ApiError::new(
                    403,
                    "forbidden",
                    "Sign in as an administrator to update this node.",
                ));
            }
            fields(body, &["confirm_current_version"])?;
            if body["confirm_current_version"].as_str() != Some(current) {
                return Err(conflict(
                    "Check the current version and confirm it before installing.",
                ));
            }
            let mut state = STATE.lock().map_err(|_| ApiError::internal())?;
            if *state == "running" {
                return Err(conflict("An update is in progress."));
            }
            let latest = fetch_latest_release_version()
                .ok()
                .and_then(|v| release_version_tuple(&v))
                .ok_or_else(|| {
                    ApiError::new(
                        502,
                        "update_unavailable",
                        "Unable to verify the latest version marker.",
                    )
                })?;
            if Some(latest) <= release_version_tuple(current) {
                return Err(conflict("The release channel has no newer build."));
            }
            thread::Builder::new()
                .name("node-update".into())
                .spawn(|| {
                    let outcome = perform_self_update();
                    if let Ok(mut state) = STATE.lock() {
                        *state = if outcome.is_ok() {
                            "restart_requested"
                        } else {
                            "failed"
                        };
                    }
                })
                .map_err(|_| ApiError::internal())?;
            *state = "running";
            Ok((202, json!({"current":current,"state":"running"})))
        }
        _ => {
            let state = *STATE.lock().map_err(|_| ApiError::internal())?;
            Ok((200, json!({"current":current,"state":state})))
        }
    }
}

fn validate_folder_name(input: &str) -> Result<&str, ApiError> {
    if input.is_empty()
        || input.len() > 128
        || input.trim() != input
        || matches!(input, "." | "..")
        || input
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\'))
    {
        return Err(ApiError::invalid(
            "Use a nonempty folder name of up to 128 bytes without path separators.",
        ));
    }
    Ok(input)
}

fn edit_folder(db: &Database, method: &str, name: &str, body: &Value) -> ApiResult {
    let now = db::unix_now();
    let before = sql_quote(name);
    let found = format!("EXISTS(SELECT 1 FROM monitor_folders WHERE name={before})");
    let mut sql = String::from("BEGIN IMMEDIATE;\nCREATE TEMP TABLE valid(ok INTEGER);\n");
    let mut after = name;
    match method {
        "POST" | "PATCH" => {
            fields(body, &["name", "logo_shape"])?;
            if let Some(value) = body.get("name") {
                after = plain(value, 128)?;
            }
            let next = sql_quote(validate_folder_name(after)?);
            let shape = match body.get("logo_shape") {
                None if method == "PATCH" => "logo_shape".to_string(),
                None => "'rounded'".into(),
                Some(value) if matches!(value.as_str(), Some("circle" | "rect" | "rounded")) => {
                    sql_quote(plain(value, 7)?)
                }
                _ => {
                    return Err(ApiError::invalid(
                        "Use circle, rect or rounded for logo_shape.",
                    ))
                }
            };
            if method == "POST" {
                sql.push_str(&format!(
                    "INSERT OR IGNORE INTO monitor_folders(name,logo_shape,created_at_unix,updated_at_unix)
                     VALUES({next},{shape},{now},{now});
                     INSERT INTO valid VALUES(changes());"
                ));
            } else {
                sql.push_str(&format!(
                    "UPDATE OR IGNORE monitor_folders SET name={next},logo_shape={shape},updated_at_unix={now}
                     WHERE name={before};
                     INSERT INTO valid VALUES(changes());
                     UPDATE checks SET display_group={next},updated_at_unix={now},
                       group_logo_shape=(SELECT logo_shape FROM monitor_folders WHERE name={next})
                     WHERE display_group={before} AND (SELECT ok FROM valid)=1;"
                ));
            }
        }
        "PUT" => {
            fields(body, &["check_ids"])?;
            let ids = body["check_ids"]
                .as_array()
                .filter(|ids| ids.len() <= 500)
                .ok_or_else(|| ApiError::invalid("Provide up to 500 check IDs."))?;
            let mut selected = BTreeSet::new();
            for item in ids {
                let id = plain(item, 256)?;
                if id.is_empty() || !selected.insert(sql_quote(id)) {
                    return Err(ApiError::invalid("Use unique, nonempty check IDs."));
                }
            }
            let choices = if selected.is_empty() {
                "NULL".into()
            } else {
                selected.into_iter().collect::<Vec<_>>().join(",")
            };
            sql.push_str(&format!(
                "INSERT INTO valid VALUES({found} AND
                    (SELECT COUNT(*) FROM checks WHERE check_id IN ({choices}))={count});
                 UPDATE checks SET display_group='',group_logo_url='',group_logo_shape='rounded',updated_at_unix={now}
                    WHERE display_group={before} AND (SELECT ok FROM valid)=1;
                 UPDATE checks SET display_group={before},updated_at_unix={now},
                    group_logo_url=(SELECT logo_url FROM monitor_folders WHERE name={before}),
                    group_logo_shape=(SELECT logo_shape FROM monitor_folders WHERE name={before})
                    WHERE check_id IN ({choices}) AND (SELECT ok FROM valid)=1;", count=ids.len()
            ));
        }
        "DELETE" => {
            sql.push_str(&format!(
                "DELETE FROM monitor_folders WHERE name={before};
                 INSERT INTO valid VALUES(changes());
                 UPDATE checks SET display_group='',group_logo_url='',group_logo_shape='rounded',updated_at_unix={now}
                    WHERE display_group={before} AND (SELECT ok FROM valid)=1;"
            ));
        }
        _ => return Err(missing()),
    }
    sql.push_str("SELECT ok FROM valid; COMMIT;");
    let rows = db.query_json(&sql)?;
    if rows.first().and_then(|r| r["ok"].as_i64()) != Some(1) {
        if method == "DELETE" || method == "PUT" {
            return Err(missing());
        }
        return Err(conflict(
            "The name already exists or the original folder is missing.",
        ));
    }
    Ok((
        if method == "POST" { 201 } else { 200 },
        json!({"name":after,"deleted":method=="DELETE"}),
    ))
}

fn run_backup(context: &Arc<AppContext>, id: i64, body: &Value) -> ApiResult {
    static RUN: Mutex<()> = Mutex::new(());
    fields(body, &["confirm"])?;
    if body["confirm"].as_bool() != Some(true) {
        return Err(ApiError::invalid(
            "Set confirm to true to run the saved backup job and apply retention.",
        ));
    }
    let _lock = RUN
        .try_lock()
        .map_err(|_| conflict("An API backup job is already running."))?;
    let job = context
        .db
        .list_backup_jobs()?
        .into_iter()
        .find(|j| j.id == id)
        .ok_or_else(missing)?;
    if !job.enabled {
        return Err(conflict("This backup job is disabled."));
    }
    let result = execute_backup_job(context, id).map_err(|_| {
        ApiError::new(
            502,
            "backup_failed",
            "Review the configured backup destinations and node storage.",
        )
    })?;
    Ok((
        200,
        json!({"job_id":id,"status":if result.contains("failed:") { "partial" } else { "uploaded" }}),
    ))
}

fn apply_network(context: &Arc<AppContext>, body: &Value) -> ApiResult {
    static APPLY: Mutex<()> = Mutex::new(());
    fields(body, &["ruleset", "confirm"])?;
    if body["confirm"].as_bool() != Some(true) {
        return Err(ApiError::invalid(
            "Set confirm to true to apply the saved rules.",
        ));
    }
    let _lock = APPLY
        .try_lock()
        .map_err(|_| conflict("An API network operation is running."))?;
    match body["ruleset"].as_str() {
        Some("speed-limits") => sync_speed_limits_from_db(context),
        Some("source-ip") => sync_source_ip_rules_from_db(context),
        Some("forwards") => sync_port_forward_rules_from_db(context),
        _ => return Err(ApiError::invalid("Use speed-limits, source-ip or forwards.")),
    }.map_err(|_| conflict("Reconciliation failed. Review rule status, permissions and kernel support before retrying."))?;
    Ok((200, json!({"ruleset":body["ruleset"], "applied":true})))
}

fn inventory(db: &Database, request: &Request, path: &str) -> ApiResult {
    let (items, order): (Vec<Value>, &[&str]) = match path {
        "/backups/targets" => (
            db.list_backup_targets()?
                .into_iter()
                .map(|t| {
                    json!({
                        "id":t.id, "label":t.label, "protocol":t.protocol, "enabled":t.enabled,
                        "created_at_unix":t.created_at_unix, "updated_at_unix":t.updated_at_unix,
                    })
                })
                .collect(),
            &["id", "label", "protocol", "created_at_unix"],
        ),
        "/backups/jobs" => {
            let links = db.list_backup_job_targets()?;
            let jobs = db.list_backup_jobs()?.into_iter().map(|job| {
                let target_ids = links.iter().filter(|l| l.job_id == job.id)
                    .map(|l| l.target_id).collect::<Vec<_>>();
                json!({
                    "id":job.id, "label":job.label, "enabled":job.enabled, "target_ids":target_ids,
                    "schedule_kind":job.schedule_kind, "schedule_value":job.schedule_value,
                    "retention_count":job.retention_count, "last_run_at_unix":job.last_run_at_unix,
                    "next_run_at_unix":job.next_run_at_unix, "compression_format":job.compression_format,
                })
            }).collect();
            (
                jobs,
                &["id", "label", "last_run_at_unix", "next_run_at_unix"],
            )
        }
        "/backups/records" => (
            db.query_json(
                "SELECT id, job_id, target_id, archive_size_bytes, status, created_at_unix
             FROM backup_records ORDER BY id DESC LIMIT 500;",
            )?,
            &[
                "id",
                "job_id",
                "target_id",
                "archive_size_bytes",
                "status",
                "created_at_unix",
            ],
        ),
        "/reports" => (
            db.query_json(
                "SELECT id, status, created_at_unix FROM free_reports ORDER BY id DESC LIMIT 500;",
            )?,
            &["id", "status", "created_at_unix"],
        ),
        "/network/watchers" => (
            db.list_traffic_watchers()?
                .iter()
                .map(|v| json!(v))
                .collect(),
            &["id", "label", "total_bytes", "total_packets", "current_bps"],
        ),
        "/network/sockets" => {
            let sockets = collect_socket_inventory(256).map_err(|_| {
                ApiError::new(
                    503,
                    "inventory_unavailable",
                    "Install iproute2 and check socket inventory permissions.",
                )
            })?;
            (
                sockets.iter().map(|v| json!(v)).collect(),
                &["proto", "state", "local_port", "process"],
            )
        }
        "/network/speed-limits" => (
            db.list_speed_limits()?
                .iter()
                .map(|v| policy(json!(v)))
                .collect(),
            &["id", "interface_name", "port", "protocol"],
        ),
        "/network/forwards" => (
            db.list_port_forward_rules()?
                .iter()
                .map(|v| policy(json!(v)))
                .collect(),
            &["id", "label", "listen_port", "target_port", "protocol"],
        ),
        "/network/source-ip" => (
            db.list_source_ip_rules()?
                .iter()
                .map(|v| policy(json!(v)))
                .collect(),
            &["id", "label", "mode", "family", "protocol"],
        ),
        "/network/tcp-limit" => return Ok((200, policy(json!(db.load_tcp_conn_limit()?)))),
        _ => return Err(missing()),
    };
    paginate(request, items, order)
}

fn policy(mut value: Value) -> Value {
    // Existing last_status fields can contain unfiltered subprocess stderr.
    if let Some(map) = value.as_object_mut() {
        map.remove("last_status");
    }
    value
}

fn speed_view(job: &AdminTunnelDiagnosticsLivePayload) -> Value {
    let mut out = json!(job);
    for component in ["ping", "upload", "download"] {
        if let Some(map) = out[component].as_object_mut() {
            map.remove("raw_output");
        }
    }
    out
}

fn speed_options(body: &Value) -> Result<(&str, SpeedOptions), ApiError> {
    let mut map = fields(
        body,
        &[
            "check_id",
            "duration",
            "streams",
            "direction",
            "bandwidth_mbps",
            "path",
            "transport",
        ],
    )?
    .clone();
    let check = plain(&body["check_id"], 256)?;
    if check.trim().is_empty() {
        return Err(ApiError::invalid("Select a configured check_id."));
    }
    map.remove("check_id");
    let options: SpeedOptions = serde_json::from_value(Value::Object(map))
        .map_err(|_| ApiError::invalid("Use numeric duration, stream count and bandwidth. Specify direction, path and transport as text."))?;
    options.validate().map_err(ApiError::invalid)?;
    Ok((check, options))
}

fn speed(
    context: &Arc<AppContext>,
    request: &Request,
    route: &Route,
    id: &str,
    body: &Value,
) -> ApiResult {
    let read = |key: &str| {
        get_tunnel_diagnostics_job(context, key)
            .map(|job| speed_view(&job))
            .map_err(|_| missing())
    };
    match (route.method, route.path) {
        ("GET", "/speed-tests") => {
            let jobs = speed_job_history(context)?;
            paginate(
                request,
                jobs.iter().map(speed_view).collect(),
                &[
                    "started_at_unix",
                    "job_id",
                    "check_id",
                    "status",
                    "protocol",
                    "path",
                    "profile",
                ],
            )
        }
        ("POST", "/speed-tests") => {
            let (check_id, options) = speed_options(body)?;
            let check = context.db.get_check(check_id)?.ok_or_else(missing)?;
            if !check.enabled || check.kind != "tunnel" {
                return Err(conflict("Select an enabled tunnel monitor."));
            }
            let job = start_tunnel_diagnostics_job_with_options(context, check_id, options)
                .map_err(|_| conflict("Check endpoint readiness, test credentials, routing and active tests before retrying."))?;
            Ok((202, speed_view(&job)))
        }
        ("GET", "/speed-tests/compare") => {
            let left = request.query_value("left");
            let right = request.query_value("right");
            if left.is_empty()
                || right.is_empty()
                || left == right
                || left.len() > 256
                || right.len() > 256
                || left.chars().chain(right.chars()).any(char::is_control)
            {
                return Err(ApiError::invalid(
                    "Supply different left and right job IDs.",
                ));
            }
            Ok((200, json!({"left":read(left)?,"right":read(right)?})))
        }
        ("GET", "/speed-tests/{id}") => Ok((200, read(id)?)),
        ("POST", "/speed-tests/{id}/cancel") => {
            get_tunnel_diagnostics_job(context, id).map_err(|_| missing())?;
            let job = cancel_speed_job(context, id)
                .map_err(|_| conflict("Only an active test can be cancelled."))?;
            Ok((200, speed_view(&job)))
        }
        ("DELETE", "/speed-tests/{id}") => {
            get_tunnel_diagnostics_job(context, id).map_err(|_| missing())?;
            delete_speed_job(context, id)
                .map_err(|_| conflict("Cancel the active transfer or check result storage."))?;
            Ok((200, json!({"job_id":id,"deleted":true})))
        }
        _ => Err(missing()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patches_are_strict_and_views_do_not_leak_credentials() {
        for invalid in [
            json!({"bind_addr":"0.0.0.0:80"}),
            json!({"public_title":"x","telegram_bot_token":"sensitive"}),
            json!({"primary_color":"#fff;\n"}),
            json!({"secondary_color":"#12345é"}),
            json!({"public_share_enabled":"1"}),
            json!({"public_history_points":721}),
        ] {
            assert!(validate_patch("/settings", &invalid).is_err());
        }
        for invalid in [
            json!({"telegram_socks5_host":"https://outside.test"}),
            json!({"telegram_socks5_password":"bad\nformat"}),
            json!({"telegram_admin_chat_id":"1,not_numeric"}),
            json!({"telegram_socks5_port":0}),
        ] {
            assert!(validate_patch("/notifications", &invalid).is_err());
        }
        assert!(validate_patch("/alerts/rules", &json!({"telegram_failure_threshold":0})).is_err());
        let settings = AppSettings {
            telegram_bot_token: "sensitive".into(),
            telegram_socks5_password: "sensitive".into(),
            notes: "sensitive".into(),
            ssl_key_path: "sensitive".into(),
            free_report_token: "sensitive".into(),
            telegram_admin_chat_id: "-123456789".into(),
            ..Default::default()
        };
        for path in ["/settings", "/notifications", "/alerts/rules"] {
            let out = settings_view(path, &settings).to_string();
            assert!(!out.contains("sensitive"));
            assert!(!out.contains("123456789"));
        }
        let safe = policy(json!({"id":1,"last_status":"sensitive"}));
        assert_eq!(safe, json!({"id":1}));
    }

    #[test]
    fn speed_parameters_never_accept_an_arbitrary_target() {
        assert!(speed_options(&json!({"check_id":"branch"})).is_ok());
        assert!(speed_options(
            &json!({"check_id":"branch","transport":"udp","streams":1,"bandwidth_mbps":10})
        )
        .is_ok());
        for invalid in [
            json!({"check_id":"branch","target":"127.0.0.1"}),
            json!({"check_id":"branch","port":22}),
            json!({"check_id":"branch","transport":"udp","streams":2,"bandwidth_mbps":1}),
            json!({"check_id":"branch","duration":16}),
            json!({"check_id":"branch","bandwidth_mbps":10001}),
            json!({"check_id":"branch","path":"arbitrary"}),
            json!({"check_id":""}),
        ] {
            assert!(speed_options(&invalid).is_err());
        }
    }

    #[test]
    fn sqlite_scoped_updates_and_folder_membership_are_atomic() {
        let dir = std::env::temp_dir().join(format!("imonitor-admin-{}", random_hex(12).unwrap()));
        std::fs::create_dir(&dir).unwrap();
        let db = Database::new(dir.join("test.db"));
        db.init().unwrap();
        let patch =
            |path, value| write_settings(&db, validate_patch(path, &value).unwrap()).unwrap();
        patch(
            "/notifications",
            json!({
                "telegram_socks5_host":"proxy.example", "telegram_socks5_username":"username",
                "telegram_socks5_password":"test-only"
            }),
        );
        patch(
            "/settings",
            json!({"public_title":"Node's health","dark_mode_default":false}),
        );
        patch("/alerts/rules", json!({"telegram_failure_threshold":7}));
        patch(
            "/notifications",
            json!({"telegram_socks5_host":"proxy.example"}),
        );
        let s = db.load_settings().unwrap();
        assert_eq!(s.public_title, "Node's health");
        assert!(!s.dark_mode_default);
        assert_eq!(s.telegram_failure_threshold, 7);
        assert_eq!(s.telegram_socks5_password, "test-only");
        patch("/notifications", json!({"telegram_socks5_port":1081}));
        let s = db.load_settings().unwrap();
        assert!(s.telegram_socks5_username.is_empty() && s.telegram_socks5_password.is_empty());

        db.exec("INSERT INTO checks(check_id,label,kind,enabled,public_visible,check_json,created_at_unix,updated_at_unix)
                 VALUES('first','A','tcp',1,0,'{}',1,1),('second','B','tcp',1,0,'{}',1,1);").unwrap();
        edit_folder(&db, "POST", "", &json!({"name":"Edge's"})).unwrap();
        edit_folder(&db, "PUT", "Edge's", &json!({"check_ids":["first"]})).unwrap();
        assert!(edit_folder(
            &db,
            "PUT",
            "Edge's",
            &json!({"check_ids":["second","missing"]})
        )
        .is_err());
        assert_eq!(
            db.get_check("first").unwrap().unwrap().display_group,
            "Edge's"
        );
        assert!(db
            .get_check("second")
            .unwrap()
            .unwrap()
            .display_group
            .is_empty());
        edit_folder(
            &db,
            "PATCH",
            "Edge's",
            &json!({"name":"Regional","logo_shape":"circle"}),
        )
        .unwrap();
        let first = db.get_check("first").unwrap().unwrap();
        assert_eq!(first.display_group, "Regional");
        assert_eq!(first.group_logo_shape, "circle");
        edit_folder(&db, "DELETE", "Regional", &json!({})).unwrap();
        assert!(db
            .get_check("first")
            .unwrap()
            .unwrap()
            .display_group
            .is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }
}

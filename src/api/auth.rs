//! Bearer credentials are independent of the existing HttpOnly web sessions.
//! Only the fingerprint of a random, 256-bit bearer secret is persisted.
use super::*;
use crate::db::{sql_quote, unix_now};
use std::sync::atomic::{AtomicUsize, Ordering};

const MAX_SESSION_SECS: u64 = 3600;
const MAX_TOKEN_SECS: u64 = 365 * 86400;
const MAX_RATE_BUCKETS: usize = 4096;
static LOGIN_WORKERS: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Anonymous,
    Browser,
    Login,
    Delegated,
}

pub(in crate::app) struct Principal {
    pub(in crate::app) user_id: i64,
    pub(in crate::app) scopes: BTreeSet<String>,
    pub(super) fingerprint: String,
    username: String,
    kind: Kind,
    expires: u64,
}

impl Principal {
    pub(super) fn anonymous() -> Self {
        Self {
            kind: Kind::Anonymous,
            user_id: 0,
            username: String::new(),
            expires: 0,
            fingerprint: String::new(),
            scopes: BTreeSet::new(),
        }
    }

    pub(in crate::app) fn is_admin(&self) -> bool {
        matches!(self.kind, Kind::Browser | Kind::Login)
    }

    pub(super) fn is_cookie(&self) -> bool {
        self.kind == Kind::Browser
    }

    pub(super) fn permits(&self, scope: &str) -> bool {
        scope.is_empty()
            || (self.user_id > 0 && (scope == AUTHENTICATED || self.scopes.contains(scope)))
    }
}

fn limited() -> ApiError {
    ApiError::new(
        429,
        "rate_limited",
        "Request limit reached. Retry in one minute.",
    )
}

#[derive(Default)]
struct Window {
    entries: BTreeMap<String, (Instant, usize)>,
}

impl Window {
    fn admit(&mut self, key: String, now: Instant, limit: usize) -> Result<(), ApiError> {
        let window = Duration::from_secs(60);
        if self.entries.len() >= MAX_RATE_BUCKETS && !self.entries.contains_key(&key) {
            self.entries
                .retain(|_, (start, _)| now.duration_since(*start) < window);
            if self.entries.len() >= MAX_RATE_BUCKETS {
                return Err(limited());
            }
        }
        let (start, count) = self.entries.entry(key).or_insert((now, 0));
        if now.duration_since(*start) >= window {
            *start = now;
            *count = 0;
        }
        if *count >= limit {
            return Err(limited());
        }
        *count += 1;
        Ok(())
    }
}

fn admit(key: String, limit: usize) -> Result<(), ApiError> {
    static WINDOW: OnceLock<Mutex<Window>> = OnceLock::new();
    WINDOW
        .get_or_init(Default::default)
        .lock()
        .map_err(|_| ApiError::internal())?
        .admit(key, Instant::now(), limit)
}

fn source(request: &Request) -> String {
    // A direct reverse proxy shares this quota. Never rely on a forwarded IP
    // supplied by a client without a configured set of trusted proxy peers.
    request
        .peer_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "local".into())
}

pub(in crate::app) fn admit_source(request: &Request) -> Result<(), ApiError> {
    admit(format!("peer:{}", source(request)), 600)
}

pub(in crate::app) fn admit_credential(principal: &Principal) -> Result<(), ApiError> {
    admit(format!("credential:{}", principal.fingerprint), 120)
}

pub(in crate::app) struct LoginPermit;
impl Drop for LoginPermit {
    fn drop(&mut self) {
        LOGIN_WORKERS.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(in crate::app) fn admit_login(request: &Request) -> Result<LoginPermit, ApiError> {
    admit(format!("login:{}", source(request)), 10)?;
    if LOGIN_WORKERS.fetch_add(1, Ordering::AcqRel) >= 2 {
        LOGIN_WORKERS.fetch_sub(1, Ordering::AcqRel);
        return Err(limited());
    }
    Ok(LoginPermit)
}

fn unauthorized() -> ApiError {
    ApiError::new(
        401,
        "unauthorized",
        "Sign in or provide an active bearer token.",
    )
}

pub(super) fn digest(input: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, input)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub(in crate::app) fn principal(
    context: &Arc<AppContext>,
    request: &Request,
) -> Result<Principal, ApiError> {
    authenticate(&context.db, request)
}

pub(super) fn authenticate(db: &Database, request: &Request) -> Result<Principal, ApiError> {
    let now = unix_now();
    // Explicit credentials always take precedence, including malformed ones.
    // An invalid bearer must never inherit the privileges of a session cookie.
    let (fingerprint, query, browser) = if let Some(header) = request.header("Authorization") {
        let (scheme, token) = header.split_once(' ').ok_or_else(unauthorized)?;
        if !scheme.eq_ignore_ascii_case("bearer")
            || token.len() != 67
            || !token.starts_with("im_")
            || !token.as_bytes()[3..].iter().all(u8::is_ascii_hexdigit)
        {
            return Err(unauthorized());
        }
        let hash = digest(token.as_bytes());
        let query = format!(
            "SELECT a.id,a.username,t.expires_at_unix,t.scopes,t.kind FROM api_tokens t
             JOIN admin_users a ON a.id=t.user_id WHERE t.fingerprint={} AND t.expires_at_unix>{now};",
            sql_quote(&hash)
        );
        (hash, query, false)
    } else {
        let token = request
            .cookie("im_admin_session")
            .ok_or_else(unauthorized)?;
        if token.len() != 48 || !token.as_bytes().iter().all(u8::is_ascii_hexdigit) {
            return Err(unauthorized());
        }
        let hash = db::session_hash(token);
        let query = format!(
            "SELECT a.id,a.username,s.expires_at_unix FROM admin_sessions s
             JOIN admin_users a ON a.id=s.user_id WHERE s.token={} AND s.expires_at_unix>{now};",
            sql_quote(&hash)
        );
        (hash, query, true)
    };
    let rows = db.query_json(&query)?;
    let row = rows.first().ok_or_else(unauthorized)?;
    let user_id = row["id"]
        .as_i64()
        .filter(|id| *id > 0)
        .ok_or_else(unauthorized)?;
    let username = row["username"]
        .as_str()
        .ok_or_else(unauthorized)?
        .to_owned();
    let expires = row["expires_at_unix"].as_u64().ok_or_else(unauthorized)?;
    let (kind, scopes) = if browser {
        (Kind::Browser, all_scopes())
    } else {
        match row["kind"].as_str() {
            Some("login") => (Kind::Login, all_scopes()),
            Some("delegated") => {
                let mut granted: BTreeSet<String> =
                    serde_json::from_str(row["scopes"].as_str().unwrap_or(""))
                        .map_err(|_| unauthorized())?;
                let allowed = delegable_scopes();
                granted.retain(|s| allowed.contains(&s.as_str()));
                (Kind::Delegated, granted)
            }
            _ => return Err(unauthorized()),
        }
    };
    Ok(Principal {
        user_id,
        username,
        expires,
        kind,
        scopes,
        fingerprint,
    })
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Login {
    username: String,
    password: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenRequest {
    name: String,
    scopes: BTreeSet<String>,
    expires_in: u64,
}

fn login(db: &Database, request: &Request, body: &Value) -> ApiResult {
    let _permit = admit_login(request)?;
    let Login { username, password } = serde_json::from_value(body.clone())
        .map_err(|_| ApiError::invalid("Supply username and password."))?;
    if username.trim().is_empty()
        || username.len() > 256
        || username.chars().any(char::is_control)
        || password.is_empty()
        || password.len() > 4096
    {
        return Err(unauthorized());
    }
    // Perform the same expensive verification for an unknown user.
    let Some((id, hash)) = db.get_admin_user_hash(username.trim())? else {
        let _dummy = create_password_hash(&password)?;
        return Err(unauthorized());
    };
    if !verify_password(&password, &hash)? {
        return Err(unauthorized());
    }
    issue(
        db,
        id,
        "login",
        "",
        &BTreeSet::new(),
        MAX_SESSION_SECS,
        Grant::Password(&hash),
    )
}

enum Grant<'a> {
    Password(&'a str),
    Session(&'a Principal),
}

fn issue(
    db: &Database,
    user_id: i64,
    kind: &str,
    name: &str,
    scopes: &BTreeSet<String>,
    lifetime: u64,
    grant: Grant<'_>,
) -> ApiResult {
    let token = format!("im_{}", random_hex(32)?);
    let id = random_hex(12)?;
    let fingerprint = digest(token.as_bytes());
    let now = unix_now();
    let expires = now + lifetime;
    let max = if kind == "login" { 16 } else { 64 };
    // Password changes, logout or expiry between authentication and INSERT
    // must not leave a fresh delegated token with a revoked parent session.
    let guard = match grant {
        Grant::Password(hash) => format!(" AND password_hash={}", sql_quote(hash)),
        Grant::Session(session) if session.is_cookie() => format!(
            " AND EXISTS(SELECT 1 FROM admin_sessions WHERE token={} AND user_id={user_id} AND expires_at_unix>{now})",
            sql_quote(&session.fingerprint)
        ),
        Grant::Session(session) => format!(
            " AND EXISTS(SELECT 1 FROM api_tokens WHERE fingerprint={} AND kind='login' AND user_id={user_id} AND expires_at_unix>{now})",
            sql_quote(&session.fingerprint)
        ),
    };
    let rows = db.query_json(&format!(
        "BEGIN IMMEDIATE;
         DELETE FROM api_tokens WHERE expires_at_unix<={now};
         INSERT INTO api_tokens(id,fingerprint,user_id,name,kind,scopes,created_at_unix,expires_at_unix)
         SELECT {id},{fingerprint},{user_id},{name},{kind},{scopes},{now},{expires}
         FROM admin_users WHERE id={user_id}{guard}
           AND (SELECT COUNT(*) FROM api_tokens WHERE user_id={user_id} AND kind={kind})<{max};
         SELECT changes() AS inserted;
         COMMIT;",
        id=sql_quote(&id), fingerprint=sql_quote(&fingerprint), kind=sql_quote(kind),
        name=sql_quote(name), scopes=sql_quote(&json!(scopes).to_string()),
    ))?;
    if rows.first().and_then(|r| r["inserted"].as_i64()) != Some(1) {
        return Err(ApiError::new(
            409,
            "credential_limit",
            "Retry sign-in or revoke unused credentials first.",
        ));
    }
    let mut data = json!({"access_token":token,"token_type":"Bearer","expires_at_unix":expires});
    if kind == "login" {
        data["user_id"] = json!(user_id);
        Ok((200, data))
    } else {
        data["id"] = json!(id);
        Ok((201, data))
    }
}

fn delegate(db: &Database, principal: &Principal, body: &Value) -> ApiResult {
    let TokenRequest {
        name,
        scopes,
        expires_in,
    } = serde_json::from_value(body.clone())
        .map_err(|_| ApiError::invalid("Supply name, scopes and expires_in (seconds)."))?;
    let name = name.trim();
    if name.is_empty()
        || name.len() > 80
        || name.chars().any(char::is_control)
        || !(60..=MAX_TOKEN_SECS).contains(&expires_in)
    {
        return Err(ApiError::invalid(
            "Use a name up to 80 bytes and a lifetime of 60–31536000 seconds.",
        ));
    }
    let allowed = delegable_scopes();
    if scopes.is_empty()
        || !principal.is_admin()
        || scopes
            .iter()
            .any(|s| !allowed.contains(&s.as_str()) || !principal.scopes.contains(s))
    {
        return Err(ApiError::new(
            403,
            "invalid_scope",
            "Choose one or more delegable scopes.",
        ));
    }
    issue(
        db,
        principal.user_id,
        "delegated",
        name,
        &scopes,
        expires_in,
        Grant::Session(principal),
    )
}

pub(super) fn handle(
    context: &Arc<AppContext>,
    request: &Request,
    identity: &Principal,
    route: &Route,
    params: &Params,
    body: &Value,
) -> ApiResult {
    let db = &context.db;
    let uid = identity.user_id;
    match (route.method, route.path) {
        ("GET", "/events") => Err(ApiError::new(
            426,
            "upgrade_required",
            "Connect with a WebSocket client.",
        )),
        ("POST", "/auth/login") => login(db, request, body),
        ("GET", "/auth/me") => Ok((
            200,
            json!({
                "user_id":uid, "username":identity.username, "scopes":identity.scopes,
                "expires_at_unix":identity.expires
            }),
        )),
        ("POST", "/auth/logout") => {
            if identity.is_cookie() {
                db.delete_session(
                    request
                        .cookie("im_admin_session")
                        .ok_or_else(unauthorized)?,
                )?;
            } else {
                db.exec(&format!(
                    "DELETE FROM api_tokens WHERE user_id={uid} AND fingerprint={};",
                    sql_quote(&identity.fingerprint)
                ))?;
            }
            Ok((200, json!({"revoked":true})))
        }
        ("GET", "/tokens") => {
            let mut rows = db.query_json(&format!(
                "SELECT id,name,scopes,created_at_unix,expires_at_unix FROM api_tokens
                 WHERE user_id={uid} AND kind='delegated' AND expires_at_unix>{}
                 ORDER BY created_at_unix DESC,id;",
                unix_now()
            ))?;
            for row in &mut rows {
                row["scopes"] = serde_json::from_str(row["scopes"].as_str().unwrap_or(""))
                    .map_err(|_| ApiError::internal())?;
            }
            paginate(
                request,
                rows,
                &["name", "created_at_unix", "expires_at_unix"],
            )
        }
        ("POST", "/tokens") => delegate(db, identity, body),
        ("DELETE", "/tokens/{id}") => {
            let result = db.query_json(&format!(
                "DELETE FROM api_tokens WHERE user_id={uid} AND id={} AND kind='delegated';
                 SELECT changes() AS revoked;",
                sql_quote(&params["id"])
            ))?;
            if result.first().and_then(|r| r["revoked"].as_i64()) != Some(1) {
                return Err(ApiError::new(404, "not_found", "Token not found."));
            }
            Ok((200, json!({"revoked":true})))
        }
        ("GET", "/audit") => storage::list_audit(db, request, uid),
        _ => Err(ApiError::internal()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_expires_and_cannot_be_evaded_by_a_second_bucket() {
        let mut window = Window::default();
        let now = Instant::now();
        assert!(window.admit("a".into(), now, 1).is_ok());
        assert!(window.admit("b".into(), now, 1).is_ok());
        assert_eq!(window.admit("a".into(), now, 1).unwrap_err().status, 429);
        assert!(window
            .admit("a".into(), now + Duration::from_secs(60), 1)
            .is_ok());
    }
}

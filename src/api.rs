//! Versioned node API. Authentication and policy checks run once, before
//! dispatch. The route table is also the source of the OpenAPI document.
use super::*;
use std::sync::OnceLock;

#[path = "api/admin.rs"]
mod admin;
#[path = "api/auth.rs"]
mod auth;
#[path = "api/docs.rs"]
mod docs;
#[path = "api/monitor.rs"]
pub(super) mod monitor;
#[path = "api/storage.rs"]
mod storage;
#[path = "api/tunnels.rs"]
pub(super) mod tunnels;

pub(super) use auth::{admit_credential, admit_login, admit_source, principal, Principal};
pub(super) use storage::init;

const PREFIX: &str = "/api/v1";
const AUTHENTICATED: &str = "authenticated";
const MAX_JSON: usize = 256 * 1024;

struct Route {
    method: &'static str,
    path: &'static str,
    scope: &'static str,
    group: &'static str,
    summary: &'static str,
    example: &'static str,
}

impl Route {
    const fn new(
        method: &'static str,
        path: &'static str,
        scope: &'static str,
        group: &'static str,
        summary: &'static str,
    ) -> Self {
        Self {
            method,
            path,
            scope,
            group,
            summary,
            example: "",
        }
    }

    const fn example(mut self, value: &'static str) -> Self {
        self.example = value;
        self
    }
}

const CORE: &[Route] = &[
    Route::new(
        "GET",
        "/openapi.json",
        "",
        "Reference",
        "Download OpenAPI 3.1",
    ),
    Route::new(
        "GET",
        "/events",
        AUTHENTICATED,
        "Events",
        "Upgrade to an authenticated WebSocket",
    ),
    Route::new(
        "POST",
        "/auth/login",
        "",
        "Authentication",
        "Sign in for one hour",
    )
    .example(r#"{"username":"admin","password":""}"#),
    Route::new(
        "GET",
        "/auth/me",
        AUTHENTICATED,
        "Authentication",
        "Get identity and effective scopes",
    ),
    Route::new(
        "POST",
        "/auth/logout",
        AUTHENTICATED,
        "Authentication",
        "Revoke the current credential",
    ),
    Route::new(
        "GET",
        "/tokens",
        "tokens:manage",
        "Tokens",
        "List your delegated tokens",
    ),
    Route::new(
        "POST",
        "/tokens",
        "tokens:manage",
        "Tokens",
        "Issue a scoped token once",
    )
    .example(r#"{"name":"dashboard","scopes":["monitoring:read"],"expires_in":86400}"#),
    Route::new(
        "DELETE",
        "/tokens/{id}",
        "tokens:manage",
        "Tokens",
        "Revoke a delegated token",
    ),
    Route::new(
        "GET",
        "/audit",
        "audit:read",
        "Audit",
        "Review recent API activity",
    ),
];

type Params = BTreeMap<String, String>;
type Handler = fn(&Arc<AppContext>, &Request, &Principal, &Route, &Params, &Value) -> ApiResult;

const GROUPS: &[(&[Route], Handler)] = &[
    (CORE, auth::handle),
    (admin::ROUTES, admin::handle),
    (monitor::ROUTES, monitor::handle),
    (tunnels::ROUTES, tunnels::handle),
];

fn routes() -> impl Iterator<Item = &'static Route> {
    GROUPS.iter().flat_map(|(group, _)| group.iter())
}

fn all_scopes() -> BTreeSet<String> {
    routes()
        .map(|r| r.scope)
        .filter(|s| !s.is_empty() && *s != AUTHENTICATED)
        .map(str::to_owned)
        .collect()
}

fn delegable_scopes() -> Vec<&'static str> {
    routes()
        .map(|r| r.scope)
        .filter(|s| {
            !matches!(
                *s,
                "" | AUTHENTICATED | "users:write" | "tokens:manage" | "updates:install"
            )
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

#[derive(Debug)]
pub(super) struct ApiError {
    pub(super) status: u16,
    pub(super) code: &'static str,
    pub(super) message: String,
}

impl ApiError {
    fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    fn internal() -> Self {
        Self::new(
            500,
            "internal_error",
            "The operation could not be completed. Check node logs with the request ID.",
        )
    }

    fn invalid(message: impl Into<String>) -> Self {
        Self::new(400, "invalid_request", message)
    }
}

// Never forward subprocess, database or serde payloads to an API caller.
impl From<String> for ApiError {
    fn from(_: String) -> Self {
        Self::internal()
    }
}

type ApiResult = Result<(u16, Value), ApiError>;

struct Matched {
    route: &'static Route,
    params: Params,
    handler: Handler,
}

fn decode_segment(raw: &str) -> Result<String, ApiError> {
    let invalid = || ApiError::invalid("Invalid resource identifier.");
    let bytes = raw.as_bytes();
    for (pos, &byte) in bytes.iter().enumerate() {
        if byte == b'%'
            && (!bytes.get(pos + 1).is_some_and(u8::is_ascii_hexdigit)
                || !bytes.get(pos + 2).is_some_and(u8::is_ascii_hexdigit))
        {
            return Err(invalid());
        }
    }
    let decoded = http::url_decode(&raw.replace('+', "%2B"));
    if decoded.len() > 256
        || matches!(decoded.as_str(), "." | "..")
        || decoded
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\' | '\u{fffd}'))
    {
        return Err(invalid());
    }
    Ok(decoded)
}

// Match the most specific template independently of method. A DELETE on
// "/tunnels/bulk" must never be interpreted as a deletion of tunnel "bulk".
fn resolve(method: &str, path: &str) -> Result<Matched, ApiError> {
    let missing = || ApiError::new(404, "not_found", "Unknown API resource.");
    let path = path.strip_prefix(PREFIX).ok_or_else(missing)?;
    if !path.starts_with('/') || path.len() > 2048 || path.contains("//") {
        return Err(missing());
    }
    let parts = path
        .split('/')
        .map(decode_segment)
        .collect::<Result<Vec<_>, _>>()?;
    let mut best = usize::MAX;
    let mut selected = None;
    for &(group, handler) in GROUPS {
        for route in group {
            let mut params = BTreeMap::new();
            if route.path.split('/').count() != parts.len() {
                continue;
            }
            let matches = route.path.split('/').zip(&parts).all(|(expected, actual)| {
                if let Some(name) = expected.strip_prefix('{').and_then(|k| k.strip_suffix('}')) {
                    params.insert(name.to_string(), actual.to_string());
                    !actual.is_empty()
                } else {
                    expected == actual
                }
            });
            if !matches || params.len() > best {
                continue;
            }
            if params.len() < best {
                best = params.len();
                selected = None;
            }
            if method == route.method {
                selected = Some(Matched {
                    route,
                    params,
                    handler,
                });
            }
        }
    }
    if best == usize::MAX {
        return Err(missing());
    }
    selected.ok_or_else(|| {
        ApiError::new(
            405,
            "method_not_allowed",
            "Method unavailable on this resource.",
        )
    })
}

fn parse_body(request: &Request) -> Result<Value, ApiError> {
    if request.body.is_empty() {
        return Ok(json!({}));
    }
    if request.body.len() > MAX_JSON {
        return Err(ApiError::new(
            413,
            "body_too_large",
            "Limit JSON requests to 256 KiB.",
        ));
    }
    if request.method == "GET" {
        return Err(ApiError::invalid("GET requests cannot contain a body."));
    }
    let media = request
        .header("Content-Type")
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    if !media.eq_ignore_ascii_case("application/json") {
        return Err(ApiError::new(
            415,
            "unsupported_media_type",
            "Use application/json.",
        ));
    }
    let body: Value = serde_json::from_slice(&request.body)
        .map_err(|_| ApiError::invalid("Provide well-formed JSON."))?;
    if !body.is_object() {
        return Err(ApiError::invalid("Expected a JSON object."));
    }
    Ok(body)
}

fn compare_values(a: &Value, b: &Value) -> std::cmp::Ordering {
    match (a.as_i64(), b.as_i64()) {
        (Some(x), Some(y)) => return x.cmp(&y),
        _ => {}
    }
    match (a.as_f64(), b.as_f64()) {
        (Some(x), Some(y)) => x.total_cmp(&y),
        _ => a
            .as_str()
            .cmp(&b.as_str())
            .then_with(|| a.as_bool().cmp(&b.as_bool())),
    }
}

// Call only with already-authorized, redacted projections. The search must
// never reveal the presence of a secret field by a change in the page count.
fn paginate(request: &Request, mut items: Vec<Value>, allowed_sort: &[&str]) -> ApiResult {
    let parse = |field, fallback| match request.query.get(field) {
        None => Ok(fallback),
        Some(value) => value
            .parse::<usize>()
            .map_err(|_| ApiError::invalid("Use unsigned offset and limit.")),
    };
    let limit = parse("limit", 25)?;
    let offset = parse("offset", 0)?;
    if !(1..=100).contains(&limit) {
        return Err(ApiError::invalid("Use a limit from 1 to 100."));
    }
    let q = request.query_value("q").trim().to_lowercase();
    if q.len() > 256 {
        return Err(ApiError::invalid("Search text exceeds 256 bytes."));
    }
    if !q.is_empty() {
        items.retain(|item| item.to_string().to_lowercase().contains(&q));
    }
    let sort = request.query_value("sort");
    let desc = match request.query_value("order") {
        "" | "asc" => false,
        "desc" => true,
        _ => return Err(ApiError::invalid("Order must be asc or desc.")),
    };
    if !sort.is_empty() {
        if !allowed_sort.contains(&sort) {
            return Err(ApiError::invalid("Unrecognized sort field."));
        }
        items.sort_by(|a, b| {
            let c = compare_values(&a[sort], &b[sort]);
            if desc {
                c.reverse()
            } else {
                c
            }
        });
    }
    let total = items.len();
    let page = items
        .into_iter()
        .skip(offset)
        .take(limit)
        .collect::<Vec<_>>();
    Ok((
        200,
        json!({"items":page,"total":total,"limit":limit,"offset":offset}),
    ))
}

fn dispatch(
    context: &Arc<AppContext>,
    request: &Request,
    matched: &Matched,
    identity: &Principal,
    request_id: &str,
) -> ApiResult {
    let route = matched.route;
    let write = request.method != "GET";
    if !identity.permits(route.scope) {
        return Err(ApiError::new(
            403,
            "insufficient_scope",
            format!("Requires {}.", route.scope),
        ));
    }
    if write && identity.is_cookie() && request.header("X-iMonitor-Request") != Some("1") {
        return Err(ApiError::new(
            403,
            "csrf_check_failed",
            "Send X-iMonitor-Request: 1 for browser writes.",
        ));
    }
    let body = parse_body(request)?;
    let execute = || (matched.handler)(context, request, identity, route, &matched.params, &body);
    if write && matched.route.group != "Authentication" && matched.route.group != "Tokens" {
        if let Some(key) = request.header("Idempotency-Key") {
            return storage::idempotent(&context.db, request, key, identity, request_id, execute);
        }
    }
    execute()
}

fn response(result: ApiResult, request_id: &str) -> Response {
    let (status, mut payload) = match result {
        Ok((code, data)) => (code, json!({"data":data})),
        Err(error) => (
            error.status,
            json!({"error":{"code":error.code,"message":error.message}}),
        ),
    };
    payload["request_id"] = json!(request_id);
    let mut response = Response::json(status, &payload)
        .with_header("X-Request-ID", request_id)
        .with_header("X-Content-Type-Options", "nosniff");
    if status == 401 {
        response = response.with_header("WWW-Authenticate", "Bearer realm=\"iMonitor\"");
    } else if status == 426 {
        response = response.with_header("Upgrade", "websocket");
    } else if status == 429 {
        response = response.with_header("Retry-After", "60");
    }
    response
}

pub(super) fn handle(context: &Arc<AppContext>, request: &Request) -> Response {
    let Ok(request_id) = random_hex(16) else {
        return response(Err(ApiError::internal()), "unavailable");
    };
    if let Err(e) = admit_source(request) {
        return response(Err(e), &request_id);
    }
    let matched = match resolve(&request.method, &request.path) {
        Ok(m) => m,
        Err(e) if e.status == 405 => {
            let allow = ["GET", "POST", "PUT", "PATCH", "DELETE"]
                .into_iter()
                .filter(|method| resolve(method, &request.path).is_ok())
                .collect::<Vec<_>>()
                .join(", ");
            return response(Err(e), &request_id).with_header("Allow", &allow);
        }
        Err(e) => return response(Err(e), &request_id),
    };
    let route = matched.route;
    if route.path == "/openapi.json" {
        static SPEC: OnceLock<Vec<u8>> = OnceLock::new();
        return Response {
            status: 200,
            content_type: "application/json; charset=utf-8".into(),
            headers: vec![
                ("X-Request-ID".into(), request_id),
                ("X-Content-Type-Options".into(), "nosniff".into()),
            ],
            body: SPEC
                .get_or_init(|| Response::json(200, &docs::openapi()).body)
                .clone(),
        };
    }

    let mut user_id = None;
    let result = (|| {
        let identity = if route.path == "/auth/login" {
            Principal::anonymous()
        } else {
            let identity = principal(context, request)?;
            user_id = Some(identity.user_id);
            admit_credential(&identity)?;
            identity
        };
        dispatch(context, request, &matched, &identity, &request_id)
    })();
    let status = result
        .as_ref()
        .map(|(status, _)| *status)
        .unwrap_or_else(|e| e.status);
    if route.path == "/auth/login" {
        user_id = result
            .as_ref()
            .ok()
            .and_then(|(_, value)| value["user_id"].as_i64());
    }
    if status >= 500 {
        eprintln!(
            "API {request_id} {} {} returned {status}",
            route.method, route.path
        );
    }
    if (request.method != "GET" || status >= 400) && status != 429 {
        if storage::audit(&context.db, &request_id, route, user_id, status).is_err() {
            eprintln!("API audit unavailable for {request_id}");
        }
    }
    let mut answer = response(result, &request_id);
    if route.path == "/auth/logout" && status == 200 && request.header("Authorization").is_none() {
        answer = answer.with_header(
            "Set-Cookie",
            "im_admin_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0",
        );
    }
    answer
}

#[cfg(test)]
#[path = "api/tests.rs"]
mod tests;

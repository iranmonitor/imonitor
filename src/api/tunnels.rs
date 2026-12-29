//! The API and HTML editor share the same SQLite rows, check reservations,
//! runtime invalidation, credential generation and ownership-aware retirement.
//! An accepted change schedules the next check. It never proves connectivity.
use super::*;
use crate::config::{EspCipher, EspKeyDerivation};
use crate::{guarded_ip, profiles};
use std::net::SocketAddr;

const READ: &str = "tunnels:read";
const WRITE: &str = "tunnels:write";
const OPERATE: &str = "tunnels:operate";
const GROUP: &str = "Tunnels";
const EXAMPLE: &str = r#"{"id":"site-gre","label":"Site GRE","protocol":"gre","interface":"im-gre1","local_outer":"192.0.2.1","outer_remote":"192.0.2.2","inner_local_cidr":"10.72.0.1/30","inner_probe":"10.72.0.2","enabled":false}"#;

pub(super) const ROUTES: &[Route] = &[
    Route::new("GET", "/protocols", READ, GROUP, "List protocol capabilities and local prerequisites"),
    Route::new("GET", "/protocols/{protocol}", READ, GROUP, "Inspect one protocol"),
    Route::new("GET", "/profiles", READ, GROUP, "Performance and security profiles"),
    Route::new("GET", "/tunnels", READ, GROUP, "List tunnels by protocol and enabled state"),
    Route::new("GET", "/tunnels/{id}", READ, GROUP, "Get redacted tunnel settings"),
    Route::new("POST", "/tunnels", WRITE, GROUP, "Create a tunnel").example(EXAMPLE),
    Route::new("PATCH", "/tunnels/{id}", WRITE, GROUP, "Change settings and retain omitted fields")
        .example(r#"{"interval_secs":60}"#),
    Route::new("DELETE", "/tunnels/{id}", WRITE, GROUP, "Retire an owned tunnel or remove an observer"),
    Route::new("POST", "/tunnels/validate", WRITE, GROUP, "Check settings, conflicts and outer route without saving").example(EXAMPLE),
    Route::new("POST", "/tunnels/available-port", WRITE, GROUP, "Find a free port without opening a listener")
        .example(r#"{"transport":"udp","address":"0.0.0.0"}"#),
    Route::new("GET", "/tunnels/{id}/export", READ, GROUP, "Export a disabled template without secrets"),
    Route::new("POST", "/tunnels/import", WRITE, GROUP, "Create from a template and newly supplied secrets").example(EXAMPLE),
    Route::new("POST", "/tunnels/{id}/duplicate", WRITE, GROUP, "Copy non-secret settings with new identifiers")
        .example(r#"{"id":"site-b","interface":"im-gre2","inner_local_cidr":"10.72.0.5/30","inner_probe":"10.72.0.6"}"#),
    Route::new("POST", "/tunnels/{id}/start", OPERATE, GROUP, "Enable and schedule the tunnel"),
    Route::new("POST", "/tunnels/{id}/stop", OPERATE, GROUP, "Stop a managed tunnel or pause observation"),
    Route::new("POST", "/tunnels/{id}/restart", OPERATE, GROUP, "Restart one managed tunnel"),
    Route::new("POST", "/tunnels/bulk", OPERATE, GROUP, "Start, stop or restart up to twenty tunnels")
        .example(r#"{"ids":["site-gre"],"action":"start"}"#),
    Route::new("GET", "/tunnels/{id}/health", READ, GROUP, "Last check and redacted recovery evidence"),
    Route::new("GET", "/tunnels/{id}/traffic", READ, GROUP, "Last observed tunnel counters"),
    Route::new("GET", "/tunnels/{id}/logs", READ, GROUP, "Recent tunnel check events"),
    Route::new("POST", "/tunnels/{id}/test", OPERATE, GROUP, "Probe the saved inner peer through the interface"),
    Route::new("POST", "/tunnels/{id}/check", OPERATE, GROUP, "Queue a scheduled check with normal recovery safeguards"),
];

pub(super) fn handle(
    context: &Arc<AppContext>, request: &Request, _principal: &Principal, route: &Route,
    params: &Params, body: &Value,
) -> ApiResult {
    let id = params.get("id").map(String::as_str).unwrap_or_default();
    match (route.method, route.path) {
        ("GET", "/profiles") => Ok((200, profiles::catalog())),
        ("GET", "/protocols") => Ok((200, profiles::protocols())),
        ("GET", "/protocols/{protocol}") => {
            let all = profiles::protocols();
            let capability = all.as_array()
                .and_then(|list| list.iter().find(|p| p["id"] == params["protocol"].as_str()))
                .ok_or_else(|| ApiError::new(404, "unknown_protocol", "Unknown tunnel protocol."))?;
            Ok((200, capability.clone()))
        }
        ("GET", "/tunnels") => list(context, request),
        ("GET", _) => read_one(context, request, route.path, id),
        ("POST", "/tunnels/available-port") => available_port(body),
        ("POST", "/tunnels/{id}/test") => probe(context, id),
        ("POST", "/tunnels/{id}/check") => {
            let (row, _) = get(context, id)?;
            if !row.enabled { return Err(conflict("Enable this tunnel before checking it.")); }
            queue_check(context, id).map_err(|_| ApiError::new(429, "check_busy", "Check queue busy. Retry later."))?;
            Ok((202, json!({"id":id,"queued":true})))
        }
        ("POST", "/tunnels/bulk") => bulk(context, body),
        ("POST", "/tunnels/{id}/start") => operate(context, id, "start"),
        ("POST", "/tunnels/{id}/stop") => operate(context, id, "stop"),
        ("POST", "/tunnels/{id}/restart") => operate(context, id, "restart"),
        ("DELETE", "/tunnels/{id}") => operate(context, id, "delete"),
        ("POST", "/tunnels/{id}/duplicate") => {
            let (row, check) = get(context, id)?;
            let draft = duplicate(&row, &check, body)?;
            save(context, request, &draft, None, false)
        }
        ("POST", "/tunnels/validate") => {
            let original = body.get("original_check_id").or_else(|| body["form"].get("original_check_id"))
                .and_then(Value::as_str).filter(|id| !id.is_empty());
            save(context, request, body, original, true)
        }
        ("POST", "/tunnels" | "/tunnels/import") => save(context, request, body, None, false),
        ("PATCH", "/tunnels/{id}") => save(context, request, body, Some(id), false),
        _ => Err(missing()),
    }
}

fn missing() -> ApiError {
    ApiError::new(404, "tunnel_not_found", "Tunnel not found.")
}

fn conflict(message: &str) -> ApiError {
    ApiError::new(409, "tunnel_conflict", message)
}

fn invalid(message: impl Into<String>) -> ApiError {
    ApiError::new(422, "invalid_tunnel", message)
}

fn stored(row: &MonitorCheckRow) -> Result<TunnelCheck, ApiError> {
    if row.kind != "tunnel" { return Err(missing()); }
    match load_stored_check_definition(row)? {
        CheckDefinition::Tunnel(t) if t.id == row.check_id => Ok(t),
        _ => Err(conflict("The saved monitor definition is inconsistent. Check its backup.")),
    }
}

fn get(context: &AppContext, id: &str) -> Result<(MonitorCheckRow, TunnelCheck), ApiError> {
    let row = context.db.get_check(id)?.ok_or_else(missing)?;
    let check = stored(&row)?;
    Ok((row, check))
}

// Use an allowlist so future credential types are private by default. Neither
// search nor template export should ever see the source check_json.
const PUBLIC: &[&str] = &[
    "id", "protocol", "interface", "auto_create_interface", "outer_remote", "local_outer",
    "inner_probe", "source_interface", "inner_local_cidr", "mtu", "ttl", "traffic_class",
    "vni", "tun_lanes", "speedtest_port", "esp_key_derivation", "esp_cipher", "esp_watchdog",
    "tun_transport", "transport_port", "listen_port", "l2tp_tunnel_id", "l2tp_peer_tunnel_id",
    "l2tp_session_id", "l2tp_peer_session_id", "l2tp_encapsulation", "wireguard_peer_public_key",
    "wireguard_allowed_ips", "ssh_username", "ip_version", "timeout_ms", "expected_operstate",
    "require_bidirectional_traffic", "min_rx_packets_delta", "min_tx_packets_delta", "interval_secs",
];
const SECRETS: &[&str] = &[
    "tunnel_key", "wireguard_private_key", "wireguard_preshared_key", "ssh_password",
    "ssh_private_key", "speedtest_token",
];

fn template(row: &MonitorCheckRow, check: &TunnelCheck) -> Value {
    let mut result = json!({"label":row.label,"enabled":false,"public_visible":false});
    let source = json!(check);
    for &key in PUBLIC {
        if !source[key].is_null() { result[key] = source[key].clone(); }
    }
    result
}

fn duplicate(row: &MonitorCheckRow, check: &TunnelCheck, overrides: &Value) -> Result<Value, ApiError> {
    if overrides.get("form").is_some() || overrides.get("id").and_then(Value::as_str).is_none() {
        return Err(invalid("Supply a new id and any replacement settings in a flat JSON object."));
    }
    let mut draft = template(row, check);
    draft["label"] = json!(format!("{} (copy)", row.label));
    // Derive fresh local names and endpoint-specific identifiers on creation.
    for key in ["interface", "l2tp_tunnel_id", "l2tp_peer_tunnel_id", "l2tp_session_id", "l2tp_peer_session_id"] {
        draft[key] = Value::Null;
    }
    for (k, v) in overrides.as_object().ok_or_else(|| invalid("Expected a JSON object."))? {
        draft[k] = v.clone();
    }
    Ok(draft)
}

fn describe(row: &MonitorCheckRow, check: &TunnelCheck, sample: Option<&CheckResult>, show_public_key: bool) -> Value {
    let mut result = template(row, check);
    let source = json!(check);
    let present: Vec<_> = SECRETS.iter().copied().filter(|&k| !source[k].is_null()).collect();
    result["configured_secrets"] = json!(present);
    result["enabled"] = json!(row.enabled);
    result["public_visible"] = json!(row.public_visible);
    result["updated_at_unix"] = json!(row.updated_at_unix);
    result["status"] = json!(status(row, sample));
    if show_public_key && check.protocol == TunnelProtocol::Wireguard {
        if let Some(secret) = &check.wireguard_private_key {
            result["wireguard_public_key"] = json!(guarded_ip::wg_public_key(secret).ok());
        }
    }
    result
}

fn status(row: &MonitorCheckRow, sample: Option<&CheckResult>) -> &'static str {
    if !row.enabled { return "disabled"; }
    sample.map(|s| check_status_name(s.status)).unwrap_or("pending")
}

#[derive(Default)]
struct Samples {
    live: bool,
    results: BTreeMap<String, CheckResult>,
}

fn latest(context: &AppContext) -> Result<Samples, ApiError> {
    // invalidate_check_runtime clears the old entry while an edit is reserved.
    // This permits even a same-second first check to be shown after a save.
    if let Ok(runtime) = context.runtime.try_lock() {
        return Ok(Samples { live:true, results:runtime.monitor_state.last_results.iter()
            .filter(|(_,sample)| sample.kind == "tunnel")
            .map(|(id,sample)| (id.clone(),sample.clone())).collect() });
    }
    let Some(snapshot) = context.db.latest_snapshot()? else { return Ok(Samples::default()) };
    let samples: Vec<CheckResult> = serde_json::from_str(&snapshot.results_json)
        .map_err(|_| ApiError::internal())?;
    Ok(Samples { live:false, results:samples.into_iter().filter(|s| s.kind == "tunnel")
        .map(|s| (s.id.clone(), s)).collect() })
}

fn current<'a>(row: &MonitorCheckRow, samples: &'a Samples) -> Option<&'a CheckResult> {
    // A previous configuration's successful probe is not proof of deployment.
    samples.results.get(&row.check_id).filter(|s| row.enabled
        && (s.observed_at_unix > row.updated_at_unix || (samples.live && s.observed_at_unix == row.updated_at_unix)))
}

fn list(context: &AppContext, request: &Request) -> ApiResult {
    let protocol = request.query_value("protocol");
    let enabled = match request.query_value("enabled") {
        "true" => Some(true), "false" => Some(false), "" => None,
        _ => return Err(ApiError::invalid("Use true or false for enabled.")),
    };
    let samples = latest(context)?;
    let mut items = Vec::new();
    for row in context.db.list_checks()? {
        if row.kind != "tunnel" || enabled.is_some_and(|v| v != row.enabled) { continue; }
        let check = stored(&row)?;
        if !protocol.is_empty() && check.protocol.as_str() != protocol { continue; }
        items.push(describe(&row, &check, current(&row, &samples), false));
    }
    paginate(request, items, &["id", "label", "protocol", "enabled", "status", "updated_at_unix"])
}

const COUNTERS: &[&str] = &["rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "rx_packets_delta", "tx_packets_delta"];
const EVIDENCE: &[&str] = &[
    "operstate", "inner_probe_rtt_ms", "inner_probe_ok", "managed_tunnel_created", "managed_tunnel_reused",
    "esp_underlay_ready", "esp_failure_group", "esp_watchdog_status", "esp_local_status", "esp_peer_status",
    "esp_watchdog_reason", "esp_repairs", "esp_failed_repairs", "esp_watchdog_retry_secs",
    "esp_watchdog_retry_at_unix",
];

fn observation(row: &MonitorCheckRow, sample: Option<&CheckResult>, traffic: bool) -> Value {
    let mut out = json!({"id":row.check_id, "status":status(row, sample),
        "observed_at_unix":sample.map(|s|s.observed_at_unix)});
    if traffic {
        for &key in COUNTERS {
            out[key] = json!(sample.and_then(|s| s.details.get(key)).and_then(Value::as_u64));
        }
    } else {
        out["details"] = json!({});
        if let Some(s) = sample {
            out["duration_ms"] = json!(s.duration_ms);
            // Old runners recorded total setup time in latency_ms. Only the
            // interface-bound probe detail is a measured inner RTT.
            out["latency_ms"] = json!(s.details.get("inner_probe_rtt_ms").and_then(Value::as_u64));
            for &key in EVIDENCE {
                if let Some(value) = s.details.get(key) { out["details"][key] = value.clone(); }
            }
        }
    }
    out
}

fn read_one(context: &AppContext, request: &Request, path: &str, id: &str) -> ApiResult {
    let (row, check) = get(context, id)?;
    if path.ends_with("/export") { return Ok((200, template(&row, &check))); }
    if path.ends_with("/logs") {
        let events = context.db.query_json(&format!(
            "WITH recent AS (
                SELECT results_json FROM snapshots WHERE created_at_unix >= {}
                ORDER BY created_at_unix DESC, id DESC LIMIT 1000)
             SELECT DISTINCT json_extract(r.value,'$.observed_at_unix') AS observed_at_unix,
               json_extract(r.value,'$.status') AS status,
               json_extract(r.value,'$.duration_ms') AS duration_ms,
               json_extract(r.value,'$.details.inner_probe_rtt_ms') AS latency_ms,
               json_extract(r.value,'$.details.esp_watchdog_status') AS esp_watchdog_status
             FROM recent, json_each(recent.results_json) AS r
             WHERE json_extract(r.value,'$.kind')='tunnel' AND json_extract(r.value,'$.id')={}
             ORDER BY observed_at_unix DESC", row.created_at_unix, db::sql_quote(id)))?;
        return paginate(request, events, &["observed_at_unix", "status", "duration_ms", "latency_ms"]);
    }
    let samples = latest(context)?;
    let sample = current(&row, &samples);
    let output = match path {
        "/tunnels/{id}/health" => observation(&row, sample, false),
        "/tunnels/{id}/traffic" => observation(&row, sample, true),
        "/tunnels/{id}" => describe(&row, &check, sample, true),
        _ => return Err(missing()),
    };
    Ok((200, output))
}

fn valid_id(id: &str) -> bool {
    (1..=96).contains(&id.len()) && !matches!(id, "." | ".." | "bulk" | "import" | "validate" | "available-port")
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn supplied_id(body: &Value, original: Option<&str>) -> Result<String, ApiError> {
    let id = if let Some(form) = body.get("form") {
        let raw = form["check_id"].as_str().unwrap_or("").trim();
        if let Some(saved) = original.filter(|old| raw.is_empty() || *old == raw) {
            saved.to_string()
        } else {
            slugify_check_id(raw, form["label"].as_str().unwrap_or(""))
        }
    } else {
        match body.get("id") {
            Some(Value::String(s)) => s.clone(),
            None => original.unwrap_or_default().to_string(),
            _ => return Err(invalid("Supply a string tunnel id.")),
        }
    };
    if original.is_some_and(|old| old != id) {
        return Err(conflict("The identifier cannot change in place. Use duplicate with a new ID."));
    }
    if !valid_id(&id) {
        return Err(invalid("Choose a unique ID of 1–96 letters, numbers, dots, dashes or underscores. Reserved operation names are unavailable."));
    }
    Ok(id)
}

fn typed_draft(body: &Value, previous: Option<&TunnelCheck>) -> Result<TunnelCheck, ApiError> {
    let mut source = previous.map(|t| json!(t)).unwrap_or_else(|| json!({}));
    for (key, value) in body.as_object().ok_or_else(|| invalid("Expected a tunnel object."))? {
        match key.as_str() {
            "kind" if value == "tunnel" => continue,
            "original_check_id" | "label" | "enabled" | "public_visible" | "performance_profile"
            | "security_profile" => continue,
            k if PUBLIC.contains(&k) || SECRETS.contains(&k) => { source[k] = value.clone(); }
            _ => return Err(invalid("Unexpected tunnel field. Check the request schema.")),
        }
    }
    // Serde's historical defaults are for reading stored definitions only.
    if previous.is_none() && source["protocol"] == "esp" {
        if source.get("esp_key_derivation").is_none() { source["esp_key_derivation"] = json!("hkdf_sha256"); }
        if source.get("esp_cipher").is_none() { source["esp_cipher"] = json!("aes_cbc_hmac_sha256"); }
    }
    let check: TunnelCheck = serde_json::from_value(source)
        .map_err(|_| invalid("Missing or invalid tunnel id, protocol, address, setting or field type."))?;
    Ok(check)
}

fn form_draft(request: &Request, form: &Value, previous: Option<&TunnelCheck>, id: &str) -> Result<TunnelCheck, ApiError> {
    let mut input = request.clone();
    input.form = serde_json::from_value(form.clone()).map_err(|_| invalid("Expected a flat form of string values."))?;
    input.form.insert("kind".into(), "tunnel".into());
    input.form.insert("check_id".into(), id.to_string());
    if let Some(old) = previous {
        let source = json!(old);
        for key in ["auto_create_interface", "esp_watchdog", "esp_key_derivation", "esp_cipher"] {
            input.form.entry(key.into()).or_insert_with(|| {
                source[key].as_str().map(str::to_string).unwrap_or_else(|| source[key].to_string())
            });
        }
    }
    if input.form_value("tunnel_protocol").trim().is_empty() {
        return Err(invalid("Select a tunnel protocol."));
    }
    // The node's form reader also resolves the source interface and default name.
    let CheckDefinition::Tunnel(mut check) = build_check_definition_from_form(&input)
        .map_err(|_| invalid("Check the protocol, ports, monitoring settings and peer credentials."))?
        else { return Err(invalid("A tunnel is required.")); };
    check.id = id.into();
    let clear = parse_form_bool(&input, "clear_speedtest_token", false);
    if let Some(old) = previous {
        let mut inherited = old.clone();
        if clear { inherited.speedtest_token = None; }
        preserve_tunnel_secrets(&inherited, &mut check).map_err(invalid)?;
    }
    if clear { check.speedtest_token = None; }
    Ok(check)
}

fn draft(
    request: &Request, body: &Value, id: &str, previous: Option<&(MonitorCheckRow, TunnelCheck)>,
) -> Result<(MonitorCheckRow, TunnelCheck), ApiError> {
    let old = previous.map(|(_, t)| t);
    let mut check = match body.get("form") {
        Some(form) => form_draft(request, form, old, id)?,
        None => typed_draft(body, old)?,
    };
    if check.id != id { return Err(invalid("Mismatched tunnel id.")); }
    if old.is_some_and(|t| t.protocol != check.protocol) {
        return Err(conflict("Create a replacement tunnel to change protocol. This preserves the current credentials and interface."));
    }
    let fields = body.get("form").unwrap_or(body);
    let flag = |name: &str, fallback: bool| -> Result<bool, ApiError> {
        match fields.get(name) {
            None => Ok(fallback),
            Some(Value::Bool(v)) => Ok(*v),
            Some(Value::String(s)) if body.get("form").is_some() => match s.as_str() {
                "true" | "1" => Ok(true), "false" | "0" => Ok(false),
                _ => Err(invalid("Invalid form switch.")),
            },
            _ => Err(invalid("Use booleans for enabled and public_visible.")),
        }
    };
    let label = match fields.get("label") {
        Some(Value::String(s)) => s.trim(),
        None => previous.map(|(row, _)| row.label.as_str()).unwrap_or(id),
        _ => return Err(invalid("Use a text label.")),
    };
    if label.is_empty() || label.chars().count() > 160 || label.chars().any(char::is_control) {
        return Err(invalid("Use a label of 1–160 characters without line breaks."));
    }
    if check.interface.is_none() && check.auto_create_interface && !observes_esp(&check) {
        check.interface = default_tunnel_interface_name(check.protocol, id);
    }
    if check.interface.is_none() { return Err(invalid("Specify the tunnel interface to observe.")); }
    if managed(&check) {
        if check.protocol == TunnelProtocol::Esp && old.is_none()
            && (check.esp_key_derivation != EspKeyDerivation::HkdfSha256 || check.esp_cipher != EspCipher::AesCbcHmacSha256) {
            return Err(invalid("New managed ESP requires AES-CBC/HMAC-SHA256 with HKDF and a fresh shared secret."));
        }
        if check.protocol == TunnelProtocol::Wireguard && old.is_some() && check.wireguard_private_key.is_none() {
            return Err(invalid("Supply a replacement private key explicitly to rotate an existing WireGuard tunnel."));
        }
        if old.is_none() || body.get("form").is_some() || old.is_some_and(|t| !managed(t)) {
            auto_fill_generated_tunnel_fields(&mut check)
                .map_err(|_| invalid("Unable to prepare this protocol. Check installed tools and credentials."))?;
        }
    }
    let profile = |key: &str| match fields.get(key).or_else(|| body.get(key)) {
        None => Ok("custom"),
        Some(v) => v.as_str().ok_or_else(|| invalid("Profiles must be strings.")),
    };
    profiles::apply(&mut check, profile("performance_profile")?, profile("security_profile")?).map_err(invalid)?;
    validate(&check)?;
    let mut row = previous.map(|(row, _)| row.clone()).unwrap_or_else(|| MonitorCheckRow {
        db_id: 0, check_id:id.into(), label:String::new(), kind:"tunnel".into(),
        enabled:true, public_visible:false, display_group:String::new(), group_logo_url:String::new(),
        group_logo_shape:"rounded".into(), check_json:String::new(), created_at_unix:db::unix_now(), updated_at_unix:0,
    });
    row.label = label.into();
    row.enabled = flag("enabled", row.enabled)?;
    row.public_visible = flag("public_visible", row.public_visible)?;
    row.updated_at_unix = db::unix_now();
    let next = CheckDefinition::Tunnel(check.clone());
    if let Some(old) = old {
        validate_legacy_esp_resource_edit(&CheckDefinition::Tunnel(old.clone()), &next, row.enabled)
            .map_err(|_| conflict("Refusing to retire a legacy ESP session. Migrate both peers together."))?;
        let peer_changed = old.outer_remote != check.outer_remote || old.inner_probe != check.inner_probe;
        let same = |a:&Option<String>, b:&Option<String>| a.is_some() && a == b;
        if (peer_changed && (same(&old.tunnel_key, &check.tunnel_key)
                || same(&old.wireguard_private_key, &check.wireguard_private_key)))
            || ((peer_changed || old.speedtest_port != check.speedtest_port)
                && same(&old.speedtest_token, &check.speedtest_token))
            || ((peer_changed || old.wireguard_peer_public_key != check.wireguard_peer_public_key)
                && same(&old.wireguard_preshared_key, &check.wireguard_preshared_key))
            || ((peer_changed || old.transport_port.unwrap_or(22) != check.transport_port.unwrap_or(22)
                || old.ssh_username.as_deref().unwrap_or("root") != check.ssh_username.as_deref().unwrap_or("root"))
                && (same(&old.ssh_password, &check.ssh_password) || same(&old.ssh_private_key, &check.ssh_private_key))) {
            return Err(conflict("Replace or clear shared credentials before changing the peer, port or account."));
        }
        if old.protocol == TunnelProtocol::Esp && managed(&check) && old.esp_cipher != check.esp_cipher
            && (old.tunnel_key == check.tunnel_key || check.esp_cipher == EspCipher::LegacyAesGcm) {
            return Err(invalid("Use a new random ESP secret and modern cipher when migrating both peers."));
        }
    }
    row.check_json = serde_json::to_string(&next).map_err(|_| ApiError::internal())?;
    Ok((row, check))
}

fn managed(check: &TunnelCheck) -> bool {
    check.auto_create_interface && !observes_esp(check)
}

fn validate(check: &TunnelCheck) -> Result<(), ApiError> {
    if !(10..=86_400).contains(&check.interval_secs) || !(100..=30_000).contains(&check.timeout_ms) {
        return Err(invalid("Use an interval of 10–86400 seconds and a timeout of 100–30000 milliseconds."));
    }
    for (key, value) in json!(check).as_object().ok_or_else(ApiError::internal)? {
        if let Some(s) = value.as_str() {
            let key_file = key == "ssh_private_key";
            if s.contains('\0') || s.len() > (if key_file { 32768 } else { 2048 })
                || (!key_file && s.chars().any(char::is_control)) {
                return Err(invalid("A tunnel field exceeds its length limit or contains control characters."));
            }
        }
    }
    if managed(check) {
        if check.interface.as_deref().is_none_or(|i| i == "lo" || i.starts_with('-'))
            || check.interface == check.source_interface {
            return Err(invalid("Choose a dedicated interface distinct from the host uplink."));
        }
        let remote = check.outer_remote.as_deref().and_then(|s| s.parse::<IpAddr>().ok())
            .filter(|ip| !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast());
        if remote.is_none() || check.inner_probe.is_none() || check.inner_local_cidr.is_none() {
            return Err(invalid("Set the unicast outer peer IP and both inner addresses."));
        }
        if check.protocol == TunnelProtocol::Tun && check.local_outer.is_none() {
            return Err(invalid("Set the local outer address for the TUN carrier."));
        }
        if check.protocol == TunnelProtocol::Ssh {
            let user = check.ssh_username.as_deref().unwrap_or("");
            if user.is_empty() || user.len() > 64 || user.starts_with('-')
                || !user.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.')) {
                return Err(invalid("Set a valid SSH account name."));
            }
        }
    }
    runner::validate_tunnel_configuration(check).map_err(invalid)?;
    validate_tunnel_speedtest(check).map_err(invalid)?;
    Ok(())
}

fn bind_port(addr: SocketAddr, tcp: bool) -> io::Result<u16> {
    use socket2::{Domain, Socket, Type};
    let socket = Socket::new(Domain::for_address(addr), if tcp { Type::STREAM } else { Type::DGRAM }, None)?;
    socket.bind(&addr.into())?;
    socket.local_addr()?.as_socket().map(|a| a.port()).ok_or_else(|| io::ErrorKind::AddrNotAvailable.into())
}

fn available_port(body: &Value) -> ApiResult {
    let tcp = match body["transport"].as_str() {
        Some("tcp") => true, Some("udp") => false,
        _ => return Err(invalid("Choose tcp or udp.")),
    };
    let ip = body["address"].as_str().unwrap_or("0.0.0.0").parse::<IpAddr>()
        .map_err(|_| invalid("Enter a local IP address."))?;
    if ip.is_multicast() { return Err(invalid("Choose a local unicast or wildcard address.")); }
    let port = bind_port(SocketAddr::new(ip, 0), tcp)
        .map_err(|_| conflict("This address is unavailable locally. Check the selected address."))?;
    Ok((200, json!({"port":port,"reserved":false})))
}

fn probe(context: &Arc<AppContext>, id: &str) -> ApiResult {
    let (row, check) = get(context, id)?;
    if !row.enabled { return Err(conflict("Enable the tunnel before testing it.")); }
    let target = check.inner_probe.as_deref().and_then(|s| s.parse::<IpAddr>().ok())
        .filter(|ip| !ip.is_multicast() && !ip.is_unspecified() && !ip.is_loopback())
        .ok_or_else(|| invalid("Set a unicast inner peer IP before testing."))?;
    if check.interface.as_deref().is_none_or(|name| name.trim().is_empty()) {
        return Err(invalid("An interface is required for a verified tunnel probe."));
    }
    // A bound diagnostic never starts a helper, creates an SA or triggers repair.
    let result = run_bounded_tunnel_ping(&check, &target.to_string(), 3);
    let silent = matches!(&result, Err(message) if message == "ping received no reply");
    let output = result.ok();
    let avg = output.as_deref().and_then(|s| parse_ping_aggregate_latencies(s).1);
    let loss = output.as_deref().and_then(parse_ping_packet_loss_percent);
    let reachable = avg.map(|_| true).or_else(|| loss.map(|loss| loss < 100.0))
        .or_else(|| silent.then_some(false));
    Ok((200, json!({"id":id,"interface":check.interface,"reachable":reachable,
        "avg_latency_ms":avg,"packet_loss_percent":loss})))
}

fn outer_route(t: &TunnelCheck) -> &'static str {
    let Some(ip) = t.outer_remote.as_deref().and_then(|s| s.parse::<IpAddr>().ok()) else { return "unverified" };
    let peer = ip.to_string();
    let mut args = vec!["-j","route","get", &peer];
    if let Some(local) = t.local_outer.as_deref().filter(|_| t.protocol != TunnelProtocol::Esp) {
        args.extend(["from",local]);
    }
    let Ok(text) = guarded_ip::run(&args) else { return "unverified" };
    let Ok(routes) = serde_json::from_str::<Vec<Value>>(&text) else { return "unverified" };
    let Some(first) = routes.first() else { return "unavailable" };
    let Some(dev) = first["dev"].as_str() else { return "unverified" };
    if dev == "lo" || t.source_interface.as_ref().is_some_and(|name| name != dev) {
        return "unavailable";
    }
    if t.protocol == TunnelProtocol::Esp {
        let Some(src) = first["prefsrc"].as_str() else { return "unverified" };
        if t.local_outer.as_ref().is_some_and(|name| name != src) { return "unavailable"; }
    }
    "available"
}

// Exclusive local sockets only. Shared kernel GUE, VXLAN and GENEVE ports
// must not be rejected merely because another VNI uses the same UDP port.
fn inner(t: &TunnelCheck) -> Option<IpAddr> {
    t.inner_local_cidr.as_deref()?.split('/').next()?.trim().parse().ok()
}

fn bindings(t: &TunnelCheck) -> Vec<(SocketAddr, bool)> {
    use TunnelProtocol::*;
    let mut sockets = Vec::new();
    let remote = t.outer_remote.as_deref().and_then(|s| s.parse::<IpAddr>().ok());
    let wildcard = if remote.is_some_and(|ip| ip.is_ipv6()) {
        IpAddr::from([0u16;8])
    } else { IpAddr::from([0u8;4]) };
    let local = t.local_outer.as_deref().and_then(|s|s.parse().ok()).unwrap_or(wildcard);
    let mut add = |ip, port, tcp| sockets.push((SocketAddr::new(ip, port), tcp));
    if managed(t) {
        let port = t.listen_port.or(t.transport_port);
        match t.protocol {
            Wireguard => add(wildcard, port.unwrap_or(51820), false),
            Openvpn => add(local, port.unwrap_or(1194), false),
            Fastd => add(local, port.unwrap_or(10000), false),
            Nebula => add(local, port.unwrap_or(4242), false),
            Yggdrasil => add(local, port.unwrap_or(9443), true),
            Tinc => for tcp in [true,false] { add(local, port.unwrap_or(655), tcp); },
            Tun => {
                let transport = t.tun_transport.as_deref().unwrap_or("udp");
                if transport != "icmp" {
                    let listener = remote.is_some_and(|r| local < r);
                    if let Some(p) = if listener { t.transport_port } else { t.listen_port } {
                        if listener || transport != "tcp" { add(local,p,transport=="tcp"); }
                    }
                }
            }
            _ => {}
        }
    }
    if t.speedtest_token.is_some() {
        if let Some(ip) = inner(t) {
            add(ip, t.speedtest_port, true);
        }
    }
    sockets
}

fn overlap(a: &(SocketAddr,bool), b: &(SocketAddr,bool)) -> bool {
    a.1 == b.1 && a.0.port() == b.0.port() && (a.0.ip() == b.0.ip()
        || a.0.ip().is_unspecified() || b.0.ip().is_unspecified())
}

pub(in crate::app) fn preflight(
    context: &AppContext, check: &TunnelCheck, old: Option<&TunnelCheck>, enable: bool,
) -> Result<(), ApiError> {
    let desired = bindings(check);
    let mine = old.map(bindings).unwrap_or_default();
    let owns_name = old.is_some_and(|p| p.interface == check.interface && (managed(p)
        || (p.protocol == TunnelProtocol::Esp && check.protocol == TunnelProtocol::Esp)));
    let mut checks = context.db.list_checks()?;
    // The HTML editor may rename the saved monitor in the same operation.
    if let Some(old) = old { checks.retain(|row| row.check_id != old.id); }
    let shared = shared_tunnel_resources(check, &checks)?;
    if managed(check) {
        if !owns_name && (shared.interface || check.interface.as_deref()
            .is_some_and(|s| Path::new("/sys/class/net").join(s).exists())) {
            return Err(conflict("This interface name is already in use. Choose a new name or observe the existing link."));
        }
        if shared.protocol && matches!(check.protocol, TunnelProtocol::L2tp | TunnelProtocol::Esp) {
            return Err(conflict("A different monitor already uses this tunnel identifier."));
        }
        if check.protocol.is_daemon() && enable {
            runner::daemon_preflight(check).map_err(|_| invalid("Install the matching daemon and private peer credentials, then verify TUN support."))?;
        }
    }
    for row in checks {
        if row.kind != "tunnel" || row.check_id == check.id { continue; }
        let other = stored(&row)?;
        if managed(check) && managed(&other) {
            if inner(check).is_some() && inner(check) == inner(&other) {
                return Err(conflict("This inner address is assigned to another tunnel."));
            }
        }
        if row.enabled && desired.iter().any(|a| bindings(&other).iter().any(|b| overlap(a,b))) {
            return Err(conflict("Another tunnel is configured to use this local port."));
        }
    }
    for (index, &(addr, tcp)) in desired.iter().enumerate() {
        if desired[..index].iter().any(|a| overlap(a,&(addr,tcp))) {
            return Err(conflict("Choose separate transport and test listener ports."));
        }
        if mine.contains(&(addr,tcp)) { continue; }
        // An inner IP may not exist until the first successful deployment.
        if let Err(e) = bind_port(addr,tcp) {
            if e.kind() == io::ErrorKind::AddrInUse {
                return Err(conflict("The requested local port is already bound. Select an available port."));
            }
        }
    }
    Ok(())
}

// A link that disappeared since the last probe may have been replaced by
// someone else's device. Check both type and assigned IP before removal.
// Daemons own transient TUN file descriptors. ESP has its own SA audit.
fn matches_link(t: &TunnelCheck, link: &Value, addresses: &Value) -> bool {
    use TunnelProtocol::*;
    let Some(name) = t.interface.as_deref() else { return false };
    if link["ifname"] != name || addresses["ifname"] != name
        || link["ifindex"].as_u64().is_none() || link["ifindex"] != addresses["ifindex"] {
        return false;
    }
    let kind = link["linkinfo"]["info_kind"].as_str().unwrap_or("");
    let kind_ok = match t.protocol {
        Gre => matches!(kind,"gre"|"ip6gre"),
        Gretap => matches!(kind,"gretap"|"ip6gretap"),
        Vxlan => kind == "vxlan",
        Geneve => kind == "geneve",
        Ipv4IpInIp | Ipip | Encap => matches!(kind,"ipip"|"ip6tnl"),
        Ipv6Encapsulation => matches!(kind,"sit"|"ip6tnl"),
        L2tp => matches!(kind,"l2tpeth"|"l2tp_eth"),
        Wireguard => kind == "wireguard",
        Tun | Ssh | ReverseSsh => kind == "tun",
        _ => false,
    };
    let Some(ip) = inner(t) else { return false };
    kind_ok && addresses["addr_info"].as_array().is_some_and(|entries| entries.iter()
        .any(|a| a["local"].as_str().and_then(|s|s.parse::<IpAddr>().ok()) == Some(ip)))
}

pub(in crate::app) fn verify_link(t: &TunnelCheck) -> Result<(), ApiError> {
    if !managed(t) || t.protocol.is_daemon() || t.protocol == TunnelProtocol::Esp { return Ok(()); }
    let unverified = || conflict("Unable to verify the managed interface type and address. Inspect it before retiring this configuration.");
    let name = t.interface.as_deref().ok_or_else(unverified)?;
    if name.is_empty() || name.starts_with('-') || name.contains('/') || name == "." || name == ".." {
        return Err(unverified());
    }
    if !Path::new("/sys/class/net").join(name).try_exists().map_err(|_|unverified())? { return Ok(()); }
    let inspect = |args: &[&str]| {
        let text = guarded_ip::run(args).map_err(|_| unverified())?;
        let mut items = serde_json::from_str::<Vec<Value>>(&text).map_err(|_| unverified())?;
        if items.len() != 1 { return Err(unverified()); }
        items.pop().ok_or_else(unverified)
    };
    let link = inspect(&["-j","-d","link","show","dev",name])?;
    let addresses = inspect(&["-j","address","show","dev",name])?;
    if !matches_link(t,&link,&addresses) { return Err(unverified()); }
    Ok(())
}

fn cleanup(context: &Arc<AppContext>, t: &TunnelCheck) -> Result<(), ApiError> {
    if !managed(t) { return Ok(()); }
    if t.protocol == TunnelProtocol::Esp && t.esp_cipher == EspCipher::LegacyAesGcm {
        return Err(conflict("This legacy ESP session cannot be recreated. Switch to observation before retiring it."));
    }
    cleanup_tunnel_resources(context, t)
        .map_err(|_| conflict("Unable to verify or retire the previous resources. Inspect the interface and retry. The saved configuration was retained."))
}

fn reserve<'a>(context: &'a AppContext, id: &'a str) -> Result<CheckEdit<'a>, ApiError> {
    CheckEdit::begin(context,id,id).map_err(|_| conflict("Tunnel already being edited. Retry shortly."))
}

fn refresh(context: &Arc<AppContext>, id: &str, enabled: bool, retire: bool, edit: CheckEdit<'_>) -> bool {
    invalidate_check_runtime(context, id, retire);
    drop(edit);
    // The scheduler also synchronizes listeners after each deployment.
    if ensure_local_speedtest_servers(context).is_err() { eprintln!("Tunnel test listener synchronization deferred."); }
    let queued = enabled && queue_check(context,id).is_ok();
    realtime::activity(id, if enabled { "saved" } else { "stopped" });
    queued
}

// Prevent two differently named API requests racing through the same
// interface/port availability check. Never queue callers behind host commands.
static SAVE: Mutex<()> = Mutex::new(());

fn save(context:&Arc<AppContext>, request:&Request, body:&Value, original:Option<&str>, dry_run:bool) -> ApiResult {
    let id = supplied_id(body,original)?;
    let edit = reserve(context,&id)?;
    let previous = if original.is_some() { Some(get(context,&id)?) } else {
        if context.db.get_check(&id)?.is_some() { return Err(conflict("This monitor ID is already in use.")); }
        None
    };
    let (row, check) = draft(request,body,&id,previous.as_ref())?;
    let _claim = SAVE.try_lock().map_err(|_| conflict("A tunnel is being saved. Retry shortly."))?;
    preflight(context,&check,previous.as_ref().filter(|(r,_)| r.enabled || !row.enabled)
        .map(|(_,t)| t),row.enabled)?;
    if dry_run {
        return Ok((200, json!({"valid":true,"configuration":describe(&row,&check,None,false),
            "outer_route":outer_route(&check)})));
    }
    let mut retire = !row.enabled;
    if let Some((prior,old)) = previous.as_ref() {
        let changed = should_cleanup_previous_resources(&CheckDefinition::Tunnel(old.clone()), &CheckDefinition::Tunnel(check.clone()));
        let stopping = prior.enabled && !row.enabled && managed(&check);
        if changed || stopping || managed(old) != managed(&check) {
            edit.suspend_esp(prior).map_err(|_| conflict("The monitor changed. Refresh and try again."))?;
            if prior.enabled && (changed || stopping) && managed(&check) { cleanup(context,old)?; }
            retire = true;
        }
    }
    realtime::activity(&id,"deploying");
    if context.db.upsert_check(&row).is_err() {
        realtime::activity(&id,"failed");
        return Err(ApiError::internal());
    }
    drop(_claim);
    let queued = refresh(context,&id,row.enabled,retire,edit);
    let mut data = describe(&row,&check,None,true);
    data["queued"] = json!(queued);
    Ok((if original.is_some() { 200 } else { 201 },data))
}

fn operate(context:&Arc<AppContext>, id:&str, action:&str) -> ApiResult {
    let edit = reserve(context,id)?;
    let (mut row, check) = get(context,id)?;
    let enabled = matches!(action,"start"|"restart");
    let delete = action == "delete";
    if !delete && action != "restart" && row.enabled == enabled {
        return Ok((if enabled {202} else {200}, json!({"id":id,"enabled":enabled,"changed":false})));
    }
    let claim = if enabled { Some(SAVE.try_lock().map_err(|_| conflict("A tunnel is being saved. Retry shortly."))?) } else { None };
    if enabled {
        validate(&check)?;
        preflight(context,&check,row.enabled.then_some(&check),true)?;
    }
    if row.enabled {
        edit.suspend_esp(&row).map_err(|_| conflict("The monitor changed. Refresh and retry."))?;
        cleanup(context,&check)?;
    }
    if delete {
        context.db.delete_check(id)?;
    } else {
        row.enabled = enabled;
        row.updated_at_unix = db::unix_now();
        context.db.upsert_check(&row)?;
    }
    drop(claim);
    let queued = refresh(context,id,enabled,true,edit);
    Ok((if enabled {202} else {200}, json!({"id":id,"enabled":enabled,"deleted":delete,
        "changed":true,"queued":queued,"managed":managed(&check)})))
}

fn bulk(context:&Arc<AppContext>,body:&Value) -> ApiResult {
    let action = body["action"].as_str().filter(|s| matches!(*s,"start"|"stop"|"restart"))
        .ok_or_else(|| invalid("Use start, stop or restart."))?;
    let ids = body["ids"].as_array().filter(|ids| (1..=20).contains(&ids.len()))
        .ok_or_else(|| invalid("Select between one and twenty tunnels."))?;
    let mut unique = BTreeSet::new();
    for value in ids {
        if !value.as_str().is_some_and(|id| valid_id(id) && unique.insert(id)) {
            return Err(invalid("Provide distinct, valid tunnel identifiers."));
        }
    }
    let mut items = Vec::new();
    for id in ids.iter().filter_map(Value::as_str) {
        items.push(match operate(context,id,action) {
            Ok((status,data)) => json!({"id":id,"status":status,"ok":true,"result":data}),
            Err(error) => json!({"id":id,"status":error.status,"ok":false,"error":error.message}),
        });
    }
    Ok((200,json!({"items":items})))
}

#[cfg(test)]
mod tunnel_tests {
    use super::*;
    use crate::app::api::tests::{fixture, request};

    fn example() -> Value {
        serde_json::from_str(EXAMPLE).unwrap()
    }

    #[test]
    fn private_fields_do_not_reach_lists_exports_validation_or_duplicates() {
        let req = request("POST","/tunnels");
        let (row, mut t) = draft(&req, &example(), "site-gre", None).unwrap();
        let secret = "sensitive-material".to_owned();
        t.speedtest_token = Some(secret.clone());
        t.ssh_password = Some(secret.clone());
        t.ssh_private_key = Some(secret.clone());
        t.tunnel_key = Some(secret.clone());
        t.wireguard_preshared_key = Some(secret.clone());
        t.wireguard_private_key = Some(secret.clone());
        let preview = describe(&row,&t,None,false);
        assert_eq!(preview["configured_secrets"].as_array().unwrap().len(), SECRETS.len());
        let copy = duplicate(&row,&t,&json!({"id":"site-b"})).unwrap();
        for value in [preview,template(&row,&t),copy] {
            assert!(!value.to_string().contains(&secret));
            for key in SECRETS { assert!(value.get(*key).is_none()); }
            assert_eq!(value["enabled"],false);
        }
    }

    #[test]
    fn patch_respects_esp_observation_and_protects_secret_on_peer_change() {
        let req = request("PATCH","/tunnels/site-gre");
        let mut body = example();
        body["protocol"] = json!("esp");
        body["esp_watchdog"] = json!(false);
        body["auto_create_interface"] = json!(false);
        body["tunnel_key"] = json!("A".repeat(48));
        let old = draft(&req,&body,"site-gre",None).unwrap();
        let (_, edited) = draft(&req,&json!({"label":"new label"}),"site-gre",Some(&old)).unwrap();
        assert!(!edited.esp_watchdog && !edited.auto_create_interface);
        assert_eq!(edited.tunnel_key,old.1.tunnel_key);
        assert!(draft(&req,&json!({"outer_remote":"192.0.2.9"}),"site-gre",Some(&old)).is_err());
        assert!(draft(&req,&json!({"esp_watchdog":null}),"site-gre",Some(&old)).is_err());
        assert!(draft(&req,&json!({"protocol":"gre"}),"site-gre",Some(&old)).is_err());
        assert!(draft(&req,&json!({"esp_wachdog":true}),"site-gre",Some(&old)).is_err());
        body["auto_create_interface"] = json!(true);
        body["esp_watchdog"] = json!(true);
        body["esp_cipher"] = json!("legacy_aes_gcm");
        assert!(draft(&req,&body,"site-gre",None).is_err());
    }

    #[test]
    fn ownership_requires_matching_device_type_index_and_address() {
        let t = typed_draft(&example(),None).unwrap();
        let mut link = json!({"ifname":"im-gre1","ifindex":7,"linkinfo":{"info_kind":"gre"}});
        let mut addresses = json!({"ifname":"im-gre1","ifindex":7,"addr_info":[{"local":"10.72.0.1"}]});
        assert!(matches_link(&t,&link,&addresses));
        link["linkinfo"]["info_kind"] = json!("dummy");
        assert!(!matches_link(&t,&link,&addresses));
        link["linkinfo"]["info_kind"] = json!("gre");
        addresses["ifindex"] = json!(8);
        assert!(!matches_link(&t,&link,&addresses));
        addresses["ifindex"] = json!(7);
        addresses["addr_info"][0]["local"] = json!("10.72.0.2");
        assert!(!matches_link(&t,&link,&addresses));
    }

    #[test]
    fn unavailable_evidence_is_null_and_no_raw_commands_are_projected() {
        let (mut row, _) = draft(&request("POST","/tunnels"), &example(), "site-gre", None).unwrap();
        row.enabled = true;
        let mut sample = CheckResult {
            id:row.check_id.clone(), kind:"tunnel".into(), status:CheckStatus::Down,
            message:"private payload".into(), observed_at_unix:row.updated_at_unix,
            duration_ms:123,latency_ms:Some(123),ip_version:None,endpoint:None,
            details:BTreeMap::from([
                ("esp_watchdog_status".into(),json!("suspended")),
                ("esp_watchdog_retry_at_unix".into(),json!(321)),
                ("managed_tunnel_command".into(),json!("private payload")),
                ("esp_failure_times_unix".into(),json!([1,2,3])),
            ]),
        };
        let mut stale = Samples { live:false, results:BTreeMap::from([(row.check_id.clone(),sample.clone())]) };
        assert!(current(&row,&stale).is_none());
        stale.live = true;
        assert!(current(&row,&stale).is_some());
        sample.observed_at_unix += 1;
        let health = observation(&row,Some(&sample),false);
        assert_eq!(health["details"]["esp_watchdog_retry_at_unix"],321);
        assert!(!health.to_string().contains("private payload"));
        assert!(health["details"].get("esp_failure_times_unix").is_none());
        assert!(health["latency_ms"].is_null());
        assert!(observation(&row,Some(&sample),true)["tx_bytes"].is_null());
    }

    #[test]
    fn observer_lifecycle_uses_sqlite_without_manipulating_any_device() {
        let (ctx, dir) = fixture();
        let req = request("POST","/tunnels");
        let body = json!({"id":"external","protocol":"gre","interface":"external0",
            "enabled":false,"auto_create_interface":false});
        let (_,preview) = save(&ctx,&req,&body,None,true).unwrap();
        assert_eq!(preview["valid"],true);
        assert!(ctx.db.get_check("external").unwrap().is_none());
        assert_eq!(save(&ctx,&req,&body,None,false).unwrap().0,201);
        assert_eq!(save(&ctx,&req,&body,None,false).unwrap_err().status,409);
        assert_eq!(operate(&ctx,"external","start").unwrap().0,202);
        assert_eq!(operate(&ctx,"external","restart").unwrap().0,202);
        let patch = json!({"label":"observed"});
        assert_eq!(save(&ctx,&req,&patch,Some("external"),false).unwrap().1["label"],"observed");
        let exported = read_one(&ctx,&req,"/tunnels/{id}/export","external").unwrap().1;
        assert_eq!(exported["auto_create_interface"],false);
        assert_eq!(exported["enabled"],false);
        let repeated = json!({"ids":["external","external"],"action":"stop"});
        assert_eq!(bulk(&ctx,&repeated).unwrap_err().status,422);
        assert!(get(&ctx,"external").unwrap().0.enabled);
        let result = bulk(&ctx,&json!({"ids":["external","unknown"],"action":"stop"})).unwrap().1;
        assert_eq!(result["items"][0]["ok"],true);
        assert_eq!(result["items"][1]["status"],404);
        assert!(probe(&ctx,"external").is_err());
        assert_eq!(operate(&ctx,"external","delete").unwrap().0,200);
        assert!(ctx.db.get_check("external").unwrap().is_none());
        assert!(ctx.check_edits.lock().unwrap().is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }
}

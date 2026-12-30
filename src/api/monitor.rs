//! The local agent and enrolled, monitored peers are distinct resources.
//! The API never accepts a host, URL, port or command for ad-hoc probing.
//! Registrations pin a saved ICMP/TCP endpoint *and* its row identity. A
//! deleted, disabled or retargeted probe cannot silently transfer authority.
use super::{paginate, ApiError, ApiResult, Principal, Route};
use crate::app::{
    check_status_name, invalidate_check_runtime, load_stored_check_definition,
    parse_ping_aggregate_latencies, AppContext, CheckEdit, IMONITOR_RELEASE_VERSION,
};
use crate::app_types::{MonitorCheckRow, StoredSnapshot, SystemSample};
use crate::config::CheckDefinition;
use crate::db::{self, sql_quote, Database};
use crate::http::Request;
use crate::types::{CheckResult, CheckStatus};
use crate::util::random_hex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
#[path = "telemetry.rs"]
mod telemetry;

pub(in crate::app) fn start_telemetry(_context: &Arc<AppContext>) {
    #[cfg(target_os = "linux")]
    telemetry::start(_context);
}

fn agent_evidence(_entry: &Value, _bound: bool) -> (&'static str, Option<Value>) {
    #[cfg(target_os = "linux")]
    return telemetry::read(_entry, _bound);
    #[cfg(not(target_os = "linux"))]
    ("unverified", None)
}

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS api_servers(
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    location TEXT NOT NULL,
    monitor_id TEXT NOT NULL UNIQUE,
    monitor_row INTEGER NOT NULL,
    address TEXT NOT NULL,
    port INTEGER,
    bound_at_unix INTEGER NOT NULL
);
";

pub(super) const ROUTES: &[Route] = &[
    Route::new("GET", "/servers", "servers:read", "Servers", "List the local agent and registered monitored peers"),
    Route::new("POST", "/servers", "servers:write", "Servers", "Register an enabled ICMP or TCP monitor with a literal peer IP")
        .example(r#"{"name":"Edge 1","monitor_id":"edge-ping","location":"Frankfurt"}"#),
    Route::new("GET", "/servers/{id}", "servers:read", "Servers", "Read a server registration"),
    Route::new("PATCH", "/servers/{id}", "servers:write", "Servers", "Rename, relocate or explicitly rebind a server")
        .example(r#"{"location":"Amsterdam"}"#),
    Route::new("DELETE", "/servers/{id}", "servers:write", "Servers", "Remove registration without deleting the monitor"),
    Route::new("GET", "/servers/{id}/health", "servers:read", "Servers", "Read observed availability and latency"),
    Route::new("GET", "/servers/{id}/resources", "servers:read", "Servers", "Read fresh agent CPU, memory, disk and bandwidth"),
    Route::new("GET", "/servers/{id}/agent", "servers:read", "Servers", "Inspect agent status independently of peer health"),
    Route::new("GET", "/servers/{id}/statistics", "servers:read", "Servers", "Summarize observed samples for the date range"),
    Route::new("GET", "/servers/{id}/history", "servers:read", "Servers", "Read time-bucketed server samples"),
    Route::new("POST", "/servers/{id}/connectivity", "servers:test", "Servers", "Probe only the registered, enabled endpoint"),
    Route::new("GET", "/monitors", "monitoring:read", "Monitoring", "List checks and their latest observations"),
    Route::new("GET", "/monitors/{id}", "monitoring:read", "Monitoring", "Read a redacted monitor and its interval"),
    Route::new("GET", "/monitors/{id}/history", "monitoring:read", "Monitoring", "Read availability and latency by observation"),
    Route::new("POST", "/monitors", "monitoring:write", "Monitoring", "Add a private check on an enrolled peer's existing endpoint")
        .example(r#"{"server_id":"server-id","id":"edge-secondary","label":"Edge secondary","interval_secs":60}"#),
    Route::new("PATCH", "/monitors/{id}", "monitoring:write", "Monitoring", "Edit a non-tunnel check label, interval or enabled state")
        .example(r#"{"interval_secs":120,"enabled":true}"#),
    Route::new("DELETE", "/monitors/{id}", "monitoring:write", "Monitoring", "Remove an unbound non-tunnel monitor"),
    Route::new("GET", "/metrics/live", "monitoring:read", "Monitoring", "Read latest system, network and check observations"),
    Route::new("GET", "/metrics/history", "monitoring:read", "Monitoring", "Read bucketed local resources and fleet availability"),
    Route::new("GET", "/alerts", "monitoring:read", "Monitoring", "List active failures grouped by shared ESP cause"),
    Route::new("GET", "/incidents", "monitoring:read", "Monitoring", "Read observed downtime and recovery events"),
];

fn invalid(message: &str) -> ApiError {
    ApiError::new(422, "invalid_input", message)
}
fn missing() -> ApiError {
    ApiError::new(404, "not_found", "No matching server or monitor.")
}
fn conflict(message: &str) -> ApiError {
    ApiError::new(409, "conflict", message)
}
fn fields(body: &Value, keys: &[&str]) -> Result<(), ApiError> {
    if !body
        .as_object()
        .is_some_and(|m| !m.is_empty() && m.keys().all(|k| keys.contains(&k.as_str())))
    {
        return Err(invalid(
            "Provide an object with only the documented fields.",
        ));
    }
    Ok(())
}
fn text(value: &Value, allow_empty: bool) -> Result<&str, ApiError> {
    value
        .as_str()
        .filter(|s| {
            (allow_empty || !s.trim().is_empty())
                && !s.chars().any(char::is_control)
                && s.chars().count() <= 100
        })
        .map(str::trim)
        .ok_or_else(|| {
            invalid("Use plain text of at most 100 characters. Name and ID cannot be blank.")
        })
}
fn get_server(db: &Database, id: &str) -> Result<Value, ApiError> {
    if id == "local" {
        return Err(conflict(
            "The built-in local agent cannot be changed or used as a remote monitor.",
        ));
    }
    db.query_json(&format!(
        "SELECT * FROM api_servers WHERE id={};",
        sql_quote(id)
    ))?
    .pop()
    .ok_or_else(missing)
}

#[derive(PartialEq, Eq, Debug)]
struct Endpoint {
    address: IpAddr,
    port: Option<u16>,
}

fn monitor_endpoint(definition: &CheckDefinition) -> Option<Endpoint> {
    let (target, port) = match definition {
        CheckDefinition::Icmp(c) => (c.target.as_str(), None),
        CheckDefinition::Tcp(c) if c.port != 0 => (c.target.as_str(), Some(c.port)),
        _ => return None,
    };
    let address = target.trim().parse::<IpAddr>().ok()?;
    let ip = match address {
        IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some() => return None,
        other => other,
    };
    if ip.is_loopback()
        || ip.is_multicast()
        || ip.is_unspecified()
        || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast() || v4.is_link_local() || v4.octets()[0] == 0)
        || matches!(ip, IpAddr::V6(v6) if v6.segments()[0] & 0xffc0 == 0xfe80)
    {
        return None;
    }
    Some(Endpoint { address: ip, port })
}

fn matches_binding(entry: &Value, row: &MonitorCheckRow, endpoint: &Endpoint) -> bool {
    entry["monitor_id"] == row.check_id
        && entry["monitor_row"] == row.db_id
        && entry["address"] == endpoint.address.to_string()
        && entry["port"] == json!(endpoint.port)
}

fn bound_monitor(db: &Database, entry: &Value) -> Result<(MonitorCheckRow, Endpoint), ApiError> {
    let stale = || conflict("Monitor missing, disabled or changed. Verify and rebind the server.");
    let row = db
        .get_check(entry["monitor_id"].as_str().ok_or_else(stale)?)?
        .filter(|row| row.enabled)
        .ok_or_else(stale)?;
    let endpoint = monitor_endpoint(&load_stored_check_definition(&row)?)
        .filter(|ep| matches_binding(entry, &row, ep))
        .ok_or_else(stale)?;
    Ok((row, endpoint))
}

fn save_server(context: &Arc<AppContext>, id: Option<&str>, body: &Value) -> ApiResult {
    fields(body, &["name", "location", "monitor_id"])?;
    let db = &context.db;
    let previous = match id {
        Some(id) => get_server(db, id)?,
        None => json!({"id":random_hex(16)?,"location":""}),
    };
    let name = text(body.get("name").unwrap_or(&previous["name"]), false)?;
    let location = text(body.get("location").unwrap_or(&previous["location"]), true)?;
    let monitor_id = text(
        body.get("monitor_id").unwrap_or(&previous["monitor_id"]),
        false,
    )?;
    let _guard = CheckEdit::begin(context, monitor_id, monitor_id)
        .map_err(|_| conflict("Monitor edit in progress. Retry shortly."))?;
    let row = db
        .get_check(monitor_id)?
        .filter(|row| row.enabled)
        .ok_or_else(|| invalid("Select an enabled monitor."))?;
    let endpoint = monitor_endpoint(&load_stored_check_definition(&row)?)
        .ok_or_else(|| invalid("Select an ICMP or TCP monitor with a literal unicast peer IP."))?;
    let bound = if matches_binding(&previous, &row, &endpoint) {
        previous["bound_at_unix"]
            .as_u64()
            .unwrap_or_else(db::unix_now)
    } else {
        if body.get("monitor_id").is_none() {
            return Err(conflict(
                "Monitor changed. Explicitly submit monitor_id to confirm rebinding.",
            ));
        }
        // Multiple explicit rebindings can occur within one second. Ensure
        // a previous root authorization never carries over to a new binding.
        db::unix_now().max(previous["bound_at_unix"].as_u64().unwrap_or(0).saturating_add(1))
    };
    let id_sql = sql_quote(previous["id"].as_str().ok_or_else(missing)?);
    let address = sql_quote(&endpoint.address.to_string());
    let port = endpoint
        .port
        .map(|p| p.to_string())
        .unwrap_or_else(|| "NULL".into());
    let row_id = row.db_id;
    let name_sql = sql_quote(name);
    let loc = sql_quote(location);
    let monitor = sql_quote(monitor_id);
    let statement = if id.is_some() {
        format!("UPDATE OR IGNORE api_servers SET name={name_sql},location={loc},monitor_id={monitor},monitor_row={row_id},address={address},port={port},bound_at_unix={bound} WHERE id={id_sql}")
    } else {
        format!("INSERT OR IGNORE INTO api_servers(id,name,location,monitor_id,monitor_row,address,port,bound_at_unix)
                 VALUES({id_sql},{name_sql},{loc},{monitor},{row_id},{address},{port},{bound})")
    };
    let rows = db.query_json(&format!("{statement}; SELECT changes() AS saved;"))?;
    if rows.first().and_then(|v| v["saved"].as_i64()) != Some(1) {
        return Err(conflict(
            "Monitor already registered or server changed. Refresh the server list.",
        ));
    }
    Ok((
        if id.is_some() { 200 } else { 201 },
        json!({
            "id":previous["id"],"name":name,"location":location,"monitor_id":monitor_id,
            "address":endpoint.address,"port":endpoint.port,"bound_at_unix":bound
        }),
    ))
}

fn connectivity(db: &Database, id: &str, body: &Value) -> ApiResult {
    if !body.is_null() && !body.as_object().is_some_and(|m| m.is_empty()) {
        return Err(invalid(
            "Connectivity tests do not accept target overrides.",
        ));
    }
    if id == "local" {
        return Ok((
            200,
            json!({"id":"local","status":"up","method":"local","agent_status":"online",
            "observed_at_unix":db::unix_now(),"latency_ms":null}),
        ));
    }
    let entry = get_server(db, id)?;
    let (_, endpoint) = bound_monitor(db, &entry)?;
    let (method, status, latency) = if let Some(port) = endpoint.port {
        let started = Instant::now();
        let connection = TcpStream::connect_timeout(
            &SocketAddr::new(endpoint.address, port),
            Duration::from_secs(3),
        );
        match connection {
            Ok(_) => ("tcp", "up", Some(started.elapsed().as_secs_f64() * 1000.0)),
            Err(_) => ("tcp", "down", None),
        }
    } else {
        let addr = endpoint.address.to_string();
        match crate::guarded_ip::ping(&["-n", "-c", "1", "-W", "3", &addr], 3_000) {
            Ok(output) => ("icmp", "up", parse_ping_aggregate_latencies(&output).1),
            Err(e) if e == "ping received no reply" => ("icmp", "down", None),
            Err(_) => {
                return Err(ApiError::new(
                    503,
                    "probe_unavailable",
                    "Cannot verify ICMP reachability. Check ping permissions or retry later.",
                ))
            }
        }
    };
    let status_agent = agent_evidence(&entry, true).0;
    Ok((
        200,
        json!({"id":id,"status":status,"latency_ms":latency,"method":method,
        "observed_at_unix":db::unix_now(),"agent_status":status_agent}),
    ))
}

fn change_monitor(context: &Arc<AppContext>, method: &str, id: &str, body: &Value) -> ApiResult {
    let db = &context.db;
    let id = if method == "POST" {
        fields(body, &["server_id", "id", "label", "interval_secs"])?;
        let id = text(&body["id"], false)?;
        if !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
            || matches!(id, "." | "..")
        {
            return Err(invalid(
                "Use letters, digits, dots, hyphens or underscores in the monitor ID.",
            ));
        }
        id
    } else {
        id
    };
    let _edit =
        CheckEdit::begin(context, id, id).map_err(|_| conflict("Monitor edit in progress."))?;
    let now = db::unix_now();
    let mut row = if method == "POST" {
        if db.get_check(id)?.is_some() {
            return Err(conflict("Monitor ID is already in use."));
        }
        let server = get_server(db, text(&body["server_id"], false)?)?;
        let (mut source, _) = bound_monitor(db, &server)?;
        source.db_id = 0;
        source.display_group.clear();
        source.group_logo_url.clear();
        source.public_visible = false;
        source.created_at_unix = now;
        source.check_id = id.to_owned();
        source.label = text(&body["label"], false)?.to_owned();
        source
    } else {
        let row = db.get_check(id)?.ok_or_else(missing)?;
        if row.kind == "tunnel"
            || matches!(
                load_stored_check_definition(&row)?,
                CheckDefinition::Tunnel(_)
            )
        {
            return Err(conflict("Edit tunnel checks through the tunnel API."));
        }
        if method == "DELETE" {
            if !db
                .query_json(&format!(
                    "SELECT id FROM api_servers WHERE monitor_id={};",
                    sql_quote(id)
                ))?
                .is_empty()
            {
                return Err(conflict(
                    "Unregister this server before deleting the monitor.",
                ));
            }
            db.delete_check(id)?;
            invalidate_check_runtime(context, id, false);
            return Ok((200, json!({"id":id,"deleted":true})));
        }
        fields(body, &["label", "enabled", "interval_secs"])?;
        row
    };
    if let Some(value) = body.get("label") {
        row.label = text(value, false)?.to_owned();
    }
    if let Some(value) = body.get("enabled") {
        row.enabled = value
            .as_bool()
            .ok_or_else(|| invalid("enabled must be a Boolean."))?;
    }
    // Preserve optional, secret and future configuration fields verbatim.
    let mut config: Value = serde_json::from_str(&row.check_json)
        .map_err(|_| conflict("Stored monitor is invalid."))?;
    config["id"] = json!(id);
    if let Some(value) = body.get("interval_secs") {
        let interval = value
            .as_u64()
            .filter(|n| (10..=86400).contains(n))
            .ok_or_else(|| invalid("Use an interval from 10 through 86400 seconds."))?;
        config["interval_secs"] = json!(interval);
    }
    row.check_json = config.to_string();
    row.updated_at_unix = now;
    let definition = load_stored_check_definition(&row)?;
    db.upsert_check(&row)?;
    invalidate_check_runtime(context, id, false);
    Ok((
        if method == "POST" { 201 } else { 200 },
        json!({"id":id,"label":row.label,"enabled":row.enabled,
        "kind":row.kind,"interval_secs":definition.interval_secs()}),
    ))
}

fn value_rate(current: &CheckResult, previous: Option<&CheckResult>, key: &str) -> Option<f64> {
    let old = previous?;
    let elapsed = current.observed_at_unix.checked_sub(old.observed_at_unix)?;
    if elapsed == 0 {
        return None;
    }
    let delta = current
        .details
        .get(key)?
        .as_u64()?
        .checked_sub(old.details.get(key)?.as_u64()?)?;
    Some(delta as f64 / elapsed as f64)
}

fn public_observation(
    row: &MonitorCheckRow,
    definition: &CheckDefinition,
    latest: Option<&CheckResult>,
    prev: Option<&CheckResult>,
    topology: bool,
) -> Value {
    let latest = latest.filter(|r| row.enabled && r.observed_at_unix >= row.updated_at_unix);
    let prev = prev.filter(|r| r.observed_at_unix >= row.updated_at_unix);
    let status = if !row.enabled {
        "disabled"
    } else {
        latest
            .map(|r| check_status_name(r.status))
            .unwrap_or("pending")
    };
    let mut item = json!({
        "id":row.check_id,"label":row.label,"kind":definition.kind_name(),"enabled":row.enabled,
        "interval_secs":definition.interval_secs(),"status":status,"group":row.display_group,
        "observed_at_unix":latest.map(|r|r.observed_at_unix),"latency_ms":latest.and_then(|r|r.latency_ms),
        "duration_ms":latest.map(|r|r.duration_ms),"address":monitor_endpoint(definition).map(|ep|ep.address),
        "rx_bps":latest.and_then(|r|value_rate(r,prev,"rx_bytes")),
        "tx_bps":latest.and_then(|r|value_rate(r,prev,"tx_bytes")),
    });
    for key in ["packet_loss_percent", "jitter_ms", "rx_bytes", "tx_bytes"] {
        item[key] = latest
            .and_then(|r| r.details.get(key))
            .filter(|v| v.is_number())
            .cloned()
            .unwrap_or(Value::Null);
    }
    if let CheckDefinition::Tunnel(tunnel) = definition {
        item["protocol"] = json!(tunnel.protocol.as_str());
        if topology {
            item["interface"] = json!(tunnel.interface);
            item["outer_remote"] = json!(tunnel
                .outer_remote
                .as_deref()
                .and_then(|v| v.parse::<IpAddr>().ok()));
            item["local_outer"] = json!(tunnel
                .local_outer
                .as_deref()
                .and_then(|v| v.parse::<IpAddr>().ok()));
        }
        if tunnel.protocol == crate::config::TunnelProtocol::Esp {
            if let Some(r) = latest {
                // Watchdog produces categorical labels, static recommendations and
                // address/link group identifiers. Never include command output.
                for key in [
                    "esp_failure_group",
                    "esp_watchdog_status",
                    "esp_local_status",
                    "esp_peer_status",
                    "esp_watchdog_reason",
                    "esp_watchdog_retry_secs",
                    "esp_failed_repairs",
                    "esp_repairs",
                ] {
                    if let Some(value) = r.details.get(key) {
                        item[key] = value.clone();
                    }
                }
                if let Some(delay) = item["esp_watchdog_retry_secs"].as_u64() {
                    item["esp_retry_at_unix"] = json!(r.observed_at_unix.saturating_add(delay));
                }
            }
        }
    }
    item
}

fn active_alerts(checks: &[Value]) -> Vec<Value> {
    let mut active = BTreeMap::<String, Value>::new();
    for check in checks {
        let status = check["status"].as_str().unwrap_or("");
        if !matches!(status, "down" | "degraded") && check["esp_watchdog_status"] != "suspended" {
            continue;
        }
        let Some(id) = check["id"].as_str() else {
            continue;
        };
        let reason = check["esp_watchdog_reason"].as_str().unwrap_or_else(|| {
            if check["esp_peer_status"] == "unreachable" {
                "Protected peer did not answer. Check the peer, route, firewall and ICMP policy."
            } else if status == "down" {
                "Check failed. Inspect the monitor and verify service connectivity."
            } else {
                "Check degraded. Review the latest monitor observation."
            }
        });
        let group = check["esp_failure_group"].as_str();
        let key = group
            .map(|s| format!("esp:{s}"))
            .unwrap_or_else(|| format!("monitor:{id}"));
        let item=active.entry(key.clone()).or_insert_with(||json!({
            "id":key,"label":if let Some(name)=group {json!(format!("ESP · {name}"))} else {check["label"].clone()},
            "reason":reason,"status":"degraded","observed_at_unix":check["observed_at_unix"],"affected":[]
        }));
        if status == "down" {
            item["status"] = json!("down");
        }
        if item["observed_at_unix"].as_u64() < check["observed_at_unix"].as_u64() {
            item["observed_at_unix"] = check["observed_at_unix"].clone();
        }
        if let Some(affected) = item["affected"].as_array_mut() {
            affected.push(json!(id));
        }
    }
    active.into_values().collect()
}

fn results(snapshot: &StoredSnapshot) -> Result<BTreeMap<String, CheckResult>, ApiError> {
    let records: Vec<CheckResult> = serde_json::from_str(&snapshot.results_json).map_err(|_| {
        ApiError::new(
            500,
            "invalid_snapshot",
            "Stored observation could not be read.",
        )
    })?;
    Ok(records
        .into_iter()
        .map(|result| (result.id.clone(), result))
        .collect())
}

struct Live {
    system: Option<SystemSample>,
    checks: Vec<Value>,
    servers: Vec<Value>,
}

fn live_data(db: &Database, include_servers: bool, topology: bool) -> Result<Live, ApiError> {
    let mut snapshots = db.recent_snapshots(2)?.into_iter().rev();
    let snapshot = snapshots.next();
    let system = snapshot
        .as_ref()
        .and_then(|r| serde_json::from_str::<SystemSample>(&r.system_json).ok());
    let current = snapshot
        .as_ref()
        .map(results)
        .transpose()?
        .unwrap_or_default();
    let previous = snapshots
        .next()
        .as_ref()
        .map(results)
        .transpose()?
        .unwrap_or_default();
    let mut checks = Vec::new();
    let mut eligible = BTreeMap::new();
    for row in db.list_checks()? {
        let Ok(definition) = load_stored_check_definition(&row) else {
            continue;
        };
        let view = public_observation(
            &row,
            &definition,
            current.get(&row.check_id),
            previous.get(&row.check_id),
            topology,
        );
        if let Some(endpoint) = monitor_endpoint(&definition) {
            eligible.insert(row.check_id.clone(), (row, endpoint, checks.len()));
        }
        checks.push(view);
    }
    let mut servers = Vec::new();
    if include_servers {
        servers.push(json!({"id":"local","name":db.load_settings()?.agent_id,"location":"","monitor_id":null,
            "address":null,"agent_status":"online","status":"up","latency_ms":null,"observed_at_unix":db::unix_now()}));
        for mut entry in db.query_json("SELECT * FROM api_servers ORDER BY name,id;")? {
            let check = entry["monitor_id"]
                .as_str()
                .and_then(|id| eligible.get(id))
                .filter(|(row, ep, _)| matches_binding(&entry, row, ep))
                .map(|(_, _, idx)| &checks[*idx]);
            let (status, sample) = agent_evidence(&entry, check.is_some_and(|item| item["enabled"] == true));
            if let Some(object) = entry.as_object_mut() {
                object.remove("monitor_row");
            }
            entry["agent_status"] = json!(status);
            entry["agent_observed_at_unix"] = sample.as_ref().map(|s| s["observed_at_unix"].clone()).unwrap_or(Value::Null);
            entry["system"] = sample.unwrap_or(Value::Null);
            entry["status"] = check
                .map(|item| item["status"].clone())
                .unwrap_or_else(|| json!("unverified"));
            entry["observed_at_unix"] = check
                .map(|item| item["observed_at_unix"].clone())
                .unwrap_or(Value::Null);
            entry["latency_ms"] = check
                .map(|item| item["latency_ms"].clone())
                .unwrap_or(Value::Null);
            servers.push(entry);
        }
    }
    Ok(Live {
        system,
        checks,
        servers,
    })
}

fn network(context: &Arc<AppContext>) -> Value {
    let totals = context
        .runtime
        .try_lock()
        .ok()
        .and_then(|rt| rt.previous_net)
        .or_else(|| {
            context
                .live_metrics
                .try_lock()
                .ok()
                .and_then(|live| live.previous_net)
        });
    totals
        .map(|net| {
            json!({"rx_bytes":net.rx_bytes,"tx_bytes":net.tx_bytes,
        "observed_at_unix":net.observed_at_unix})
        })
        .unwrap_or(Value::Null)
}

fn uptime_secs() -> Option<u64> {
    std::fs::read_to_string("/proc/uptime")
        .ok()?
        .split_whitespace()
        .next()?
        .split('.')
        .next()?
        .parse()
        .ok()
}

#[derive(Debug, Clone, Copy)]
struct Range {
    from: u64,
    to: u64,
    bucket: u64,
}

fn range(request: &Request) -> Result<Range, ApiError> {
    let number = |name: &str, default: u64| -> Result<u64, ApiError> {
        match request.query.get(name) {
            None => Ok(default),
            Some(v) => v
                .parse::<u64>()
                .map_err(|_| invalid("Use non-negative integer seconds and point counts.")),
        }
    };
    let to = number("to_unix", db::unix_now())?;
    let from = number("from_unix", to.saturating_sub(86400))?;
    let count = number("points", 120)?;
    if to > i64::MAX as u64 || to < from || to - from > 31 * 86400 || !(1..=1000).contains(&count) {
        return Err(invalid(
            "Use an ordered range of at most 31 days and 1 to 1000 points.",
        ));
    }
    Ok(Range {
        from,
        to,
        bucket: (to - from + 1).div_ceil(count),
    })
}

fn local_history(db: &Database, range: Range, statistics: bool) -> ApiResult {
    let Range {
        from,
        to,
        mut bucket,
    } = range;
    if statistics {
        bucket = to - from + 1;
    }
    // Aggregate in SQLite. The range uses idx_snapshots_created_at and only
    // the timestamp, system and summary fields cross the aggregation boundary.
    let sql = format!(
        "WITH readings AS (
        SELECT created_at_unix AS ts,
               json_extract(system_json,'$.cpu_percent') AS cpu,
               json_extract(system_json,'$.ram_percent') AS ram,
               json_extract(system_json,'$.disk_percent') AS disk,
               json_extract(system_json,'$.rx_bps') AS rx,
               json_extract(system_json,'$.tx_bps') AS tx,
               json_extract(summary_json,'$.up_checks') AS up,
               json_extract(summary_json,'$.degraded_checks') AS degraded,
               json_extract(summary_json,'$.down_checks') AS down
          FROM snapshots
         WHERE created_at_unix BETWEEN {from} AND {to}
           AND json_valid(system_json) AND json_valid(summary_json)
    )
    SELECT MAX(ts) AS observed_at_unix, COUNT(*) AS samples,
           AVG(cpu) AS cpu_percent, AVG(ram) AS ram_percent, AVG(disk) AS disk_percent,
           AVG(rx) AS rx_bps, AVG(tx) AS tx_bps,
           SUM(up) AS up_checks, SUM(degraded) AS degraded_checks, SUM(down) AS down_checks,
           100.0*SUM(up)/NULLIF(SUM(up+degraded+down),0) AS availability_percent
      FROM readings
     GROUP BY (ts-{from})/{bucket}
     ORDER BY observed_at_unix;"
    );
    let mut points = db.query_json(&sql)?;
    let mut value = json!({"from_unix":from,"to_unix":to,"bucket_secs":bucket,
        "availability_basis":"scheduled fleet status snapshots","rate_unit":"bytes/s"});
    if statistics {
        value["summary"] = points.pop().unwrap_or(Value::Null);
        value["uptime_secs"] = json!(uptime_secs());
    } else {
        value["points"] = Value::Array(points);
    }
    Ok((200, value))
}

// Per-check results are cached by the scheduler between runs. Only count a
// particular observed_at_unix once, even when multiple snapshots include it.
fn check_history(
    db: &Database,
    row: &MonitorCheckRow,
    range: Range,
    bound_at: u64,
    statistics: bool,
) -> ApiResult {
    let Range { from, to, bucket } = range;
    let since = from.max(bound_at).max(row.created_at_unix);
    let count=db.query_json(&format!(
        "SELECT COUNT(*) AS n FROM (SELECT 1 FROM snapshots WHERE created_at_unix BETWEEN {since} AND {to} LIMIT 2001);"
    ))?;
    let truncated = count.first().and_then(|v| v["n"].as_u64()).unwrap_or(0) > 2000;
    let rows = db.check_snapshots_between(&row.check_id, Some(since), Some(to), 2000)?;
    let mut sample_times = BTreeSet::new();
    let mut groups = BTreeMap::new();
    let mut all = ObservationSummary::default();
    for snapshot in rows {
        let Some(result) = results(&snapshot)?.remove(&row.check_id) else {
            continue;
        };
        let time = result.observed_at_unix;
        if !(since..=to).contains(&time) || !sample_times.insert(time) {
            continue;
        }
        all.add(&result);
        if !statistics {
            groups
                .entry((time - from) / bucket)
                .or_insert_with(ObservationSummary::default)
                .add(&result);
        }
    }
    let mut response = json!({"id":row.check_id,"label":row.label,"from_unix":from,"to_unix":to,
        "bucket_secs":bucket,"truncated":truncated,"summary":all.value(),"availability_basis":"distinct monitor observations"});
    if !statistics {
        response["points"] =
            Value::Array(groups.into_values().map(|group| group.value()).collect());
    }
    Ok((200, response))
}

#[derive(Default)]
struct ObservationSummary {
    latest: u64,
    up: u64,
    degraded: u64,
    down: u64,
    latency: Statistic,
    loss: Statistic,
    jitter: Statistic,
}
#[derive(Default)]
struct Statistic {
    sum: f64,
    count: u64,
}
impl Statistic {
    fn add(&mut self, value: Option<f64>) {
        if let Some(n) = value {
            self.sum += n;
            self.count += 1;
        }
    }
    fn average(&self) -> Option<f64> {
        (self.count > 0).then(|| self.sum / self.count as f64)
    }
}
impl ObservationSummary {
    fn add(&mut self, result: &CheckResult) {
        self.latest = self.latest.max(result.observed_at_unix);
        match result.status {
            CheckStatus::Up => self.up += 1,
            CheckStatus::Down => self.down += 1,
            CheckStatus::Degraded => self.degraded += 1,
        }
        self.latency.add(result.latency_ms.map(|n| n as f64));
        self.loss.add(
            result
                .details
                .get("packet_loss_percent")
                .and_then(Value::as_f64),
        );
        self.jitter
            .add(result.details.get("jitter_ms").and_then(Value::as_f64));
    }
    fn value(&self) -> Value {
        let n = self.up + self.degraded + self.down;
        json!({"observed_at_unix":(n>0).then_some(self.latest),"samples":n,
            "up_checks":self.up,"degraded_checks":self.degraded,"down_checks":self.down,
            "availability_percent":(n>0).then(||100.0*self.up as f64/n as f64),
            "latency_ms":self.latency.average(),"packet_loss_percent":self.loss.average(),"jitter_ms":self.jitter.average()})
    }
}

// The transition window is bounded separately from system sample roll-ups.
// Keep enough state to merge overlapping outages with one ESP root cause.
fn incidents(db: &Database, request: &Request) -> ApiResult {
    let Range { from, to, .. } = range(request)?;
    let count=db.query_json(&format!(
        "SELECT COUNT(*) AS n FROM (SELECT 1 FROM snapshots WHERE created_at_unix BETWEEN {from} AND {to} LIMIT 1001);"
    ))?;
    let limited = count.first().and_then(|v| v["n"].as_u64()).unwrap_or(0) > 1000;
    let query = format!(
        "WITH selected AS (
        SELECT id, results_json FROM snapshots WHERE created_at_unix BETWEEN {from} AND {to}
        ORDER BY created_at_unix DESC,id DESC LIMIT 1000
    ), readings AS (
        SELECT s.id AS sample,
               json_extract(r.value,'$.id') AS check_id,
               json_extract(r.value,'$.observed_at_unix') AS ts,
               json_extract(r.value,'$.status') AS status,
               json_extract(r.value,'$.details.esp_failure_group') AS cause
          FROM selected s JOIN json_each(s.results_json) r
    ), transitions AS (
        SELECT *,LAG(status) OVER timeline AS previous,LAG(cause) OVER timeline AS prior_cause
          FROM readings WHERE ts BETWEEN {from} AND {to}
          WINDOW timeline AS (PARTITION BY check_id ORDER BY ts,sample)
    ), changes AS (
        SELECT check_id, ts, status, cause,
               LEAD(ts) OVER (PARTITION BY check_id ORDER BY ts,sample) AS ended
          FROM transitions WHERE status IS NOT previous OR cause IS NOT prior_cause
    )
    SELECT e.check_id AS id, COALESCE(c.label,e.check_id) AS label, e.ts AS started_at_unix,
           e.ended AS ended_at_unix, e.status, e.cause
      FROM changes e LEFT JOIN checks c ON c.check_id=e.check_id
     WHERE e.status IN ('degraded','down')
     ORDER BY e.ts DESC,e.check_id LIMIT 2001;"
    );
    let mut rows = db.query_json(&query)?;
    let truncated = limited || rows.len() > 2000;
    rows.truncate(2000);
    let items = merge_incidents(rows);
    let (code, mut page) = paginate(
        request,
        items,
        &["id", "label", "status", "started_at_unix", "ended_at_unix"],
    )?;
    page["truncated"] = json!(truncated);
    page["from_unix"] = json!(from);
    page["to_unix"] = json!(to);
    Ok((code, page))
}

fn merge_incidents(rows: Vec<Value>) -> Vec<Value> {
    let mut output: Vec<Value> = Vec::new();
    let mut groups = BTreeMap::<String, usize>::new();
    for mut event in rows.into_iter().rev() {
        let cause = event["cause"].as_str().map(str::to_owned);
        let id = event["id"].clone();
        if let Some(cause) = cause {
            if let Some(index) = groups.get(&cause) {
                let current = &mut output[*index];
                if current["ended_at_unix"].is_null()
                    || current["ended_at_unix"].as_u64() >= event["started_at_unix"].as_u64()
                {
                    if !current["ended_at_unix"].is_null()
                        && (event["ended_at_unix"].is_null()
                            || event["ended_at_unix"].as_u64() > current["ended_at_unix"].as_u64())
                    {
                        current["ended_at_unix"] = event["ended_at_unix"].clone();
                    }
                    if event["status"] == "down" {
                        current["status"] = json!("down");
                    }
                    if let Some(ids) = current["affected"].as_array_mut() {
                        if !ids.contains(&id) {
                            ids.push(id);
                        }
                    }
                    continue;
                }
            }
            event["id"] = json!(format!("esp:{cause}"));
            event["label"] = json!(format!("ESP · {cause}"));
            groups.insert(cause, output.len());
        }
        event["affected"] = json!([id]);
        output.push(event);
    }
    output.reverse();
    output
}

fn filtered(
    request: &Request,
    mut entries: Vec<Value>,
    fields: &[&str],
    sort: &[&str],
) -> ApiResult {
    for field in fields {
        let filter = request.query_value(field);
        if !filter.is_empty() {
            entries.retain(|v| v[*field] == filter);
        }
    }
    paginate(request, entries, sort)
}

pub(super) fn handle(
    context: &Arc<AppContext>,
    request: &Request,
    principal: &Principal,
    route: &Route,
    params: &BTreeMap<String, String>,
    body: &Value,
) -> ApiResult {
    let db = &context.db;
    let id = params.get("id").map(String::as_str).unwrap_or("");
    match (route.method, route.path) {
        ("POST", "/servers") => save_server(context, None, body),
        ("PATCH", "/servers/{id}") => save_server(context, Some(id), body),
        ("DELETE", "/servers/{id}") => {
            get_server(db, id)?;
            db.exec(&format!(
                "DELETE FROM api_servers WHERE id={};",
                sql_quote(id)
            ))?;
            Ok((200, json!({"id":id,"deleted":true})))
        }
        ("POST", "/servers/{id}/connectivity") => connectivity(db, id, body),
        ("GET", "/servers/{id}/agent") => {
            if id != "local" {
                let entry = get_server(db, id)?;
                let (status, sample) = agent_evidence(&entry, bound_monitor(db, &entry).is_ok());
                return Ok((200, json!({"id":id,"agent_status":status,"version":null,
                    "observed_at_unix": sample.map(|s| s["observed_at_unix"].clone())})));
            }
            Ok((
                200,
                json!({"id":id,"agent_status":"online","version":IMONITOR_RELEASE_VERSION}),
            ))
        }
        ("GET", "/servers/{id}/resources") => {
            if id != "local" {
                let entry = get_server(db, id)?;
                let (status, sample) = agent_evidence(&entry, bound_monitor(db, &entry).is_ok());
                if let Some(sample) = sample {
                    return Ok((200, json!({"id":id,"agent_status":status,"system":sample,
                        "rate_unit":"bytes/s","network":null,"uptime_secs":null})));
                }
                return Err(ApiError::new(
                    409,
                    "agent_unavailable",
                    "No fresh verified sample. Inspect the server agent status and root pairing settings.",
                ));
            }
            let sample = db.recent_system_samples(1)?.pop();
            Ok((
                200,
                json!({"id":"local","system":sample,"uptime_secs":uptime_secs(),"network":network(context)}),
            ))
        }
        ("GET", "/servers/{id}/statistics" | "/servers/{id}/history") => {
            let range = range(request)?;
            let statistics = route.path.ends_with("statistics");
            if id == "local" {
                return local_history(db, range, statistics);
            }
            let entry = get_server(db, id)?;
            let (row, _) = bound_monitor(db, &entry)?;
            check_history(
                db,
                &row,
                range,
                entry["bound_at_unix"].as_u64().unwrap_or(0),
                statistics,
            )
        }
        ("GET", "/metrics/history") => local_history(db, range(request)?, false),
        ("GET", "/monitors/{id}/history") => {
            let row = db.get_check(id)?.ok_or_else(missing)?;
            check_history(db, &row, range(request)?, 0, false)
        }
        ("GET", "/incidents") => incidents(db, request),
        ("POST", "/monitors") | ("DELETE" | "PATCH", "/monitors/{id}") => {
            change_monitor(context, route.method, id, body)
        }
        ("GET", _) => {
            let use_servers = route.path.starts_with("/servers")
                || (route.path == "/metrics/live" && principal.permits("servers:read"));
            let live = live_data(db, use_servers, principal.permits("tunnels:read"))?;
            match route.path {
                "/servers" => filtered(
                    request,
                    live.servers,
                    &["status"],
                    &[
                        "id",
                        "name",
                        "location",
                        "status",
                        "observed_at_unix",
                        "latency_ms",
                    ],
                ),
                "/servers/{id}" | "/servers/{id}/health" => Ok((
                    200,
                    live.servers
                        .into_iter()
                        .find(|v| v["id"] == id)
                        .ok_or_else(missing)?,
                )),
                "/monitors" => filtered(
                    request,
                    live.checks,
                    &["status", "kind"],
                    &[
                        "id",
                        "label",
                        "kind",
                        "status",
                        "observed_at_unix",
                        "latency_ms",
                        "interval_secs",
                    ],
                ),
                "/monitors/{id}" => Ok((
                    200,
                    live.checks
                        .into_iter()
                        .find(|v| v["id"] == id)
                        .ok_or_else(missing)?,
                )),
                "/alerts" => filtered(
                    request,
                    active_alerts(&live.checks),
                    &["status"],
                    &["id", "label", "status", "observed_at_unix"],
                ),
                "/metrics/live" => Ok((
                    200,
                    json!({"system":live.system,"network":network(context),"servers":live.servers,
                    "checks":live.checks,"alerts":active_alerts(&live.checks),"uptime_secs":uptime_secs(),"rate_unit":"bytes/s"}),
                )),
                _ => Err(missing()),
            }
        }
        _ => Err(missing()),
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn monitor() -> MonitorCheckRow {
        MonitorCheckRow {
            db_id: 31,
            check_id: "edge".into(),
            kind: "tcp".into(),
            label: "Edge".into(),
            enabled: true,
            public_visible: false,
            display_group: String::new(),
            group_logo_url: String::new(),
            group_logo_shape: String::new(),
            check_json: json!({"id":"edge","kind":"tcp","target":"192.0.2.7","port":443})
                .to_string(),
            created_at_unix: 1,
            updated_at_unix: 1,
        }
    }

    #[test]
    fn enrollment_pins_original_peer_identity_and_rejects_unsafe_targets() {
        let mut row = monitor();
        let entry = json!({"monitor_id":"edge","monitor_row":31,"address":"192.0.2.7","port":443});
        let mut ep = monitor_endpoint(&load_stored_check_definition(&row).unwrap()).unwrap();
        assert!(matches_binding(&entry, &row, &ep));
        ep.port = Some(80);
        assert!(!matches_binding(&entry, &row, &ep));
        ep.port = Some(443);
        row.db_id += 1;
        assert!(!matches_binding(&entry, &row, &ep));
        for target in [
            "localhost",
            "::",
            "0.0.0.0",
            "::1",
            "::ffff:127.0.0.1",
            "127.0.0.42",
            "169.254.169.254",
            "fe80::1",
            "224.0.0.1",
            "255.255.255.255",
            "-c 100",
        ] {
            let def =
                serde_json::from_value(json!({"kind":"icmp","id":"p","target":target})).unwrap();
            assert!(monitor_endpoint(&def).is_none(), "{target}");
        }
        assert!(fields(
            &json!({"name":"Peer","address":"203.0.113.4"}),
            &["name", "monitor_id"]
        )
        .is_err());
    }

    fn observation(time: u64, bytes: u64) -> CheckResult {
        CheckResult {
            id: "edge".into(),
            kind: "tunnel".into(),
            status: CheckStatus::Down,
            message: "secret command output".into(),
            endpoint: Some("secret-url".into()),
            duration_ms: 3,
            latency_ms: None,
            observed_at_unix: time,
            ip_version: None,
            details: BTreeMap::from([
                (
                    "esp_failure_group".into(),
                    json!("outer_address:192.0.2.17"),
                ),
                ("esp_watchdog_status".into(), json!("blocked")),
                (
                    "esp_watchdog_reason".into(),
                    json!("Check persistent addresses."),
                ),
                ("ssh_private_key".into(), json!("secret")),
                ("rx_bytes".into(), json!(bytes)),
            ]),
        }
    }

    #[test]
    fn watchdog_grouping_and_traffic_are_redacted_and_reset_aware() {
        let row = monitor();
        let def = serde_json::from_value(json!({"kind":"tunnel","id":"edge","protocol":"esp",
            "tunnel_key":"secret","outer_remote":"192.0.2.10"}))
        .unwrap();
        let old = observation(10, 500);
        let current = observation(15, 600);
        let first = public_observation(&row, &def, Some(&current), Some(&old), false);
        assert_eq!(first["rx_bps"], 20.0);
        assert!(first["tx_bps"].is_null());
        assert!(first["outer_remote"].is_null());
        assert!(!first.to_string().contains("secret"));
        let mut second = first.clone();
        second["id"] = json!("peer-b");
        let alerts = active_alerts(&[first, second]);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0]["affected"], json!(["edge", "peer-b"]));
        assert_eq!(alerts[0]["reason"], "Check persistent addresses.");
        assert!(value_rate(&observation(20, 100), Some(&current), "rx_bytes").is_none());
        assert!(value_rate(&current, Some(&current), "rx_bytes").is_none());
        assert!(ObservationSummary::default().value()["availability_percent"].is_null());
    }

    #[test]
    fn incident_groups_merge_overlaps_but_keep_separate_outages() {
        let rows = merge_incidents(vec![
            json!({"id":"a","started_at_unix":30,"ended_at_unix":null,"cause":"g","status":"down"}),
            json!({"id":"b","started_at_unix":15,"ended_at_unix":23,"cause":"g","status":"down"}),
            json!({"id":"a","started_at_unix":10,"ended_at_unix":20,"cause":"g","status":"degraded"}),
        ]);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1]["affected"], json!(["a", "b"]));
        assert_eq!(rows[1]["ended_at_unix"], 23);
        assert_eq!(rows[1]["status"], "down");
    }

    #[test]
    fn registered_server_and_private_monitor_follow_scoped_dispatch() {
        use crate::app::api::tests::{fixture, request, send};
        let (context, dir) = fixture();
        let db = &context.db;
        db.ensure_admin_user("operator", "disabled-for-test")
            .unwrap();
        let user = db.first_admin_user().unwrap().unwrap();
        let session = random_hex(24).unwrap();
        db.create_session(user.id, &session, db::unix_now() + 600)
            .unwrap();
        db.upsert_check(&monitor()).unwrap();
        let call = |method: &str, path: &str, body: Value, status: u16| {
            let mut req = request(method, path);
            req.cookies
                .insert("im_admin_session".into(), session.clone());
            req.headers.insert("X-iMonitor-Request".into(), "1".into());
            if !body.is_null() {
                req.body = body.to_string().into_bytes();
            }
            send(&context, &req, status)
        };
        let registration = json!({"name":"Operator's edge","monitor_id":"edge","location":"Test"});
        let saved = call("POST", "/servers", registration.clone(), 201);
        call("POST", "/servers", registration, 409);
        let path = format!("/servers/{}", saved["id"].as_str().unwrap());
        assert_eq!(
            call("GET", &path, Value::Null, 200)["agent_status"],
            "unverified"
        );
        call("PATCH", &path, json!({"location":"Lab"}), 200);
        assert_eq!(call("GET", &path, Value::Null, 200)["location"], "Lab");
        call(
            "POST",
            "/monitors",
            json!({"server_id":saved["id"],"id":"private-copy",
            "label":"Private","interval_secs":45}),
            201,
        );
        let row = db.get_check("private-copy").unwrap().unwrap();
        assert!(!row.public_visible);
        call(
            "PATCH",
            "/monitors/private-copy",
            json!({"interval_secs":9}),
            422,
        );
        call("DELETE", "/monitors/edge", Value::Null, 409);
        let mut edge = monitor();
        edge.check_json = edge.check_json.replace("192.0.2.7", "192.0.2.8");
        db.upsert_check(&edge).unwrap();
        assert_eq!(call("GET", &path, Value::Null, 200)["status"], "unverified");
        call("POST", &format!("{path}/connectivity"), json!({}), 409);
        call("DELETE", &path, Value::Null, 200);
        assert!(db.get_check("edge").unwrap().is_some());
        call("DELETE", "/monitors/private-copy", Value::Null, 200);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn sqlite_rollups_bound_history_and_deduplicate_cached_observations() {
        let path =
            std::env::temp_dir().join(format!("imonitor-metrics-{}.db", random_hex(12).unwrap()));
        let db = Database::new(&path);
        db.init().unwrap();
        db.exec(SCHEMA).unwrap();
        db.exec(SCHEMA).unwrap();
        db.upsert_check(&monitor()).unwrap();
        for (i, time) in [10_u64, 10, 12].into_iter().enumerate() {
            let mut result = observation(time, 100);
            result.kind = "tcp".into();
            result.details.clear();
            if time == 12 {
                result.status = CheckStatus::Up;
                result.latency_ms = Some(33);
            }
            let results = vec![result];
            let summary = db::serialize_summary(&results).unwrap();
            let stamp = 10 + i;
            db.exec(&format!(
                "INSERT INTO snapshots(created_at_unix,overall_status,results_json,system_json,summary_json)
                VALUES({stamp},'up',{},'{{}}',{});",sql_quote(&json!(results).to_string()),sql_quote(&summary)
            )).unwrap();
        }
        let range = Range {
            from: 10,
            to: 12,
            bucket: 3,
        };
        let (_, rollup) = local_history(&db, range, false).unwrap();
        assert_eq!(rollup["points"][0]["samples"], 3);
        assert!(rollup["points"][0]["cpu_percent"].is_null());
        let (_, history) = check_history(&db, &monitor(), range, 0, false).unwrap();
        assert_eq!(history["summary"]["samples"], 2);
        assert_eq!(history["summary"]["availability_percent"], 50.0);
        assert_eq!(history["summary"]["latency_ms"], 33.0);
        assert!(!history.to_string().contains("secret"));
        let request = Request {
            peer_ip: None,
            method: "GET".into(),
            raw_path: String::new(),
            path: String::new(),
            headers: BTreeMap::new(),
            cookies: BTreeMap::new(),
            form: BTreeMap::new(),
            body: Vec::new(),
            query: BTreeMap::from([
                ("from_unix".into(), "10".into()),
                ("to_unix".into(), "12".into()),
            ]),
        };
        let (_, events) = incidents(&db, &request).unwrap();
        assert_eq!(events["total"], 1);
        assert_eq!(events["items"][0]["started_at_unix"], 10);
        assert_eq!(events["items"][0]["ended_at_unix"], 12);
        std::fs::remove_file(path).unwrap();
    }
}

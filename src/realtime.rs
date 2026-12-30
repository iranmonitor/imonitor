//! Authenticated, read-only WebSocket snapshots. A slow socket can only miss
//! intermediate samples: the next write always takes the most recent frame.
use super::{
    api, collect_live_dashboard_sample, db, get_tunnel_diagnostics_job, http, public_check_message,
    views, AppContext, CheckResult, CheckStatus, Request, Response, UiLanguage,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use ring::digest;
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

const PATH: &str = "/api/v1/events";
const SOCKET_LIMIT: usize = 32;
const TOPIC_LIMIT: usize = 12;
const COMMAND_LIMIT: usize = 4096;
const EVENT_LIMIT: usize = 1024 * 1024;
const HEARTBEAT: Duration = Duration::from_secs(20);
const RECHECK: Duration = Duration::from_secs(10);
const WRITE_DEADLINE: Duration = Duration::from_secs(3);

#[derive(Default)]
struct Topic {
    listeners: usize,
    revision: u64,
    frame: Option<Arc<Vec<u8>>>,
}

impl Topic {
    fn update(&mut self, frame: Vec<u8>) {
        self.revision = self.revision.wrapping_add(1);
        self.frame = Some(Arc::new(frame));
    }
}

// The node has one monitor scheduler. No connection owns a copy of its
// snapshot history. No subprocess, socket or database work under this lock.
#[derive(Default)]
struct Feed {
    sockets: usize,
    topics: BTreeMap<String, Topic>,
    records: VecDeque<Value>,
    checks: Option<Arc<Value>>,
    statuses: BTreeMap<String, CheckStatus>,
}

fn feed() -> MutexGuard<'static, Feed> {
    static FEED: std::sync::OnceLock<Mutex<Feed>> = std::sync::OnceLock::new();
    FEED.get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|err| err.into_inner())
}

impl Feed {
    fn update(&mut self, topic: &str, frame: Vec<u8>) {
        self.topics
            .entry(topic.to_owned())
            .or_default()
            .update(frame);
    }

    fn record(&mut self, id: &str, stage: &'static str, at: u64) {
        if self.records.len() == 64 {
            self.records.pop_front();
        }
        self.records
            .push_back(json!({"id":id,"stage":stage,"at":at}));
    }
}

// Notify authorized subscribers once per polling round. The HTTP reader
// revalidates the registration and its credentials before disclosing samples.
pub(super) fn agents() {
    if let Some(topic) = feed().topics.get_mut("agents") {
        topic.update(event("agents", &json!({"at": db::unix_now()})));
    }
}

pub(super) fn activity(id: &str, stage: &'static str) {
    let mut feed = feed();
    feed.record(id, stage, db::unix_now());
    let frame = event("activity", &feed.records);
    feed.update("activity", frame);
}

fn safe_check(check: &CheckResult) -> Value {
    // Never include raw output, saved configuration, endpoint URLs or secrets.
    let mut details = json!({});
    for name in [
        "rx_bytes",
        "tx_bytes",
        "rx_packets",
        "tx_packets",
        "rx_packets_delta",
        "tx_packets_delta",
        "packet_loss_percent",
        "jitter_ms",
        "esp_failed_repairs",
        "esp_watchdog_retry_secs",
        "esp_underlay_ready",
    ] {
        if let Some(value) = check
            .details
            .get(name)
            .filter(|v| v.is_number() || v.is_boolean())
        {
            details[name] = value.clone();
        }
    }
    for name in ["esp_watchdog_status", "esp_local_status", "esp_peer_status"] {
        if let Some(value) = check.details.get(name).and_then(Value::as_str) {
            if value.len() <= 32 && value.bytes().all(|c| c.is_ascii_lowercase() || c == b'_') {
                details[name] = json!(value);
            }
        }
    }
    // esp_watchdog only stores operator-safe category text here. Never copy
    // check.message, command stderr or the raw inspection results.
    if let Some(reason) = check
        .details
        .get("esp_watchdog_reason")
        .and_then(Value::as_str)
    {
        if reason.len() <= 512 && !reason.chars().any(char::is_control) {
            details["esp_watchdog_reason"] = json!(reason);
        }
    }
    if let Some(repairs) = check.details.get("esp_repairs").and_then(Value::as_array) {
        details["esp_repairs"] = json!(repairs
            .iter()
            .filter_map(Value::as_str)
            .filter(|s| s.len() <= 40 && s.bytes().all(|c| c.is_ascii_lowercase() || c == b'_'))
            .take(32)
            .collect::<Vec<_>>());
    }
    json!({
        "id":check.id,"kind":check.kind,"status":check.status,
        "message":public_check_message(check.status),"observed_at_unix":check.observed_at_unix,
        "latency_ms":check.latency_ms,"duration_ms":check.duration_ms,"details":details
    })
}

pub(super) fn observe(results: &[CheckResult]) {
    set_snapshot(results, false);
}

fn set_snapshot(results: &[CheckResult], seed: bool) {
    let rows: Vec<_> = results.iter().map(safe_check).collect();
    let alerts: Vec<_> = rows.iter().filter(|row| row["status"] != "up").collect();
    let checks_frame = event("checks", &rows);
    let alerts_frame = event("alerts", &alerts);
    let mut feed = feed();
    if seed && feed.checks.is_some() {
        return;
    }
    let mut statuses = BTreeMap::new();
    for result in results {
        if feed
            .statuses
            .get(&result.id)
            .is_some_and(|s| *s != result.status)
        {
            let stage = match result.status {
                CheckStatus::Up => "up",
                CheckStatus::Down => "down",
                CheckStatus::Degraded => "degraded",
            };
            feed.record(&result.id, stage, result.observed_at_unix);
        }
        statuses.insert(result.id.clone(), result.status);
    }
    feed.statuses = statuses;
    feed.checks = Some(Arc::new(Value::Array(rows)));
    feed.update("checks", checks_frame);
    feed.update("alerts", alerts_frame);
    let frame = event("activity", &feed.records);
    feed.update("activity", frame);
}

pub(super) fn checks() -> Response {
    let snapshot = feed().checks.clone();
    match snapshot {
        Some(rows) => Response::json(200, &rows),
        None => Response::json(503, &json!({"error":"No completed monitoring cycle"})),
    }
}

fn event(topic: &str, data: &impl serde::Serialize) -> Vec<u8> {
    #[derive(serde::Serialize)]
    struct Event<'a, T> {
        r#type: &'static str,
        topic: &'a str,
        at: u64,
        data: &'a T,
    }
    match serde_json::to_vec(&Event {
        r#type: "event",
        topic,
        at: db::unix_now(),
        data,
    }) {
        Ok(payload) if payload.len() <= EVENT_LIMIT => frame(1, &payload),
        _ => error_event(topic, "use_http"),
    }
}

fn error_event(topic: &str, code: &str) -> Vec<u8> {
    frame(
        1,
        json!({"type":"error","topic":topic,"code":code})
            .to_string()
            .as_bytes(),
    )
}

// A single sampler for all observers. Static topics are pushed by the monitor
// cycle itself. System and speed topics are sampled only while subscribed.
fn sample(context: &Arc<AppContext>, include_system: bool) {
    let wanted: Vec<_> = feed()
        .topics
        .iter()
        .filter(|(name, topic)| {
            topic.listeners > 0
                && (name.starts_with("speed:")
                    || (name.starts_with("system") && (include_system || topic.frame.is_none())))
        })
        .map(|(name, _)| name.clone())
        .collect();
    let mut system = None;
    for topic in wanted {
        let payload = if let Some(id) = topic.strip_prefix("speed:") {
            match get_tunnel_diagnostics_job(context, id) {
                Ok(mut job) => {
                    job.ping.raw_output.clear();
                    job.upload.raw_output.clear();
                    job.download.raw_output.clear();
                    event(&topic, &job)
                }
                Err(_) => error_event(&topic, "unavailable"),
            }
        } else {
            match system.get_or_insert_with(|| collect_live_dashboard_sample(context)) {
                Ok(sample) if topic == "system" => event(&topic, sample),
                Ok(sample) => {
                    let lang = if topic == "system:fa" {
                        UiLanguage::Fa
                    } else {
                        UiLanguage::En
                    };
                    event(
                        &topic,
                        &views::render_admin_system_metrics_fragment(Some(sample), lang),
                    )
                }
                Err(_) => error_event(&topic, "unavailable"),
            }
        };
        if let Some(channel) = feed().topics.get_mut(&topic) {
            channel.update(payload);
        }
    }
}

pub(super) fn handler(context: Arc<AppContext>) -> http::Upgrade {
    if feed().checks.is_none() {
        if let Ok(Some(snapshot)) = context.db.latest_snapshot() {
            if let Ok(results) = serde_json::from_str::<Vec<CheckResult>>(&snapshot.results_json) {
                set_snapshot(&results, true);
            }
        }
    }
    let weak = Arc::downgrade(&context);
    let enabled = thread::Builder::new()
        .name("events".into())
        .spawn(move || {
            let mut tick = 0;
            while !http::stopping() {
                thread::sleep(Duration::from_millis(750));
                let Some(node) = weak.upgrade() else { break };
                sample(&node, tick == 0);
                tick = (tick + 1) % 4;
            }
        })
        .is_ok();
    http::Upgrade {
        path: PATH,
        handle: Arc::new(move |request, stream| {
            if api::admit_source(&request).is_err() {
                return Some(reject(429, "rate_limited").with_header("Retry-After", "60"));
            }
            if !enabled {
                return Some(reject(503, "events_unavailable"));
            }
            match handshake(&request) {
                Ok(accept) => {
                    let Some(mut client) = Client::admit() else {
                        return Some(reject(503, "events_busy").with_header("Retry-After", "10"));
                    };
                    let identity = match api::principal(&context, &request) {
                        Ok(identity) => identity,
                        Err(_) => return Some(reject(401, "authentication_required")),
                    };
                    if api::admit_credential(&identity).is_err() {
                        return Some(reject(429, "rate_limited").with_header("Retry-After", "60"));
                    }
                    let response = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
                         Upgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                    );
                    if send(stream, response.as_bytes()).is_ok() {
                        let _ = client.run(stream, &context, &request, identity);
                    }
                    None
                }
                Err(response) => Some(response),
            }
        }),
    }
}

fn reject(status: u16, code: &'static str) -> Response {
    Response::json(
        status,
        &json!({"error":{"code":code,"message":"WebSocket upgrade refused"}}),
    )
}

fn handshake(request: &Request) -> Result<String, Response> {
    if request.method != "GET" {
        return Err(reject(405, "method_not_allowed").with_header("Allow", "GET"));
    }
    if request.raw_path != PATH || !request.body.is_empty() {
        return Err(reject(400, "unexpected_query_or_body"));
    }
    let header = |name| request.header(name).unwrap_or("");
    if !header("Upgrade").eq_ignore_ascii_case("websocket")
        || !header("Connection")
            .split(',')
            .any(|v| v.trim().eq_ignore_ascii_case("upgrade"))
        || header("Sec-WebSocket-Version") != "13"
    {
        return Err(reject(426, "upgrade_required")
            .with_header("Upgrade", "websocket")
            .with_header("Sec-WebSocket-Version", "13"));
    }
    let host = header("Host");
    let scheme = request.header("X-Forwarded-Proto").unwrap_or("http");
    let origin_ok = match request.header("Origin") {
        Some(origin) => {
            matches!(scheme, "http" | "https")
                && origin.eq_ignore_ascii_case(&format!("{scheme}://{host}"))
        }
        None => header("Authorization").starts_with("Bearer ") && request.cookies.is_empty(),
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".-:[]".contains(&c))
        || !origin_ok
    {
        return Err(reject(403, "origin_denied"));
    }
    let key = header("Sec-WebSocket-Key");
    if key.len() != 24 || !STANDARD.decode(key).is_ok_and(|bytes| bytes.len() == 16) {
        return Err(reject(400, "invalid_websocket_key"));
    }
    // RFC 6455 handshake fingerprint only. Access control uses the API principal.
    let challenge = format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    Ok(STANDARD.encode(digest::digest(
        &digest::SHA1_FOR_LEGACY_USE_ONLY,
        challenge.as_bytes(),
    )))
}

fn valid_job(topic: &str) -> bool {
    topic.strip_prefix("speed:diag-").is_some_and(|id| {
        id.len() == 32 && id.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn allowed(topic: &str, identity: &api::Principal) -> bool {
    let scope = |name: &str| identity.is_admin() || identity.scopes.contains(name);
    match topic {
        "system" | "system:en" | "system:fa" => scope("monitoring:read"),
        "agents" => scope("servers:read"),
        "checks" | "alerts" | "activity" => scope("monitoring:read") && scope("tunnels:read"),
        _ => valid_job(topic) && scope("speed:read"),
    }
}

struct Client {
    // Name -> last sent revision. New observers immediately see current state.
    subscriptions: BTreeMap<String, u64>,
}

impl Drop for Client {
    fn drop(&mut self) {
        let mut feed = feed();
        for name in self.subscriptions.keys() {
            release(&mut feed, name);
        }
        feed.sockets -= 1;
    }
}

fn release(feed: &mut Feed, name: &str) {
    if let Some(topic) = feed.topics.get_mut(name) {
        topic.listeners -= 1;
        if topic.listeners == 0 && !matches!(name, "checks" | "alerts" | "activity") {
            feed.topics.remove(name);
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    op: String,
    topics: Vec<String>,
}

impl Client {
    fn admit() -> Option<Self> {
        let mut feed = feed();
        if feed.sockets >= SOCKET_LIMIT.min(http::connection_limit() / 2) {
            return None;
        }
        feed.sockets += 1;
        Some(Self {
            subscriptions: BTreeMap::new(),
        })
    }

    fn configure(
        &mut self,
        command: Command,
        context: &Arc<AppContext>,
        identity: &api::Principal,
    ) -> Result<(), &'static str> {
        if command.topics.is_empty()
            || command.topics.len() > TOPIC_LIMIT
            || !matches!(command.op.as_str(), "subscribe" | "unsubscribe")
        {
            return Err("invalid_subscription");
        }
        let mut next = self.subscriptions.clone();
        for name in command.topics {
            if command.op == "unsubscribe" {
                next.remove(&name);
            } else {
                if !allowed(&name, identity) {
                    return Err("forbidden");
                }
                if let Some(id) = name.strip_prefix("speed:") {
                    if get_tunnel_diagnostics_job(context, id).is_err() {
                        return Err("unavailable");
                    }
                }
                next.entry(name).or_insert(0);
            }
        }
        if next.len() > TOPIC_LIMIT {
            return Err("too_many_topics");
        }
        let mut feed = feed();
        for name in self
            .subscriptions
            .keys()
            .filter(|name| !next.contains_key(*name))
        {
            release(&mut feed, name);
        }
        for name in next
            .keys()
            .filter(|name| !self.subscriptions.contains_key(*name))
        {
            feed.topics.entry(name.clone()).or_default().listeners += 1;
        }
        self.subscriptions = next;
        Ok(())
    }

    fn publish(&mut self, stream: &mut TcpStream) -> io::Result<()> {
        for (key, sent) in &mut self.subscriptions {
            let pending = {
                let feed = feed();
                feed.topics
                    .get(key)
                    .filter(|topic| topic.revision != *sent)
                    .and_then(|topic| topic.frame.clone().map(|frame| (topic.revision, frame)))
            };
            if let Some((revision, frame)) = pending {
                send(stream, &frame)?;
                *sent = revision;
            }
        }
        Ok(())
    }

    fn run(
        &mut self,
        stream: &mut TcpStream,
        context: &Arc<AppContext>,
        request: &Request,
        mut identity: api::Principal,
    ) -> io::Result<()> {
        stream.set_read_timeout(Some(Duration::from_millis(250)))?;
        stream.set_nodelay(true)?;
        let mut buffer = vec![];
        let mut chunk = [0; 4096];
        let mut fragment = None;
        let mut ping = Instant::now();
        let mut waiting = None;
        let mut auth = ping;
        let mut window = ping;
        let mut commands = 0;
        loop {
            if http::stopping() {
                return close(stream, 1001);
            }
            if auth.elapsed() >= RECHECK {
                let Ok(fresh) = api::principal(context, request) else {
                    return close(stream, 1008);
                };
                if fresh.user_id != identity.user_id
                    || self
                        .subscriptions
                        .keys()
                        .any(|topic| !allowed(topic, &fresh))
                {
                    return close(stream, 1008);
                }
                identity = fresh;
                auth = Instant::now();
            }
            if ping.elapsed() >= HEARTBEAT {
                if waiting.is_some() {
                    return close(stream, 1001);
                }
                let challenge = db::unix_now().to_be_bytes();
                send(stream, &frame(9, &challenge))?;
                // Browser JavaScript cannot observe control frames.
                send(stream, &frame(1, br#"{"type":"heartbeat"}"#))?;
                waiting = Some(challenge);
                ping = Instant::now();
            }
            self.publish(stream)?;
            match stream.read(&mut chunk) {
                Ok(0) => return Ok(()),
                Ok(n) => buffer.extend_from_slice(&chunk[..n]),
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue
                }
                Err(err) => return Err(err),
            }
            loop {
                let part = match decode(&mut buffer) {
                    Ok(Some(part)) => part,
                    Ok(None) => break,
                    Err(code) => return close(stream, code),
                };
                if window.elapsed() >= Duration::from_secs(5) {
                    commands = 0;
                    window = Instant::now();
                }
                commands += 1;
                if commands > 32 {
                    return close(stream, 1008);
                }
                match part.opcode {
                    8 => {
                        if !valid_close(&part.payload) {
                            return close(stream, 1002);
                        }
                        return send(stream, &frame(8, &part.payload));
                    }
                    9 => send(stream, &frame(10, &part.payload))?,
                    10 => {
                        if waiting.is_some_and(|nonce| nonce.as_slice() == part.payload) {
                            waiting = None;
                        }
                    }
                    _ => {
                        let message = match assemble(&mut fragment, part) {
                            Ok(Some(message)) => message,
                            Ok(None) => continue,
                            Err(code) => return close(stream, code),
                        };
                        // Subscription changes revalidate the credential immediately.
                        if api::admit_credential(&identity).is_err() {
                            return close(stream, 1008);
                        }
                        let Ok(fresh) = api::principal(context, request) else {
                            return close(stream, 1008);
                        };
                        if fresh.user_id != identity.user_id
                            || self
                                .subscriptions
                                .keys()
                                .any(|topic| !allowed(topic, &fresh))
                        {
                            return close(stream, 1008);
                        }
                        identity = fresh;
                        auth = Instant::now();
                        let result = serde_json::from_slice(&message)
                            .map_err(|_| "invalid_subscription")
                            .and_then(|command| self.configure(command, context, &identity));
                        let reply = match result {
                            Ok(()) => {
                                json!({"type":"subscribed","topics":self.subscriptions.keys().collect::<Vec<_>>()})
                            }
                            Err(code) => json!({"type":"error","code":code}),
                        };
                        send(stream, &frame(1, reply.to_string().as_bytes()))?;
                    }
                }
            }
        }
    }
}

fn send(stream: &mut TcpStream, mut bytes: &[u8]) -> io::Result<()> {
    let started = Instant::now();
    while !bytes.is_empty() {
        let left = WRITE_DEADLINE.saturating_sub(started.elapsed());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.set_write_timeout(Some(left))?;
        let written = stream.write(bytes)?;
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        bytes = &bytes[written..];
    }
    Ok(())
}

fn close(stream: &mut TcpStream, code: u16) -> io::Result<()> {
    send(stream, &frame(8, &code.to_be_bytes()))
}

fn frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(10 + payload.len());
    bytes.push(0x80 | opcode);
    match payload.len() {
        n @ 0..=125 => bytes.push(n as u8),
        n @ 126..=65535 => {
            bytes.push(126);
            bytes.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            bytes.push(127);
            bytes.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    bytes.extend_from_slice(payload);
    bytes
}

fn valid_close(data: &[u8]) -> bool {
    data.is_empty()
        || (data.len() >= 2
            && matches!(u16::from_be_bytes([data[0], data[1]]), 1000..=1003 | 1007..=1014 | 3000..=4999)
            && std::str::from_utf8(&data[2..]).is_ok())
}

#[derive(Debug)]
struct Part {
    last: bool,
    opcode: u8,
    payload: Vec<u8>,
}

fn decode(buffer: &mut Vec<u8>) -> Result<Option<Part>, u16> {
    if buffer.len() < 2 {
        return Ok(None);
    }
    let last = buffer[0] & 0x80 != 0;
    let opcode = buffer[0] & 15;
    let len = buffer[1] & 127;
    if buffer[0] & 0x70 != 0
        || buffer[1] & 0x80 == 0
        || !matches!(opcode, 0..=2 | 8..=10)
        || (opcode >= 8 && (!last || len > 125))
    {
        return Err(1002);
    }
    if opcode == 2 {
        return Err(1003);
    }
    let (start, size) = match len {
        127 => return Err(1009),
        126 if buffer.len() < 4 => return Ok(None),
        126 => {
            let size = u16::from_be_bytes([buffer[2], buffer[3]]) as usize;
            if size < 126 {
                return Err(1002);
            }
            (4, size)
        }
        n => (2, n as usize),
    };
    if size > COMMAND_LIMIT {
        return Err(1009);
    }
    let end = start + 4 + size;
    if buffer.len() < end {
        return Ok(None);
    }
    let payload = buffer[start + 4..end]
        .iter()
        .enumerate()
        .map(|(index, byte)| byte ^ buffer[start + index % 4])
        .collect();
    buffer.drain(..end);
    Ok(Some(Part {
        last,
        opcode,
        payload,
    }))
}

fn assemble(fragment: &mut Option<Vec<u8>>, part: Part) -> Result<Option<Vec<u8>>, u16> {
    if (part.opcode == 0) != fragment.is_some() {
        return Err(1002);
    }
    let body = fragment.get_or_insert_with(Vec::new);
    if body.len() + part.payload.len() > COMMAND_LIMIT {
        return Err(1009);
    }
    body.extend_from_slice(&part.payload);
    if part.last {
        if std::str::from_utf8(body).is_err() {
            return Err(1007);
        }
        return Ok(fragment.take());
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example() -> Request {
        let mut request = Request {
            method: "GET".into(),
            peer_ip: None,
            path: PATH.into(),
            raw_path: PATH.into(),
            headers: BTreeMap::new(),
            body: Vec::new(),
            cookies: BTreeMap::new(),
            query: BTreeMap::new(),
            form: BTreeMap::new(),
        };
        for (name, value) in [
            ("host", "example.invalid:8080"),
            ("origin", "http://example.invalid:8080"),
            ("upgrade", "websocket"),
            ("connection", "keep-alive, UpGrAdE"),
            ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
            ("sec-websocket-version", "13"),
        ] {
            request.headers.insert(name.into(), value.into());
        }
        request
    }

    #[test]
    fn rfc6455_origin_and_upgrade_validation() {
        let mut request = example();
        assert_eq!(handshake(&request).unwrap(), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        request.headers.insert(
            "origin".into(),
            "http://example.invalid:8080.attacker.invalid".into(),
        );
        assert_eq!(handshake(&request).unwrap_err().status, 403);
        request
            .headers
            .insert("origin".into(), "https://example.invalid:8080".into());
        assert_eq!(handshake(&request).unwrap_err().status, 403);
        request
            .headers
            .insert("x-forwarded-proto".into(), "https".into());
        assert!(handshake(&request).is_ok());
        request.headers.remove("origin");
        assert_eq!(handshake(&request).unwrap_err().status, 403);
        request
            .headers
            .insert("Authorization".into(), "Bearer example".into());
        assert!(handshake(&request).is_ok());
        request
            .cookies
            .insert("im_admin_session".into(), "cookie".into());
        assert_eq!(handshake(&request).unwrap_err().status, 403);
        request.cookies.clear();
        request.raw_path.push_str("?token=forbidden");
        assert_eq!(handshake(&request).unwrap_err().status, 400);
        request.raw_path = PATH.into();
        request
            .headers
            .insert("sec-websocket-key".into(), "bad".into());
        assert_eq!(handshake(&request).unwrap_err().status, 400);
        request.headers.remove("upgrade");
        assert_eq!(handshake(&request).unwrap_err().status, 426);
    }

    #[test]
    fn accepts_split_masked_frames_with_interleaved_pings() {
        let mut buffer = vec![1, 0x82, 1, 2, 3, 4, b'h' ^ 1];
        assert!(decode(&mut buffer).unwrap().is_none());
        buffer.extend([
            b'i' ^ 2,
            0x89,
            0x80,
            2,
            3,
            4,
            5,
            0x80,
            0x81,
            8,
            9,
            10,
            11,
            b'!' ^ 8,
        ]);
        let mut fragment = None;
        assert!(
            assemble(&mut fragment, decode(&mut buffer).unwrap().unwrap())
                .unwrap()
                .is_none()
        );
        let ping = decode(&mut buffer).unwrap().unwrap();
        assert_eq!(ping.opcode, 9);
        let final_part = decode(&mut buffer).unwrap().unwrap();
        assert_eq!(
            assemble(&mut fragment, final_part).unwrap().unwrap(),
            b"hi!"
        );
        assert!(buffer.is_empty());
        assert!(fragment.is_none());
        assert_eq!(frame(1, &[1; 126])[..4], [0x81, 126, 0, 126]);
        assert_eq!(
            frame(1, &[1; 65536])[..10],
            [0x81, 127, 0, 0, 0, 0, 0, 1, 0, 0]
        );
    }

    #[test]
    fn rejects_unmasked_oversized_noncanonical_and_invalid_messages() {
        for (mut input, code) in [
            (vec![0x81, 0], 1002),
            (vec![0xC1, 128], 1002),
            (vec![0x89, 254], 1002),
            (vec![9, 128], 1002),
            (vec![0x81, 254, 0, 1], 1002),
            (vec![0x81, 254, 16, 1], 1009),
            (vec![0x81, 255], 1009),
            (vec![0x82, 128], 1003),
        ] {
            assert_eq!(decode(&mut input).unwrap_err(), code);
        }
        let mut fragment = None;
        let part = |opcode, payload| Part {
            opcode,
            last: true,
            payload,
        };
        assert_eq!(assemble(&mut fragment, part(0, vec![])).unwrap_err(), 1002);
        assert_eq!(
            assemble(&mut fragment, part(1, vec![0xFF])).unwrap_err(),
            1007
        );
        fragment = Some(vec![1; COMMAND_LIMIT]);
        assert_eq!(assemble(&mut fragment, part(0, vec![1])).unwrap_err(), 1009);
        assert!(!valid_close(&[1]));
        assert!(!valid_close(&1006u16.to_be_bytes()));
        assert!(valid_close(&1000u16.to_be_bytes()));
    }

    #[test]
    fn redacted_projection_keeps_only_operational_fields() {
        let check = CheckResult {
            id: "a".into(),
            kind: "tunnel".into(),
            status: CheckStatus::Down,
            message: "secret diagnostic".into(),
            endpoint: Some("secret endpoint".into()),
            observed_at_unix: 10,
            duration_ms: 42,
            latency_ms: None,
            ip_version: None,
            details: BTreeMap::from([
                ("rx_bytes".into(), json!(123)),
                ("tx_bytes".into(), json!("secret")),
                ("esp_repairs".into(), json!(["link_up", "invalid secret"])),
                ("key".into(), json!("secret")),
            ]),
        };
        let sample = safe_check(&check);
        assert_eq!(sample["details"]["rx_bytes"], 123);
        assert_eq!(sample["details"]["esp_repairs"], json!(["link_up"]));
        assert!(!sample.to_string().contains("secret"));
        assert!(valid_job("speed:diag-0123456789abcdef0123456789abcdef"));
        assert!(!valid_job("speed:diag-../x"));
    }

    #[test]
    fn coalesces_backpressure_and_releases_last_subscription() {
        let mut feed = Feed::default();
        let mut topic = Topic {
            listeners: 2,
            ..Default::default()
        };
        for n in 0..1000 {
            topic.update(event("system", &n));
        }
        assert_eq!(topic.revision, 1000);
        let bytes = topic.frame.as_ref().unwrap();
        let data: Value = serde_json::from_slice(&bytes[2..]).unwrap();
        assert_eq!(data["type"], "event");
        assert_eq!(data["data"], 999);
        feed.topics.insert("system".into(), topic);
        release(&mut feed, "system");
        assert_eq!(feed.topics["system"].listeners, 1);
        release(&mut feed, "system");
        assert!(feed.topics.is_empty());
        for n in 0..100 {
            feed.record("one", "saved", n);
        }
        assert_eq!(feed.records.len(), 64);
        assert_eq!(feed.records.front().unwrap()["at"], 36);
    }
}

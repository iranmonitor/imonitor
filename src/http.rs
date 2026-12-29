use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};
use std::thread;
use std::time::{Duration, Instant};

const MAX_REQUEST_LINE_BYTES: usize = 8 * 1024;
const MAX_HEADER_LINE_BYTES: usize = 16 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
const CONNECTION_READ_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECTION_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CONCURRENT_CONNECTIONS: usize = 256;
const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
static STOPPING: AtomicBool = AtomicBool::new(false);

pub fn stopping() -> bool {
    STOPPING.load(Ordering::Acquire)
}

pub fn connection_limit() -> usize {
    static LIMIT: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *LIMIT.get_or_init(|| {
        std::env::var("IMONITOR_HTTP_CONNECTIONS")
            .ok()
            .and_then(|limit| limit.parse::<usize>().ok())
            .unwrap_or(MAX_CONCURRENT_CONNECTIONS)
            .clamp(16, MAX_CONCURRENT_CONNECTIONS)
    })
}

#[cfg(target_os = "linux")]
fn install_stop_handler() -> Result<(), String> {
    extern "C" fn stop(_: libc::c_int) {
        // Async signal context. No allocation, IO or locks.
        STOPPING.store(true, Ordering::Release);
    }
    // SAFETY: the handler has static lifetime and sigaction's C ABI. The mask
    // is initialized before use; flags and optional restorer are zero.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = stop as *const () as libc::sighandler_t;
        if libc::sigemptyset(&mut action.sa_mask) != 0
            || libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut()) != 0
            || libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut()) != 0
        {
            return Err(format!(
                "failed to install stop handler: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn await_connections(listener: &TcpListener) {
    use std::os::fd::AsRawFd;
    let mut fd = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: the borrowed listener remains open and fd points to one entry.
    unsafe { libc::poll(&mut fd, 1, 250) };
}

#[cfg(not(target_os = "linux"))]
fn await_connections(_listener: &TcpListener) {
    thread::sleep(Duration::from_millis(20));
}

struct ActiveConnectionGuard(Arc<AtomicUsize>);

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Debug, Clone)]
pub struct Request {
    /// Remote socket peer, never inferred from client-supplied forwarding headers.
    pub peer_ip: Option<std::net::IpAddr>,
    pub method: String,
    pub path: String,
    pub raw_path: String,
    pub query: BTreeMap<String, String>,
    pub headers: BTreeMap<String, String>,
    pub cookies: BTreeMap<String, String>,
    pub body: Vec<u8>,
    pub form: BTreeMap<String, String>,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn cookie(&self, key: &str) -> Option<&str> {
        self.cookies.get(key).map(String::as_str)
    }

    pub fn form_value(&self, key: &str) -> &str {
        self.form.get(key).map(String::as_str).unwrap_or("")
    }

    pub fn query_value(&self, key: &str) -> &str {
        self.query.get(key).map(String::as_str).unwrap_or("")
    }
}

#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub content_type: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn html(status: u16, body: String) -> Self {
        Self {
            status,
            content_type: "text/html; charset=utf-8".to_string(),
            headers: Vec::new(),
            body: body.into_bytes(),
        }
    }

    pub fn text(status: u16, body: String) -> Self {
        Self {
            status,
            content_type: "text/plain; charset=utf-8".to_string(),
            headers: Vec::new(),
            body: body.into_bytes(),
        }
    }

    pub fn json(status: u16, value: &Value) -> Self {
        let body = serde_json::to_vec_pretty(value).unwrap_or_else(|_| b"{}".to_vec());
        Self {
            status,
            content_type: "application/json; charset=utf-8".to_string(),
            headers: Vec::new(),
            body,
        }
    }

    pub fn redirect(location: &str) -> Self {
        Self {
            status: 302,
            content_type: "text/plain; charset=utf-8".to_string(),
            headers: vec![("Location".to_string(), location.to_string())],
            body: format!("Redirecting to {location}").into_bytes(),
        }
    }

    pub fn with_header(mut self, key: &str, value: &str) -> Self {
        self.headers.push((key.to_string(), value.to_string()));
        self
    }
}

/// Only this exact path can take over an HTTP connection. Returning a response
/// rejects the upgrade; after writing a 101 the upgrade handler returns None.
pub struct Upgrade {
    pub path: &'static str,
    pub handle: Arc<dyn Fn(Request, &mut TcpStream) -> Option<Response> + Send + Sync>,
}

pub fn serve(
    listen_addr: &str,
    handler: Arc<dyn Fn(Request) -> Response + Send + Sync + 'static>,
    upgrade: Upgrade,
) -> Result<(), String> {
    let upgrade = Arc::new(upgrade);
    let listener = TcpListener::bind(listen_addr)
        .map_err(|error| format!("failed to bind {listen_addr}: {error}"))?;
    #[cfg(target_os = "linux")]
    install_stop_handler()?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("listener mode: {e}"))?;
    let active_connections = Arc::new(AtomicUsize::new(0));
    while !stopping() {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let previous = active_connections.fetch_add(1, Ordering::AcqRel);
                if previous >= connection_limit() {
                    active_connections.fetch_sub(1, Ordering::AcqRel);
                    let _ = stream.set_nonblocking(true);
                    let _ = write_response(
                        &mut stream,
                        Response::text(503, "server is busy; retry shortly".to_string()),
                    );
                    continue;
                }
                let handler = Arc::clone(&handler);
                let upgrade = Arc::clone(&upgrade);
                let connection_count = Arc::clone(&active_connections);
                let guard = ActiveConnectionGuard(connection_count);
                if let Err(error) = thread::Builder::new().spawn(move || {
                    let _active_guard = guard;
                    if let Err(error) = handle_connection(stream, &handler, &upgrade) {
                        eprintln!("http connection error: {error}");
                    }
                }) {
                    eprintln!("http worker unavailable: {error}");
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                await_connections(&listener)
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                eprintln!("http accept error: {error}");
                thread::sleep(Duration::from_millis(250));
            }
        }
    }
    drop(listener);
    let started = Instant::now();
    while active_connections.load(Ordering::Acquire) > 0 && started.elapsed() < DRAIN_TIMEOUT {
        thread::sleep(Duration::from_millis(40));
    }
    Ok(())
}

fn handle_connection(
    mut stream: TcpStream,
    handler: &Arc<dyn Fn(Request) -> Response + Send + Sync + 'static>,
    upgrade: &Upgrade,
) -> Result<(), String> {
    stream
        .set_nonblocking(false)
        .map_err(|e| format!("connection mode: {e}"))?;
    stream
        .set_read_timeout(Some(CONNECTION_READ_TIMEOUT))
        .map_err(|error| format!("failed to set connection read timeout: {error}"))?;
    stream
        .set_write_timeout(Some(CONNECTION_WRITE_TIMEOUT))
        .map_err(|error| format!("failed to set connection write timeout: {error}"))?;
    let request = match parse_request(&mut stream) {
        Ok(request) => request,
        Err(reason) => {
            let status = if reason.starts_with("request body exceeded") {
                413
            } else {
                400
            };
            return write_response(
                &mut stream,
                Response::json(
                    status,
                    &serde_json::json!({
                        "error": {"code":"invalid_request","message":"Invalid or oversized HTTP request"}
                    }),
                ),
            );
        }
    };
    if stopping() {
        return write_response(
            &mut stream,
            Response::text(503, "service is stopping".into()),
        );
    }
    if request.path == upgrade.path {
        match (upgrade.handle)(request, &mut stream) {
            Some(response) => write_response(&mut stream, response),
            None => Ok(()),
        }
    } else {
        write_response(&mut stream, handler(request))
    }
}

fn parse_request(stream: &mut TcpStream) -> Result<Request, String> {
    let peer_ip = stream.peer_addr().ok().map(|address| address.ip());
    let mut reader = BufReader::new(stream);
    let request_line = read_limited_line(&mut reader, MAX_REQUEST_LINE_BYTES, "request line")?;
    if request_line.trim().is_empty() {
        return Err("received empty request line".to_string());
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let raw_path = parts.next().unwrap_or("/").to_string();
    let version = parts.next().unwrap_or("");
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") || parts.next().is_some() {
        return Err("invalid HTTP version".into());
    }

    let mut headers = BTreeMap::new();
    let mut total_header_bytes = 0_usize;
    loop {
        let line = read_limited_line(&mut reader, MAX_HEADER_LINE_BYTES, "request header")?;
        total_header_bytes = total_header_bytes.saturating_add(line.len());
        if total_header_bytes > MAX_HEADER_BYTES {
            return Err("request headers exceeded the 64 KiB limit".to_string());
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        let (name, value) = trimmed.split_once(':').ok_or("invalid HTTP header")?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            || value.bytes().any(|b| b.is_ascii_control() && b != b'\t')
        {
            return Err("invalid HTTP header".into());
        }
        let lower = name.to_ascii_lowercase();
        if lower == "transfer-encoding" || (lower == "upgrade" && version != "HTTP/1.1") {
            return Err("unsupported HTTP framing".into());
        }
        if matches!(
            lower.as_str(),
            "host"
                | "origin"
                | "authorization"
                | "cookie"
                | "content-length"
                | "content-type"
                | "upgrade"
                | "connection"
                | "x-forwarded-proto"
                | "idempotency-key"
                | "sec-websocket-key"
                | "sec-websocket-version"
        ) && headers
            .keys()
            .any(|key: &String| key.eq_ignore_ascii_case(name))
        {
            return Err("ambiguous HTTP header".into());
        }
        headers.insert(name.to_string(), value.trim().to_string());
    }

    let content_length = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map(|(_, value)| {
            value
                .parse::<usize>()
                .map_err(|_| "invalid Content-Length header".to_string())
        })
        .transpose()?
        .unwrap_or(0);
    if content_length > MAX_BODY_BYTES {
        return Err("request body exceeded the 8 MiB limit".to_string());
    }

    let mut body = vec![0_u8; content_length];
    if content_length > 0 {
        reader
            .read_exact(&mut body)
            .map_err(|error| format!("failed to read request body: {error}"))?;
    }

    let (path, query) = split_query(&raw_path);
    let cookies = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("cookie"))
        .map(|(_, value)| parse_cookie_header(value))
        .unwrap_or_default();

    let content_type = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| value.to_ascii_lowercase())
        .unwrap_or_default();
    let form = if content_type.starts_with("application/x-www-form-urlencoded") {
        let text = String::from_utf8_lossy(&body);
        parse_www_form_urlencoded(&text)
    } else {
        BTreeMap::new()
    };

    Ok(Request {
        peer_ip,
        method,
        path,
        raw_path,
        query,
        headers,
        cookies,
        body,
        form,
    })
}

fn read_limited_line<R: BufRead>(
    reader: &mut R,
    limit: usize,
    description: &str,
) -> Result<String, String> {
    let mut bytes = Vec::with_capacity(limit.min(1024));
    let read = reader
        .take((limit + 1) as u64)
        .read_until(b'\n', &mut bytes)
        .map_err(|error| format!("failed to read {description}: {error}"))?;
    if read > limit {
        return Err(format!("{description} exceeded the {limit}-byte limit"));
    }
    Ok(String::from_utf8_lossy(&bytes).to_string())
}

fn split_query(raw_path: &str) -> (String, BTreeMap<String, String>) {
    if let Some((path, query)) = raw_path.split_once('?') {
        (path.to_string(), parse_www_form_urlencoded(query))
    } else {
        (raw_path.to_string(), BTreeMap::new())
    }
}

fn parse_cookie_header(value: &str) -> BTreeMap<String, String> {
    let mut cookies = BTreeMap::new();
    for part in value.split(';') {
        if let Some((name, cookie_value)) = part.trim().split_once('=') {
            cookies.insert(name.trim().to_string(), url_decode(cookie_value.trim()));
        }
    }
    cookies
}

pub fn parse_www_form_urlencoded(input: &str) -> BTreeMap<String, String> {
    let mut output = BTreeMap::new();
    for pair in input.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        output.insert(url_decode(name), url_decode(value));
    }
    output
}

pub fn url_decode(input: &str) -> String {
    let mut bytes = Vec::with_capacity(input.len());
    let mut chars = input.as_bytes().iter().copied();
    while let Some(byte) = chars.next() {
        match byte {
            b'+' => bytes.push(b' '),
            b'%' => {
                let hi = chars.next().unwrap_or(b'0');
                let lo = chars.next().unwrap_or(b'0');
                let value = decode_hex(hi) * 16 + decode_hex(lo);
                bytes.push(value);
            }
            _ => bytes.push(byte),
        }
    }
    String::from_utf8_lossy(&bytes).to_string()
}

fn decode_hex(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => 0,
    }
}

pub fn url_encode(input: &str) -> String {
    let mut output = String::new();
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                output.push(byte as char)
            }
            b' ' => output.push('+'),
            _ => output.push_str(&format!("%{:02X}", byte)),
        }
    }
    output
}

fn write_response(stream: &mut TcpStream, response: Response) -> Result<(), String> {
    let status_text = match response.status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        410 => "Gone",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        422 => "Unprocessable Content",
        423 => "Locked",
        426 => "Upgrade Required",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Response",
    };

    let mut headers = vec![
        ("Content-Type".to_string(), response.content_type),
        (
            "Content-Length".to_string(),
            response.body.len().to_string(),
        ),
        ("Connection".to_string(), "close".to_string()),
        ("Cache-Control".to_string(), "no-store".to_string()),
    ];
    headers.extend(response.headers);

    let mut wire = format!("HTTP/1.1 {} {}\r\n", response.status, status_text);
    for (key, value) in headers {
        wire.push_str(&format!("{key}: {value}\r\n"));
    }
    wire.push_str("\r\n");
    stream
        .write_all(wire.as_bytes())
        .map_err(|error| format!("failed to write response headers: {error}"))?;
    stream
        .write_all(&response.body)
        .map_err(|error| format!("failed to write response body: {error}"))?;
    stream
        .flush()
        .map_err(|error| format!("failed to flush response: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(headers: &str) -> Result<Request, String> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client
            .write_all(format!("GET / HTTP/1.1\r\n{headers}\r\n\r\n").as_bytes())
            .unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        parse_request(&mut listener.accept().unwrap().0)
    }

    #[test]
    fn rejects_ambiguous_framing_and_records_real_peer() {
        let request = parse("Host: node\r\nX-Forwarded-For: 192.0.2.1").unwrap();
        assert_eq!(request.header("host"), Some("node"));
        assert!(request.peer_ip.unwrap().is_loopback());
        for headers in [
            "Host: node\r\nhost: other",
            "Content-Length: 0\r\ncontent-length: 0",
            "Authorization: first\r\nAUTHORIZATION: second",
            "Transfer-Encoding: chunked",
            "Origin: http://node\r\nORIGIN: https://node",
            "Sec-WebSocket-Key: first\r\nsec-websocket-key: second",
            "Upgrade : websocket",
        ] {
            assert!(parse(headers).is_err());
        }
    }
}

//! Linux-only pull telemetry. A registration alone never authorizes an HTTPS
//! connection. Only files provisioned out of band by root can enable one.
use super::{bound_monitor, db, get_server, AppContext, Database};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const DIRECTORY: &str = "/etc/imonitor/agents";
const MAX_PEERS: usize = 32;
const WORKERS: usize = 4;
const MAX_RESPONSE: usize = 16 * 1024;
const TTL: u64 = 90;
const BAD: &str = "invalid_config";
const UNAVAILABLE: &str = "unavailable";
const INVALID: &str = "invalid_response";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    address: IpAddr,
    monitor_id: String,
    bound_at_unix: u64,
    name: String,
    port: u16,
    token: String,
    #[serde(default)]
    private_ca: bool,
}

impl Config {
    fn matches(&self, entry: &Value) -> bool {
        self.bound_at_unix > 0
            && entry["bound_at_unix"] == self.bound_at_unix
            && entry["monitor_id"] == self.monitor_id
            && entry["address"] == self.address.to_string()
            && self.port != 0
            && valid_name(&self.name)
            && self.token.len() == 67
            && self.token.starts_with("im_")
            && self.token.as_bytes()[3..].iter().all(u8::is_ascii_hexdigit)
    }
}

fn valid_name(name: &str) -> bool {
    // Require a DNS name, never a numeric host curl could interpret as
    // an address and use instead of the pinned --resolve entry.
    name.len() <= 253 && name.contains('.')
        && name.rsplit('.').next().is_some_and(|last| last.bytes().all(|b| b.is_ascii_alphabetic()))
        && name.split('.').all(|s| !s.is_empty() && s.len() <= 63
            && !s.starts_with('-') && !s.ends_with('-')
            && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

fn trusted_directory() -> bool {
    Path::new(DIRECTORY).ancestors().all(|path| {
        fs::symlink_metadata(path).is_ok_and(|m| m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0)
    })
}

fn private_file(path: &Path, max: u64) -> Option<File> {
    // A FIFO or device must not block the polling loop. No parent is writable
    // by non-root; check the opened descriptor as well as the directory entry.
    let check = |m: &fs::Metadata| m.is_file() && m.uid() == 0 && m.nlink() == 1
        && m.mode() & 0o7777 == 0o600 && (1..=max).contains(&m.len());
    let before = fs::symlink_metadata(path).ok()?;
    if !check(&before) { return None; }
    let file = OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path).ok()?;
    let after = file.metadata().ok()?;
    (check(&after) && before.ino() == after.ino() && before.dev() == after.dev()).then_some(file)
}

type Revision = (u64, u64, i64, i64);

fn revision(file: &File) -> Option<Revision> {
    let m = file.metadata().ok()?;
    Some((m.dev(), m.ino(), m.ctime(), m.ctime_nsec()))
}

fn file_path(id: &str) -> PathBuf {
    Path::new(DIRECTORY).join(format!("{id}.json"))
}

// Decode only fields understood by this client. Never store or re-emit
// arbitrary remote JSON, including possible echoed authorization headers.
#[derive(Clone, Serialize, Deserialize)]
struct Sample {
    observed_at_unix: u64,
    cpu_percent: f64,
    ram_percent: f64,
    disk_percent: f64,
    rx_bps: u64,
    tx_bps: u64,
}

impl Sample {
    fn fresh(&self, now: u64) -> bool {
        self.observed_at_unix > 0 && self.observed_at_unix <= now.saturating_add(5)
            && now.saturating_sub(self.observed_at_unix) <= TTL
    }
}

fn decode(bytes: &[u8], destination: IpAddr, now: u64) -> Result<Sample, &'static str> {
    if bytes.len() > MAX_RESPONSE { return Err(INVALID); }
    let mut parts = bytes.rsplitn(2, |b| *b == b'\n');
    let suffix = parts.next().ok_or(INVALID)?;
    let body = parts.next().ok_or(INVALID)?;
    let (status, remote) = std::str::from_utf8(suffix).ok()
        .and_then(|s| s.split_once(' ')).ok_or(INVALID)?;
    if remote.parse::<IpAddr>().ok() != Some(destination) { return Err(INVALID); }
    match status {
        "200" => {}
        "401" | "403" => return Err("unauthorized"),
        _ => return Err(UNAVAILABLE),
    }
    let envelope: Value = serde_json::from_slice(body).map_err(|_| INVALID)?;
    let data = &envelope["data"];
    if data["id"] != "local" || !envelope["error"].is_null() { return Err(INVALID); }
    if data["system"].is_null() { return Err(UNAVAILABLE); }
    let sample: Sample = serde_json::from_value(data["system"].clone()).map_err(|_| INVALID)?;
    if ![sample.cpu_percent, sample.ram_percent, sample.disk_percent]
        .into_iter().all(|n| (0.0..=100.0).contains(&n)) {
        return Err(INVALID);
    }
    if !sample.fresh(now) { return Err("stale"); }
    Ok(sample)
}

fn fetch(cfg: &Config, path: &Path) -> Result<Sample, &'static str> {
    let addr = match cfg.address {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("[{ip}]"),
    };
    let authority = format!("{}:{}", cfg.name, cfg.port);
    let mut cmd = Command::new("/usr/bin/curl");
    cmd.env_clear().args([
        "--disable", "--silent", "--noproxy", "*", "--proto", "=https", "--tlsv1.2",
        "--max-redirs", "0", "--connect-timeout", "2", "--max-time", "4",
        "--max-filesize", "16384", "--header", "@-", "--write-out", "\n%{http_code} %{remote_ip}",
        "--resolve", &format!("{authority}:{addr}"),
    ]);
    if cfg.private_ca {
        let ca = path.with_extension("crt");
        private_file(&ca, 65536).ok_or(BAD)?;
        cmd.arg("--cacert").arg(ca);
    }
    let mut child = cmd.arg(format!("https://{authority}/api/v1/servers/local/resources"))
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null())
        .spawn().map_err(|_| UNAVAILABLE)?;
    // Keep the slot until both child and reader are reaped. The independent
    // read bound also covers old curl versions receiving chunked responses.
    let reader = child.stdout.take().and_then(|stdout| {
        thread::Builder::new().name("agent-response".into()).spawn(move || {
            let mut output = Vec::new();
            stdout.take(MAX_RESPONSE as u64 + 1).read_to_end(&mut output).ok()?;
            Some(output)
        }).ok()
    });
    let sent = child.stdin.take().is_some_and(|mut input|
        writeln!(input, "Authorization: Bearer {}", cfg.token).is_ok());
    let until = Instant::now() + Duration::from_secs(5);
    let mut success = false;
    while sent && reader.is_some() && !crate::http::stopping() && Instant::now() < until {
        match child.try_wait() {
            Ok(Some(status)) => { success = status.success(); break; }
            Ok(None) => thread::sleep(Duration::from_millis(30)),
            Err(_) => break,
        }
    }
    if !success { let _ = child.kill(); }
    let _ = child.wait();
    let bytes = reader.and_then(|t| t.join().ok().flatten()).ok_or(UNAVAILABLE)?;
    if !success { return Err(UNAVAILABLE); }
    decode(&bytes, cfg.address, db::unix_now())
}

struct Evidence {
    revision: Revision,
    binding: Value,
    received: Instant,
    result: Result<Sample, &'static str>,
}

fn binding(entry: &Value) -> Value {
    json!([entry["monitor_id"],entry["monitor_row"],entry["address"],entry["port"],entry["bound_at_unix"]])
}

static CACHE: Mutex<BTreeMap<String, Evidence>> = Mutex::new(BTreeMap::new());

fn poll(db: &Database, id: &str) {
    if !trusted_directory() || !valid_id(id) { return; }
    let path = file_path(id);
    let Some(file) = private_file(&path, 4096) else { return; };
    let Some(revision) = revision(&file) else { return; };
    let Ok(entry) = get_server(db, id) else { return; };
    if bound_monitor(db, &entry).is_err() { return; }
    let result = serde_json::from_reader::<_, Config>(file.take(4097))
        .ok().filter(|cfg| cfg.matches(&entry)).ok_or(BAD)
        .and_then(|cfg| fetch(&cfg, &path));
    let value = Evidence {revision, binding:binding(&entry), received:Instant::now(), result};
    if let Ok(mut cache) = CACHE.lock() {
        cache.insert(id.to_owned(), value);
    }
}

/// Recheck the registration and root configuration revision on each read.
/// Callers must separately establish that the saved monitor is still enabled
/// and owns the exact endpoint, including its original database row.
pub(super) fn read(entry: &Value, bound: bool) -> (&'static str, Option<Value>) {
    let Some(id) = entry["id"].as_str().filter(|s| valid_id(s)) else {
        return ("unverified", None);
    };
    if !bound || !trusted_directory() { return ("unverified", None); }
    let Some(rev) = private_file(&file_path(id), 4096).and_then(|f| revision(&f)) else {
        return ("unverified", None);
    };
    let Ok(mut cache) = CACHE.lock() else { return (UNAVAILABLE, None); };
    let Some(item) = cache.get_mut(id) else { return ("unverified", None); };
    if item.revision != rev || item.binding != binding(entry) { return ("unverified", None); }
    if item.received.elapsed().as_secs() > TTL ||
        item.result.as_ref().is_ok_and(|sample| !sample.fresh(db::unix_now())) {
        item.result = Err("stale");
    }
    match &item.result {
        Ok(sample) => ("online", Some(json!(sample))),
        Err(status) => (*status, None),
    }
}

fn configured_ids() -> Vec<String> {
    if !trusted_directory() { return Vec::new(); }
    let Ok(files) = fs::read_dir(DIRECTORY) else { return Vec::new(); };
    let mut ids: Vec<_> = files.take(256).flatten().filter_map(|file| {
        let name = file.file_name();
        let id = name.to_str()?.strip_suffix(".json")?;
        valid_id(id).then(|| id.to_owned())
    }).collect();
    ids.sort();
    ids.truncate(MAX_PEERS);
    ids
}

pub(super) fn start(context: &Arc<AppContext>) {
    let weak = Arc::downgrade(context);
    let _ = thread::Builder::new().name("agent-telemetry".into()).spawn(move || {
        while !crate::http::stopping() {
            let ids = configured_ids();
            if let Ok(mut cache) = CACHE.lock() {
                cache.retain(|id, _| ids.contains(id));
            }
            thread::scope(|scope| {
                for i in 0..WORKERS.min(ids.len()) {
                    let weak = &weak;
                    let ids = &ids;
                    let _ = thread::Builder::new().name("agent-poll".into()).spawn_scoped(scope, move || {
                        for id in ids.iter().skip(i).step_by(WORKERS) {
                            if crate::http::stopping() { break; }
                            let Some(ctx) = weak.upgrade() else { break; };
                            poll(&ctx.db, id);
                        }
                    });
                }
            });
            if weak.strong_count() == 0 { break; }
            if !ids.is_empty() && !crate::http::stopping() {
                crate::app::realtime::agents();
            }
            thread::sleep(Duration::from_secs(15));
        }
    });
}


#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Config {
        Config {
            address: "192.0.2.7".parse().unwrap(),
            monitor_id: "peer-a".into(),
            bound_at_unix: 80,
            port: 443,
            name: "telemetry.test".into(),
            token: format!("im_{}", "a".repeat(64)),
            private_ca: false,
        }
    }

    #[test]
    fn enrollment_requires_an_exact_pin_and_literal_https_authority() {
        let mut cfg = fixture();
        let entry = json!({"address":"192.0.2.7","monitor_id":"peer-a","bound_at_unix":80});
        assert!(cfg.matches(&entry));
        for (key, value) in [
            ("address", json!("192.0.2.8")),
            ("monitor_id", json!("peer-b")),
            ("bound_at_unix", json!(81)),
        ] {
            let mut changed = entry.clone();
            changed[key] = value;
            assert!(!cfg.matches(&changed));
        }
        for name in [
            "127.0.0.1", "127.1", "0x7f.1", "0x7f000001", "::1", "",
            "peer.example:443", "-F", "peer.example/path", "peer.example@attacker.example",
            "host..example", "attacker.test\nheader", "peer.xn--12", "peer.example.",
        ] {
            assert!(!valid_name(name));
        }
        cfg.token.replace_range(5..6, "\n");
        assert!(!cfg.matches(&entry));
        assert!(!valid_id("../../../../../../../../../token"));
        assert!(valid_id(&"0".repeat(32)));
    }

    #[test]
    fn only_verified_fresh_numeric_samples_cross_the_boundary() {
        let addr = fixture().address;
        let reply = |sample: &Value, suffix: &str| {
            let body = json!({"data":{"id":"local","system":sample}});
            decode(format!("{body}\n{suffix}").as_bytes(), addr, 1000)
        };
        let ok = "200 192.0.2.7";
        let sample = json!({"observed_at_unix":999,"cpu_percent":12.5,"ram_percent":98.1,
            "disk_percent":50,"rx_bps":25,"tx_bps":0,"echo":"secret"});
        let fresh = reply(&sample, ok).unwrap();
        assert!(fresh.fresh(1000));
        assert!(!fresh.fresh(1100));
        assert!(!json!(fresh).to_string().contains("secret"));
        for suffix in ["401 192.0.2.7", "403 192.0.2.7"] {
            assert_eq!(reply(&sample, suffix).err(), Some("unauthorized"));
        }
        for suffix in ["200 192.0.2.8", "301 192.0.2.7", "204 192.0.2.7", ""] {
            assert!(reply(&sample, suffix).is_err());
        }
        for (field, value) in [
            ("observed_at_unix", json!(909)), ("observed_at_unix", json!(1006)),
            ("cpu_percent", json!("1.0")), ("disk_percent", json!(101)),
            ("ram_percent", json!(-1)), ("rx_bps", json!(-1)),
            ("tx_bps", Value::Null), ("tx_bps", json!(1.2)),
        ] {
            let mut bad = sample.clone();
            bad[field] = value;
            assert!(reply(&bad, ok).is_err());
        }
        assert!(decode(&vec![0; MAX_RESPONSE + 1], addr, 1000).is_err());
    }
}

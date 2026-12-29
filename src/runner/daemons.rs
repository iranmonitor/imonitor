//! Point-to-point overlays managed by foreground Linux daemons. The monitor
//! admits typed settings only. A peer cannot provide an executable, command
//! line, plugin, credential path, config fragment or provisioning hook.
use super::*;

mod fastd;
mod nebula;
mod openvpn;
mod tinc;
mod yggdrasil;

struct Adapter {
    protocol: TunnelProtocol,
    executable: &'static str,
    port: u16,
    owns_addresses: bool,
    validate: fn(&Spec) -> Result<(), String>,
    plan: fn(&Spec) -> Result<Plan, String>,
}

const ADAPTERS: &[Adapter] = &[
    Adapter {
        protocol: TunnelProtocol::Openvpn, executable: "openvpn", port: 1194,
        owns_addresses: false, validate: openvpn::validate, plan: openvpn::plan,
    },
    Adapter {
        protocol: TunnelProtocol::Fastd, executable: "fastd", port: 10000,
        owns_addresses: false, validate: fastd::validate, plan: fastd::plan,
    },
    Adapter {
        protocol: TunnelProtocol::Nebula, executable: "nebula", port: 4242,
        owns_addresses: true, validate: nebula::validate, plan: nebula::plan,
    },
    Adapter {
        protocol: TunnelProtocol::Tinc, executable: "tincd", port: 655,
        owns_addresses: false, validate: tinc::validate, plan: tinc::plan,
    },
    Adapter {
        protocol: TunnelProtocol::Yggdrasil, executable: "yggdrasil", port: 9443,
        owns_addresses: true, validate: yggdrasil::validate, plan: yggdrasil::plan,
    },
];

fn adapter(protocol: TunnelProtocol) -> Result<&'static Adapter, String> {
    ADAPTERS.iter().find(|a| a.protocol == protocol)
        .ok_or_else(|| "This mode does not use a managed overlay daemon.".into())
}

fn binary(a: &Adapter) -> Result<PathBuf, String> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        for dir in ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"] {
            let path = Path::new(dir).join(a.executable);
            let Ok(meta) = fs::metadata(&path) else { continue };
            if meta.is_file() && meta.uid() == 0 && meta.mode() & 0o111 != 0 && meta.mode() & 0o022 == 0 {
                return Ok(path);
            }
        }
    }
    Err(format!("Install a supported root-owned Linux {} executable in a system bin directory.", a.executable))
}

pub(crate) fn daemon_installed(protocol: TunnelProtocol) -> bool {
    adapter(protocol).and_then(binary).is_ok()
}

// Do not derive Debug or Serialize for plans. Their file contents can contain keys.
struct Plan {
    args: Vec<String>,
    files: Vec<(String, String)>,
}

struct Spec {
    interface: String,
    local: Ipv4Addr,
    remote: Ipv4Addr,
    inner: IpAddr,
    peer: IpAddr,
    prefix: u8,
    mtu: u16,
    port: u16,
    listen: u16,
    server: bool,
    credentials: PathBuf,
    runtime: PathBuf,
}

fn outer(value: Option<&str>) -> Result<Ipv4Addr, String> {
    value.and_then(|v| v.parse::<Ipv4Addr>().ok())
        .filter(|ip| (1..224).contains(&ip.octets()[0]) && !ip.is_loopback())
        .ok_or_else(|| "Use two explicit unicast IPv4 outer addresses.".into())
}

impl Spec {
    fn parse(check: &TunnelCheck, a: &Adapter) -> Result<Self, String> {
        let interface = check.interface.as_deref().unwrap_or_default();
        if interface.is_empty() || interface.len() > 15 || interface.starts_with('-')
            || !interface.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            || matches!(interface, "lo" | "all" | "default") {
            return Err("Choose an unused device name of 1–15 ASCII letters, digits, underscores or dashes.".into());
        }
        if check.tunnel_key.is_some() || check.ssh_private_key.is_some() || check.ssh_password.is_some()
            || check.wireguard_private_key.is_some() || check.wireguard_preshared_key.is_some() {
            return Err("Install credentials locally with the protocol provisioner. Do not submit inline keys.".into());
        }
        let local = outer(check.local_outer.as_deref())?;
        let remote = outer(check.outer_remote.as_deref())?;
        if local == remote {
            return Err("Select two different outer addresses.".into());
        }
        let cidr = check.inner_local_cidr.as_deref().ok_or("Enter the provisioned local inner CIDR.")?;
        let (address, prefix) = cidr.split_once('/').unwrap_or((cidr, if check.protocol == TunnelProtocol::Yggdrasil { "7" } else { "30" }));
        let inner = address.parse::<IpAddr>().map_err(|_| "Invalid overlay address.")?;
        let peer = check.inner_probe.as_deref().and_then(|v| v.parse::<IpAddr>().ok())
            .ok_or("Enter the provisioned inner peer IP without a prefix.")?;
        let prefix = prefix.parse::<u8>().map_err(|_| "Invalid overlay prefix.")?;
        if inner == peer || inner.is_ipv4() != peer.is_ipv4()
            || (check.ip_version == IpVersion::Ipv4 && inner.is_ipv6())
            || (check.ip_version == IpVersion::Ipv6 && inner.is_ipv4()) {
            return Err("Select matching address families and two different inner endpoints.".into());
        }
        if check.protocol != TunnelProtocol::Yggdrasil {
            let (IpAddr::V4(x), IpAddr::V4(y)) = (inner, peer) else {
                return Err("This overlay uses private IPv4 inner addresses.".into());
            };
            if prefix != 30 || !x.is_private() || (u32::from(x) ^ u32::from(y)) != 3
                || !matches!(x.octets()[3] % 4, 1 | 2)
                || [local, remote].iter().any(|v| u32::from(*v) >> 2 == u32::from(x) >> 2) {
                return Err("Use the two host addresses of a dedicated private IPv4 /30, separate from the outer network.".into());
            }
        }
        let port = check.transport_port.unwrap_or(a.port);
        let listen = check.listen_port.unwrap_or(port);
        if [port, listen].iter().any(|&p| p < 1024 && !(check.protocol == TunnelProtocol::Tinc && p == 655)) {
            return Err("Use ports 1024–65535 or tinc's dedicated port 655.".into());
        }
        let mtu = check.mtu.unwrap_or(1360);
        if !(1280..=1500).contains(&mtu) {
            return Err("Overlay MTU must be 1280–1500 bytes. Start with 1360.".into());
        }
        let credentials = Path::new("/etc/imonitor/peers").join(check.protocol.as_str()).join(interface);
        let spec = Self {
            interface: interface.into(), local, remote, inner, peer, prefix, mtu, port, listen,
            server: local < remote, credentials, runtime: PathBuf::new(),
        };
        (a.validate)(&spec)?;
        Ok(spec)
    }

    fn network(&self) -> String {
        match self.inner {
            IpAddr::V4(ip) => format!("{}/30", Ipv4Addr::from(u32::from(ip) & !3)),
            IpAddr::V6(_) => "200::/7".into(),
        }
    }

    fn read(&self, filename: &str) -> Result<String, String> {
        if !safe_name(filename) {
            return Err("Invalid credential name.".into());
        }
        let path = self.credentials.join(filename);
        check_secure(&path, false)?;
        let file = fs::File::open(&path).map_err(|_| format!("Could not open {filename}."))?;
        let mut data = String::new();
        if file.take(65537).read_to_string(&mut data).is_err() || data.is_empty()
            || data.len() > 65536 || data.contains('\0') {
            return Err(format!("Invalid contents of {filename}. Re-provision the credential bundle."));
        }
        Ok(data)
    }
}

pub(super) fn validate(check: &TunnelCheck) -> Result<(), String> {
    Spec::parse(check, adapter(check.protocol)?).map(|_| ())
}

/// Read-only preflight for API and panel edits. An existing link may be the
/// previous healthy deployment, so ownership checks run on actual launch.
pub(crate) fn daemon_preflight(check: &TunnelCheck) -> Result<(), String> {
    if !check.auto_create_interface || !check.protocol.is_daemon() { return Ok(()); }
    let a = adapter(check.protocol)?;
    let mut s = Spec::parse(check, a)?;
    binary(a)?;
    if !Path::new("/dev/net/tun").exists() { return Err("Enable the Linux TUN device before deployment.".into()); }
    check_credentials(&s)?;
    s.runtime = "/run/imonitor-peers/preflight".into();
    (a.plan)(&s).map(|_| ())
}

fn safe_name(name: &str) -> bool {
    !matches!(name, "" | "." | "..")
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

#[cfg(unix)]
fn check_secure(path: &Path, directory: bool) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(path).map_err(|_| format!(
        "Missing {}. Install the matching peer bundle from the protocol provisioner.", path.display()
    ))?;
    if meta.uid() != 0 || if directory {
        !meta.is_dir() || meta.mode() & 0o7777 != 0o700
    } else {
        !meta.is_file() || meta.mode() & 0o7777 != 0o600 || meta.nlink() != 1
    } {
        return Err(format!("Check {}. Use root-owned regular files (0600), private directories (0700) and no links.", path.display()));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_secure(_: &Path, _: bool) -> Result<(), String> {
    Err("Private overlay credentials require a Linux host.".into())
}

fn check_credentials(s: &Spec) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // Directory ancestors may be readable, but never writable outside root.
        for ancestor in s.credentials.ancestors().skip(1) {
            let meta = fs::symlink_metadata(ancestor)
                .map_err(|_| format!("Install the matching root-only credential bundle at {}.", s.credentials.display()))?;
            if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
                return Err("Credential parent directories must be real, root-owned and protected from writes.".into());
            }
        }
    }
    check_secure(&s.credentials, true)
}

#[cfg(unix)]
pub(super) fn write_private(path: &Path, text: &str) -> Result<(), String> {
    let mut file = fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(path)
        .map_err(|_| "Cannot create an exclusive private configuration file.")?;
    if file.write_all(text.as_bytes()).is_err() {
        drop(file);
        let _ = fs::remove_file(path);
        return Err("Cannot finish writing the private configuration file.".into());
    }
    Ok(())
}

#[cfg(not(unix))]
pub(super) fn write_private(_: &Path, _: &str) -> Result<(), String> {
    Err("Private file creation requires Unix permissions.".into())
}

fn mkdir(path: &Path, exclusive: bool) -> Result<(), String> {
    let mut options = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        options.mode(0o700);
    }
    match options.create(path) {
        Ok(()) => (),
        Err(e) if !exclusive && e.kind() == io::ErrorKind::AlreadyExists => (),
        Err(_) => return Err(format!("Cannot create a private directory at {}.", path.display())),
    }
    check_secure(path, true)
}

fn materialize(s: &Spec, plan: &Plan) -> Result<(), String> {
    for (name, contents) in &plan.files {
        let parts = name.split('/').collect::<Vec<_>>();
        if parts.len() > 2 || !parts.iter().all(|v| safe_name(v)) {
            return Err("Invalid overlay configuration filename.".into());
        }
        if parts.len() == 2 { mkdir(&s.runtime.join(parts[0]), false)?; }
        write_private(&s.runtime.join(name), contents)?;
    }
    Ok(())
}


// Serializing individual launches by check ID is insufficient if two different
// checks request the same interface or route concurrently.
static CLAIMS: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
static RETRIES: Mutex<BTreeMap<String, (u32, Instant)>> = Mutex::new(BTreeMap::new());

pub(super) struct Lease {
    resources: [String; 2],
    directory: PathBuf,
}

impl Lease {
    fn acquire(s: &mut Spec) -> Result<Self, String> {
        use ring::rand::{SecureRandom, SystemRandom};
        let root = Path::new("/run/imonitor-peers");
        mkdir(root, false)?;
        let mut nonce = [0u8; 16];
        SystemRandom::new().fill(&mut nonce).map_err(|_| "Secure runtime directory allocation failed.")?;
        s.runtime = root.join(format!("{:032x}", u128::from_be_bytes(nonce)));
        let resources = [format!("device:{}", s.interface), format!("network:{}", s.network())];
        let mut held = CLAIMS.lock().unwrap_or_else(|p| p.into_inner());
        if resources.iter().any(|r| held.contains(r)) {
            return Err("Another overlay already owns this interface or inner network.".into());
        }
        mkdir(&s.runtime, true)?;
        held.extend(resources.iter().cloned());
        Ok(Self { resources, directory: s.runtime.clone() })
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
        let mut held = CLAIMS.lock().unwrap_or_else(|p| p.into_inner());
        for resource in &self.resources { held.remove(resource); }
    }
}

fn limit_start(interface: &str) -> Result<(), String> {
    let now = Instant::now();
    let mut retries = RETRIES.lock().unwrap_or_else(|p| p.into_inner());
    retries.retain(|_, (_, when)| now.saturating_duration_since(*when) < Duration::from_secs(300));
    if retries.len() >= 2048 && !retries.contains_key(interface) {
        return Err("Too many recent overlay starts. Retry after five minutes.".into());
    }
    let (failures, retry_at) = retries.entry(interface.into()).or_insert((0, now));
    if now < *retry_at {
        return Err(format!("Overlay restart delayed. Retry in {} seconds.", (*retry_at - now).as_secs() + 1));
    }
    *retry_at = now + Duration::from_secs((5u64 << (*failures).min(6)).min(300));
    *failures += 1;
    Ok(())
}

fn available(s: &Spec) -> Result<(), String> {
    if Path::new("/sys/class/net").join(&s.interface).try_exists().map_err(|_| "Cannot check device ownership.")? {
        return Err("An interface with this name already exists. Choose another name or observe it read-only.".into());
    }
    let network = s.network();
    let family = if s.inner.is_ipv4() { "-4" } else { "-6" };
    // Refuse either a more specific entry or a covering non-default route.
    for selector in ["root", "match"] {
        let raw = crate::guarded_ip::run(&[family, "-j", "route", "show", "table", "all", selector, &network])?;
        let routes: Vec<Value> = serde_json::from_str(&raw).map_err(|_| "Cannot verify existing routes.")?;
        if routes.iter().any(|r| !matches!(r["dst"].as_str(), Some("default" | "::/0" | "0.0.0.0/0"))) {
            return Err(format!("The inner network {network} overlaps another route. Choose an unused network."));
        }
    }
    Ok(())
}

fn owns_tun(pid: u32, interface: &str) -> bool {
    // Linux exposes the actual attached TUN name in the owner's fdinfo.
    // Never configure by name alone, even immediately after successful spawn.
    let Ok(entries) = fs::read_dir(format!("/proc/{pid}/fdinfo")) else { return false };
    entries.flatten().take(1024).any(|entry| {
        let Ok(file) = fs::File::open(entry.path()) else { return false };
        let mut text = String::new();
        file.take(4096).read_to_string(&mut text).is_ok()
            && text.lines().any(|line| line.strip_prefix("iff:").is_some_and(|v| v.trim() == interface))
    })
}

fn verify_running(check: &TunnelCheck, interface: &str) -> Result<(), String> {
    let runtime = tunnel_runtime_registry().lock().unwrap_or_else(|p| p.into_inner())
        .get(&check.id).cloned().ok_or("Overlay was retired during verification.")?;
    let mut runtime = runtime.lock().map_err(|_| "Overlay runtime lock unavailable.")?;
    let changed = "The overlay device no longer belongs to its helper. Check the daemon and interface name.";
    if runtime.children.daemon.is_none() || runtime.fingerprint != tunnel_runtime_fingerprint(check)? {
        return Err(changed.into());
    }
    let child = runtime.children.children.first_mut().ok_or(changed)?;
    if !matches!(child.try_wait(), Ok(None)) || !owns_tun(child.id(), interface) {
        return Err(changed.into());
    }
    Ok(())
}

fn configure(s: &Spec, a: &Adapter, child: &mut Child) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut assigned = false;
    let dev = s.interface.as_str();
    let family = if s.inner.is_ipv4() { "-4" } else { "-6" };
    loop {
        if let Some(status) = child.try_wait().map_err(|_| "Cannot verify overlay helper.")? {
            return Err(format!("{} exited ({status}). Check daemon version, credential pair and listener availability.", a.executable));
        }
        if Instant::now() >= deadline {
            return Err(format!("{} did not establish the expected TUN in time. Check /dev/net/tun, fdinfo access, keys and routes.", a.executable));
        }
        if Path::new("/sys/class/net").join(dev).is_dir() && owns_tun(child.id(), dev) {
            if !a.owns_addresses && !assigned {
                crate::guarded_ip::run(&["link", "set", "dev", dev, "mtu", &s.mtu.to_string(), "up"])?;
                if !owns_tun(child.id(), dev) { return Err("Overlay device ownership changed.".into()); }
                crate::guarded_ip::run(&[family, "addr", "add", &s.inner.to_string(), "peer", &s.peer.to_string(), "dev", dev])?;
                assigned = true;
            }
            let addresses = crate::guarded_ip::run(&[family, "-o", "addr", "show", "dev", dev])?;
            if addresses.lines().any(|line| {
                !line.contains("tentative") && !line.contains("dadfailed")
                    && line.split_whitespace().nth(3).and_then(|v| v.split('/').next())
                        .and_then(|v| v.parse::<IpAddr>().ok()) == Some(s.inner)
            }) {
                let route = crate::guarded_ip::run(&[family, "-o", "route", "get", &s.peer.to_string(), "from", &s.inner.to_string()])?;
                if parse_route_output_for_dev(&route).as_deref() != Some(dev) {
                    return Err("Inner route does not select the owned overlay device.".into());
                }
                let mtu = read_trimmed(Path::new("/sys/class/net").join(dev).join("mtu"))?;
                if mtu != s.mtu.to_string() { return Err("Overlay daemon did not apply the selected MTU.".into()); }
                return Ok(());
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn launch(check: &TunnelCheck, details: &mut BTreeMap<String, Value>) -> Result<ManagedChildren, String> {
    let a = adapter(check.protocol)?;
    let mut s = Spec::parse(check, a)?;
    let executable = binary(a)?;
    // Only the isolated, ignored test fixture may redirect the credential
    // root. Production paths depend solely on the validated mode and device.
    #[cfg(test)]
    if matches!(s.interface.as_str(), "imtest0") && check.id.starts_with("accept-daemon-") {
        if let Ok(side) = std::env::var("IMONITOR_DAEMON_SIDE") {
            if matches!(side.as_str(), "a" | "b") { s.credentials.push(side); }
        }
    }
    check_credentials(&s)?;
    let lease = Lease::acquire(&mut s)?;
    let plan = (a.plan)(&s)?;
    materialize(&s, &plan)?;
    available(&s)?;
    limit_start(&s.interface)?;
    let mut children = ManagedChildren::default();
    children.daemon = Some(lease);
    // Do not pipe raw daemon logs into stored snapshots or public diagnostics.
    let child = Command::new(executable).args(&plan.args)
        .current_dir(&s.runtime).env_clear()
        .env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C").env("HOME", &s.runtime)
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
        .spawn().map_err(|e| format!("Cannot start {} ({e}).", a.executable))?;
    children.push(child);
    configure(&s, a, &mut children.children[0])?;
    details.insert("managed_tunnel_mode".into(), json!(check.protocol.as_str()));
    details.insert("overlay_daemon".into(), json!(a.executable));
    details.insert("mtu".into(), json!(s.mtu));
    details.insert("transport_port".into(), json!(s.port));
    if !(check.protocol == TunnelProtocol::Yggdrasil && !s.server) {
        details.insert("listen_port".into(), json!(s.listen));
    }
    Ok(children)
}

pub(super) fn run(
    check: &TunnelCheck, state: &Arc<Mutex<PersistedState>>, observed_at: u64, started: Instant,
    mut details: BTreeMap<String, Value>,
) -> CheckResult {
    if check.protocol == TunnelProtocol::Tinc {
        details.remove("protocol_number");
        details.insert("protocol_numbers".into(), json!([6, 17]));
    }
    let result = populate_tunnel_details(check, &mut details).and_then(|interface| {
        if check.auto_create_interface {
            // Yggdrasil uses the kernel-selected source for outgoing TLS.
            if check.protocol == TunnelProtocol::Yggdrasil {
                validate_routed_outer_source(check, &mut details)?;
            } else {
                validate_bound_outer_interface(check, &mut details)?;
            }
            ensure_persistent_tunnel_runtime(check, &mut details, |d| launch(check, d))?;
            if details.get("managed_tunnel_reused") == Some(&json!(true)) {
                // A helper may still be alive after an administrator renames
                // its device and replaces it with a different interface.
                verify_running(check, &interface)?;
                RETRIES.lock().unwrap_or_else(|p| p.into_inner()).remove(&interface);
            }
            details.insert("overlay_device_verified".into(), json!(true));
        }
        Ok::<_, String>(interface)
    });
    match result {
        Ok(interface) => evaluate_tunnel_interface(check, &interface, state, observed_at, started, details),
        Err(error) => make_result(&check.id, "tunnel", CheckStatus::Down, error, observed_at, started,
            None, Some(check.ip_version), check.interface.clone(), details),
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint(protocol: TunnelProtocol) -> TunnelCheck {
        let (inner, peer) = if protocol == TunnelProtocol::Yggdrasil {
            ("200:abcd::1/7", "200:abcd::2")
        } else {
            ("10.201.0.1/30", "10.201.0.2")
        };
        serde_json::from_value(json!({
            "id": "overlay-test", "protocol": protocol.as_str(), "interface": "imtest0",
            "local_outer": "192.0.2.1", "outer_remote": "192.0.2.2",
            "inner_local_cidr": inner, "inner_probe": peer, "source_interface": "underlay0",
            "timeout_ms": 1000
        })).unwrap()
    }

    #[test]
    fn adapters_round_trip_with_mirrored_roles() {
        let mut names = BTreeSet::new();
        for a in ADAPTERS {
            let mut check = endpoint(a.protocol);
            let name = check.protocol.as_str();
            assert!(names.insert(name));
            assert!(check.protocol.is_interface_based() && check.protocol.is_daemon());
            assert_eq!(TunnelProtocol::from_str(name).unwrap(), check.protocol);
            validate_tunnel_configuration(&check).unwrap();
            let local = Spec::parse(&check, a).unwrap();
            assert!(local.server);
            assert_eq!(local.port, a.port);
            assert_eq!(local.listen, a.port);
            assert_eq!(local.network(), if a.protocol == TunnelProtocol::Yggdrasil { "200::/7" } else { "10.201.0.0/30" });
            std::mem::swap(&mut check.local_outer, &mut check.outer_remote);
            check.inner_local_cidr = Some(format!("{}/{}", local.peer, local.prefix));
            check.inner_probe = Some(local.inner.to_string());
            let peer = Spec::parse(&check, a).unwrap();
            assert!(!peer.server);
            assert_eq!(peer.network(), local.network());
            assert_eq!(peer.peer, local.inner);
            assert!(build_managed_tunnel_plan(&check).is_err());
        }
        assert_eq!(names.len(), 5);
    }

    #[test]
    fn daemon_input_is_a_closed_schema_without_secret_fields_or_hook_paths() {
        let original = endpoint(TunnelProtocol::Openvpn);
        for bad in ["..", "x/y", "tun0\nup x", "-version", "lo", "default", "name.conf", ""] {
            let mut check = original.clone();
            check.interface = Some(bad.into());
            assert!(validate(&check).is_err());
        }
        for (field, value) in [
            ("local_outer", json!("0.0.0.0")), ("outer_remote", json!("192.0.2.1")),
            ("outer_remote", json!("remote.invalid")), ("outer_remote", json!("127.0.0.1")),
            ("inner_local_cidr", json!("10.201.0.1/24")), ("inner_probe", json!("10.202.0.2")),
            ("mtu", json!(9000)), ("listen_port", json!(22)), ("transport_port", json!(0)),
            ("ssh_private_key", json!("sentinel")), ("tunnel_key", json!("sentinel")),
        ] {
            let mut next = serde_json::to_value(&original).unwrap();
            next[field] = value;
            let check: TunnelCheck = serde_json::from_value(next).unwrap();
            assert!(!validate(&check).unwrap_err().contains("sentinel"));
        }
        let mut external = original;
        external.auto_create_interface = false;
        external.local_outer = None;
        external.outer_remote = None;
        validate_tunnel_configuration(&external).unwrap();
        daemon_preflight(&external).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn private_files_are_exclusive_and_never_follow_links() {
        use std::os::unix::fs::symlink;
        let root = std::env::temp_dir().join(format!("imonitor-credentials-{}-{}", std::process::id(), unix_now_millis()));
        fs::create_dir(&root).unwrap();
        let first = root.join("test.key");
        write_private(&first, "fixture").unwrap();
        assert_eq!(fs::metadata(&first).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(write_private(&first, "new").is_err());
        let alias = root.join("alias");
        symlink(&first, &alias).unwrap();
        assert!(write_private(&alias, "new").is_err());
        assert!(check_secure(&alias, false).is_err());
        assert_eq!(fs::read_to_string(first).unwrap(), "fixture");
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires scripts/daemon-acceptance.sh in a disposable Linux guest"]
    fn linux_overlay_pair() {
        use crate::speedtest::{self, Direction, ServerConfig};
        assert_eq!(std::env::var("IMONITOR_ACCEPT_DISPOSABLE").as_deref(), Ok("1"));
        let side = std::env::var("IMONITOR_DAEMON_SIDE").unwrap();
        let protocol = TunnelProtocol::from_str(&std::env::var("IMONITOR_DAEMON_MODE").unwrap()).unwrap();
        assert!(protocol.is_daemon() && matches!(side.as_str(), "a" | "b"));
        let mut check = endpoint(protocol);
        let dir = Path::new("/etc/imonitor/peers").join(protocol.as_str()).join("imtest0");
        check.id = format!("accept-daemon-{side}");
        let prefix = if protocol == TunnelProtocol::Yggdrasil { 7 } else { 30 };
        let (mut local, mut peer) = if protocol == TunnelProtocol::Yggdrasil {
            (read_trimmed(dir.join("a.ip")).unwrap(), read_trimmed(dir.join("b.ip")).unwrap())
        } else {
            ("10.201.0.1".into(), "10.201.0.2".into())
        };
        if side == "b" {
            std::mem::swap(&mut check.local_outer, &mut check.outer_remote);
            std::mem::swap(&mut local, &mut peer);
        }
        check.inner_local_cidr = Some(format!("{local}/{prefix}"));
        check.inner_probe = Some(peer.clone());
        let state = Arc::new(Mutex::new(PersistedState::default()));
        let verify = |reused: bool| {
            let result = run_tunnel(&check, &state, 1);
            assert_eq!(result.status, CheckStatus::Up, "{}", result.message);
            assert_eq!(result.details.get("managed_tunnel_reused"), Some(&json!(reused)));
            assert_eq!(result.details.get("overlay_device_verified"), Some(&json!(true)));
            assert_eq!(result.details.get("inner_probe_bind"), Some(&json!("imtest0")));
        };
        let wait = |file: &str| {
            let deadline = Instant::now() + Duration::from_secs(50);
            while !dir.join(file).is_file() {
                assert!(Instant::now() < deadline, "timeout waiting for {file}");
                thread::sleep(Duration::from_millis(100));
            }
        };
        verify(false);
        let index = read_trimmed("/sys/class/net/imtest0/ifindex".into()).unwrap();
        let before = read_interface_counters("imtest0").unwrap();
        verify(true);
        let mut invalid = check.clone();
        invalid.source_interface = Some("lo".into());
        let result = run_tunnel(&invalid, &state, 1);
        assert_eq!(result.status, CheckStatus::Down);
        assert!(result.message.contains("Configured source interface lo is not selected"));
        verify_running(&check, "imtest0").unwrap();
        let local = local.parse::<IpAddr>().unwrap();
        let remote = peer.parse::<IpAddr>().unwrap();
        let token = "SYNTHETIC-ISOLATED-OVERLAY-TEST-ONLY-2026";
        if side == "b" {
            speedtest::sync_servers(vec![ServerConfig {
                bind: SocketAddr::new(local, 5201), token: token.into(), allowed_peer: Some(remote),
            }]).unwrap();
            fs::write(dir.join("ready"), "ready").unwrap();
            wait("done");
            speedtest::sync_servers(Vec::new()).unwrap();
        } else {
            wait("ready");
            for (label, direction) in [("upload", Direction::Upload), ("download", Direction::Download)] {
                let measurement = speedtest::measure(SocketAddr::new(remote, 5201), local, token, direction,
                    Duration::from_millis(750), 1, |_| {}).unwrap();
                assert!(measurement.bytes > 0 && measurement.mbps > 0.0);
                println!("OVERLAY {} {label} bytes={} seconds={:.3} mbps={:.3}", protocol.as_str(),
                    measurement.bytes, measurement.seconds, measurement.mbps);
            }
            fs::write(dir.join("done"), "done").unwrap();
        }
        assert_eq!(index, read_trimmed("/sys/class/net/imtest0/ifindex".into()).unwrap());
        let after = read_interface_counters("imtest0").unwrap();
        assert!(after.tx_bytes > before.tx_bytes && after.rx_bytes > before.rx_bytes);
        let barrier = |stage: &str| {
            fs::write(dir.join(format!("{stage}-{side}")), "ready").unwrap();
            wait(&format!("{stage}-{}", if side == "a" { "b" } else { "a" }));
        };
        let check_retired = || {
            let deadline = Instant::now() + Duration::from_secs(3);
            while Path::new("/sys/class/net/imtest0").exists() {
                assert!(Instant::now() < deadline, "ephemeral overlay was not retired");
                thread::sleep(Duration::from_millis(50));
            }
            assert!(CLAIMS.lock().unwrap().is_empty());
        };
        barrier("drained");
        sync_tunnel_runtimes(&[]);
        check_retired();
        barrier("stopped");
        verify(false);
        assert_ne!(index, read_trimmed("/sys/class/net/imtest0/ifindex".into()).unwrap());
        barrier("restarted");
        retire_tunnel_runtime(&check.id);
        check_retired();
        println!("OVERLAY {} {side} verified reuse, source rejection, traffic, restart and cleanup", protocol.as_str());
    }
}

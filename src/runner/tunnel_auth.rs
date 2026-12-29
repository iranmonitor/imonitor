//! Credential boundaries for the built-in OpenSSH and WireGuard adapters.
//! Do not pass secrets in argv, log helper output or trust an unknown SSH host.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};

pub(super) fn validate_ssh(check: &TunnelCheck) -> Result<(), String> {
    let user = check.ssh_username.as_deref().unwrap_or("root");
    if user.is_empty()
        || user.len() > 128
        || user.starts_with('-')
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'$'))
    {
        return Err("Enter a valid SSH account name.".into());
    }
    if !check.outer_remote.as_deref().is_some_and(|s| {
        s.parse::<IpAddr>()
            .is_ok_and(|ip| !ip.is_unspecified() && !ip.is_multicast())
    }) {
        return Err("Managed SSH requires the peer's unicast IP address.".into());
    }
    if check
        .ssh_password
        .as_deref()
        .is_some_and(|s| s.len() > 1024 || s.contains(['\n', '\r', '\0']))
    {
        return Err("Enter a single-line SSH password up to 1024 bytes long.".into());
    }
    Ok(())
}

pub(super) fn validate_wg(check: &TunnelCheck) -> Result<(), String> {
    for (label, key, required) in [
        (
            "WireGuard private key",
            check.wireguard_private_key.as_deref(),
            true,
        ),
        (
            "WireGuard peer public key",
            check.wireguard_peer_public_key.as_deref(),
            true,
        ),
        (
            "WireGuard preshared key",
            check.wireguard_preshared_key.as_deref(),
            false,
        ),
    ] {
        if let Some(key) = key {
            // wg treats an all-zero preshared key as a request to disable it.
            if key.trim().len() != 44
                || !STANDARD
                    .decode(key.trim())
                    .is_ok_and(|b| b.len() == 32 && b.iter().any(|byte| *byte != 0))
            {
                return Err(format!(
                    "{label} must be a nonzero base64-encoded 32-byte key."
                ));
            }
        } else if required {
            return Err(format!(
                "{label} is required for managed WireGuard tunnels."
            ));
        }
    }
    if let Some(psk) = check.wireguard_preshared_key.as_deref() {
        if [
            check.wireguard_private_key.as_deref(),
            check.wireguard_peer_public_key.as_deref(),
        ]
        .into_iter()
        .flatten()
        .any(|key| key.trim() == psk.trim())
        {
            return Err("Generate a separate random WireGuard preshared key.".into());
        }
    }
    let host = check.outer_remote.as_deref().unwrap_or("");
    if let Ok(ip) = host.parse::<IpAddr>() {
        if ip.is_unspecified() || ip.is_multicast() {
            return Err("WireGuard requires a unicast peer address.".into());
        }
    } else if host.len() > 254
        || !host.trim_end_matches('.').split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err("Use a single WireGuard peer IP or DNS name, without a port.".into());
    }
    if let Some(allowed) = check.wireguard_allowed_ips.as_deref() {
        if allowed.contains(['\n', '\r'])
            || !allowed.split(',').all(|item| {
                let mut parts = item.trim().split('/');
                let Some(ip) = parts.next().and_then(|s| s.parse::<IpAddr>().ok()) else {
                    return false;
                };
                let max = if ip.is_ipv4() { 32 } else { 128 };
                parts
                    .next()
                    .map_or(true, |prefix| prefix.parse::<u8>().is_ok_and(|n| n <= max))
                    && parts.next().is_none()
            })
        {
            return Err(
                "WireGuard AllowedIPs must be a comma-separated list of IPs or CIDRs.".into(),
            );
        }
    }
    Ok(())
}

// /run is volatile and writable only by the trusted service account (root).
// Exclusive creation in mode 0600 precedes the very first byte of secret data.
struct SecretFile(PathBuf);

impl SecretFile {
    fn create(text: &str) -> Result<Self, String> {
        Self::under(Path::new("/run"), text)
    }

    fn under(dir: &Path, text: &str) -> Result<Self, String> {
        let path = dir.join(format!("imonitor-{}", crate::util::random_hex(16)?));
        daemons::write_private(&path, text)?;
        Ok(Self(path))
    }
}

impl Drop for SecretFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn wait_for_setup(mut child: Child, message: &str) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(_)) => return Err(message.into()),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("Tunnel setup timed out. {message}"));
            }
        }
    }
}

pub(super) fn sync_wireguard(interface: &str, config: &str) -> Result<(), String> {
    let file = SecretFile::create(config)?;
    // wg can include an unparseable line in stderr, including a secret.
    let child = Command::new("wg")
        .args(["syncconf", interface])
        .arg(&file.0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "Cannot start wg. Install wireguard-tools.")?;
    wait_for_setup(
        child,
        "WireGuard sync failed. Check the interface, peer identity, endpoint and allowed IPs.",
    )
}

fn ssh_args(
    check: &TunnelCheck,
    unit: u16,
    key: Option<&Path>,
    remote: Option<&str>,
) -> Result<Vec<String>, String> {
    validate_ssh(check)?;
    let mut args = string_args(&[
        "-T",
        "-n",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "UpdateHostKeys=no",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ControlPath=none",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "ConnectionAttempts=1",
        "-o",
        "NumberOfPasswordPrompts=1",
        "-o",
        "ServerAliveInterval=5",
        "-o",
        "ServerAliveCountMax=2",
    ]);
    if let Some(path) = std::env::var_os("IMONITOR_SSH_KNOWN_HOSTS") {
        let path = path.to_str().ok_or("Invalid SSH known_hosts path.")?;
        if !Path::new(path).is_absolute()
            || !path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_'))
        {
            return Err(
                "Use an absolute IMONITOR_SSH_KNOWN_HOSTS path without spaces or expansions."
                    .into(),
            );
        }
        args.extend(string_args(&["-o", "GlobalKnownHostsFile=none", "-o"]));
        args.push(format!("UserKnownHostsFile={path}"));
    }
    if remote.is_none() {
        args.extend(string_args(&[
            "-N",
            "-o",
            "ExitOnForwardFailure=yes",
            "-o",
            "Tunnel=point-to-point",
            "-w",
        ]));
        args.push(format!("{unit}:{unit}"));
    }
    if let Some(path) = key {
        args.extend(string_args(&[
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "PreferredAuthentications=publickey",
            "-i",
        ]));
        args.push(path.to_string_lossy().into_owned());
    }
    if key.is_some() || check.ssh_password.as_deref().unwrap_or("").is_empty() {
        args.extend(string_args(&["-o", "BatchMode=yes"]));
    }
    if let Some(local) = check.local_outer.as_deref() {
        args.extend(string_args(&["-b", local]));
    }
    args.push("-p".into());
    args.push(check.transport_port.unwrap_or(22).to_string());
    args.push(format!(
        "{}@{}",
        check.ssh_username.as_deref().unwrap_or("root"),
        check.outer_remote.as_deref().unwrap()
    ));
    if let Some(command) = remote {
        args.push(command.into());
    }
    Ok(args)
}

fn spawn_ssh(
    check: &TunnelCheck,
    unit: u16,
    key: Option<&Path>,
    remote: Option<&str>,
) -> Result<Child, String> {
    let args = ssh_args(check, unit, key, remote)?;
    let Some(password) = check
        .ssh_password
        .as_deref()
        .filter(|s| key.is_none() && !s.is_empty())
    else {
        return spawn_quiet_child("ssh", args);
    };
    // sshpass reads one line from a private pipe. ssh -n cannot consume it.
    let mut child = Command::new("sshpass")
        .args(["-d", "0", "ssh"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "Cannot start sshpass. Install it or select key authentication.")?;
    if !child
        .stdin
        .take()
        .is_some_and(|mut pipe| writeln!(pipe, "{password}").is_ok())
    {
        let _ = child.kill();
        let _ = child.wait();
        return Err("Cannot supply credentials to the SSH helper.".into());
    }
    Ok(child)
}

pub(super) fn start_ssh(
    check: &TunnelCheck,
    interface: &str,
    details: &mut BTreeMap<String, Value>,
) -> Result<ManagedChildren, String> {
    let unit = ssh_tun_unit(interface)?;
    let secret = check
        .ssh_private_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| SecretFile::create(&format!("{s}\n")))
        .transpose()?;
    let key = secret.as_ref().map(|s| s.0.as_path());
    let mut runtime = ManagedChildren::default();
    runtime.push(spawn_ssh(check, unit, key, None)?);
    const HINT: &str =
        "Check the verified SSH host key in known_hosts, account credentials and PermitTunnel.";
    wait_for_interface(interface, check.timeout_ms.clamp(4_000, 15_000))
        .map_err(|_| format!("SSH did not create {interface}. {HINT}"))?;
    if !runtime.is_running() {
        return Err(HINT.into());
    }
    let local = resolved_inner_local_ip(check)?
        .parse::<IpAddr>()
        .map_err(|_| "Invalid SSH inner address.")?;
    let peer = check
        .inner_probe
        .as_deref()
        .and_then(|s| s.parse::<IpAddr>().ok())
        .ok_or("Invalid SSH inner peer address.")?;
    let mtu = check.mtu.map(|n| format!(" mtu {n}")).unwrap_or_default();
    let command = format!(
        "ip link set dev tun{unit}{mtu} up && ip address replace {peer} peer {local} dev tun{unit}"
    );
    wait_for_setup(spawn_ssh(check, unit, key, Some(&command))?, HINT)?;
    details.insert("managed_tunnel_mode".into(), json!("ssh"));
    details.insert("ssh_tun_unit".into(), json!(unit));
    details.insert(
        "ssh_endpoint".into(),
        json!(format!(
            "{}:{}",
            check.outer_remote.as_deref().unwrap(),
            check.transport_port.unwrap_or(22)
        )),
    );
    // Both connections are authenticated. Drop the temporary key now, even if
    // the forwarding child remains alive until the next configuration change.
    Ok(runtime)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(protocol: &str) -> TunnelCheck {
        serde_json::from_value(json!({"id":"test","protocol":protocol,"outer_remote":"192.0.2.2"}))
            .unwrap()
    }

    #[test]
    fn both_ssh_commands_pin_host_keys_and_hide_passwords() {
        let mut check = peer("ssh");
        check.ssh_password = Some("test-only-password".into());
        for command in [None, Some("true")] {
            let args = ssh_args(&check, 1, None, command).unwrap();
            assert!(args.iter().any(|s| s == "StrictHostKeyChecking=yes"));
            assert!(!args
                .iter()
                .any(|s| s.contains("test-only-password") || s.contains("/dev/null")));
        }
        check.ssh_username = Some("-oInvalid".into());
        assert!(validate_ssh(&check).is_err());
    }

    #[test]
    fn wireguard_rejects_disabled_psk_and_config_injection() {
        let mut check = peer("wireguard");
        check.wireguard_peer_public_key = Some(STANDARD.encode([1u8; 32]));
        check.wireguard_private_key = Some(STANDARD.encode([2u8; 32]));
        check.wireguard_allowed_ips = Some("10.1.2.3/32, fd00:1::/64".into());
        assert!(validate_wg(&check).is_ok());
        check.wireguard_preshared_key = Some(STANDARD.encode([0u8; 32]));
        assert!(validate_wg(&check).is_err());
        check.wireguard_preshared_key = Some(STANDARD.encode([3u8; 32]));
        check.wireguard_allowed_ips = Some("10.1.2.3/32\n[Peer]".into());
        assert!(validate_wg(&check).is_err());
        check.wireguard_allowed_ips = None;
        check.outer_remote = Some("host\n[Peer]".into());
        assert!(validate_wg(&check).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn temporary_secrets_are_private_and_removed_on_drop() {
        let file = SecretFile::under(&std::env::temp_dir(), "fixture").unwrap();
        let path = file.0.clone();
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        assert!(daemons::write_private(&path, "second").is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "fixture");
        drop(file);
        assert!(!path.exists());
    }
}

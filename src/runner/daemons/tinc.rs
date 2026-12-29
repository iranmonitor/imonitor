//! tinc 1.1, with two explicitly pinned Ed25519 identities and no legacy keys.
use super::*;

pub(super) fn validate(s: &Spec) -> Result<(), String> {
    if !s.inner.is_ipv4() || !s.peer.is_ipv4() || s.inner == s.peer {
        return Err("tinc requires two distinct inner IPv4 addresses.".into());
    }
    Ok(())
}

fn key_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/')
}

// tinc uses its own unpadded, little-endian base64 representation. Let tincd
// handle the cryptography. Only a single public key can enter a host file.
fn pin(value: &str) -> Result<&str, String> {
    let key = value.strip_suffix('\n').unwrap_or(value);
    if key.len() != 43 || !key.bytes().all(key_char) || key.bytes().all(|c| c == b'A') {
        return Err("Expected a single tinc Ed25519 public key. Re-provision the pair.".into());
    }
    Ok(key)
}

fn check_private_key(value: &str) -> Result<(), String> {
    let mut lines = value.lines();
    let key_line = |s: &str| s.len() == 64 && s.bytes().all(key_char);
    if lines.next() != Some("-----BEGIN ED25519 PRIVATE KEY-----")
        || !lines.next().is_some_and(key_line)
        || !lines.next().is_some_and(key_line)
        || lines.next() != Some("-----END ED25519 PRIVATE KEY-----")
        || lines.next().is_some()
    {
        return Err("Invalid tinc Ed25519 private key file. Use tinc 1.1 to generate a new pair.".into());
    }
    Ok(())
}

pub(super) fn plan(s: &Spec) -> Result<Plan, String> {
    check_private_key(&s.read("ed25519_key.priv")?)?;
    configuration(s, s.read("role")?.trim(), &s.read("own.pub")?, &s.read("peer.pub")?)
}

fn configuration(s: &Spec, role: &str, own: &str, peer: &str) -> Result<Plan, String> {
    let (local_name, peer_name) = if s.server { ("a", "b") } else { ("b", "a") };
    if role != local_name {
        return Err("Install tinc bundle a at the lower outer IPv4 address and b at the higher one.".into());
    }
    let (own, peer) = (pin(own)?, pin(peer)?);
    if own == peer {
        return Err("tinc requires different public keys on the two endpoints.".into());
    }

    // Use a fresh config root for each process. User-provided tinc.conf, host
    // directives, scripts, invitations and legacy RSA keys are never imported.
    // The private key stays in the permission-checked credential directory.
    let mut config = format!(
        "Name = {local_name}
Interface = {interface}
DeviceType = tun
Mode = router
AddressFamily = ipv4
BindToAddress = {local} {listen}
Ed25519PrivateKeyFile = {credentials}/ed25519_key.priv
ExperimentalProtocol = yes
StrictSubnets = yes
TunnelServer = yes
AutoConnect = no
LocalDiscovery = no
Forwarding = off
Broadcast = no
Compression = 0
UPnP = no
MaxTimeout = 60
",
        interface = s.interface, local = s.local, listen = s.listen,
        credentials = s.credentials.display(),
    );
    // Only the high-address side initiates. Both peers bind TCP and UDP.
    if !s.server {
        config.push_str("ConnectTo = a\n");
    }
    let root = s.runtime.display();
    Ok(Plan {
        args: vec![
            "-D".into(), "-c".into(), root.to_string(), format!("--pidfile={root}/tinc.pid"),
        ],
        files: vec![
            ("tinc.conf".into(), config),
            (format!("hosts/{local_name}"), format!(
                "Ed25519PublicKey = {own}\nSubnet = {}/32\nPort = {}\n", s.inner, s.listen,
            )),
            (format!("hosts/{peer_name}"), format!(
                "Ed25519PublicKey = {peer}\nSubnet = {}/32\nAddress = {} {}\nPort = {}\n",
                s.peer, s.remote, s.port, s.port,
            )),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example(server: bool) -> Spec {
        let (a, b) = if server { (1, 2) } else { (2, 1) };
        Spec {
            interface: "tnc0".into(),
            local: Ipv4Addr::new(192, 0, 2, a),
            remote: Ipv4Addr::new(192, 0, 2, b),
            inner: IpAddr::V4(Ipv4Addr::new(10, 201, 0, a)),
            peer: IpAddr::V4(Ipv4Addr::new(10, 201, 0, b)),
            prefix: 30, mtu: 1360, port: 650 + u16::from(b), listen: 650 + u16::from(a),
            server,
            credentials: "/etc/imonitor/peers/tinc/tnc0".into(),
            runtime: "/run/imonitor/test".into(),
        }
    }

    #[test]
    fn mirrored_hosts_have_opposite_pins_and_host_routes() {
        let (a, b) = ("B".repeat(43), "C".repeat(43));
        for (server, role, own, peer) in [(true, "a", &a, &b), (false, "b", &b, &a)] {
            let s = example(server);
            validate(&s).unwrap();
            let p = configuration(&s, role, own, peer).unwrap();
            assert_eq!(p.args, ["-D", "-c", "/run/imonitor/test", "--pidfile=/run/imonitor/test/tinc.pid"]);
            assert_eq!(p.files.len(), 3);
            let conf = &p.files[0].1;
            assert!(conf.contains(&format!("BindToAddress = {} {}\n", s.local, s.listen)));
            assert_eq!(conf.contains("ConnectTo = a\n"), !server);
            for setting in ["ExperimentalProtocol = yes", "StrictSubnets = yes", "TunnelServer = yes",
                "AutoConnect = no", "Forwarding = off", "Compression = 0", "LocalDiscovery = no"] {
                assert!(conf.lines().any(|line| line == setting));
            }
            assert_eq!(p.files[1].0, format!("hosts/{role}"));
            assert!(p.files[1].1.contains(&format!("Ed25519PublicKey = {own}\nSubnet = {}/32\n", s.inner)));
            assert!(p.files[2].1.contains(&format!("Ed25519PublicKey = {peer}\nSubnet = {}/32\n", s.peer)));
            assert!(p.files[2].1.contains(&format!("Address = {} {}\n", s.remote, s.port)));
        }
    }

    #[test]
    fn refuses_wrong_role_weak_pins_and_configuration_smuggling() {
        let mut s = example(true);
        let (a, b) = ("B".repeat(43), "C".repeat(43));
        assert!(configuration(&s, "b", &a, &b).is_err());
        assert!(configuration(&s, "a", &a, &a).is_err());
        for bad in ["A".repeat(43), " ".repeat(43), "D".repeat(42), format!("{b}\nSubnet = 0.0.0.0/0")] {
            assert!(configuration(&s, "a", &a, &bad).is_err());
        }
        let key = format!("-----BEGIN ED25519 PRIVATE KEY-----\n{}\n{}\n-----END ED25519 PRIVATE KEY-----\n",
            "B".repeat(64), "C".repeat(64));
        assert!(check_private_key(&key).is_ok());
        assert!(check_private_key(&key.replace("ED25519", "RSA")).is_err());
        assert!(check_private_key(&format!("{key}extra\n")).is_err());
        s.inner = "::1".parse().unwrap();
        assert!(validate(&s).is_err());
    }
}

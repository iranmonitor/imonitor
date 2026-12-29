//! A direct, two-host Nebula network. No lighthouse, advertised subnets or relay.
use super::*;

pub(super) fn validate(s: &Spec) -> Result<(), String> {
    // Nebula installs a connected route for the network in its certificate.
    // Only allow the two usable addresses of a dedicated IPv4 /30.
    let (IpAddr::V4(local), IpAddr::V4(peer)) = (s.inner, s.peer) else {
        return Err("Nebula pairs require two private IPv4 addresses.".into());
    };
    let a = u32::from(local);
    let b = u32::from(peer);
    if s.prefix != 30 || !local.is_private() || (a ^ b) != 3 || !matches!(a & 3, 1 | 2) {
        return Err("Select the two usable addresses of one private /30 for Nebula.".into());
    }
    if [s.local, s.remote].iter().any(|ip| u32::from(*ip) >> 2 == a >> 2) {
        return Err("Use a Nebula /30 that does not overlap either outer address.".into());
    }
    Ok(())
}

// The credential manifest is local root-controlled metadata. It catches stale or
// swapped files before Nebula creates its route. The daemon itself authenticates
// both ends against the one-use CA and checks the certificate/key pair.
fn check_binding(
    s: &Spec,
    binding: &str,
    ca: &str,
    cert: &str,
    key: &str,
    now: u64,
) -> Result<(), String> {
    let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
    for pem in [ca, cert, key] {
        hash.update(pem.as_bytes());
    }
    let digest: String = hash.finish().as_ref().iter().map(|b| format!("{b:02x}")).collect();
    let mut lines = binding.lines();
    let expected = format!("{} {}/30 {}/30", s.interface, s.inner, s.peer);
    if lines.next() != Some(expected.as_str()) || lines.next() != Some(digest.as_str()) {
        return Err("Nebula credentials differ from the configured pair. Install the matching endpoint bundle.".into());
    }
    let deadline = lines.next().and_then(|line| line.parse::<u64>().ok());
    if !deadline.is_some_and(|end| now < end) || lines.next().is_some() {
        return Err("Renew the Nebula credentials on both endpoints before starting this tunnel.".into());
    }
    Ok(())
}

fn configuration(s: &Spec) -> Value {
    let peer = s.peer.to_string();
    let remote_range = format!("{}/32", s.remote);
    let rule = json!({
        "proto": "any", "port": "any",
        "cidr": format!("{}/32", s.peer),
        "local_cidr": format!("{}/32", s.inner)
    });
    json!({
        "pki": {
            "ca": "ca.crt", "cert": "host.crt", "key": "host.key",
            "disconnect_invalid": true
        },
        "static_host_map": { (peer): [format!("{}:{}", s.remote, s.port)] },
        "lighthouse": {
            "am_lighthouse": false, "hosts": [],
            "remote_allow_list": {
                "0.0.0.0/0": false, "::/0": false, (remote_range): true
            }
        },
        "listen": { "host": s.local.to_string(), "port": s.listen, "send_recv_error": "never" },
        "punchy": { "punch": false, "respond": false },
        "relay": { "am_relay": false, "use_relays": false },
        "sshd": { "enabled": false },
        "tun": {
            "dev": s.interface, "mtu": s.mtu,
            "drop_local_broadcast": true, "drop_multicast": true
        },
        "logging": { "level": "warning" },
        "firewall": {
            "inbound_action": "drop", "outbound_action": "drop",
            "default_local_cidr_any": false,
            "inbound": [rule], "outbound": [rule]
        }
    })
}

pub(super) fn plan(s: &Spec) -> Result<Plan, String> {
    let ca = s.read("ca.crt")?;
    let cert = s.read("host.crt")?;
    let key = s.read("host.key")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "Set the system clock before validating Nebula credentials.")?
        .as_secs();
    check_binding(s, &s.read("binding")?, &ca, &cert, &key, now)?;
    // JSON is a YAML subset. Keep PEMs out of the configuration so that
    // diagnostic config dumps cannot disclose a private key.
    Ok(Plan {
        args: vec!["-config".into(), "nebula.yml".into()],
        files: vec![
            ("ca.crt".into(), ca),
            ("host.crt".into(), cert),
            ("host.key".into(), key),
            ("nebula.yml".into(), configuration(s).to_string()),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> Spec {
        Spec {
            interface: "neb0".into(),
            local: Ipv4Addr::new(192, 0, 2, 1),
            remote: Ipv4Addr::new(192, 0, 2, 2),
            inner: "10.201.0.1".parse().unwrap(),
            peer: "10.201.0.2".parse().unwrap(),
            prefix: 30,
            mtu: 1300,
            port: 4243,
            listen: 4242,
            server: true,
            credentials: PathBuf::new(),
            runtime: PathBuf::new(),
        }
    }

    #[test]
    fn requires_a_dedicated_private_pair() {
        let mut s = pair();
        validate(&s).unwrap();
        std::mem::swap(&mut s.inner, &mut s.peer);
        validate(&s).unwrap();
        for peer in ["10.201.0.0", "10.201.0.3", "10.201.0.6", "fd00::1"] {
            s.peer = peer.parse().unwrap();
            assert!(validate(&s).is_err());
        }
        let mut s = pair();
        s.prefix = 24;
        assert!(validate(&s).is_err());
        s.prefix = 30;
        s.local = Ipv4Addr::new(10, 201, 0, 1);
        assert!(validate(&s).is_err());
    }

    #[test]
    fn allows_only_the_configured_peer_and_binds_the_local_address() {
        let c = configuration(&pair());
        assert_eq!(c["listen"]["host"], "192.0.2.1");
        assert_eq!(c["listen"]["port"], 4242);
        assert_eq!(c["static_host_map"]["10.201.0.2"][0], "192.0.2.2:4243");
        assert_eq!(c["lighthouse"]["remote_allow_list"]["192.0.2.2/32"], true);
        assert_eq!(c["lighthouse"]["remote_allow_list"]["0.0.0.0/0"], false);
        assert_eq!(c["pki"]["disconnect_invalid"], true);
        for direction in ["inbound", "outbound"] {
            assert_eq!(c["firewall"][direction][0]["cidr"], "10.201.0.2/32");
            assert_eq!(c["firewall"][direction][0]["local_cidr"], "10.201.0.1/32");
        }
    }

    #[test]
    fn rejects_swapped_expired_and_partial_bundles_without_printing_content() {
        let manifest = "neb0 10.201.0.1/30 10.201.0.2/30\nba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n42\n";
        let mut s = pair();
        check_binding(&s, manifest, "a", "b", "c", 41).unwrap();
        assert!(check_binding(&s, manifest, "a", "b", "c", 42).is_err());
        let error = check_binding(&s, manifest, "a", "b", "private-material", 41).unwrap_err();
        assert!(!error.contains("private-material"));
        assert!(check_binding(&s, "", "a", "b", "c", 41).is_err());
        std::mem::swap(&mut s.inner, &mut s.peer);
        assert!(check_binding(&s, manifest, "a", "b", "c", 41).is_err());
    }
}

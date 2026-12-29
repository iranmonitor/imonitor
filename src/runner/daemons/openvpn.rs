//! OpenVPN 2.6+ in two-peer TLS mode. The supervisor owns the IP configuration.
use super::*;

pub(super) fn validate(s: &Spec) -> Result<(), String> {
    // Linux OpenVPN allocates a dynamic interface when given a bare "tun".
    if matches!(s.interface.as_str(), "tun" | "tap" | "null") {
        return Err("Choose an explicit OpenVPN device name such as ovpn0.".into());
    }
    if !s.inner.is_ipv4() || !s.peer.is_ipv4() {
        return Err("This OpenVPN adapter requires two IPv4 inner addresses.".into());
    }
    Ok(())
}

pub(super) fn plan(s: &Spec) -> Result<Plan, String> {
    let role = s.read("role")?;
    let pin = s.read("peer.sha256")?;
    let config = configuration(s, role.trim(), pin.trim())?;
    // Validate metadata and permissions through Spec::read. Never accept
    // administrator-supplied OpenVPN directives, scripts or plugin paths.
    let mut files = vec![("link.conf".to_owned(), config)];
    for name in ["ca.crt", "node.crt", "node.key", "control.key"] {
        files.push((name.to_owned(), s.read(name)?));
    }
    Ok(Plan {
        args: vec!["--config".into(), "link.conf".into()],
        files,
    })
}

fn configuration(s: &Spec, role: &str, pin: &str) -> Result<String, String> {
    let (local_role, peer_role, tls) = if s.server {
        ("server", "client", "tls-server\ndh none")
    } else {
        ("client", "server", "tls-client")
    };
    if role != local_role {
        return Err("OpenVPN credential role mismatch. Install bundle a at the lower outer IPv4 address and b at the higher one.".into());
    }
    if pin.len() != 95 || !pin.bytes().enumerate().all(|(i, c)| {
        if i % 3 == 2 { c == b':' } else { c.is_ascii_hexdigit() }
    }) {
        return Err("OpenVPN requires the SHA-256 fingerprint of the opposite leaf certificate.".into());
    }

    // Keep the CA alongside the pin. With a pin alone OpenVPN can skip
    // certificate-chain validation, including expiry checks.
    Ok(format!(
        "mode p2p
dev-type tun
dev {interface}
disable-dco
tun-mtu {mtu}
proto udp4
local {local}
lport {listen}
remote {remote} {port}
ifconfig-noexec
route-noexec
script-security 0
{tls}
tls-version-min 1.3
tls-crypt control.key
ca ca.crt
cert node.crt
key node.key
remote-cert-tls {peer_role}
verify-x509-name imonitor-{peer_role} name
peer-fingerprint {pin}
data-ciphers AES-256-GCM:AES-128-GCM
allow-compression no
persist-key
persist-tun
ping 10
ping-restart 60
reneg-sec 3600
verb 2
",
        interface = s.interface,
        mtu = s.mtu,
        local = s.local,
        remote = s.remote,
        listen = s.listen,
        port = s.port,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(server: bool) -> Spec {
        let (a, b) = if server { (1, 2) } else { (2, 1) };
        Spec {
            interface: "ovpn0".into(),
            local: Ipv4Addr::new(192, 0, 2, a),
            remote: Ipv4Addr::new(192, 0, 2, b),
            inner: IpAddr::V4(Ipv4Addr::new(10, 201, 0, a)),
            peer: IpAddr::V4(Ipv4Addr::new(10, 201, 0, b)),
            prefix: 30,
            mtu: 1360,
            port: 1190 + u16::from(b),
            listen: 1190 + u16::from(a),
            server,
            credentials: PathBuf::new(),
            runtime: PathBuf::new(),
        }
    }

    #[test]
    fn pins_both_peers_and_does_not_accept_pushed_routes() {
        for (server, role, peer, binding) in [
            (true, "server", "client", "local 192.0.2.1\nlport 1191\nremote 192.0.2.2 1192"),
            (false, "client", "server", "local 192.0.2.2\nlport 1192\nremote 192.0.2.1 1191"),
        ] {
            let s = spec(server);
            validate(&s).unwrap();
            let pin = ["A7"; 32].join(":");
            let conf = configuration(&s, role, &pin).unwrap();
            assert!(conf.contains(binding));
            assert!(conf.contains(&format!("tls-{role}\n")));
            assert_eq!(conf.contains("dh none"), server);
            for directive in [
                "ca ca.crt", "tls-crypt control.key", "ifconfig-noexec",
                "route-noexec", "script-security 0", "tun-mtu 1360",
                "tls-version-min 1.3", "allow-compression no",
                &format!("remote-cert-tls {peer}"),
                &format!("verify-x509-name imonitor-{peer} name"),
                &format!("peer-fingerprint {pin}"),
            ] {
                assert!(conf.lines().any(|line| line == directive));
            }
            assert!(!conf.lines().any(|l| matches!(l, "pull" | "float" | "client" | "daemon")));
            assert!(configuration(&s, peer, &pin).is_err());
        }
    }

    #[test]
    fn rejects_ambiguous_device_and_malformed_pin() {
        let mut s = spec(true);
        let pin = ["FF"; 32].join(":");
        for invalid in ["", "FF:FF", &pin.replace(':', "-"), &pin.replacen('F', "\n", 1)] {
            assert!(configuration(&s, "server", invalid).is_err());
        }
        s.interface = "tun".into();
        assert!(validate(&s).is_err());
    }
}

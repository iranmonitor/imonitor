//! Save-time tunnel presets. Store only the effective settings. Old clients and
//! existing deployments never acquire a policy or a new key by inference.
use crate::config::{EspCipher, EspKeyDerivation, TunnelCheck, TunnelProtocol as Protocol};
use serde_json::{json, Value};
use std::net::IpAddr;

pub const PROTOCOLS: &[Protocol] = &[
    Protocol::Wireguard,
    Protocol::Openvpn,
    Protocol::Fastd,
    Protocol::Nebula,
    Protocol::Tinc,
    Protocol::Yggdrasil,
    Protocol::Esp,
    Protocol::Ssh,
    Protocol::ReverseSsh,
    Protocol::Gre,
    Protocol::Gretap,
    Protocol::Vxlan,
    Protocol::Geneve,
    Protocol::Ipv4IpInIp,
    Protocol::Ipip,
    Protocol::Ipv6Encapsulation,
    Protocol::Etherip,
    Protocol::Encap,
    Protocol::L2tp,
    Protocol::Tun,
];

struct Performance {
    id: &'static str,
    title: &'static str,
    description: &'static str,
    mtu: u16,
    lanes: u8,
    interval: u64,
    timeout: u64,
}

impl Performance {
    fn mtu_for(&self, protocol: Protocol) -> u16 {
        // Allow more headroom for authenticated overlays and stream framing.
        // This is an explicit preset, never a claim of measured path MTU.
        if protocol.is_daemon()
            || matches!(
                protocol,
                Protocol::Esp | Protocol::Ssh | Protocol::ReverseSsh | Protocol::Tun
            )
        {
            self.mtu.saturating_sub(40).max(1280)
        } else {
            self.mtu
        }
    }

    fn lanes_for(&self, check: &TunnelCheck) -> Option<u8> {
        if check.protocol == Protocol::Tun
            && check.tun_transport.as_deref().is_some_and(|t| {
                ["tcp", "icmp"]
                    .iter()
                    .any(|x| x.eq_ignore_ascii_case(t.trim()))
            })
        {
            Some(self.lanes)
        } else {
            None
        }
    }
}

const PERFORMANCE: &[Performance] = &[
    Performance { id: "balanced", title: "Balanced",
        description: "Recommended starting point for ordinary links. One stream lane and moderate packet sizes.",
        mtu: 1400, lanes: 1, interval: 60, timeout: 3000 },
    Performance { id: "low_latency", title: "Low latency",
        description: "Smaller packets and one lane for ordered interactive traffic. Checks run more often.",
        mtu: 1320, lanes: 1, interval: 15, timeout: 2000 },
    Performance { id: "high_throughput", title: "High throughput",
        description: "Larger packets and four native TCP or ICMP lanes. Match both ends and check for packet reordering.",
        mtu: 1420, lanes: 4, interval: 60, timeout: 4000 },
    Performance { id: "low_resource", title: "Low resource usage",
        description: "One stream lane and fewer probes. Expect slower outage detection.",
        mtu: 1400, lanes: 1, interval: 180, timeout: 3000 },
    Performance { id: "high_stability", title: "High stability",
        description: "Conservative packet size, one lane and a longer timeout for variable paths.",
        mtu: 1280, lanes: 1, interval: 30, timeout: 8000 },
];

const SECURITY: &[(&str, &str, &str)] = &[
    ("standard", "Standard", "Require an authenticated encrypted transport and its supported peer credentials."),
    ("enhanced", "Enhanced", "Also require explicit inner and outer IP pairs and a source interface. SSH must use a key. WireGuard cannot accept default routes."),
    ("strict", "Strict", "Also restrict listener ports and speed-test credentials. WireGuard requires a separate preshared key and a single peer host route."),
    ("custom", "Custom", "Validate the chosen protocol directly. Plain transports still need protection from a trusted network or separate encrypted layer."),
];

pub fn catalog() -> Value {
    let mut performance = PERFORMANCE
        .iter()
        .map(|p| {
            json!({
                "id": p.id, "title": p.title, "description": p.description,
                "interval_secs": p.interval, "timeout_ms": p.timeout, "tun_lanes": p.lanes,
                "mtu": p.mtu, "overlay_mtu": p.mtu_for(Protocol::Openvpn)
            })
        })
        .collect::<Vec<_>>();
    performance.push(json!({"id":"custom", "title":"Custom", "description":"Keep the supplied packet and monitoring settings."}));
    let security = SECURITY
        .iter()
        .map(|(id, title, description)| {
            json!({
                "id": id, "title":title, "description":description
            })
        })
        .collect::<Vec<_>>();
    json!({"performance": performance, "security": security})
}

fn supported_security(protocol: Protocol) -> &'static [&'static str] {
    match protocol {
        Protocol::Wireguard
        | Protocol::Openvpn
        | Protocol::Fastd
        | Protocol::Nebula
        | Protocol::Tinc
        | Protocol::Yggdrasil => &["standard", "enhanced", "strict", "custom"],
        Protocol::Ssh | Protocol::Esp => &["standard", "enhanced", "custom"],
        _ => &["custom"],
    }
}

fn executable(name: &str) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        [
            "/usr/sbin",
            "/usr/bin",
            "/sbin",
            "/bin",
            "/usr/local/bin",
            "/usr/local/sbin",
        ]
        .iter()
        .any(|dir| {
            std::path::Path::new(dir)
                .join(name)
                .metadata()
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
    }
    #[cfg(not(unix))]
    {
        let _ = name;
        false
    }
}

fn capability(p: Protocol) -> Value {
    use Protocol::*;
    let (title, description, requirements, port, authentication) = match p {
        Wireguard => (
            "WireGuard",
            "Encrypted, routed IP tunnel with automatic session rekeying.",
            "WireGuard kernel support and wg. Exchange public keys.",
            Some(51820),
            "Peer public key and optional preshared key",
        ),
        Openvpn => (
            "OpenVPN",
            "Encrypted point-to-point VPN over UDP.",
            "OpenVPN 2.6+, TUN, IPv4 /30 and matching peer certificate bundles.",
            Some(1194),
            "Mutual TLS",
        ),
        Fastd => (
            "fastd",
            "A pair of encrypted TUN peers over UDP.",
            "fastd 22+, TUN, IPv4 /30 and paired keys.",
            Some(10000),
            "Pinned peer key",
        ),
        Nebula => (
            "Nebula",
            "Certificate-authenticated overlay over UDP.",
            "Nebula 1.9+, TUN, IPv4 /30 and matching CA bundles.",
            Some(4242),
            "CA-signed peer identity",
        ),
        Tinc => (
            "tinc",
            "A routed overlay using TCP and UDP.",
            "tinc 1.1 with SPTPS, TUN, IPv4 /30 and paired keys.",
            Some(655),
            "SPTPS with Ed25519 peer keys",
        ),
        Yggdrasil => (
            "Yggdrasil",
            "Encrypted overlay with key-derived IPv6 addresses.",
            "Yggdrasil 0.5.x, TUN, IPv4 outer and key-derived IPv6 inner endpoints.",
            Some(9443),
            "TLS and pinned peer keys",
        ),
        Esp => (
            "ESP",
            "IPsec with manually coordinated secrets.",
            "Linux XFRM, IP protocol 50, HKDF and matching shared secret.",
            None,
            "AES-CBC with HMAC-SHA256 for new managed peers",
        ),
        Ssh => (
            "SSH",
            "Initiate an encrypted point-to-point OpenSSH tunnel.",
            "OpenSSH, verified known_hosts entry, PermitTunnel and TUN support.",
            Some(22),
            "Verified server key and client authentication",
        ),
        ReverseSsh => (
            "Reverse SSH",
            "Receive a tunnel initiated by the other SSH endpoint.",
            "An independently secured sshd with PermitTunnel enabled.",
            Some(22),
            "External SSH server policy",
        ),
        Gre => (
            "GRE",
            "Route IP packets across a shared network.",
            "Linux GRE and IP protocol 47.",
            None,
            "None",
        ),
        Gretap => (
            "GRETAP",
            "Carry Ethernet frames over GRE.",
            "Linux GRETAP and IP protocol 47.",
            None,
            "None",
        ),
        Vxlan => (
            "VXLAN",
            "Connect Ethernet segments over UDP.",
            "Linux VXLAN and matching VNI.",
            Some(4789),
            "None",
        ),
        Geneve => (
            "GENEVE",
            "Carry Ethernet traffic over a routed UDP overlay.",
            "Linux GENEVE, matching VNI and correct source route.",
            Some(6081),
            "None",
        ),
        Ipv4IpInIp | Ipip => (
            if p == Ipip { "IPIP" } else { "IPv4 in IP" },
            "Encapsulate IPv4 packets directly.",
            "Linux IPIP and IP protocol 4.",
            None,
            "None",
        ),
        Ipv6Encapsulation => (
            "SIT",
            "Carry IPv6 across an IPv4 network.",
            "Linux SIT and IP protocol 41.",
            None,
            "None",
        ),
        Etherip => (
            "EtherIP",
            "Observe an existing Ethernet tunnel.",
            "Externally managed interface. Linux lacks native EtherIP setup.",
            None,
            "External policy",
        ),
        Encap => (
            "GUE",
            "Carry IPv4 in UDP using kernel encapsulation.",
            "Linux IPIP with GUE and IPv4 endpoints.",
            Some(5555),
            "None",
        ),
        L2tp => (
            "L2TP",
            "Connect two layer-2 sessions over UDP or IP.",
            "Linux L2TPv3 and mirrored session and tunnel identifiers.",
            Some(1701),
            "None",
        ),
        Tun => (
            "TUN",
            "Carry IP over a native TCP helper, UDP or ICMP.",
            "Linux TUN. UDP needs socat. IPv4 ICMP needs ptunnel-ng.",
            None,
            "No authenticated encryption",
        ),
    };
    let encrypted = matches!(p, ReverseSsh) || supported_security(p).contains(&"standard");
    let warning = match p {
        Esp => Some("No automatic rekeying or forward secrecy. Never recreate legacy static AES-GCM associations."),
        ReverseSsh => Some("Verify client identity and restrict tunnel access in the external SSH server."),
        Etherip => Some("Observation only. Security depends on the external interface."),
        _ if !encrypted => Some("No authenticated encryption. Use only on a trusted or separately encrypted path."),
        _ => None,
    };
    let mut controls = vec!["interval_secs", "timeout_ms"];
    if p != Etherip {
        controls.push("mtu");
    }
    if matches!(
        p,
        Gre | Gretap | Vxlan | Geneve | Ipv4IpInIp | Ipip | Ipv6Encapsulation | Encap
    ) {
        controls.extend(["ttl", "traffic_class"]);
    }
    if matches!(p, Vxlan | Geneve) {
        controls.push("vni");
    }
    if p == Tun {
        controls.extend(["tun_transport", "tun_lanes"]);
    }
    if p == Esp {
        controls.push("esp_watchdog");
    }
    if p == Wireguard {
        controls.extend(["wireguard_allowed_ips", "wireguard_preshared_key"]);
    }
    let mut missing_tools = Vec::new();
    for tool in ["ip", "ping"] {
        if !executable(tool) {
            missing_tools.push(tool);
        }
    }
    if p.is_daemon() {
        if !crate::runner::daemon_installed(p) {
            missing_tools.push(if p == Tinc { "tincd" } else { p.as_str() });
        }
    } else if let Some(tool) = match p {
        Wireguard => Some("wg"),
        Ssh => Some("ssh"),
        ReverseSsh => Some("sshd"),
        _ => None,
    } {
        if !executable(tool) {
            missing_tools.push(tool);
        }
    }
    let local_ready = cfg!(target_os = "linux") && missing_tools.is_empty() && p != Etherip;
    json!({
        "id":p.as_str(), "title":title, "description":description, "managed":p != Etherip,
        "encrypted":encrypted, "authentication":authentication, "requirements":requirements,
        "security_profiles":supported_security(p), "controls":controls, "warning":warning,
        "default_port":port, "missing_tools":missing_tools, "local_ready":local_ready,
    })
}

pub fn protocols() -> Value {
    Value::Array(PROTOCOLS.iter().copied().map(capability).collect())
}

fn observed(check: &TunnelCheck) -> bool {
    !check.auto_create_interface || (check.protocol == Protocol::Esp && !check.esp_watchdog)
}

pub fn performance_name(check: &TunnelCheck) -> &'static str {
    if observed(check) {
        return "custom";
    }
    PERFORMANCE
        .iter()
        .find(|p| {
            check.mtu == Some(p.mtu_for(check.protocol))
                && check.interval_secs == p.interval
                && check.timeout_ms == p.timeout
                && check.tun_lanes == p.lanes_for(check)
        })
        .map_or("custom", |p| p.id)
}

fn specific_address(value: Option<&str>) -> Result<IpAddr, String> {
    value
        .and_then(|s| s.parse::<IpAddr>().ok())
        .filter(|ip| {
            !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && !matches!(ip, IpAddr::V4(v4) if v4.is_broadcast() || v4.octets()[0] == 0)
                && !matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some())
        })
        .ok_or_else(|| {
            "Enhanced and strict profiles require explicit unicast inner and outer IP pairs.".into()
        })
}

fn verify_security(check: &TunnelCheck, policy: &str) -> Result<(), String> {
    if policy == "custom" {
        return Ok(());
    }
    if !supported_security(check.protocol).contains(&policy) {
        return Err("This protocol cannot enforce the selected security policy. Choose an authenticated transport or review Custom.".into());
    }
    if check.protocol == Protocol::Esp
        && (check.esp_cipher != EspCipher::AesCbcHmacSha256
            || check.esp_key_derivation != EspKeyDerivation::HkdfSha256)
    {
        return Err("Coordinate a migration to ESP AES-CBC/HMAC-SHA256 with HKDF and a fresh secret on both peers first.".into());
    }
    if policy == "standard" {
        return Ok(());
    }
    let local = specific_address(check.local_outer.as_deref())?;
    let remote = specific_address(check.outer_remote.as_deref())?;
    let inner = specific_address(
        check
            .inner_local_cidr
            .as_deref()
            .and_then(|s| s.split('/').next()),
    )?;
    let peer = specific_address(check.inner_probe.as_deref())?;
    if remote == local
        || remote.is_ipv4() != local.is_ipv4()
        || peer == inner
        || peer.is_ipv4() != inner.is_ipv4()
        || [local, remote]
            .iter()
            .any(|outer| *outer == peer || *outer == inner)
    {
        return Err("Use distinct inner and outer addresses. Both ends of each pair must share an address family.".into());
    }
    if check
        .source_interface
        .as_deref()
        .unwrap_or("")
        .trim()
        .is_empty()
        || check.source_interface == check.interface
    {
        return Err("Select a source interface separate from the tunnel interface.".into());
    }
    if check.protocol == Protocol::Ssh
        && (check.ssh_password.is_some()
            || check
                .ssh_private_key
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty())
    {
        return Err("Enhanced SSH requires a private key and no password.".into());
    }
    if check.protocol == Protocol::Wireguard {
        let allowed = check.wireguard_allowed_ips.as_deref().unwrap_or("");
        if allowed.trim().is_empty()
            || allowed.split(',').any(|cidr| {
                cidr.trim()
                    .split_once('/')
                    .and_then(|(_, bits)| bits.parse::<u8>().ok())
                    == Some(0)
            })
        {
            return Err("Restrict WireGuard AllowedIPs to the peer and required subnets. Default routes are not allowed.".into());
        }
        if policy == "strict" {
            let host = format!("{peer}/{}", if peer.is_ipv4() { 32 } else { 128 });
            if allowed.trim() != host || check.wireguard_preshared_key.is_none() {
                return Err(format!("Strict WireGuard requires a separate preshared key and only {host} in AllowedIPs."));
            }
        }
    }
    if policy == "strict" {
        let port = check.listen_port.or(check.transport_port).or_else(|| {
            capability(check.protocol)["default_port"]
                .as_u64()
                .map(|n| n as u16)
        });
        if !matches!(port, Some(1024..=65535)) {
            return Err("Choose an explicit unprivileged listener port from 1024 to 65535.".into());
        }
        if let Some(token) = &check.speedtest_token {
            if token.trim().len() < 32
                || check.speedtest_port < 1024
                || Some(check.speedtest_port) == port
            {
                return Err("Strict testing requires a separate unprivileged port and a random token of at least 32 characters.".into());
            }
        }
    }
    Ok(())
}

/// Save-time policy checks precede any mutation. The caller must then run the
/// normal protocol and speed-test validators before touching the live tunnel.
pub fn apply(check: &mut TunnelCheck, performance: &str, security: &str) -> Result<(), String> {
    let performance = match performance.trim() {
        "" => "custom",
        "recommended" => "balanced",
        s => s,
    };
    let security = match security.trim() {
        "" => "custom",
        s => s,
    };
    if observed(check) && (performance != "custom" || security != "custom") {
        return Err(
            "Observation cannot apply tunnel settings. Select Custom for both profiles.".into(),
        );
    }
    verify_security(check, security)?;
    if performance == "custom" {
        return Ok(());
    }
    let p = PERFORMANCE
        .iter()
        .find(|p| p.id == performance)
        .ok_or_else(|| "Unknown tunnel performance profile.".to_string())?;
    check.mtu = Some(p.mtu_for(check.protocol));
    check.interval_secs = p.interval;
    check.timeout_ms = p.timeout;
    if let Some(lanes) = p.lanes_for(check) {
        check.tun_lanes = Some(lanes);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(protocol: Protocol) -> TunnelCheck {
        serde_json::from_value(json!({
            "id":"profile-test", "protocol":protocol, "interface":"imtest",
            "local_outer":"192.0.2.1", "outer_remote":"192.0.2.2", "source_interface":"underlay0",
            "inner_local_cidr":"10.1.0.1/30", "inner_probe":"10.1.0.2"
        }))
        .unwrap()
    }

    #[test]
    fn catalog_matches_every_parser_id_and_policy() {
        let entries = protocols();
        let entries = entries.as_array().unwrap();
        let mut ids = std::collections::BTreeSet::new();
        for item in entries {
            let id = item["id"].as_str().unwrap();
            assert!(ids.insert(id));
            let p = Protocol::from_str(id).unwrap();
            assert_eq!(p.as_str(), id);
            assert_eq!(item["security_profiles"], json!(supported_security(p)));
            assert_eq!(item["managed"].as_bool().unwrap(), p != Protocol::Etherip);
            assert!(!item["description"].as_str().unwrap().is_empty());
            if item["encrypted"] == false {
                assert_eq!(item["security_profiles"], json!(["custom"]));
                assert!(item["warning"].is_string());
            }
        }
        assert_eq!(entries.len(), 20);
        assert_eq!(catalog()["performance"].as_array().unwrap().len(), 6);
        assert_eq!(catalog()["security"].as_array().unwrap().len(), 4);
    }

    #[test]
    fn presets_round_trip_and_respect_transport_controls() {
        for &protocol in PROTOCOLS {
            if protocol == Protocol::Etherip {
                continue;
            }
            for p in PERFORMANCE {
                let mut check = sample(protocol);
                apply(&mut check, p.id, "custom").unwrap();
                assert_eq!(performance_name(&check), p.id);
                assert!(matches!(check.mtu, Some(1280..=1420)));
                assert_eq!(check.tun_lanes, None);
                assert_eq!(check.ttl, None);
                assert_eq!(check.traffic_class, None);
                check.timeout_ms += 1;
                assert_eq!(performance_name(&check), "custom");
            }
        }
        for transport in ["tcp", "icmp"] {
            let mut check = sample(Protocol::Tun);
            check.tun_transport = Some(transport.into());
            apply(&mut check, "high_throughput", "custom").unwrap();
            assert_eq!(check.tun_lanes, Some(4));
            assert_eq!(performance_name(&check), "high_throughput");
            apply(&mut check, "low_latency", "custom").unwrap();
            assert_eq!(check.tun_lanes, Some(1));
        }
    }

    #[test]
    fn no_implicit_changes_to_existing_tunnels_or_observation() {
        let mut check = sample(Protocol::Esp);
        check.esp_watchdog = false;
        check.mtu = Some(1337);
        let before = serde_json::to_value(&check).unwrap();
        apply(&mut check, "", "").unwrap();
        assert!(apply(&mut check, "balanced", "standard").is_err());
        assert_eq!(before, serde_json::to_value(&check).unwrap());
        check.esp_watchdog = true;
        assert!(apply(&mut check, "low_latency", "standard").is_err());
        assert_eq!(check.mtu, Some(1337));
        check.esp_cipher = EspCipher::AesCbcHmacSha256;
        check.esp_key_derivation = EspKeyDerivation::HkdfSha256;
        apply(&mut check, "balanced", "enhanced").unwrap();
        assert!(apply(&mut check, "balanced", "strict").is_err());
        check.auto_create_interface = false;
        assert!(apply(&mut check, "balanced", "custom").is_err());
    }

    #[test]
    fn security_policy_rejects_downgrades_and_non_unicast_outer_addresses() {
        for p in [
            Protocol::Vxlan,
            Protocol::Gre,
            Protocol::Tun,
            Protocol::ReverseSsh,
        ] {
            assert!(apply(&mut sample(p), "custom", "standard").is_err());
        }
        let mut check = sample(Protocol::Openvpn);
        apply(&mut check, "recommended", "strict").unwrap();
        assert_eq!(performance_name(&check), "balanced");
        check.listen_port = Some(22);
        assert!(apply(&mut check, "balanced", "strict").is_err());
        check.local_outer = Some("::ffff:127.0.0.1".into());
        assert!(apply(&mut check, "balanced", "enhanced").is_err());
        assert!(apply(&mut check, "unknown", "custom").is_err());
        assert!(apply(&mut check, "balanced", "unknown").is_err());
    }

    #[test]
    fn strict_wireguard_requires_a_specific_peer_and_separate_psk() {
        let mut check = sample(Protocol::Wireguard);
        check.wireguard_allowed_ips = Some("0.0.0.0/0".into());
        assert!(apply(&mut check, "custom", "enhanced").is_err());
        check.wireguard_allowed_ips = Some("10.1.0.2/32".into());
        apply(&mut check, "custom", "enhanced").unwrap();
        assert!(apply(&mut check, "custom", "strict").is_err());
        check.wireguard_preshared_key = Some("supplied".into());
        apply(&mut check, "custom", "strict").unwrap();
        check.wireguard_allowed_ips = Some("10.1.0.2/32,10.2.0.0/24".into());
        assert!(apply(&mut check, "custom", "strict").is_err());
    }
}

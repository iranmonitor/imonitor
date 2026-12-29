//! A private Yggdrasil pair. Disable discovery and the admin socket explicitly,
//! since both default to enabled in the upstream daemon.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::net::Ipv6Addr;

pub(super) fn validate(s: &Spec) -> Result<(), String> {
    if matches!(s.interface.as_str(), "auto" | "none" | "dummy") {
        return Err("Choose an explicit Yggdrasil TUN name, such as ygg0.".into());
    }
    let is_node = |ip| matches!(ip, IpAddr::V6(addr) if addr.octets()[0] == 2);
    if !is_node(s.inner) || !is_node(s.peer) || s.prefix != 7 || s.inner == s.peer {
        return Err("Use the two generated Yggdrasil IPv6 node addresses and a /7 local prefix. Run scripts/provision-yggdrasil.sh to generate a pair.".into());
    }
    Ok(())
}

// This is the public address encoding in yggdrasil-go/src/address.AddrForKey.
// Check both addresses before launch. The daemon owns its TUN and assigns a /7
// itself, so a manually chosen inner IP would never measure this peer.
fn node_address(key: &[u8; 32]) -> Result<IpAddr, String> {
    let bit = |i: usize| (key[i / 8] >> (7 - i % 8)) & 1;
    let leading = (0..=143).find(|&i| bit(i) != 0)
        .ok_or_else(|| "Invalid Yggdrasil identity. Generate a new key pair.".to_string())?;
    let mut addr = [0u8; 16];
    addr[0] = 2;
    addr[1] = leading as u8;
    for i in 0..112 {
        addr[2 + i / 8] |= (1 ^ bit(leading + 1 + i)) << (7 - i % 8);
    }
    Ok(IpAddr::V6(Ipv6Addr::from(addr)))
}

fn local_key(pem: &str) -> Result<[u8; 32], String> {
    let invalid = || "Expected a Yggdrasil Ed25519 PKCS#8 identity in node.key.".to_string();
    let encoded = pem.trim().strip_prefix("-----BEGIN PRIVATE KEY-----")
        .and_then(|v| v.strip_suffix("-----END PRIVATE KEY-----"))
        .ok_or_else(invalid)?;
    let der = STANDARD.decode(encoded.split_ascii_whitespace().collect::<String>())
        .map_err(|_| invalid())?;
    // Go exports PKCS#8 v1, whose public key must be derived from the seed.
    let pair = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der).map_err(|_| invalid())?;
    pair.public_key().as_ref().try_into().map_err(|_| invalid())
}

fn peer_key(pin: &str) -> Result<[u8; 32], String> {
    let invalid = || "Expected exactly one 64-digit Yggdrasil public key in peer.pub.".to_string();
    if pin.len() != 64 || !pin.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid());
    }
    let mut key = [0u8; 32];
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&pin[2 * i..2 * i + 2], 16).map_err(|_| invalid())?;
    }
    Ok(key)
}

fn config(s: &Spec, own: &[u8; 32], pin: &str) -> Result<Value, String> {
    let peer = peer_key(pin)?;
    if own == &peer || s.inner != node_address(own)? || s.peer != node_address(&peer)? {
        return Err("Yggdrasil addresses do not match the provisioned identities. Check the endpoint directories and use the generated local and peer addresses.".into());
    }
    let mut listeners = Vec::new();
    let mut peers = Vec::new();
    if s.server {
        listeners.push(format!("tls://{}:{}", s.local, s.listen));
    } else {
        peers.push(format!("tls://{}:{}?key={pin}", s.remote, s.port));
    }
    // AllowedPublicKeys applies only to inbound peerings. The client must
    // also pin its outbound link via the URI's key parameter.
    Ok(json!({
        "PrivateKeyPath": s.runtime.join("node.key"),
        "AdminListen": "none",
        "NodeInfoPrivacy": true,
        "MulticastInterfaces": [],
        "InterfacePeers": {},
        "AllowedPublicKeys": [pin],
        "Listen": listeners,
        "Peers": peers,
        "IfName": s.interface,
        "IfMTU": s.mtu
    }))
}

pub(super) fn plan(s: &Spec) -> Result<Plan, String> {
    let identity = s.read("node.key")?;
    let own = local_key(&identity)?;
    let cfg = config(s, &own, s.read("peer.pub")?.trim())?;
    Ok(Plan {
        args: vec!["-useconffile".into(), "node.json".into(), "-loglevel".into(), "warn".into()],
        files: vec![("node.json".into(), cfg.to_string()), ("node.key".into(), identity)],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::process::{Command, Stdio};

    // The first two Ed25519 public test vectors from RFC 8032.
    const A: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const B: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";

    fn endpoint() -> Spec {
        Spec {
            interface: "ygg0".into(),
            local: Ipv4Addr::new(192, 0, 2, 1),
            remote: Ipv4Addr::new(192, 0, 2, 2),
            inner: "200:514a:cffc:fa9d:ea90:5568:258:6d37".parse().unwrap(),
            peer: "202:15ff:41e0:bde3:b52b:6a47:aac5:9724".parse().unwrap(),
            prefix: 7,
            mtu: 1360,
            port: 9443,
            listen: 9443,
            server: true,
            credentials: "/etc/imonitor/peers/yggdrasil/ygg0".into(),
            runtime: "/run/imonitor/fixture".into(),
        }
    }

    #[test]
    fn both_directions_pin_identity_and_disable_discovery() {
        let mut s = endpoint();
        validate(&s).unwrap();
        let server = config(&s, &peer_key(A).unwrap(), B).unwrap();
        assert_eq!(server["Listen"], json!(["tls://192.0.2.1:9443"]));
        assert_eq!(server["Peers"], json!([]));
        assert_eq!(server["AllowedPublicKeys"], json!([B]));
        std::mem::swap(&mut s.local, &mut s.remote);
        std::mem::swap(&mut s.inner, &mut s.peer);
        s.server = false;
        let client = config(&s, &peer_key(B).unwrap(), A).unwrap();
        assert_eq!(client["Listen"], json!([]));
        assert_eq!(client["Peers"], json!([format!("tls://192.0.2.1:9443?key={A}")]));
        for cfg in [server, client] {
            assert_eq!(cfg["AdminListen"], "none");
            assert_eq!(cfg["MulticastInterfaces"], json!([]));
            assert_eq!(cfg["IfName"], "ygg0");
            assert_eq!(cfg["IfMTU"], 1360);
            assert_eq!(cfg["PrivateKeyPath"], json!(s.runtime.join("node.key")));
            assert!(cfg.get("PrivateKey").is_none());
        }
    }

    #[test]
    fn rejects_swapped_addresses_malformed_keys_and_implicit_devices() {
        let mut s = endpoint();
        assert!(config(&s, &peer_key(B).unwrap(), A).is_err());
        assert!(config(&s, &peer_key(A).unwrap(), A).is_err());
        assert!(peer_key(&format!("{A}&key={B}")).is_err());
        assert!(node_address(&[0; 32]).is_err());
        assert!(!local_key("private-material").unwrap_err().contains("private-material"));
        s.interface = "auto".into();
        assert!(validate(&s).is_err());
        s.interface = "ygg0".into();
        s.prefix = 64;
        assert!(validate(&s).is_err());
    }

    fn cli(args: &[&str], input: &str) -> String {
        let mut child = Command::new("yggdrasil").args(args)
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null())
            .spawn().expect("install Yggdrasil 0.5.5 or newer");
        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "Yggdrasil refused the identity operation");
        String::from_utf8(output.stdout).ok().expect("invalid Yggdrasil output encoding")
    }

    #[test]
    #[ignore = "requires the Yggdrasil 0.5.5+ CLI, launches no network service"]
    fn compare_against_yggdrasil_identity_and_address() {
        let generated = cli(&["-genconf", "-json"], "");
        let pem = cli(&["-useconf", "-exportkey"], &generated);
        let key = local_key(&pem).unwrap();
        let public = cli(&["-useconf", "-publickey"], &generated);
        let address = cli(&["-useconf", "-address"], &generated);
        assert_eq!(key, peer_key(public.trim()).unwrap());
        assert_eq!(node_address(&key).unwrap(), address.trim().parse::<IpAddr>().unwrap());
    }
}

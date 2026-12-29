//! One authenticated, encrypted fastd peer per routed TUN device.
use super::*;

pub(super) fn validate(s: &Spec) -> Result<(), String> {
    if !s.inner.is_ipv4() || !s.peer.is_ipv4() || s.inner == s.peer {
        return Err("fastd needs distinct IPv4 inner addresses.".into());
    }
    Ok(())
}

// Accept only the one-line key format emitted by fastd --machine-readable.
// In particular no quotes, config delimiters, second keys or shell hooks.
fn key(value: &str) -> Result<&str, String> {
    let value = value.strip_suffix("\r\n").or_else(|| value.strip_suffix('\n')).unwrap_or(value);
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit())
        || value.bytes().all(|b| b == b'0')
    {
        return Err("Invalid fastd key. Re-provision secret.key and peer.pub together.".into());
    }
    Ok(value)
}

pub(super) fn plan(s: &Spec) -> Result<Plan, String> {
    configuration(s, &s.read("secret.key")?, &s.read("peer.pub")?)
}

fn configuration(s: &Spec, secret: &str, peer: &str) -> Result<Plan, String> {
    let secret = key(secret)?;
    let peer = key(peer)?;
    if secret.eq_ignore_ascii_case(peer) {
        return Err("fastd requires the remote public key in peer.pub.".into());
    }
    // Peer-specific interface syntax works for both single- and multi-TUN
    // capable releases. Persist between handshakes so iMonitor can probe it.
    // Never negotiate null or authentication-only methods.
    let config = format!(
        r#"log level warn;
mode tun;
persist interface yes;
protocol "ec25519-fhmqvc";
method "salsa2012+umac";
bind {local}:{listen} default;
secret "{secret}";
peer "remote" {{
    interface "{interface}";
    mtu {mtu};
    remote {remote}:{port};
    float no;
    key "{peer}";
}}
"#,
        local = s.local, listen = s.listen, interface = s.interface, mtu = s.mtu,
        remote = s.remote, port = s.port,
    );
    Ok(Plan {
        args: vec!["--config".into(), "fastd.conf".into()],
        files: vec![("fastd.conf".into(), config)],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::process::{Command, Stdio};

    fn example() -> Spec {
        Spec {
            interface: "fd0".into(),
            local: Ipv4Addr::new(192, 0, 2, 1),
            remote: Ipv4Addr::new(192, 0, 2, 2),
            inner: "10.201.0.1".parse().unwrap(),
            peer: "10.201.0.2".parse().unwrap(),
            prefix: 30,
            mtu: 1360,
            port: 10001,
            listen: 10000,
            server: true,
            credentials: PathBuf::new(),
            runtime: PathBuf::new(),
        }
    }

    #[test]
    fn fixed_addresses_and_keys_only() {
        let mut s = example();
        let (secret, public) = ("ab".repeat(32), "cd".repeat(32));
        let p = configuration(&s, &secret, &format!("{public}\n")).unwrap();
        assert_eq!(p.args, ["--config", "fastd.conf"]);
        let conf = &p.files[0].1;
        assert!(conf.contains("bind 192.0.2.1:10000 default;"));
        assert!(conf.contains("remote 192.0.2.2:10001;"));
        assert!(conf.contains("float no;") && conf.contains("interface \"fd0\";"));
        assert!(conf.contains("key \"") && conf.contains(&public) && conf.contains(&secret));
        assert_eq!(conf.matches("method ").count(), 1);
        assert!(conf.contains("method \"salsa2012+umac\";") && !conf.contains("null"));
        assert!(validate(&s).is_ok());
        s.peer = s.inner;
        assert!(validate(&s).is_err());
    }

    #[test]
    fn reject_malformed_or_interpolated_credentials() {
        let valid = "ab".repeat(32);
        let injection = format!("{valid}\"; method \"null");
        for invalid in ["0".repeat(64), "g".repeat(64), "f".repeat(63), injection, valid.clone()] {
            assert!(configuration(&example(), &invalid, &valid).is_err());
            assert!(configuration(&example(), &valid, &invalid).is_err());
        }
    }

    fn fastd(args: &[&str], input: &str) -> String {
        let mut child = Command::new("fastd").args(args)
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null())
            .spawn().expect("install fastd v22 or newer");
        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "fastd command failed");
        String::from_utf8(output.stdout).ok().expect("fastd returned non-UTF-8 data")
    }

    #[test]
    #[ignore = "requires fastd v22+ on a disposable Linux system"]
    fn verify_generated_config_with_fastd() {
        let generate = || fastd(&["--machine-readable", "--generate-key"], "");
        let peer_secret = generate();
        let peer = fastd(
            &["--machine-readable", "--show-key", "--config", "-"],
            &format!("secret \"{}\";\n", key(&peer_secret).unwrap()),
        );
        let p = configuration(&example(), &generate(), &peer).unwrap();
        fastd(&["--verify-config", "--config", "-"], &p.files[0].1);
    }
}

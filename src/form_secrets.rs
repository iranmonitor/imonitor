// The editor receives only known, non-secret fields and the names of stored
// secrets. Never return the original JSON when a legacy row cannot be parsed.
pub(crate) fn redacted_editor_json(raw: &str) -> String {
    let Ok(Value::Object(mut fields)) = serde_json::from_str(raw) else {
        return "{}".into();
    };
    let mut stored = Vec::new();
    fields.retain(|name, value| {
        let protected = matches!(
            name.as_str(),
            "ssh_private_key"
                | "ssh_password"
                | "wireguard_private_key"
                | "wireguard_preshared_key"
                | "tunnel_key"
                | "speedtest_token"
                | "password"
                | "profile_import"
                | "headers"
                | "payload"
        ) || (matches!(name.as_str(), "path" | "test_url")
            && value.as_str().is_some_and(sensitive_url));
        if protected {
            if value.as_str().is_some_and(|s| !s.is_empty())
                || value.as_object().is_some_and(|o| !o.is_empty())
            {
                stored.push(name.clone());
            }
            return false;
        }
        // Allowlist instead of copying future fields or nested extension objects.
        if value.is_object() || value.is_array() {
            return name == "expected_status"
                && value
                    .as_array()
                    .is_some_and(|a| a.iter().all(Value::is_u64));
        }
        matches!(
            name.as_str(),
            "id" | "kind"
                | "interval_secs"
                | "ip_version"
                | "timeout_ms"
                | "target"
                | "port"
                | "expect_response"
                | "response_contains"
                | "expect_banner_prefix"
                | "host"
                | "connect_host"
                | "host_header"
                | "tls_server_name"
                | "method"
                | "path"
                | "body_contains"
                | "server"
                | "record_name"
                | "record_type"
                | "expect_answers_min"
                | "username"
                | "protocol"
                | "interface"
                | "auto_create_interface"
                | "outer_remote"
                | "local_outer"
                | "inner_probe"
                | "source_interface"
                | "inner_local_cidr"
                | "mtu"
                | "ttl"
                | "traffic_class"
                | "vni"
                | "tun_lanes"
                | "speedtest_port"
                | "iperf_port"
                | "esp_key_derivation"
                | "esp_cipher"
                | "esp_watchdog"
                | "tun_transport"
                | "transport_port"
                | "listen_port"
                | "l2tp_tunnel_id"
                | "l2tp_peer_tunnel_id"
                | "l2tp_session_id"
                | "l2tp_peer_session_id"
                | "l2tp_encapsulation"
                | "wireguard_peer_public_key"
                | "wireguard_allowed_ips"
                | "ssh_username"
                | "expected_operstate"
                | "require_bidirectional_traffic"
                | "min_rx_packets_delta"
                | "min_tx_packets_delta"
                | "proxy_type"
                | "local_entry_type"
                | "proxy_host"
                | "proxy_port"
                | "test_url"
                | "server_host"
                | "server_port"
                | "server_name"
                | "transport"
                | "wireguard_interface"
                | "wireguard_peer"
                | "max_handshake_age_secs"
        )
    });
    fields.insert("stored_secrets".into(), json!(stored));
    Value::Object(fields).to_string()
}

fn sensitive_url(value: &str) -> bool {
    value.contains(['?', '@', '#'])
}

const SECRET_DESTINATION_ERROR: &str =
    "The destination or account changed. Re-enter the protected fields for this destination before saving.";

fn keep_secret(
    previous: &Option<String>,
    next: &mut Option<String>,
    same_destination: bool,
) -> Result<(), &'static str> {
    if previous.as_deref().is_some_and(|s| !s.is_empty())
        && next.as_deref().unwrap_or_default().is_empty()
    {
        if !same_destination {
            return Err(SECRET_DESTINATION_ERROR);
        }
        next.clone_from(previous);
    }
    Ok(())
}

fn preserve_tunnel_secrets(old: &TunnelCheck, new: &mut TunnelCheck) -> Result<(), &'static str> {
    if old.protocol != new.protocol {
        return Ok(());
    }
    let peer = old.outer_remote == new.outer_remote && old.inner_probe == new.inner_probe;
    let ssh = peer
        && old.transport_port.unwrap_or(22) == new.transport_port.unwrap_or(22)
        && old.ssh_username.as_deref().unwrap_or("root")
            == new.ssh_username.as_deref().unwrap_or("root");
    // An explicitly changed authentication method must not keep the previous one.
    if new.ssh_password.is_none() && new.ssh_private_key.is_none() {
        keep_secret(&old.ssh_password, &mut new.ssh_password, ssh)?;
        keep_secret(&old.ssh_private_key, &mut new.ssh_private_key, ssh)?;
    }
    keep_secret(&old.tunnel_key, &mut new.tunnel_key, peer)?;
    keep_secret(
        &old.wireguard_private_key,
        &mut new.wireguard_private_key,
        peer,
    )?;
    keep_secret(
        &old.wireguard_preshared_key,
        &mut new.wireguard_preshared_key,
        peer && old.wireguard_peer_public_key == new.wireguard_peer_public_key,
    )?;
    keep_secret(
        &old.speedtest_token,
        &mut new.speedtest_token,
        peer && old.speedtest_port == new.speedtest_port,
    )
}

fn preserve_form_secrets(
    previous: &CheckDefinition,
    next: &mut CheckDefinition,
) -> Result<(), &'static str> {
    use CheckDefinition::*;
    match (previous, next) {
        (Tunnel(old), Tunnel(new)) => preserve_tunnel_secrets(old, new)?,
        (Ftp(old), Ftp(new)) => keep_secret(
            &old.password,
            &mut new.password,
            old.target == new.target && old.port == new.port && old.username == new.username,
        )?,
        (Udp(old), Udp(new)) => keep_secret(
            &old.payload,
            &mut new.payload,
            old.target == new.target && old.port == new.port,
        )?,
        (Http(old), Http(new)) | (Https(old), Https(new)) => {
            let same_destination = old.host == new.host
                && old.connect_host == new.connect_host
                && old.host_header == new.host_header
                && old.tls_server_name == new.tls_server_name
                && old.port == new.port;
            if sensitive_url(&old.path) && new.path == "/" {
                if !same_destination {
                    return Err(SECRET_DESTINATION_ERROR);
                }
                new.path.clone_from(&old.path);
            }
            if !old.headers.is_empty() && new.headers.is_empty() {
                if !same_destination || old.path != new.path || old.method != new.method {
                    return Err(SECRET_DESTINATION_ERROR);
                }
                new.headers.clone_from(&old.headers);
            }
        }
        (V2raySimulation(old), V2raySimulation(new)) if new.profile_import.is_none() => {
            let same_destination = old.proxy_type == new.proxy_type
                && old.local_entry_type == new.local_entry_type
                && old.proxy_host == new.proxy_host
                && old.proxy_port == new.proxy_port
                && old.server_host == new.server_host
                && old.server_port == new.server_port
                && old.server_name == new.server_name
                && old.username == new.username
                && old.wireguard_peer == new.wireguard_peer;
            keep_secret(&old.password, &mut new.password, same_destination)?;
            keep_secret(
                &old.profile_import,
                &mut new.profile_import,
                same_destination,
            )?;
            if old.test_url.as_deref().is_some_and(sensitive_url)
                && new.test_url.as_deref() == Some(default_v2ray_probe_url())
            {
                new.test_url = None;
            }
            if old.test_url.as_deref().is_some_and(sensitive_url) {
                keep_secret(&old.test_url, &mut new.test_url, same_destination)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn update_secret_field(request: &Request, name: &str, target: &mut String) {
    if parse_form_bool(request, &format!("clear_{name}"), false) {
        target.clear();
    } else if let Some(value) = form_optional(request, name) {
        *target = value;
    }
}

const BACKUP_DESTINATION_ERROR: &str =
    "Use a plain backup host or an S3 endpoint without embedded login details or query parameters. Enter credentials separately.";

pub(crate) fn backup_destination_safe(
    protocol: &str,
    host: &str,
    bucket: &str,
    endpoint: &str,
    path: &str,
) -> bool {
    if path.contains(['?', '#']) || path.chars().any(char::is_control) {
        return false;
    }
    if protocol == "s3" {
        !bucket.trim().is_empty()
            && bucket
                .trim()
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
            && !sensitive_url(endpoint)
            && !endpoint.chars().any(char::is_control)
    } else {
        !host.trim().is_empty()
            && host.trim().bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b':' | b'[' | b']')
            })
    }
}

fn backup_transfer_error(output: &std::process::Output, fallback: &str) -> String {
    // Never persist or echo a remote banner, signed URL, or diagnostic containing credentials.
    let stderr = String::from_utf8_lossy(&output.stderr);
    if backup_error_looks_like_no_space(&stderr) {
        "Insufficient storage at backup target.".into()
    } else if backup_error_looks_like_missing(&stderr) {
        "Backup path not found.".into()
    } else {
        fallback.into()
    }
}

fn backup_curl_config(user: &str, password: &str) -> Result<String, String> {
    if user.is_empty() && password.is_empty() {
        return Ok(String::new());
    }
    if user.contains(':')
        || user.len() + password.len() > 8192
        || user.chars().chain(password.chars()).any(char::is_control)
    {
        return Err("Invalid backup credentials. Check the username and password.".into());
    }
    let encoded = format!("{user}:{password}")
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    Ok(format!("user = \"{encoded}\"\n"))
}

fn backup_curl(mut command: Command, target: &BackupTarget, deleting: bool) -> Result<(), String> {
    use std::process::Stdio;
    let config = backup_curl_config(&target.username, &target.password)?;
    let mut child = command
        .args(["--proto", "=ftp,sftp", "--config", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| "Cannot start curl for backup. Check the installation.")?;
    if !child
        .stdin
        .take()
        .is_some_and(|mut pipe| pipe.write_all(config.as_bytes()).is_ok())
    {
        let _ = child.kill();
        let _ = child.wait();
        return Err("Cannot load credentials for the backup transfer.".into());
    }
    let output = child
        .wait_with_output()
        .map_err(|_| "Backup transfer interrupted.")?;
    if output.status.success() {
        return Ok(());
    }
    let error = backup_transfer_error(
        &output,
        "Backup transfer failed. Check connectivity, access and target permissions.",
    );
    if deleting && backup_error_looks_like_missing(&error) {
        return Ok(());
    }
    Err(error)
}

#[cfg(test)]
mod form_secret_tests {
    use super::*;

    #[test]
    fn backup_credentials_are_separate_from_endpoints_and_quoted_for_stdin() {
        assert!(!backup_destination_safe(
            "sftp",
            "name:password@server",
            "",
            "",
            ""
        ));
        assert!(!backup_destination_safe(
            "s3",
            "",
            "bucket",
            "https://s3.example/?secret",
            ""
        ));
        assert!(backup_destination_safe(
            "sftp",
            "[2001:db8::1]",
            "",
            "",
            "/backups/"
        ));
        assert_eq!(
            backup_curl_config("user", "pass\"word\\").unwrap(),
            "user = \"user:pass\\\"word\\\\\"\n"
        );
        assert!(backup_curl_config("user", "password\nurl = x").is_err());
    }

    #[test]
    fn editor_does_not_echo_secrets_or_unknown_fields() {
        let raw = json!({"kind":"tunnel","id":"one","protocol":"wireguard","wireguard_private_key":"PRIVATE",
            "tunnel_key":"PRIVATE","ssh_password":"PRIVATE","ssh_private_key":"PRIVATE",
            "speedtest_token":"PRIVATE","wireguard_preshared_key":"PRIVATE","password":"PRIVATE",
            "headers":{"Authorization":"PRIVATE"},"path":"/status?token=PRIVATE","profile_import":"PRIVATE",
            "unexpected":"PRIVATE","expected_status":["PRIVATE"],"interface":"wg0"});
        let safe = redacted_editor_json(&raw.to_string());
        assert!(!safe.contains("PRIVATE"));
        let view: Value = serde_json::from_str(&safe).unwrap();
        assert_eq!(view["interface"], "wg0");
        assert!(view["stored_secrets"]
            .as_array()
            .unwrap()
            .contains(&json!("tunnel_key")));
        assert_eq!(redacted_editor_json("PRIVATE"), "{}");
    }

    #[test]
    fn redacted_form_round_trip_retains_secrets_for_the_original_peer_only() {
        for raw in [
            json!({"kind":"tunnel","id":"one","protocol":"esp","outer_remote":"192.0.2.5","tunnel_key":"test-secret"}),
            json!({"kind":"https","id":"two","host":"example.org","path":"/?key=test-secret","headers":{"Authorization":"test-secret"}}),
            json!({"kind":"ftp","id":"three","target":"example.org","password":"test-secret"}),
            json!({"kind":"udp","id":"four","target":"example.org","port":9000,"payload":"test-secret"}),
        ] {
            let old: CheckDefinition = serde_json::from_value(raw.clone()).unwrap();
            let safe = redacted_editor_json(&raw.to_string());
            let mut new: CheckDefinition = serde_json::from_str(&safe).unwrap();
            preserve_form_secrets(&old, &mut new).unwrap();
            assert_eq!(
                serde_json::to_value(&old).unwrap(),
                serde_json::to_value(&new).unwrap()
            );
            let mut changed: Value = serde_json::from_str(&safe).unwrap();
            for field in ["outer_remote", "host", "target"] {
                if changed.get(field).is_some() {
                    changed[field] = json!("192.0.2.70");
                }
            }
            let mut other = serde_json::from_value(changed).unwrap();
            assert!(preserve_form_secrets(&old, &mut other).is_err());
        }
    }
}

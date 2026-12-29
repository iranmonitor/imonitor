// Included by app.rs. The token, message and proxy credentials must never
// appear on the process command line or in a response copied from Telegram.
fn telegram_api_request(
    settings: &AppSettings,
    method: &str,
    payload: &Value,
) -> Result<Value, String> {
    use std::process::Stdio;

    let config = telegram_curl_config(settings, method, payload)?;
    let mut child = Command::new("curl")
        .args([
            "--disable",
            "--silent",
            "--max-time",
            "20",
            "--max-filesize",
            "2097152",
            "--proto",
            "=https",
            "--request",
            "POST",
            "--header",
            "Content-Type: application/json",
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "Telegram requires curl on the node.")?;
    let written = child
        .stdin
        .take()
        .is_some_and(|mut pipe| pipe.write_all(config.as_bytes()).is_ok());
    if !written {
        let _ = child.kill();
        let _ = child.wait();
        return Err("Could not submit the Telegram request.".into());
    }
    let output = child
        .wait_with_output()
        .map_err(|_| "Telegram request failed.")?;
    if !output.status.success() {
        return Err("Cannot reach Telegram. Check DNS, the HTTPS connection and the proxy.".into());
    }
    let response: Value = serde_json::from_slice(&output.stdout)
        .map_err(|_| "Telegram returned an invalid response.")?;
    if response.get("ok").and_then(Value::as_bool) == Some(true) {
        Ok(response)
    } else {
        Err(match response.get("error_code").and_then(Value::as_u64) {
            Some(401 | 404) => "Telegram rejected the bot token. Check the bot configuration.",
            Some(403) => "Telegram denied access. Check the bot’s chat permissions.",
            Some(429) => "Telegram rate limit reached. Retry later.",
            _ => "Telegram rejected the request. Check the bot and chat settings.",
        }
        .into())
    }
}

fn telegram_api_request_force_socks(
    settings: &AppSettings,
    method: &str,
    payload: &Value,
) -> Result<Value, String> {
    if settings.telegram_socks5_host.trim().is_empty() {
        return Err("Telegram SOCKS5 host is not configured.".into());
    }
    telegram_api_request(settings, method, payload)
}

fn telegram_curl_config(
    settings: &AppSettings,
    method: &str,
    payload: &Value,
) -> Result<String, String> {
    // Quote values with curl's config-file syntax. Disallow line breaks and
    // control characters in credentials so a value cannot add curl directives.
    fn quoted(value: &str) -> Result<String, String> {
        if value.chars().any(char::is_control) {
            return Err("Invalid control character in Telegram configuration.".into());
        }
        Ok(format!(
            "\"{}\"",
            value.replace('\\', "\\\\").replace('"', "\\\"")
        ))
    }

    let token = settings.telegram_bot_token.trim();
    if token.is_empty()
        || token.len() > 256
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-'))
        || method.is_empty()
        || !method.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err("Configure a valid Telegram bot token and method.".into());
    }

    let mut config = format!("url = \"https://api.telegram.org/bot{token}/{method}\"\n");
    let host = settings.telegram_socks5_host.trim();
    if !host.is_empty() {
        if host.len() > 253
            || !host.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']' | b'_')
            })
            || settings.telegram_socks5_port == 0
        {
            return Err("Invalid Telegram SOCKS5 proxy address.".into());
        }
        let address = if host.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{host}]")
        } else {
            host.to_owned()
        };
        config.push_str(&format!(
            "socks5-hostname = \"{address}:{}\"\n",
            settings.telegram_socks5_port
        ));
        let user = settings.telegram_socks5_username.trim();
        let password = settings.telegram_socks5_password.trim();
        if !user.is_empty() || !password.is_empty() {
            config.push_str(&format!(
                "proxy-user = {}\n",
                quoted(&format!("{user}:{password}"))?
            ));
        }
    }
    config.push_str(&format!("data = {}\n", quoted(&payload.to_string())?));
    Ok(config)
}

#[cfg(test)]
mod telegram_transport_tests {
    use super::*;

    #[test]
    fn config_quotes_json_and_keeps_proxy_input_on_one_line() {
        let mut settings = AppSettings {
            telegram_bot_token: "1234:bot_test".into(),
            telegram_socks5_host: "::1".into(),
            telegram_socks5_username: "example".into(),
            telegram_socks5_password: "a\"b\\c".into(),
            ..Default::default()
        };
        let payload = json!({"text": "line 1\n\"line 2\""});
        let config = telegram_curl_config(&settings, "sendMessage", &payload).unwrap();
        assert_eq!(config.lines().count(), 4);
        assert!(config.contains("socks5-hostname = \"[::1]:1080\""));
        assert!(config.contains("proxy-user = \"example:a\\\"b\\\\c\""));
        assert!(config.contains(r#"data = "{\"text\":\"line 1\\n\\\"line 2\\\"\"}""#));
        settings.telegram_socks5_password = "invalid\nurl = example".into();
        assert!(telegram_curl_config(&settings, "getMe", &json!({})).is_err());
        settings.telegram_socks5_password.clear();
        settings.telegram_bot_token = "unsafe/relative".into();
        assert!(telegram_curl_config(&settings, "getMe", &json!({})).is_err());
    }
}

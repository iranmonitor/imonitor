//! Inspect the host underlay before changing any managed ESP resources.
//! Leave source assignment, policy routing and link setup to the host.
use super::*;

fn source_on_host(text: &str, local: IpAddr) -> Result<bool, String> {
    let devices: Vec<Value> =
        serde_json::from_str(text).map_err(|_| "Unreadable outer address list")?;
    Ok(devices.iter().any(|dev| {
        dev["flags"]
            .as_array()
            .is_some_and(|flags| flags.iter().any(|f| f == "UP"))
            && dev["addr_info"].as_array().is_some_and(|addrs| {
                addrs.iter().any(|a| {
                    a["local"].as_str().and_then(|v| v.parse::<IpAddr>().ok()) == Some(local)
                        && a["tentative"] != true
                        && a["dadfailed"] != true
                })
            })
    }))
}

fn selected_route(check: &TunnelCheck, text: &str) -> Result<(String, String), String> {
    let dev = parse_route_output_for_dev(text).ok_or("Cannot determine ESP parent interface")?;
    if dev == "lo"
        || check.interface.as_ref() == Some(&dev)
        || check
            .source_interface
            .as_ref()
            .is_some_and(|configured| *configured != dev)
        || text.split_whitespace().any(|w| {
            matches!(
                w,
                "unreachable" | "blackhole" | "prohibit" | "linkdown" | "local"
            )
        })
    {
        return Err(
            "ESP peer route is not usable on the expected parent. Check host routing.".into(),
        );
    }
    // A route lookup with an explicit source prints 'from' instead of 'src'.
    let words: Vec<_> = text.split_whitespace().collect();
    let src = words
        .windows(2)
        .find(|p| p[0] == "from")
        .map(|p| p[1].to_owned())
        .or_else(|| parse_route_output_for_src(text))
        .ok_or("Missing source in ESP peer route")?;
    let local = src
        .parse::<IpAddr>()
        .map_err(|_| "Invalid ESP route source")?;
    if check
        .local_outer
        .as_ref()
        .is_some_and(|s| s.parse::<IpAddr>() != Ok(local))
    {
        return Err(
            "ESP peer route uses a different outer source. Check host source selection.".into(),
        );
    }
    Ok((check.local_outer.clone().unwrap_or(src), dev))
}

pub(super) fn inspect(
    check: &TunnelCheck,
    details: &mut BTreeMap<String, Value>,
) -> Result<TunnelCheck, String> {
    details.insert("esp_underlay_ready".into(), json!(false));
    let peer = check
        .outer_remote
        .as_deref()
        .ok_or("Missing ESP outer peer")?;
    let remote = peer
        .parse::<IpAddr>()
        .map_err(|_| "ESP outer peer must be an IP address")?;
    let family = if remote.is_ipv4() { "-4" } else { "-6" };
    let mut args = vec![family, "-o", "route", "get", peer];
    if let Some(local) = &check.local_outer {
        args.extend(["from", local.as_str()]);
    }
    let route = crate::guarded_ip::run(&args)
        .map_err(|e| format!("Cannot route to ESP peer. Check host address and route: {e}"))?;
    let (source, parent) = selected_route(check, &route)?;
    let local = source
        .parse::<IpAddr>()
        .map_err(|_| "Invalid ESP local outer address")?;
    let address = crate::guarded_ip::run(&[
        "-j",
        family,
        "address",
        "show",
        "to",
        &host_selector(&source),
    ])?;
    if !source_on_host(&address, local)? {
        return Err("ESP local outer address missing or unavailable. Restore it in the host network manager.".into());
    }
    let raw = crate::guarded_ip::run(&["-j", "link", "show", "dev", &parent])?;
    let records: Vec<Value> =
        serde_json::from_str(&raw).map_err(|_| "Unreadable ESP parent status")?;
    if records.len() != 1
        || records[0]["ifname"] != parent
        || !records[0]["flags"].as_array().is_some_and(|flags| {
            flags.iter().any(|v| v == "UP") && !flags.iter().any(|v| v == "NO-CARRIER")
        })
    {
        return Err("ESP parent is unavailable. Check the host link.".into());
    }
    details.insert("esp_underlay_ready".into(), json!(true));
    details.insert("esp_parent".into(), json!(parent));
    details.insert("outer_route_source".into(), json!(source));
    let mut selected = check.clone();
    selected.local_outer = Some(source);
    selected.source_interface = Some(parent);
    Ok(selected)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn an_address_must_be_present_and_ready() {
        let local = "192.0.2.1".parse().unwrap();
        let ready = r#"[{"flags":["UP"],"addr_info":[{"local":"192.0.2.1"}]}]"#;
        assert!(source_on_host(ready, local).unwrap());
        assert!(!source_on_host(&ready.replace("UP", "DOWN"), local).unwrap());
        assert!(!source_on_host(&ready.replace("192.0.2.1", "192.0.2.3"), local).unwrap());
        assert!(!source_on_host("[]", local).unwrap());
        assert!(source_on_host("truncated", local).is_err());
    }
    #[test]
    fn a_working_default_route_does_not_prove_the_peer_path() {
        let check: TunnelCheck = serde_json::from_value(json!({
            "protocol":"esp", "id":"route-test", "interface":"imtest0",
            "local_outer":"192.0.2.1", "source_interface":"underlay0"
        }))
        .unwrap();
        let route = "192.0.2.2 from 192.0.2.1 dev underlay0 uid 0";
        assert!(selected_route(&check, route).is_ok());
        for wrong in [
            route.replace("192.0.2.1", "192.0.2.4"),
            route.replace("underlay0", "imtest0"),
            route.replace("underlay0", "other"),
            format!("{route} linkdown"),
        ] {
            assert!(selected_route(&check, &wrong).is_err());
        }
    }
}

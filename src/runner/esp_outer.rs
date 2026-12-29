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

// A lookup with "from" only checks whether a *forced* source is routable.
// Inspect the unbound lookup too. A lost preferred-source route can otherwise
// be hidden by an unrelated default route on the same parent.
fn selected_route(
    check: &TunnelCheck,
    text: &str,
    bound: bool,
) -> Result<(String, String), String> {
    let words: Vec<_> = text.split_whitespace().collect();
    let dev = parse_route_output_for_dev(text).ok_or("Cannot determine ESP parent interface")?;
    let peer = check
        .outer_remote
        .as_deref()
        .and_then(|v| v.parse::<IpAddr>().ok());
    if peer.is_none()
        || words.first().and_then(|v| v.parse::<IpAddr>().ok()) != peer
        || words.iter().filter(|w| **w == "dev").count() != 1
        || dev == "lo"
        || check.interface.as_ref() == Some(&dev)
        || check
            .source_interface
            .as_ref()
            .is_some_and(|configured| *configured != dev)
        || words.iter().any(|w| {
            matches!(
                *w,
                "unreachable" | "blackhole" | "prohibit" | "linkdown" | "local"
            )
        })
    {
        return Err(
            "ESP peer route is not usable on the expected parent. Check persistent host routing."
                .into(),
        );
    }
    let field = if bound { "from" } else { "src" };
    let mut sources = words.windows(2).filter(|p| p[0] == field);
    let src = sources
        .next()
        .map(|p| p[1])
        .ok_or("Missing source in ESP peer route")?;
    let local = src
        .parse::<IpAddr>()
        .map_err(|_| "Invalid ESP route source")?;
    if sources.next().is_some()
        || check
            .local_outer
            .as_ref()
            .is_some_and(|s| s.parse::<IpAddr>() != Ok(local))
    {
        return Err("ESP peer route uses a different outer source. Check the persistent preferred-source route and policy rules.".into());
    }
    Ok((check.local_outer.clone().unwrap_or_else(|| src.into()), dev))
}

type Details = BTreeMap<String, Value>;
type Ip<'a> = dyn FnMut(&[&str]) -> Result<String, String> + 'a;

fn group(details: &mut Details, cause: &str, key: &str) {
    details.insert("esp_failure_group".into(), json!(format!("{cause}:{key}")));
}

fn check_parent(parent: &str, details: &mut Details, run: &mut Ip<'_>) -> Result<(), String> {
    group(details, "parent_link", parent);
    let raw = run(&["-j", "link", "show", "dev", parent]).map_err(|_| {
        "Cannot inspect ESP parent. Check iproute2, permissions and the persistent link profile."
    })?;
    let records: Vec<Value> =
        serde_json::from_str(&raw).map_err(|_| "Unreadable ESP parent status")?;
    if records.len() != 1
        || records[0]["ifname"] != parent
        || !records[0]["flags"].as_array().is_some_and(|flags| {
            flags.iter().any(|v| v == "UP") && !flags.iter().any(|v| v == "NO-CARRIER")
        })
    {
        return Err(
            "ESP parent is unavailable. Check the host link and persistent network profile.".into(),
        );
    }
    Ok(())
}

fn check_address(
    source: &str,
    family: &str,
    details: &mut Details,
    run: &mut Ip<'_>,
) -> Result<(), String> {
    let local = source
        .parse::<IpAddr>()
        .map_err(|_| "Invalid ESP local outer address")?;
    group(details, "outer_address", source);
    let address = run(&[
        "-j",
        family,
        "address",
        "show",
        "to",
        &host_selector(source),
    ])
    .map_err(|_| "Cannot inspect ESP outer address. Check iproute2 and network permissions.")?;
    if !source_on_host(&address, local)? {
        return Err("ESP local outer address missing or unavailable. Restore its persistent address assignment in the host network manager.".into());
    }
    Ok(())
}

pub(super) fn inspect(check: &TunnelCheck, details: &mut Details) -> Result<TunnelCheck, String> {
    inspect_with(check, details, &mut crate::guarded_ip::run)
}

fn inspect_with(
    check: &TunnelCheck,
    details: &mut Details,
    run: &mut Ip<'_>,
) -> Result<TunnelCheck, String> {
    details.insert("esp_underlay_ready".into(), json!(false));
    details.remove("esp_parent");
    details.remove("outer_route_source");
    details.remove("esp_failure_group");
    let peer = check
        .outer_remote
        .as_deref()
        .ok_or("Missing ESP outer peer")?;
    let remote = peer
        .parse::<IpAddr>()
        .map_err(|_| "ESP outer peer must be an IP address")?;
    let family = if remote.is_ipv4() { "-4" } else { "-6" };
    // Inspect known prerequisites before route lookup so one removed address
    // produces a shared incident rather than one misleading failure per peer.
    if let Some(parent) = &check.source_interface {
        check_parent(parent, details, run)?;
    }
    if let Some(local) = &check.local_outer {
        check_address(local, family, details, run)?;
    }
    let expected = format!(
        "{}:{}",
        check.local_outer.as_deref().unwrap_or("auto"),
        check.source_interface.as_deref().unwrap_or("auto")
    );
    group(details, "peer_route", &expected);
    let route = run(&[family, "-o", "route", "get", peer]).map_err(|_| {
        "Cannot route to ESP peer. Check the persistent host route and policy rules."
    })?;
    if let Some(local) = check.local_outer.as_deref() {
        if parse_route_output_for_src(&route).and_then(|s| s.parse::<IpAddr>().ok())
            != local.parse().ok()
        {
            group(details, "preferred_source", &expected);
        }
    }
    let (source, parent) = selected_route(check, &route, false)?;
    if check.source_interface.is_none() {
        check_parent(&parent, details, run)?;
    }
    if check.local_outer.is_none() {
        check_address(&source, family, details, run)?;
    }
    let mut selected = check.clone();
    selected.local_outer = Some(source.clone());
    selected.source_interface = Some(parent.clone());
    group(details, "peer_route", &format!("{source}:{parent}"));
    let bound = run(&[family, "-o", "route", "get", peer, "from", &source]).map_err(|_| {
        "Cannot route from ESP local address. Check the persistent host route and policy rules."
    })?;
    selected_route(&selected, &bound, true)?;
    details.remove("esp_failure_group");
    details.insert("esp_underlay_ready".into(), json!(true));
    details.insert("esp_parent".into(), json!(parent));
    details.insert("outer_route_source".into(), json!(source));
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
            "local_outer":"192.0.2.1", "outer_remote":"192.0.2.2", "source_interface":"underlay0"
        }))
        .unwrap();
        let route = "192.0.2.2 from 192.0.2.1 dev underlay0 uid 0";
        assert!(selected_route(&check, route, true).is_ok());
        assert!(selected_route(&check, route, false).is_err());
        for wrong in [
            route.replace("192.0.2.1", "192.0.2.4"),
            route.replace("underlay0", "imtest0"),
            route.replace("underlay0", "other"),
            format!("{route} linkdown"),
        ] {
            assert!(selected_route(&check, &wrong, true).is_err());
        }
    }

    #[test]
    fn shared_outage_reports_specific_cause_before_any_tunnel_work() {
        let mut details = BTreeMap::new();
        for peer in ["192.0.2.2", "192.0.2.3"] {
            let check: TunnelCheck = serde_json::from_value(json!({
                "protocol":"esp", "id":"route-test", "interface":"imtest0",
                "local_outer":"192.0.2.1", "outer_remote":peer, "source_interface":"underlay0"
            }))
            .unwrap();
            for (failure, group) in [
                ("parent", "parent_link:underlay0"),
                ("address", "outer_address:192.0.2.1"),
                ("source", "preferred_source:192.0.2.1:underlay0"),
                ("bound", "peer_route:192.0.2.1:underlay0"),
                ("", ""),
            ] {
                let result = inspect_with(&check, &mut details, &mut |args| match args {
                    ["-j", "link", ..] if failure == "parent" => Err("sensitive".into()),
                    ["-j", "link", ..] => Ok(r#"[{"ifname":"underlay0","flags":["UP"]}]"#.into()),
                    ["-j", "-4", "address", ..] if failure == "address" => Ok("[]".into()),
                    ["-j", "-4", "address", ..] => {
                        Ok(r#"[{"flags":["UP"],"addr_info":[{"local":"192.0.2.1"}]}]"#.into())
                    }
                    ["-4", "-o", "route", "get", _] => {
                        let src = if failure == "source" {
                            "192.0.2.99"
                        } else {
                            "192.0.2.1"
                        };
                        Ok(format!("{peer} dev underlay0 src {src}"))
                    }
                    ["-4", "-o", "route", "get", _, "from", _] => {
                        let device = if failure == "bound" {
                            "wrong"
                        } else {
                            "underlay0"
                        };
                        Ok(format!("{peer} from 192.0.2.1 dev {device}"))
                    }
                    _ => panic!("unexpected command"),
                });
                assert_eq!(result.is_ok(), failure.is_empty());
                assert_eq!(details["esp_underlay_ready"], failure.is_empty());
                if !failure.is_empty() {
                    assert!(!result.unwrap_err().contains("sensitive"));
                    assert_eq!(details["esp_failure_group"], group);
                } else {
                    assert!(!details.contains_key("esp_failure_group"));
                }
            }
        }
    }
}

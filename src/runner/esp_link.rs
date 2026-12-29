//! Local, add-only repair for managed XFRM links. A failed inspection is not
//! evidence that a kernel object is missing. Never replace another route,
//! change an unrelated interface, or flush an address to make a check pass.
use super::*;

type Ip<'a> = dyn FnMut(&[&str]) -> Result<String, String> + 'a;

fn ip(args: &[&str]) -> Result<String, String> {
    run_command_capture("ip", args)
}

fn rows(text: &str) -> Result<Vec<Value>, String> {
    serde_json::from_str(text).map_err(|_| "Invalid iproute2 JSON during ESP inspection".into())
}

struct Link {
    up: bool,
    mtu: u64,
    if_id: u32,
}

fn link(check: &TunnelCheck, name: &str, run: &mut Ip<'_>) -> Result<Option<Link>, String> {
    let raw = match run(&["-d", "-j", "link", "show", "dev", name]) {
        Err(e)
            if e.trim() == format!("Device \"{name}\" does not exist.")
                || e.trim() == format!("Cannot find device \"{name}\"") =>
        {
            return Ok(None)
        }
        other => other?,
    };
    let records = rows(&raw)?;
    let [dev] = records.as_slice() else {
        return Err(format!("Cannot identify ESP interface {name}"));
    };
    let id = &dev["linkinfo"]["info_data"]["if_id"];
    let actual = id.as_u64().and_then(|n| u32::try_from(n).ok()).or_else(|| {
        let s = id.as_str()?;
        match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            Some(hex) => u32::from_str_radix(hex, 16).ok(),
            None => s.parse().ok(),
        }
    });
    if dev["ifname"] != name
        || dev["linkinfo"]["info_kind"] != "xfrm"
        || (check.auto_create_interface && actual != Some(resolve_xfrm_if_id(check)))
        || actual.is_none_or(|id| id == 0)
        || dev["linkinfo"]["info_data"]["external"] == true
    {
        return Err(format!("ESP ownership conflict on {name}: expected XFRM type and if_id. Check the interface name and peer pair."));
    }
    if let Some(expected) = check.source_interface.as_deref() {
        if dev["link"].as_str() != Some(expected) {
            return Err(format!(
                "ESP interface {name} has a different parent or its parent cannot be verified"
            ));
        }
    }
    let flags = dev["flags"].as_array().ok_or("Missing link flags")?;
    Ok(Some(Link {
        up: flags.iter().any(|v| v == "UP"),
        mtu: dev["mtu"].as_u64().ok_or("Missing link MTU")?,
        if_id: actual.ok_or("Missing XFRM ID")?,
    }))
}

pub(super) fn check_ownership(check: &TunnelCheck) -> Result<bool, String> {
    if !check.auto_create_interface || check.protocol != TunnelProtocol::Esp {
        return Ok(false);
    }
    let name = check.interface.as_deref().ok_or("Missing ESP interface")?;
    Ok(link(check, name, &mut ip)?.is_some())
}

struct Inner {
    local: IpAddr,
    prefix: u8,
    peer: IpAddr,
    family: &'static str,
}

impl Inner {
    fn new(check: &TunnelCheck) -> Result<Self, String> {
        let cidr = resolved_inner_local_cidr(check)?;
        let (ip, mask) = cidr.split_once('/').ok_or("Missing inner prefix")?;
        let local: IpAddr = ip.parse().map_err(|_| "Invalid ESP local address")?;
        let prefix: u8 = mask.parse().map_err(|_| "Invalid ESP prefix")?;
        let peer: IpAddr = check
            .inner_probe
            .as_deref()
            .ok_or("Missing inner peer")?
            .parse()
            .map_err(|_| "Invalid ESP peer address")?;
        if local == peer
            || local.is_ipv4() != peer.is_ipv4()
            || prefix > if local.is_ipv4() { 32 } else { 128 }
            || [local, peer].into_iter().any(|addr| {
                addr.is_loopback()
                    || addr.is_unspecified()
                    || addr.is_multicast()
                    || addr == IpAddr::V4(Ipv4Addr::BROADCAST)
                    || [check.local_outer.as_deref(), check.outer_remote.as_deref()]
                        .into_iter()
                        .flatten()
                        .any(|s| s.parse::<IpAddr>() == Ok(addr))
            })
        {
            return Err(
                "ESP requires distinct unicast inner addresses separate from the outer endpoints"
                    .into(),
            );
        }
        Ok(Self {
            local,
            prefix,
            peer,
            family: if local.is_ipv4() { "-4" } else { "-6" },
        })
    }

    fn address_present(&self, name: &str, run: &mut Ip<'_>) -> Result<bool, String> {
        // iproute2 can emit empty objects for filtered IPv6 link-local
        // addresses. Read the bounded family inventory and filter here so
        // malformed output or a conflicting owner still forbids writes.
        let output = run(&["-j", self.family, "address", "show"])?;
        let mut present = false;
        for dev in rows(&output)? {
            for addr in dev["addr_info"]
                .as_array()
                .ok_or("Missing address records")?
            {
                let local = addr["local"]
                    .as_str()
                    .and_then(|s| s.parse::<IpAddr>().ok())
                    .ok_or("Invalid local address record")?;
                if local != self.local {
                    continue;
                }
                if dev["ifname"] != name
                    || addr["prefixlen"] != self.prefix
                    || !addr["peer"].is_null()
                {
                    return Err(format!(
                        "ESP inner address {} already has a different owner or prefix",
                        self.local
                    ));
                }
                if addr["dadfailed"] == true || addr["tentative"] == true {
                    return Err(format!("ESP address {} is not ready on {name}", self.local));
                }
                present = true;
            }
        }
        Ok(present)
    }

    fn route_present(&self, name: &str, run: &mut Ip<'_>) -> Result<bool, String> {
        let host = host_selector(&self.peer.to_string());
        let output = run(&[
            "-j",
            self.family,
            "route",
            "show",
            "table",
            "all",
            "exact",
            &host,
        ])?;
        let mut present = false;
        for route in rows(&output)? {
            let dst = route["dst"]
                .as_str()
                .ok_or("Missing destination in ESP route")?;
            let table = &route["table"];
            if (dst != host && dst.parse::<IpAddr>() != Ok(self.peer))
                || route["dev"] != name
                || (!route["type"].is_null() && route["type"] != "unicast")
                || ["gateway", "via", "nexthops", "nhid", "encap"]
                    .iter()
                    .any(|k| !route[*k].is_null())
            {
                return Err(format!("Conflicting route for ESP peer {host}. Check the address allocation and routing tables."));
            }
            present |= table.is_null() || table == "main" || table == 254 || table == "254";
        }
        Ok(present)
    }

    fn verify_effective_route(&self, name: &str, run: &mut Ip<'_>) -> Result<(), String> {
        // A correct main-table entry can be masked by policy routing.
        let output = run(&[
            "-j",
            self.family,
            "route",
            "get",
            &self.peer.to_string(),
            "from",
            &self.local.to_string(),
        ])?;
        let records = rows(&output)?;
        if records.len() != 1
            || records[0]["dev"] != name
            || records[0]["dst"]
                .as_str()
                .and_then(|s| s.parse::<IpAddr>().ok())
                != Some(self.peer)
            || ["gateway", "via", "nexthops", "nhid", "encap"]
                .iter()
                .any(|key| !records[0][*key].is_null())
        {
            return Err("Conflicting effective ESP inner route. Check policy routing.".into());
        }
        Ok(())
    }
}

/// Never promote an externally managed interface to a managed check, even
/// temporarily. It may have its own XFRM ID, key schedule and object owners.
pub(super) fn inspect_external(
    check: &TunnelCheck,
    details: &mut BTreeMap<String, Value>,
) -> Result<(), String> {
    let name = check
        .interface
        .as_deref()
        .ok_or("Missing external ESP interface")?;
    let inner = Inner::new(check)?;
    let dev = link(check, name, &mut ip)?.ok_or("Missing external ESP interface")?;
    if !dev.up || !inner.address_present(name, &mut ip)? || !inner.route_present(name, &mut ip)? {
        details.insert("esp_local_status".into(), json!("drift"));
        return Err("External ESP link, inner address or peer route unavailable".into());
    }
    inner.verify_effective_route(name, &mut ip)?;
    esp_state::inspect_external(check, dev.if_id)?;
    details.insert("esp_local_status".into(), json!("healthy"));
    Ok(())
}

pub(super) fn ensure(
    check: &TunnelCheck,
    repair: bool,
    details: &mut BTreeMap<String, Value>,
    repairs: &mut Vec<String>,
) -> Result<(), String> {
    reconcile(check, repair, details, repairs, &mut ip)
}

fn reconcile(
    check: &TunnelCheck,
    repair: bool,
    details: &mut BTreeMap<String, Value>,
    repairs: &mut Vec<String>,
    run: &mut Ip<'_>,
) -> Result<(), String> {
    if !check.auto_create_interface || check.protocol != TunnelProtocol::Esp {
        return Err("ESP watchdog requires a managed ESP check".into());
    }
    let name = check.interface.as_deref().ok_or("Missing ESP interface")?;
    let inner = Inner::new(check)?;
    let cidr = format!("{}/{}", inner.local, inner.prefix);
    let target = host_selector(&inner.peer.to_string());
    let current = link(check, name, run)?;
    // Inspect both conflicts before even creating a device. A failure or
    // timeout here must leave the namespace alone.
    let has_addr = inner.address_present(name, run)?;
    let has_route = inner.route_present(name, run)?;
    details.insert("managed_tunnel_mode".into(), json!("xfrm"));
    details.insert("managed_tunnel_created".into(), json!(false));
    details.insert("managed_inner_local_cidr".into(), json!(cidr));
    details.insert("managed_inner_peer_route".into(), json!(target));
    let drift = current
        .as_ref()
        .is_none_or(|dev| !dev.up || check.mtu.is_some_and(|mtu| dev.mtu != u64::from(mtu)))
        || !has_addr
        || !has_route;
    if drift {
        details.insert("esp_drift".into(), json!(true));
    }
    let verified_route = current.as_ref().is_some_and(|dev| dev.up) && has_addr && has_route;
    if verified_route {
        inner.verify_effective_route(name, run)?;
    }
    if drift && repair {
        // No link writes if an existing security association or policy conflicts.
        esp_state::audit_ownership(check, name, current.is_some())?;
    }
    let owned = match current {
        Some(dev) => dev,
        None if !repair => return Err(format!("Missing ESP interface {name}")),
        None => {
            let mut selected = check.clone();
            if selected.source_interface.is_none() {
                selected.source_interface = details
                    .get("esp_parent")
                    .and_then(Value::as_str)
                    .map(String::from);
            }
            let plan = build_managed_tunnel_plan(&selected)?;
            for args in plan.commands {
                esp_watchdog::attempting(details);
                run(&args.iter().map(String::as_str).collect::<Vec<_>>())?;
            }
            repairs.push("interface".into());
            details.insert("managed_tunnel_created".into(), json!(true));
            link(check, name, run)?.ok_or("ESP interface creation could not be verified")?
        }
    };
    let mtu = check
        .mtu
        .filter(|&expected| owned.mtu != u64::from(expected));
    if !owned.up || mtu.is_some() {
        if !repair {
            return Err(format!(
                "ESP interface {name} is down or its MTU differs from configuration"
            ));
        }
        let mut args = string_args(&["link", "set", "dev", name]);
        if let Some(mtu) = mtu {
            args.extend(string_args(&["mtu", &mtu.to_string()]));
        }
        if !owned.up {
            args.push("up".into());
        }
        esp_watchdog::attempting(details);
        run(&args.iter().map(String::as_str).collect::<Vec<_>>())?;
        let after = link(check, name, run)?.ok_or("ESP interface disappeared during repair")?;
        if !after.up || check.mtu.is_some_and(|n| u64::from(n) != after.mtu) {
            return Err(format!(
                "ESP link state or MTU repair did not persist on {name}"
            ));
        }
        if !owned.up {
            repairs.push("link_up".into());
        }
        if mtu.is_some() {
            repairs.push("mtu".into());
        }
    }
    if let Some(mtu) = check.mtu {
        details.insert("mtu".into(), json!(mtu));
        details.insert("packet_size_ceiling".into(), json!(mtu));
    }
    if !has_addr {
        if !repair {
            return Err(format!("Missing ESP inner address {cidr} on {name}"));
        }
        // Do not divert an entire customer subnet when restoring a single peer.
        esp_watchdog::attempting(details);
        run(&[
            inner.family,
            "address",
            "add",
            &cidr,
            "dev",
            name,
            "noprefixroute",
        ])?;
        if !inner.address_present(name, run)? {
            return Err(format!("Failed to verify ESP address {cidr} on {name}"));
        }
        repairs.push("address".into());
    }
    if !has_route {
        if !repair {
            return Err(format!("Missing ESP peer route {target} on {name}"));
        }
        esp_watchdog::attempting(details);
        run(&[inner.family, "route", "add", &target, "dev", name])?;
        if !inner.route_present(name, run)? {
            return Err(format!("Failed to verify ESP route {target} on {name}"));
        }
        repairs.push("peer_route".into());
    }
    if !verified_route {
        inner.verify_effective_route(name, run)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_addresses_with_link_local_entries_preserve_conflict_checks() {
        let inner = Inner {
            local: "fd00::1".parse().unwrap(),
            peer: "fd00::2".parse().unwrap(),
            family: "-6",
            prefix: 64,
        };
        let inspect = |records: Value| {
            inner.address_present("esp0", &mut |args| {
                assert_eq!(args, ["-j", "-6", "address", "show"]);
                Ok(records.to_string())
            })
        };
        let owned = json!({"ifname":"esp0","addr_info":[
            {"local":"fd00::1","prefixlen":64}, {"local":"fe80::12","prefixlen":64}
        ]});
        let other = json!({"ifname":"other","addr_info":[{"local":"fd00::1","prefixlen":64}]});
        assert!(inspect(json!([owned])).unwrap());
        assert!(inspect(json!([owned, other])).is_err());
        assert!(inspect(json!([owned, {"ifname":"eth1","addr_info":[{}]}])).is_err());
    }
}

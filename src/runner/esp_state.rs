//! Reconcile only the two SAs and three host policies owned by a managed pair.
//! An exact GET must either match or return the kernel's specific lookup miss.
//! Never expose state output (which contains keys) or put keys on a command line.
use super::*;

type Ip<'a> = dyn FnMut(&[&str]) -> Result<String, String> + 'a;
type Batch<'a> = dyn FnMut(&str) -> Result<String, String> + 'a;

const NO_STATE: &str = "RTNETLINK answers: No such process";
const NO_POLICY: &str = "RTNETLINK answers: No such file or directory";

fn ip(args: &[&str]) -> Result<String, String> {
    run_command_capture("ip", args)
}

fn number(raw: &str) -> Option<u32> {
    match raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        Some(hex) => u32::from_str_radix(hex, 16).ok(),
        None => raw.parse().ok(),
    }
}

// Never combine fields from multiple records or accept an ambiguous field.
fn field<'a>(words: &[&'a str], name: &str) -> Option<&'a str> {
    let mut positions = words.iter().enumerate().filter(|(_, w)| **w == name);
    let (i, _) = positions.next()?;
    if positions.next().is_some() {
        return None;
    }
    words.get(i + 1).copied()
}

struct Flow {
    dir: &'static str,
    src: IpAddr,
    dst: IpAddr,
    inner_src: IpAddr,
    inner_dst: IpAddr,
    if_id: u32,
    reqid: u32,
    spi: u32,
    // External checks never possess a key and cannot authorize writes.
    crypto: Option<EspStateCrypto>,
}

impl Flow {
    fn wildcard(&self) -> &'static str {
        if self.inner_src.is_ipv4() {
            "0.0.0.0/0"
        } else {
            "::/0"
        }
    }

    fn outer_matches(&self, words: &[&str]) -> bool {
        matches!(words, ["src", src, "dst", dst, ..]
            if src.parse::<IpAddr>() == Ok(self.src) && dst.parse::<IpAddr>() == Ok(self.dst))
    }

    fn state_matches(&self, output: &str) -> bool {
        let words: Vec<_> = output.split_whitespace().collect();
        // The kernel indexes an ESP SA by destination, SPI and protocol.
        // A successful lookup alone does not establish source or ownership.
        let Some(index) = words.iter().position(|w| *w == "sel") else {
            return false;
        };
        let header = &words[..index];
        let selector = &words[index + 1..];
        let wildcard = self.wildcard();
        let count = |key: &str| header.iter().filter(|w| **w == key).count();
        self.outer_matches(header)
            && count("src") == 1
            && count("dst") == 1
            && selector == ["src", wildcard, "dst", wildcard]
            && field(header, "proto") == Some("esp")
            && field(header, "spi").and_then(number) == Some(self.spi)
            && field(header, "reqid").and_then(number) == Some(self.reqid)
            && field(header, "if_id").and_then(number) == Some(self.if_id)
            && field(header, "mode") == Some("tunnel")
            && (count("dir") == 0 || field(header, "dir") == Some(self.dir))
            && !header.iter().any(|w| {
                matches!(
                    *w,
                    "auth"
                        | "comp"
                        | "encap"
                        | "mark"
                        | "output-mark"
                        | "offload"
                        | "security"
                        | "tmpl"
                        | "pcpu-num"
                )
            })
            && match &self.crypto {
                None => return false,
                Some(EspStateCrypto::CbcHmacSha256 { .. }) => {
                    count("enc") == 1 && count("auth-trunc") == 1 && count("aead") == 0
                }
                Some(EspStateCrypto::LegacyGcm { .. }) => {
                    count("enc") == 0 && count("auth-trunc") == 0 && count("aead") == 1
                }
            }
            && self.crypto.as_ref().is_some_and(|crypto| {
                esp_state_output_matches(output, self.reqid, self.if_id, crypto)
            })
    }

    fn policy_matches(&self, output: &str, dir: &str) -> bool {
        let words: Vec<_> = output.split_whitespace().collect();
        let Some(index) = words.iter().position(|w| *w == "tmpl") else {
            return false;
        };
        let selector = &words[..index];
        let tmpl = &words[index + 1..];
        let host = |raw: &str, expected: IpAddr| {
            let suffix = if expected.is_ipv4() { "/32" } else { "/128" };
            raw.strip_suffix(suffix)
                .and_then(|s| s.parse::<IpAddr>().ok())
                == Some(expected)
        };
        // iproute2 prints if_id after the template. A policy must require
        // exactly one ESP tunnel, never a bypass, block or optional template.
        matches!(selector, ["src", src, "dst", dst, ..]
            if host(src, self.inner_src) && host(dst, self.inner_dst))
            && field(selector, "dir") == Some(dir)
            && field(&words, "if_id").and_then(number) == Some(self.if_id)
            && selector[4..].chunks(2).all(|pair| {
                matches!(
                    pair,
                    ["dir", _]
                        | ["priority", "0"]
                        | ["ptype", "main"]
                        | ["action", "allow"]
                        | ["if_id", _]
                )
            })
            && self.outer_matches(tmpl)
            && field(tmpl, "proto") == Some("esp")
            && field(tmpl, "mode") == Some("tunnel")
            && field(tmpl, "reqid").and_then(number) == Some(self.reqid)
            && tmpl[4..].chunks(2).all(|pair| {
                matches!(
                    pair,
                    ["proto", _]
                        | ["reqid", _]
                        | ["mode", _]
                        | ["level", "required"]
                        | ["if_id", _]
                )
            })
    }

    fn policy_command(&self, action: &str, dir: &str) -> Vec<String> {
        let mut args = string_args(&[
            "xfrm",
            "policy",
            action,
            "dir",
            dir,
            "src",
            &host_selector(&self.inner_src.to_string()),
            "dst",
            &host_selector(&self.inner_dst.to_string()),
            "if_id",
            &format!("0x{:x}", self.if_id),
        ]);
        if action == "add" {
            args.extend(string_args(&[
                "tmpl",
                "src",
                &self.src.to_string(),
                "dst",
                &self.dst.to_string(),
                "proto",
                "esp",
                "reqid",
                &self.reqid.to_string(),
                "mode",
                "tunnel",
            ]));
        }
        args
    }
}

#[derive(Clone, Copy)]
enum Object<'a> {
    State(&'a Flow),
    Policy(&'a Flow, &'static str),
}

impl Object<'_> {
    fn selector(self, action: &str) -> Vec<String> {
        match self {
            Self::State(f) => string_args(&[
                "xfrm",
                "state",
                action,
                "src",
                &f.src.to_string(),
                "dst",
                &f.dst.to_string(),
                "proto",
                "esp",
                "spi",
                &format!("0x{:x}", f.spi),
            ]),
            Self::Policy(f, dir) => f.policy_command(action, dir),
        }
    }

    fn present(self, run: &mut Ip<'_>, label: &str) -> Result<bool, String> {
        let args = self.selector("get");
        let absent = match self {
            Self::State(_) => NO_STATE,
            Self::Policy(..) => NO_POLICY,
        };
        let output = match run(&args.iter().map(String::as_str).collect::<Vec<_>>()) {
            Ok(output) => output,
            Err(e) if e.trim() == absent => return Ok(false),
            Err(_) => {
                return Err(format!(
                    "Could not inspect ESP {label}. Check iproute2 and network permissions."
                ))
            }
        };
        let matches = match self {
            Self::State(f) => f.state_matches(&output),
            Self::Policy(f, dir) => f.policy_matches(&output, dir),
        };
        if !matches {
            return Err(format!("ESP {label} conflicts with the configured tunnel or could not be verified. Check the peer pair and key configuration."));
        }
        Ok(true)
    }

    fn add(self, run: &mut Ip<'_>, batch: &mut Batch<'_>) -> Result<String, String> {
        match self {
            Self::State(f) => batch(
                &build_esp_state_add_command(
                    &f.src.to_string(),
                    &f.dst.to_string(),
                    f.spi,
                    f.reqid,
                    f.if_id,
                    f.wildcard(),
                    f.crypto.as_ref().ok_or("External ESP state is read-only")?,
                )
                .join(" "),
            ),
            Self::Policy(f, dir) => {
                let args = f.policy_command("add", dir);
                run(&args.iter().map(String::as_str).collect::<Vec<_>>())
            }
        }
    }
}

struct Pair {
    out: Flow,
    inbound: Flow,
}

#[derive(Default)]
struct Inventory<'a> {
    present: Vec<Object<'a>>,
    missing: Vec<(&'static str, Object<'a>)>,
}

impl Inventory<'_> {
    fn check_creation(&self, check: &TunnelCheck) -> Result<(), String> {
        if self
            .missing
            .iter()
            .any(|(_, o)| matches!(o, Object::State(_)))
        {
            ensure_esp_creation_safe(check)?;
        }
        Ok(())
    }

    fn require_owner(&self, existing_link: bool) -> Result<(), String> {
        // A predictable interface name and if_id alone are not sufficient
        // evidence for taking over an already existing interface.
        if existing_link && !self.present.iter().any(|o| matches!(o, Object::State(_))) {
            return Err(
                "ESP ownership conflict. No matching association on the existing XFRM link.".into(),
            );
        }
        Ok(())
    }

    // Only the explicit administrative removal path consumes this plan.
    // Use the same selectors we just verified and omit absent objects.
    fn cleanup_plan(self) -> Vec<Vec<String>> {
        self.present
            .into_iter()
            .rev()
            .map(|o| o.selector("delete"))
            .collect()
    }
}

impl Pair {
    fn new(check: &TunnelCheck, interface: &str) -> Result<Self, String> {
        if !check.auto_create_interface
            || check.protocol != TunnelProtocol::Esp
            || check.interface.as_deref() != Some(interface)
        {
            return Err("ESP state reconciliation requires a managed ESP interface".into());
        }
        validate_tunnel_configuration(check)?;
        let if_id = resolve_xfrm_if_id(check);
        let reqid = resolve_esp_reqid(check);
        let local = resolve_effective_local_outer(check)?;
        let peer = check
            .outer_remote
            .as_deref()
            .ok_or("Missing ESP outer peer")?;
        let address = |s: &str| s.parse::<IpAddr>().map_err(|_| "Invalid ESP address");
        let inner = address(&resolved_inner_local_ip(check)?)?;
        let remote = address(
            check
                .inner_probe
                .as_deref()
                .ok_or("Missing ESP inner peer")?,
        )?;
        let outer = address(&local)?;
        let other = address(peer)?;
        if if_id == 0
            || outer == other
            || outer.is_ipv4() != other.is_ipv4()
            || inner == remote
            || inner.is_ipv4() != remote.is_ipv4()
            || [inner, remote]
                .iter()
                .any(|addr| *addr == outer || *addr == other)
            || [outer, other, inner, remote].iter().any(|addr| {
                addr.is_unspecified()
                    || addr.is_multicast()
                    || addr.is_loopback()
                    || *addr == IpAddr::V4(Ipv4Addr::BROADCAST)
            })
        {
            return Err("ESP requires a nonzero if_id and distinct unicast endpoint pairs".into());
        }
        let flow = |dir, src: &str, dst: &str, inner_src, inner_dst| -> Result<Flow, String> {
            Ok(Flow {
                dir,
                src: address(src)?,
                dst: address(dst)?,
                inner_src,
                inner_dst,
                if_id,
                reqid,
                spi: resolve_esp_spi(src, dst, if_id, "out"),
                crypto: Some(derive_esp_state_crypto(check, src, dst)?),
            })
        };
        Ok(Self {
            out: flow("out", &local, peer, inner, remote)?,
            inbound: flow("in", peer, &local, remote, inner)?,
        })
    }

    fn inspect(&self, run: &mut Ip<'_>) -> Result<Inventory<'_>, String> {
        let mut inventory = Inventory::default();
        for (label, object) in [
            ("state_out", Object::State(&self.out)),
            ("state_in", Object::State(&self.inbound)),
            ("policy_out", Object::Policy(&self.out, "out")),
            ("policy_in", Object::Policy(&self.inbound, "in")),
            ("policy_fwd", Object::Policy(&self.inbound, "fwd")),
        ] {
            if object.present(run, label)? {
                inventory.present.push(object);
            } else {
                inventory.missing.push((label, object));
            }
        }
        Ok(inventory)
    }
}

pub(super) fn audit_ownership(
    check: &TunnelCheck,
    interface: &str,
    existing_link: bool,
) -> Result<(), String> {
    let pair = Pair::new(check, interface)?;
    let inventory = pair.inspect(&mut ip)?;
    inventory.check_creation(check)?;
    inventory.require_owner(existing_link)
}

/// Never assume an unrelated SA with one matching address proves that the
/// configured external pair has directional policies and a usable XFRM path.
pub(super) fn inspect_external(check: &TunnelCheck, if_id: u32) -> Result<(), String> {
    let local = resolve_effective_local_outer(check)?
        .parse::<IpAddr>()
        .map_err(|_| "Invalid ESP local endpoint")?;
    let peer = check
        .outer_remote
        .as_deref()
        .and_then(|s| s.parse::<IpAddr>().ok())
        .ok_or("Invalid ESP peer endpoint")?;
    let inner = resolved_inner_local_ip(check)?
        .parse::<IpAddr>()
        .map_err(|_| "Invalid ESP inner address")?;
    let remote = check
        .inner_probe
        .as_deref()
        .and_then(|s| s.parse::<IpAddr>().ok())
        .ok_or("Invalid ESP inner peer")?;
    let states = ip(&["xfrm", "state", "list", "nokeys"])
        .map_err(|_| "Cannot inspect external ESP states")?;
    let out = observed_flow(&states, "out", if_id, local, peer, inner, remote)?;
    let inbound = observed_flow(&states, "in", if_id, peer, local, remote, inner)?;
    for (flow, dir) in [(&out, "out"), (&inbound, "in"), (&inbound, "fwd")] {
        if !Object::Policy(flow, dir).present(&mut ip, "external policy")? {
            return Err("Missing external ESP policy".into());
        }
    }
    Ok(())
}

fn observed_flow(
    states: &str,
    dir: &'static str,
    if_id: u32,
    src: IpAddr,
    dst: IpAddr,
    inner_src: IpAddr,
    inner_dst: IpAddr,
) -> Result<Flow, String> {
    let mut observed = None;
    for record in states
        .trim_start()
        .strip_prefix("src ")
        .into_iter()
        .flat_map(|s| s.split("\nsrc "))
    {
        let words = record
            .split_whitespace()
            .take_while(|w| *w != "sel")
            .collect::<Vec<_>>();
        let (Some(reqid), Some(spi)) = (
            field(&words, "reqid").and_then(number),
            field(&words, "spi").and_then(number),
        ) else {
            continue;
        };
        if !matches!(words.as_slice(), [from, "dst", to, ..]
            if from.parse::<IpAddr>() == Ok(src) && to.parse::<IpAddr>() == Ok(dst))
            || field(&words, "if_id").and_then(number) != Some(if_id)
            || field(&words, "proto") != Some("esp")
            || field(&words, "mode") != Some("tunnel")
            || (words.contains(&"dir") && field(&words, "dir") != Some(dir))
            || words.contains(&"mark")
        {
            continue;
        }
        if observed.is_some() {
            return Err("Ambiguous external ESP state".into());
        }
        observed = Some(Flow {
            dir,
            src,
            dst,
            inner_src,
            inner_dst,
            if_id,
            reqid,
            spi,
            crypto: None,
        });
    }
    observed.ok_or_else(|| "No matching external ESP state".into())
}

pub(super) fn cleanup_plan(
    check: &TunnelCheck,
    interface: &str,
) -> Result<Vec<Vec<String>>, String> {
    let pair = Pair::new(check, interface)?;
    let inventory = pair.inspect(&mut ip)?;
    inventory.require_owner(true)?;
    Ok(inventory.cleanup_plan())
}

pub(super) fn reconcile(
    check: &TunnelCheck,
    interface: &str,
    details: &mut BTreeMap<String, Value>,
    repair: bool,
) -> Result<bool, String> {
    reconcile_with(
        check,
        interface,
        details,
        repair,
        &mut ip,
        &mut crate::guarded_ip::batch,
    )
}

fn reconcile_with(
    check: &TunnelCheck,
    interface: &str,
    details: &mut BTreeMap<String, Value>,
    repair: bool,
    run: &mut Ip<'_>,
    batch: &mut Batch<'_>,
) -> Result<bool, String> {
    let pair = Pair::new(check, interface)?;
    let f = &pair.out;
    details.insert("esp_if_id".into(), json!(format!("0x{:x}", f.if_id)));
    details.insert("esp_reqid".into(), json!(f.reqid));
    details.insert("esp_local_outer".into(), json!(f.src));
    details.insert("esp_remote_outer".into(), json!(f.dst));
    details.insert("esp_local_inner".into(), json!(f.inner_src));
    details.insert("esp_remote_inner".into(), json!(f.inner_dst));
    details.insert("esp_state_repairs".into(), json!([]));
    // Inspect all five objects before any write, including on first provision.
    let inventory = pair.inspect(run)?;
    if !inventory.missing.is_empty() {
        details.insert("esp_drift".into(), json!(true));
    }
    inventory.check_creation(check)?;
    if repair {
        inventory.require_owner(details.get("managed_tunnel_created") == Some(&json!(false)))?;
    }
    let missing = inventory.missing;
    details.insert("esp_configuration_reused".into(), json!(missing.is_empty()));
    if missing.is_empty() {
        return Ok(false);
    }
    if !repair {
        return Err(format!("Missing ESP {} on {interface}", missing[0].0));
    }
    let mut repairs = Vec::new();
    for (label, object) in missing {
        esp_watchdog::attempting(details);
        object
            .add(run, batch)
            .map_err(|_| format!("Failed to add ESP {label} on {interface}"))?;
        repairs.push(label);
        details.insert("esp_state_repairs".into(), json!(repairs));
        if !object.present(run, label)? {
            return Err(format!(
                "Failed to verify ESP {label} on {interface} after repair"
            ));
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check() -> TunnelCheck {
        serde_json::from_value(json!({
            "id": "test-esp", "protocol": "esp", "interface": "imtest0",
            "auto_create_interface": true, "local_outer": "192.0.2.1", "outer_remote": "192.0.2.2",
            "inner_local_cidr": "10.20.0.1/30", "inner_probe": "10.20.0.2",
            "esp_key_derivation": "hkdf_sha256", "esp_cipher": "aes_cbc_hmac_sha256",
            "tunnel_key": "synthetic-test-secret-for-local-unit-tests"
        }))
        .unwrap()
    }

    fn state(f: &Flow) -> String {
        let algorithms = match f.crypto.as_ref().unwrap() {
            EspStateCrypto::LegacyGcm { key } => format!("aead rfc4106(gcm(aes)) {key} 128"),
            EspStateCrypto::CbcHmacSha256 {
                encryption_key,
                authentication_key,
            } => format!(
                "auth-trunc hmac(sha256) {authentication_key} 128\n enc cbc(aes) {encryption_key}"
            ),
        };
        format!(
            "src {} dst {}\n proto esp spi 0x{:08x} reqid {} mode tunnel\n replay-window 0\n \
            {algorithms}\n anti-replay context: seq 0x0, oseq 0x1, bitmap 0x00000000\n \
            if_id 0x{:x}\n sel src {} dst {}\n",
            f.src,
            f.dst,
            f.spi,
            f.reqid,
            f.if_id,
            f.wildcard(),
            f.wildcard()
        )
    }

    fn policy(f: &Flow, dir: &str) -> String {
        format!(
            "src {} dst {}\n dir {dir} priority 0 ptype main\n tmpl src {} dst {}\n \
            proto esp reqid {} mode tunnel\n if_id 0x{:x}\n",
            host_selector(&f.inner_src.to_string()),
            host_selector(&f.inner_dst.to_string()),
            f.src,
            f.dst,
            f.reqid,
            f.if_id
        )
    }

    fn records(pair: &Pair) -> [Result<String, String>; 5] {
        [
            Ok(state(&pair.out)),
            Ok(state(&pair.inbound)),
            Ok(policy(&pair.out, "out")),
            Ok(policy(&pair.inbound, "in")),
            Ok(policy(&pair.inbound, "fwd")),
        ]
    }

    #[test]
    fn external_state_is_directional_and_cannot_be_written() {
        let pair = Pair::new(&check(), "imtest0").unwrap();
        let f = &pair.out;
        let extract = |text: &str| {
            observed_flow(text, "out", f.if_id, f.src, f.dst, f.inner_src, f.inner_dst)
        };
        let output = format!("{}{}", state(&pair.inbound), state(f));
        let observed = extract(&output).unwrap();
        assert!(observed.policy_matches(&policy(f, "out"), "out"));
        assert!(Object::State(&observed)
            .add(&mut |_| panic!(), &mut |_| panic!())
            .is_err());
        assert!(extract(&state(&pair.inbound)).is_err());
        assert!(extract(&output.replace("proto esp", "proto ah")).is_err());
        assert!(extract(&format!("{output}{output}")).is_err());
    }

    #[test]
    fn link_identity_without_an_owned_association_cannot_authorize_writes() {
        let pair = Pair::new(&check(), "imtest0").unwrap();
        let mut replies = records(&pair);
        replies[0] = Err(NO_STATE.into());
        replies[1] = Err(NO_STATE.into());
        let mut replies = replies.into_iter();
        let inventory = pair.inspect(&mut |_| replies.next().unwrap()).unwrap();
        assert!(inventory.require_owner(true).is_err());
        assert!(inventory.require_owner(false).is_ok());
    }

    #[test]
    fn matches_one_complete_sa_and_one_required_policy_template() {
        let pair = Pair::new(&check(), "imtest0").unwrap();
        let out = &pair.out;
        let sa = state(out);
        assert!(out.state_matches(&sa));
        for bad in [
            sa.replace("192.0.2.1", "192.0.2.10"),
            sa.replace("proto esp", "proto ah"),
            sa.replace("spi 0x", "spi 0xff"),
            sa.replace("mode tunnel", "mode transport"),
            sa.replace("hmac(sha256)", "hmac(sha1)"),
            sa.replace("if_id 0x", "if_id 0xff"),
            sa.replace("0.0.0.0/0", "::/0"),
            sa.replace("sel ", "dir in sel "),
            format!("{sa}{sa}"),
        ] {
            assert!(!out.state_matches(&bad));
        }
        let rule = policy(out, "out");
        assert!(out.policy_matches(&rule, "out"));
        for bad in [
            rule.replace("10.20.0.1/32", "10.20.0.10/32"),
            rule.replace("/32", "/24"),
            rule.replace("dir out", "dir in"),
            rule.replace("192.0.2.2", "192.0.2.20"),
            rule.replace("proto esp", "proto ah"),
            rule.replace("reqid ", "reqid 99"),
            rule.replace("if_id 0x", "if_id 0xff"),
            rule.replace("mode tunnel", "mode transport"),
            rule.replace("priority 0", "action block priority 0"),
            format!("{rule} level use"),
            format!("{rule}{rule}"),
        ] {
            assert!(!out.policy_matches(&bad, "out"));
        }
    }

    #[test]
    fn accepts_equivalent_ipv6_spellings_and_reuses_healthy_configuration() {
        let mut c = check();
        c.local_outer = Some("2001:db8::1".into());
        c.outer_remote = Some("2001:db8::2".into());
        c.inner_local_cidr = Some("fd00::1/64".into());
        c.inner_probe = Some("fd00::2".into());
        let pair = Pair::new(&c, "imtest0").unwrap();
        let mut replies = records(&pair).into_iter();
        let mut details = BTreeMap::new();
        let changed = reconcile_with(
            &c,
            "imtest0",
            &mut details,
            true,
            &mut |args| {
                assert_eq!(args[2], "get");
                replies.next().unwrap().map(|r| r.replace("::1", "::0001"))
            },
            &mut |_| panic!("unexpected state write"),
        )
        .unwrap();
        assert!(!changed);
        assert!(replies.next().is_none());
        assert_eq!(details["esp_configuration_reused"], true);
    }

    #[test]
    fn repairs_a_single_missing_object_and_verifies_it_without_touching_others() {
        let c = check();
        let pair = Pair::new(&c, "imtest0").unwrap();
        for (i, label) in [(1, "state_in"), (2, "policy_out")] {
            let mut replies = records(&pair);
            let absent = if i == 1 { NO_STATE } else { NO_POLICY };
            let verify = std::mem::replace(&mut replies[i], Err(absent.into()));
            let mut reads = replies.into_iter().chain([verify]);
            let mut details = BTreeMap::new();
            let mut state_adds = 0;
            let mut policy_adds = 0;
            let changed = reconcile_with(
                &c,
                "imtest0",
                &mut details,
                true,
                &mut |args| {
                    assert!(!args.contains(&"auth-trunc") && !args.contains(&"enc"));
                    if args[2] == "add" {
                        assert_eq!(&args[..5], &["xfrm", "policy", "add", "dir", "out"]);
                        assert!(args.ends_with(&["mode", "tunnel"]));
                        policy_adds += 1;
                        return Ok(String::new());
                    }
                    assert_eq!(args[2], "get");
                    reads.next().unwrap()
                },
                &mut |line| {
                    assert!(
                        line.starts_with("xfrm state add src 192.0.2.2 dst 192.0.2.1 proto esp ")
                    );
                    assert!(
                        line.contains("auth-trunc hmac(sha256)") && line.contains("enc cbc(aes)")
                    );
                    state_adds += 1;
                    Ok(String::new())
                },
            )
            .unwrap();
            assert!(changed && reads.next().is_none());
            assert_eq!(
                (state_adds, policy_adds),
                if i == 1 { (1, 0) } else { (0, 1) }
            );
            assert_eq!(details["esp_state_repairs"], json!([label]));
            let public = json!(details).to_string();
            assert!(!public.contains(c.tunnel_key.as_deref().unwrap()));
            for token in state(&pair.inbound)
                .split_whitespace()
                .filter(|t| t.len() > 40)
            {
                assert!(!public.contains(token));
            }
        }
    }

    #[test]
    fn preflight_fails_closed_before_any_add() {
        for case in [
            "timeout",
            "wrong_errno",
            "conflict",
            "empty",
            "legacy",
            "readonly",
        ] {
            let mut c = check();
            if case == "legacy" {
                c.esp_cipher = EspCipher::LegacyAesGcm;
            }
            let pair = Pair::new(&c, "imtest0").unwrap();
            let mut replies = records(&pair);
            replies[0] = Err(NO_STATE.into());
            replies[4] = match case {
                "timeout" => Err("ip timed out with sensitive text".into()),
                "wrong_errno" => Err(NO_STATE.into()),
                "conflict" => Ok(policy(&pair.out, "fwd")),
                "empty" => Ok(String::new()),
                _ => Ok(policy(&pair.inbound, "fwd")),
            };
            let mut replies = replies.into_iter();
            let mut details = BTreeMap::new();
            let err = reconcile_with(
                &c,
                "imtest0",
                &mut details,
                case != "readonly",
                &mut |args| {
                    assert_eq!(args[2], "get");
                    replies.next().unwrap()
                },
                &mut |_| panic!("unexpected state write"),
            )
            .unwrap_err();
            assert!(!err.contains("sensitive"));
            assert_eq!(details["esp_state_repairs"], json!([]));
            if case == "legacy" {
                assert!(err.contains("AES-GCM"));
            }
        }
    }

    #[test]
    fn explicit_cleanup_uses_only_verified_keyless_selectors() {
        let pair = Pair::new(&check(), "imtest0").unwrap();
        let mut replies = records(&pair);
        replies[1] = Err(NO_STATE.into());
        replies[2] = Err(NO_POLICY.into());
        let mut replies = replies.into_iter();
        let mut verified = Vec::new();
        let plan = pair
            .inspect(&mut |args| {
                assert_eq!(args[2], "get");
                let result = replies.next().unwrap();
                if result.is_ok() {
                    let mut command = string_args(args);
                    command[2] = "delete".into();
                    verified.push(command);
                }
                result
            })
            .unwrap()
            .cleanup_plan();
        verified.reverse();
        assert_eq!(plan.len(), 3);
        assert_eq!(plan, verified);
        assert_eq!(plan[0][1], "policy");
        assert_eq!(plan[2][1], "state");
        assert!(plan.iter().flatten().all(|arg| arg.len() < 40));
    }

    #[test]
    fn failed_batch_or_failed_verification_stops_without_a_retry() {
        let c = check();
        let pair = Pair::new(&c, "imtest0").unwrap();
        for batch_succeeds in [false, true] {
            let mut replies = records(&pair);
            replies[0] = Err(NO_STATE.into());
            replies[1] = Err(NO_STATE.into());
            let mut replies = replies.into_iter().chain([Err(NO_STATE.into())]);
            let mut details = BTreeMap::new();
            let mut adds = 0;
            let error = reconcile_with(
                &c,
                "imtest0",
                &mut details,
                true,
                &mut |args| {
                    assert_eq!(args[2], "get");
                    replies.next().unwrap()
                },
                &mut |line| {
                    adds += 1;
                    if batch_succeeds {
                        Ok(String::new())
                    } else {
                        Err(line.into())
                    }
                },
            )
            .unwrap_err();
            assert_eq!(adds, 1);
            assert!(error.contains("state_out"));
            assert!(!error.contains("auth-trunc"));
            assert_eq!(
                details["esp_state_repairs"],
                if batch_succeeds {
                    json!(["state_out"])
                } else {
                    json!([])
                }
            );
        }
    }
}

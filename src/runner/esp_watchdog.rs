//! Rate-limit local ESP repairs. Peer probes run separately and cannot change
//! the circuit. A cooldown suppresses writes, never the next inspection.
use super::{stable_tunnel_id, tunnel_runtime_fingerprint};
use crate::config::{CheckDefinition, TunnelCheck, TunnelProtocol};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

type Details = BTreeMap<String, Value>;
const DELAYS_SECS: [u64; 3] = [30, 60, 600];
const STABLE_FOR: Duration = Duration::from_secs(600);

#[derive(Default)]
struct Registry {
    // Different check IDs may name the same kernel device. Keep its gate alive
    // through retirement until the last operation (including cleanup) exits.
    interfaces: BTreeMap<String, Arc<Mutex<()>>>,
    checks: BTreeMap<String, Arc<Mutex<Circuit>>>,
}

fn registry() -> MutexGuard<'static, Registry> {
    static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();
    REGISTRY
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

fn interface(check: &TunnelCheck) -> Result<&str, String> {
    if check.protocol != TunnelProtocol::Esp || !check.auto_create_interface {
        return Err("Expected a managed ESP tunnel".into());
    }
    check
        .interface
        .as_deref()
        .filter(|name| !name.is_empty())
        .ok_or_else(|| "Missing ESP interface".into())
}

pub(super) fn sync(checks: &[CheckDefinition]) {
    let active = checks
        .iter()
        .filter_map(|definition| match definition {
            CheckDefinition::Tunnel(check) if interface(check).is_ok() => Some(check.id.as_str()),
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    let mut registry = registry();
    registry.checks.retain(|id, _| active.contains(id.as_str()));
    registry
        .interfaces
        .retain(|_, gate| Arc::strong_count(gate) > 1);
}

pub(super) fn retire(check_id: &str) {
    registry().checks.remove(check_id);
}

// Deletion must finish even if an inspection was running when the monitor
// was removed. Wait on this interface only, outside the registry lock.
pub(super) fn with_cleanup<T>(
    check: &TunnelCheck,
    operation: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    let name = interface(check)?;
    let gate = Arc::clone(registry().interfaces.entry(name.into()).or_default());
    let _guard = gate.lock().map_err(|_| "ESP interface lock poisoned")?;
    let result = operation()?;
    retire(&check.id);
    Ok(result)
}

pub(super) fn watch<T>(
    check: &TunnelCheck,
    details: &mut Details,
    operation: impl FnOnce(bool, &mut Details) -> Result<T, String>,
) -> Result<T, String> {
    // A reused result map must not count a previous repair as a new strike.
    for key in [
        "esp_watchdog_retry_secs",
        "esp_repairs",
        "esp_state_repairs",
    ] {
        details.remove(key);
    }
    details.insert("esp_watchdog_status".into(), json!("blocked"));
    let name = interface(check)?;
    let mut registry = registry();
    let gate = Arc::clone(registry.interfaces.entry(name.into()).or_default());
    let _guard = gate
        .try_lock()
        .map_err(|_| "ESP interface is busy or unavailable")?;
    let circuit = Arc::clone(registry.checks.entry(check.id.clone()).or_default());
    drop(registry);
    let mut circuit = circuit
        .try_lock()
        .map_err(|_| "ESP check is busy or unavailable")?;
    circuit.inspect(check, details, Instant::now, operation)
}

#[derive(Default)]
struct Circuit {
    fingerprint: String,
    strikes: usize,
    retry_at: Option<Instant>,
    healthy_since: Option<Instant>,
}

impl Circuit {
    fn inspect<T>(
        &mut self,
        check: &TunnelCheck,
        details: &mut Details,
        clock: impl Fn() -> Instant,
        operation: impl FnOnce(bool, &mut Details) -> Result<T, String>,
    ) -> Result<T, String> {
        let fingerprint = tunnel_runtime_fingerprint(check)?;
        if self.fingerprint != fingerprint {
            *self = Self {
                fingerprint,
                ..Self::default()
            };
        }
        let allowed = check.esp_watchdog && !self.retry_at.is_some_and(|until| clock() < until);
        let result = operation(allowed, details);
        let now = clock();
        let repaired = collect_repairs(details);
        let status = if !check.esp_watchdog {
            "observing"
        } else if result.is_ok() && !repaired {
            // A single clean sample between repairs can still be a flapping link.
            let since = *self.healthy_since.get_or_insert(now);
            if now.duration_since(since) >= STABLE_FOR {
                self.strikes = 0;
                self.retry_at = None;
            }
            "healthy"
        } else {
            self.healthy_since = None;
            if allowed {
                // Count at most one event per pass, including partial repairs.
                // Stable jitter spreads retries after a shared host outage.
                self.strikes = (self.strikes + 1).min(DELAYS_SECS.len());
                let delay = DELAYS_SECS[self.strikes - 1];
                let jitter = u64::from(stable_tunnel_id(&check.id)) % (delay / 10 + 1);
                self.retry_at = Some(now + Duration::from_secs(delay + jitter));
                if result.is_ok() {
                    "repaired"
                } else {
                    "blocked"
                }
            } else {
                // Failed observations cannot slide the deadline indefinitely.
                "cooldown"
            }
        };
        details.insert("esp_watchdog_status".into(), json!(status));
        if let Some(until) = self.retry_at.filter(|until| *until > now) {
            let remaining = until.duration_since(now);
            let seconds = remaining.as_secs() + u64::from(remaining.subsec_nanos() > 0);
            details.insert("esp_watchdog_retry_secs".into(), json!(seconds));
        }
        result
    }
}

fn collect_repairs(details: &mut Details) -> bool {
    let mut repairs = match details.remove("esp_repairs") {
        Some(Value::Array(values)) => values,
        _ => Vec::new(),
    };
    if let Some(states) = details.get("esp_state_repairs").and_then(Value::as_array) {
        repairs.extend_from_slice(states);
    }
    let changed = !repairs.is_empty();
    details.insert("esp_repairs".into(), Value::Array(repairs));
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tunnel(name: &str) -> TunnelCheck {
        serde_json::from_value(json!({
            "id": name, "protocol": "esp", "interface": name, "auto_create_interface": true
        }))
        .unwrap()
    }

    fn failure(circuit: &mut Circuit, check: &TunnelCheck, now: Instant, status: &str) -> u64 {
        let mut details = Details::new();
        let result: Result<(), String> = circuit.inspect(
            check,
            &mut details,
            || now,
            |allowed, _| {
                assert_eq!(allowed, status == "blocked");
                Err("local inspection failed".into())
            },
        );
        assert_eq!(result.unwrap_err(), "local inspection failed");
        assert_eq!(details["esp_watchdog_status"], status);
        details
            .get("esp_watchdog_retry_secs")
            .and_then(Value::as_u64)
            .unwrap_or(0)
    }

    #[test]
    fn retry_deadlines_are_bounded_and_observations_do_not_extend_them() {
        let check = tunnel("wd-retry");
        let mut circuit = Circuit::default();
        let mut now = Instant::now();
        for delay in [30, 60, 600, 600] {
            let wait = failure(&mut circuit, &check, now, "blocked");
            assert!((delay..=delay + delay / 10).contains(&wait));
            now += Duration::from_secs(wait);
            let before = now - Duration::from_millis(1);
            assert_eq!(failure(&mut circuit, &check, before, "cooldown"), 1);
        }
    }

    #[test]
    fn repairs_count_once_per_pass_and_a_single_good_sample_does_not_hide_flaps() {
        let check = tunnel("wd-flap");
        let mut circuit = Circuit::default();
        let mut now = Instant::now();
        for delay in [30, 60, 600] {
            let mut details = Details::new();
            circuit
                .inspect(
                    &check,
                    &mut details,
                    || now,
                    |allowed, out| {
                        assert!(allowed);
                        out.insert("esp_repairs".into(), json!(["link_up"]));
                        out.insert("esp_state_repairs".into(), json!(["policy_out"]));
                        Ok(())
                    },
                )
                .unwrap();
            assert_eq!(details["esp_watchdog_status"], "repaired");
            assert_eq!(details["esp_repairs"], json!(["link_up", "policy_out"]));
            let wait = details["esp_watchdog_retry_secs"].as_u64().unwrap();
            assert!((delay..=delay + delay / 10).contains(&wait));
            let mut healthy = Details::new();
            circuit
                .inspect(
                    &check,
                    &mut healthy,
                    || now,
                    |allowed, _| {
                        assert!(!allowed);
                        Ok(())
                    },
                )
                .unwrap();
            assert_eq!(healthy["esp_watchdog_status"], "healthy");
            now += Duration::from_secs(wait);
        }
        // A second clean inspection after ten stable minutes clears the penalty.
        circuit
            .inspect(&check, &mut Details::new(), || now, |_, _| Ok(()))
            .unwrap();
        assert!((30..=33).contains(&failure(&mut circuit, &check, now, "blocked")));
    }

    #[test]
    fn partial_repairs_remain_visible_even_when_later_inspection_fails() {
        let mut circuit = Circuit::default();
        let mut details = Details::new();
        let check = tunnel("wd-partial");
        let now = Instant::now();
        let result: Result<(), String> = circuit.inspect(
            &check,
            &mut details,
            || now,
            |_, out| {
                out.insert("esp_state_repairs".into(), json!(["state_in"]));
                Err("failed to verify policy".into())
            },
        );
        assert!(result.is_err());
        assert_eq!(details["esp_watchdog_status"], "blocked");
        assert_eq!(details["esp_repairs"], json!(["state_in"]));
        assert!((30..=33).contains(&failure(&mut circuit, &check, now, "cooldown")));
    }

    #[test]
    fn observation_is_read_only_and_only_runtime_edits_reset_the_circuit() {
        let mut check = tunnel("wd-config");
        let mut circuit = Circuit::default();
        let now = Instant::now();
        let wait = failure(&mut circuit, &check, now, "blocked");
        check.interval_secs += 1;
        assert_eq!(failure(&mut circuit, &check, now, "cooldown"), wait);
        check.mtu = Some(1350);
        assert_eq!(failure(&mut circuit, &check, now, "blocked"), wait);
        check.esp_watchdog = false;
        assert_eq!(failure(&mut circuit, &check, now, "observing"), 0);
        check.esp_watchdog = true;
        assert_eq!(failure(&mut circuit, &check, now, "blocked"), wait);
    }

    #[test]
    fn cleanup_and_retirement_exclude_same_device_only() {
        let check = tunnel("wd-cleanup");
        let mut alias = check.clone();
        alias.id = "wd-alias".into();
        let other = tunnel("wd-unrelated");
        with_cleanup(&check, || {
            retire(&check.id);
            let busy: Result<(), String> = watch(&alias, &mut Details::new(), |_, _| {
                panic!("inspection raced cleanup");
            });
            assert!(busy.is_err());
            watch(&other, &mut Details::new(), |allowed, _| {
                assert!(allowed);
                Ok(())
            })
        })
        .unwrap();
        let mut details = Details::new();
        let failed: Result<(), String> = watch(&check, &mut details, |_, out| {
            out.insert("esp_repairs".into(), json!(["link_up"]));
            Err("failed".into())
        });
        assert!(failed.is_err());
        retire(&check.id);
        watch(&check, &mut details, |allowed, _| {
            assert!(allowed);
            Ok(())
        })
        .unwrap();
        assert_eq!(details["esp_watchdog_status"], "healthy");
        assert!(!details.contains_key("esp_watchdog_retry_secs"));
        assert_eq!(details["esp_repairs"], json!([]));
        retire(&check.id);
        retire(&other.id);
    }
}

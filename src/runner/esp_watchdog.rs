//! Rate-limit local ESP repairs. Read-only inspection continues through a
//! cooldown or suspension. A peer failure can never authorize a write.
use super::{stable_tunnel_id, tunnel_runtime_fingerprint};
use crate::config::{CheckDefinition, TunnelCheck, TunnelProtocol};
use crate::types::PersistedState;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

type Details = BTreeMap<String, Value>;
const DELAYS_SECS: [u64; 6] = [30, 60, 120, 240, 480, 600];
const STABLE_FOR: Duration = Duration::from_secs(600);
const FAILURE_WINDOW: Duration = Duration::from_secs(600);
const FAILURE_LIMIT: usize = 3;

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

// The application already atomically checkpoints the last completed check.
// The worker registry only lives until restart. Rehydrate its write budget
// once, before the first managed check can issue commands. An old snapshot
// without these optional fields has no active circuit to restore.
pub(super) fn restore(
    check: &TunnelCheck,
    state: &Arc<Mutex<PersistedState>>,
) -> Result<(), String> {
    if !check.esp_watchdog || registry().checks.contains_key(&check.id) {
        return Ok(());
    }
    let saved = state.lock().map_err(|_| "ESP recovery state unavailable")?;
    let Some(previous) = saved.last_results.get(&check.id) else {
        return Ok(());
    };
    if previous.details.get("protocol") != Some(&json!("esp")) {
        return Ok(());
    }
    let mut circuit = Circuit::default();
    circuit.restore_budget(&previous.details, Instant::now(), super::unix_now());
    drop(saved);
    circuit.fingerprint = tunnel_runtime_fingerprint(check)?;
    registry()
        .checks
        .entry(check.id.clone())
        .or_insert_with(|| Arc::new(Mutex::new(circuit)));
    Ok(())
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
        "esp_watchdog_retry_at_unix",
        "esp_failure_times_unix",
        "esp_repairs",
        "esp_state_repairs",
        "esp_watchdog_reason",
        "esp_failure_group",
        "esp_write_attempted",
        "esp_failed_repairs",
        "esp_drift",
        "esp_configuration_reused",
    ] {
        details.remove(key);
    }
    details.insert("esp_local_status".into(), json!("unverified"));
    details.insert("esp_peer_status".into(), json!("unverified"));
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

// Called immediately before a mutating command, including the first one.
// A command can fail or time out before an action reaches esp_repairs.
pub(super) fn attempting(details: &mut Details) {
    details.insert("esp_write_attempted".into(), json!(true));
}

// A positive interface-bound response following a clean inspection is
// sufficient to reset a suspension. No new command is issued to clear it.
pub(super) fn peer_verified(check: &TunnelCheck, details: &mut Details) {
    if details.get("esp_watchdog_status") != Some(&json!("suspended")) {
        return;
    }
    let Some(circuit) = registry().checks.get(&check.id).cloned() else {
        return;
    };
    let Ok(mut circuit) = circuit.try_lock() else {
        return;
    };
    clear_if_recovered(&mut circuit, check, details);
}

fn clear_if_recovered(circuit: &mut Circuit, check: &TunnelCheck, details: &mut Details) {
    if circuit.suspended
        && circuit.healthy_since.is_some()
        && details.get("esp_local_status") == Some(&json!("healthy"))
        && details.get("esp_peer_status") == Some(&json!("reachable"))
        && tunnel_runtime_fingerprint(check).ok().as_ref() == Some(&circuit.fingerprint)
    {
        circuit.reset();
        details.insert("esp_failed_repairs".into(), json!(0));
        details.insert("esp_watchdog_status".into(), json!("healthy"));
        details.remove("esp_watchdog_reason");
        details.remove("esp_failure_group");
        details.remove("esp_failure_times_unix");
    }
}

#[derive(Default)]
struct Circuit {
    fingerprint: String,
    strikes: usize,
    // Never exceeds FAILURE_LIMIT, even if the host remains broken for days.
    failures: Vec<Instant>,
    suspended: bool,
    retry_at: Option<Instant>,
    healthy_since: Option<Instant>,
}

impl Circuit {
    fn restore_budget(&mut self, data: &Details, now: Instant, unix: u64) {
        self.suspended = data.get("esp_watchdog_status") == Some(&json!("suspended"));
        if let Some(times) = data.get("esp_failure_times_unix").and_then(Value::as_array) {
            for timestamp in times.iter().filter_map(Value::as_u64).take(FAILURE_LIMIT) {
                let age = Duration::from_secs(unix.saturating_sub(timestamp));
                if self.suspended || age < FAILURE_WINDOW {
                    self.failures.push(now.checked_sub(age).unwrap_or(now));
                }
            }
        }
        if self.suspended {
            self.failures.resize(FAILURE_LIMIT, now);
        }
        self.suspended |= self.failures.len() >= FAILURE_LIMIT;
        self.strikes = self.failures.len();
        if !self.suspended {
            if let Some(until) = data
                .get("esp_watchdog_retry_at_unix")
                .and_then(Value::as_u64)
            {
                // Limit the impact of a clock correction on a restored delay.
                let delay = until.saturating_sub(unix).min(660);
                if delay > 0 {
                    self.retry_at = Some(now + Duration::from_secs(delay));
                }
            }
        }
    }

    fn reset(&mut self) {
        self.suspended = false;
        self.strikes = 0;
        self.retry_at = None;
        self.failures.clear();
    }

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
        let allowed = check.esp_watchdog
            && !self.suspended
            && !self.retry_at.is_some_and(|until| clock() < until);
        let result = operation(allowed, details);
        let now = clock();
        let repaired = collect_repairs(details);
        let attempted = details.remove("esp_write_attempted") == Some(json!(true)) || repaired;
        let drift = details.remove("esp_drift") == Some(json!(true)) || attempted;
        let local = if result.is_ok() {
            "healthy"
        } else if drift {
            "drift"
        } else {
            "unverified"
        };
        details.insert("esp_local_status".into(), json!(local));
        if !self.suspended {
            self.failures
                .retain(|t| now.saturating_duration_since(*t) < FAILURE_WINDOW);
        }
        let mut status = if !check.esp_watchdog {
            "observing"
        } else if result.is_ok() && !attempted {
            // A single clean sample between repairs can still be a flapping link.
            let since = *self.healthy_since.get_or_insert(now);
            if !self.suspended && now.saturating_duration_since(since) >= STABLE_FOR {
                self.reset();
            }
            "healthy"
        } else {
            self.healthy_since = None;
            if allowed && attempted {
                // A failed preflight is never a failed repair. Count at most
                // one attempted repair per pass, including partial repairs.
                if result.is_err() {
                    self.failures.push(now);
                    self.suspended = self.failures.len() >= FAILURE_LIMIT;
                }
                self.strikes = (self.strikes + 1).min(DELAYS_SECS.len());
                let delay = DELAYS_SECS[self.strikes - 1];
                let jitter = u64::from(stable_tunnel_id(&check.id)) % (delay / 10 + 1);
                self.retry_at =
                    (!self.suspended).then_some(now + Duration::from_secs(delay + jitter));
                if result.is_ok() {
                    "repaired"
                } else {
                    "blocked"
                }
            } else if !allowed {
                "cooldown"
            } else {
                "blocked"
            }
        };
        if self.suspended {
            status = "suspended";
            details
                .entry("esp_failure_group".into())
                .or_insert_with(|| json!(format!("repair_suspended:{}", check.id)));
            details.insert("esp_watchdog_reason".into(), json!(
                "Three failed ESP repairs in ten minutes. Writes suspended until a clean local check and protected peer response. Inspect the local configuration."
            ));
        } else if let Err(reason) = &result {
            // Only static text, audited categories or sanitized underlay
            // messages can enter snapshots. Never include command output.
            let reason = if details.contains_key("esp_failure_group") {
                reason.as_str()
            } else if reason.contains("AES-GCM") {
                "Legacy static AES-GCM association missing. Migrate both peers together."
            } else if reason.contains("conflict")
                || reason.contains("different owner")
                || reason.contains("different parent")
            {
                "ESP ownership conflict. Verify the interface, parent, route and peer pair."
            } else if attempted {
                "ESP repair failed or could not be verified. Check local configuration and permissions."
            } else if drift {
                "ESP configuration differs from the expected local state. Check the interface, address, route and XFRM objects."
            } else {
                "ESP inspection incomplete. Verify iproute2, permissions and tunnel ownership."
            };
            details.insert("esp_watchdog_reason".into(), json!(reason));
        }
        details.insert("esp_failed_repairs".into(), json!(self.failures.len()));
        details.insert("esp_watchdog_status".into(), json!(status));
        let unix = super::unix_now();
        if !self.failures.is_empty() {
            let times = self
                .failures
                .iter()
                .map(|t| unix.saturating_sub(now.saturating_duration_since(*t).as_secs()))
                .collect::<Vec<_>>();
            details.insert("esp_failure_times_unix".into(), json!(times));
        }
        if let Some(until) = self.retry_at.filter(|until| *until > now) {
            let remaining = until.duration_since(now);
            let seconds = remaining.as_secs() + u64::from(remaining.subsec_nanos() > 0);
            details.insert("esp_watchdog_retry_secs".into(), json!(seconds));
            details.insert(
                "esp_watchdog_retry_at_unix".into(),
                json!(unix.saturating_add(seconds)),
            );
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
            |allowed, out| {
                assert_eq!(allowed, matches!(status, "blocked" | "suspending"));
                if allowed {
                    attempting(out);
                }
                Err("local inspection failed".into())
            },
        );
        assert_eq!(result.unwrap_err(), "local inspection failed");
        assert_eq!(
            details["esp_watchdog_status"],
            if status == "suspending" {
                "suspended"
            } else {
                status
            }
        );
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
        for delay in [30, 60] {
            let wait = failure(&mut circuit, &check, now, "blocked");
            assert!((delay..=delay + delay / 10).contains(&wait));
            now += Duration::from_secs(wait);
            let before = now - Duration::from_millis(1);
            assert_eq!(failure(&mut circuit, &check, before, "cooldown"), 1);
        }
    }

    #[test]
    fn three_failed_repairs_suspend_writes_until_verified_recovery() {
        let check = tunnel("wd-trip");
        let mut circuit = Circuit::default();
        let mut now = Instant::now();
        let mut details = Details::new();
        for i in 1..=3 {
            let wait = failure(
                &mut circuit,
                &check,
                now,
                if i == 3 { "suspending" } else { "blocked" },
            );
            assert_eq!(circuit.failures.len(), i);
            assert_eq!(wait == 0, i == 3);
            now += Duration::from_secs(wait);
        }
        for _ in 0..5 {
            now += FAILURE_WINDOW;
            assert_eq!(failure(&mut circuit, &check, now, "suspended"), 0);
        }
        circuit
            .inspect(
                &check,
                &mut details,
                || now,
                |allowed, _| {
                    assert!(!allowed);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(details["esp_watchdog_status"], "suspended");
        assert_eq!(details["esp_failure_group"], "repair_suspended:wd-trip");
        assert_eq!(details["esp_failed_repairs"], 3);
        details.insert("esp_peer_status".into(), json!("unreachable"));
        clear_if_recovered(&mut circuit, &check, &mut details);
        assert!(circuit.suspended);
        details.insert("esp_peer_status".into(), json!("reachable"));
        clear_if_recovered(&mut circuit, &check, &mut details);
        assert_eq!(details["esp_failed_repairs"], 0);
        assert_eq!(details["esp_watchdog_status"], "healthy");
        assert!(failure(&mut circuit, &check, now, "blocked") > 0);
    }

    #[test]
    fn restart_preserves_suspension_cooldown_and_rolling_limit() {
        let check = tunnel("wd-restore");
        let now = Instant::now();
        let mut data = Details::new();
        data.insert("esp_watchdog_retry_at_unix".into(), json!(1005));
        data.insert("esp_failure_times_unix".into(), json!([300, 900, 980]));
        let mut circuit = Circuit {
            fingerprint: tunnel_runtime_fingerprint(&check).unwrap(),
            ..Circuit::default()
        };
        circuit.restore_budget(&data, now, 1000);
        assert_eq!(circuit.failures.len(), 2);
        assert_eq!(failure(&mut circuit, &check, now, "cooldown"), 5);
        failure(
            &mut circuit,
            &check,
            now + Duration::from_secs(5),
            "suspending",
        );
        data.insert("esp_watchdog_status".into(), json!("suspended"));
        let mut reboot = Circuit {
            fingerprint: tunnel_runtime_fingerprint(&check).unwrap(),
            ..Circuit::default()
        };
        reboot.restore_budget(&data, now, 80_000);
        assert!(reboot.suspended);
        assert_eq!(failure(&mut reboot, &check, now, "suspended"), 0);
    }

    #[test]
    fn blocked_preflights_are_read_only_and_old_failures_expire() {
        let check = tunnel("wd-preflight");
        let mut circuit = Circuit::default();
        let mut now = Instant::now();
        for _ in 0..8 {
            let mut details = Details::new();
            let result: Result<(), String> = circuit.inspect(
                &check,
                &mut details,
                || now,
                |allowed, _| {
                    assert!(allowed);
                    Err("sensitive raw output".into())
                },
            );
            assert!(result.is_err());
            assert!(!json!(details).to_string().contains("sensitive"));
            assert_eq!(details["esp_failed_repairs"], 0);
            assert!(!details.contains_key("esp_watchdog_retry_secs"));
        }
        for _ in 0..4 {
            let wait = failure(&mut circuit, &check, now, "blocked");
            assert_eq!(circuit.failures.len(), 1);
            now += FAILURE_WINDOW + Duration::from_secs(wait);
        }
    }

    #[test]
    fn repairs_count_once_per_pass_and_a_single_good_sample_does_not_hide_flaps() {
        let check = tunnel("wd-flap");
        let mut circuit = Circuit::default();
        let mut now = Instant::now();
        for delay in DELAYS_SECS {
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

// Manual checks feed the same bounded scheduler as routine probes. Queuing
// only IDs ensures an edit, disable or deletion wins over a pending request.
#[derive(Default)]
struct CheckQueue {
    ids: Mutex<BTreeSet<String>>,
    wake: std::sync::Condvar,
}

impl CheckQueue {
    fn submit(&self, id: &str) -> Result<(), String> {
        let mut ids = self.ids.lock().map_err(|_| "Scheduler unavailable")?;
        if ids.len() >= 64 && !ids.contains(id) {
            return Err("Check queue is full. Retry after the current cycle.".into());
        }
        ids.insert(id.to_owned());
        self.wake.notify_one();
        Ok(())
    }

    fn wait(&self, timeout: Duration) {
        let ids = self.ids.lock().unwrap_or_else(|e| e.into_inner());
        let _wait = self.wake.wait_timeout_while(ids, timeout, |ids| !http::stopping() && ids.is_empty());
    }

    fn take(&self) -> BTreeSet<String> {
        std::mem::take(&mut *self.ids.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

fn queue_check(context: &Arc<AppContext>, id: &str) -> Result<(), String> {
    context.pending.submit(id)
}

fn esp_group(result: &CheckResult) -> Option<&str> {
    if result.kind != "tunnel" || result.status == CheckStatus::Up {
        return None;
    }
    let key = result.details.get("esp_failure_group")?.as_str()?;
    match key.split_once(':')?.0 {
        "outer_address" | "parent_link" | "preferred_source" |
        "peer_route" | "repair_suspended" => Some(key),
        _ => None,
    }
}

fn esp_group_messages(
    results: &[CheckResult],
    labels: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut groups: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for result in results {
        let Some(key) = esp_group(result) else { continue };
        let label = labels.get(&result.id).map_or(result.id.as_str(), String::as_str);
        groups.entry(key).or_default().push(
            label.chars().filter(|c| !c.is_control()).take(80).collect()
        );
    }
    groups.into_iter().map(|(key, members)| {
        let (cause, resource) = key.split_once(':').unwrap_or_default();
        let advice = match cause {
            "outer_address" => "Outer address missing. Check persistent address assignment in the host network manager.",
            "parent_link" => "Parent link unavailable. Check its persistent link profile and carrier.",
            "preferred_source" => "Wrong source selected. Check persistent preferred-source routes and policy routing.",
            "peer_route" => "Peer route unavailable. Check persistent host routes and policy rules.",
            _ => "Three local repairs failed in ten minutes. Writes suspended. Inspect the tunnel and verify a protected peer response.",
        };
        let resource: String = resource.chars().filter(|c| !c.is_control()).take(96).collect();
        let mut names = members.iter().take(18).cloned().collect::<Vec<_>>().join(", ");
        if members.len() > 18 { names.push_str(&format!(" (+{} more)", members.len()-18)); }
        (key.to_owned(), format!("iMonitor · ESP\n{advice}\nAffected resource · {resource}\nTunnels · {names}"))
    }).collect()
}

#[cfg(test)]
mod schedule_tests {
    use super::*;

    #[test]
    fn requests_are_coalesced_and_bounded() {
        let pending = CheckQueue::default();
        for n in 0..64 { pending.submit(&format!("test{n}")).unwrap(); }
        assert!(pending.submit("extra").is_err());
        assert!(pending.submit("test1").is_ok());
        pending.wait(Duration::from_secs(1));
        assert_eq!(pending.take().len(), 64);
        assert!(pending.take().is_empty());
    }

    #[test]
    fn one_underlay_incident_names_both_peers_and_omits_raw_output() {
        let first = CheckResult {
            id: "a".into(), kind: "tunnel".into(), status: CheckStatus::Down,
            observed_at_unix: 100, duration_ms: 4, latency_ms: None,
            ip_version: None, endpoint: None, message: "sensitive detail".into(),
            details: [("esp_failure_group".into(), json!("preferred_source:192.0.2.1:uplink"))].into(),
        };
        let mut second = first.clone();
        second.id = "b".into();
        let mut other = first.clone();
        other.id = "c".into();
        other.details.clear();
        let grouped = esp_group_messages(&[first, second, other], &BTreeMap::new());
        assert_eq!(grouped.len(), 1);
        let text = grouped.values().next().unwrap();
        assert!(text.contains("a, b") && text.contains("preferred-source routes"));
        assert!(!text.contains("sensitive detail"));
    }
}

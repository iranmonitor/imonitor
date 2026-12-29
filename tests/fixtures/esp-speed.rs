//! Run only through scripts/esp-watchdog-test.sh in its isolated namespaces.
use crate::speedtest::{self, Direction, Plan, ServerConfig};
use std::{env, fs, net::IpAddr, sync::Arc, thread, time::Duration};

#[test]
#[ignore = "requires a recovered synthetic ESP pair in a disposable Linux guest"]
fn recovered_path() {
    assert_eq!(env::var("IMONITOR_ACCEPT_DISPOSABLE").as_deref(), Ok("1"));
    let case = env::var("IMONITOR_ESP_SPEED_CASE").unwrap();
    let token = fs::read_to_string(env::var_os("IMONITOR_TEST_TOKEN_FILE").unwrap()).unwrap();
    let client: IpAddr = "10.20.0.1".parse().unwrap();
    let peer = "10.20.0.2:5201".parse().unwrap();
    if case == "server" {
        speedtest::sync_servers(vec![ServerConfig {
            bind: peer,
            allowed_peer: Some(client),
            token,
        }])
        .unwrap();
        println!("ESP fixture listener ready");
        thread::sleep(Duration::from_secs(45));
        return;
    }
    assert!(matches!(case.as_str(), "tcp-v1" | "tcp-v2" | "udp-v2"));
    let udp = case == "udp-v2";
    let plan = Plan {
        device: "imtest0".into(),
        streams: 1,
        bandwidth_mbps: if udp { 4 } else { 0 },
        duration: Duration::from_secs(1),
        udp,
        cancel: Arc::default(),
    };
    let wrong = "invalid-isolated-speed-token-123456789";
    assert!(speedtest::measure_path(peer, client, wrong, Direction::Upload, &plan, |_| {})
        .is_err());
    for (name, direction) in [("upload", Direction::Upload), ("download", Direction::Download)] {
        let (bytes, seconds, mbps, loss, jitter) = if case == "tcp-v1" {
            let r = speedtest::measure(peer, client, &token, direction, plan.duration, 1, |_| {})
                .unwrap();
            (r.bytes, r.seconds, r.mbps, None, None)
        } else {
            let r = speedtest::measure_path(peer, client, &token, direction, &plan, |_| {}).unwrap();
            assert_eq!(r.loss.is_some(), udp);
            assert_eq!(r.jitter.is_some(), udp);
            (r.bytes, r.seconds, r.mbps, r.loss, r.jitter)
        };
        assert!(bytes > 0 && seconds > 0.0 && mbps > 0.0);
        assert!((mbps * 1e6 * seconds / 8.0 - bytes as f64).abs() < 0.01);
        println!(
            "ESP_RESULT {}",
            serde_json::json!({
                "case": case, "direction": name, "bytes": bytes, "seconds": seconds,
                "mbps": mbps, "loss": loss, "jitter_ms": jitter
            })
        );
    }
}

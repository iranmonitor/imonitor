//! Bound the impact of a wedged netlink operation on the monitor and host.
//! A Linux task in uninterruptible sleep can survive SIGKILL for an arbitrary
//! time. Its worker keeps its slot until the child and both pipes are gone.

use std::io::{self, Read, Write};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{mpsc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const IP_TIMEOUT: Duration = Duration::from_secs(3);
const QUEUE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_OUTPUT: usize = 1024 * 1024;
static IP: Gate = Gate::new(12, Duration::from_secs(10));
// A peer ignoring probes must never trip the local netlink circuit breaker.
static PING: Gate = Gate::new(12, Duration::ZERO);

pub(crate) fn run(args: &[&str]) -> Result<String, String> {
    IP.execute("ip", args, None, IP_TIMEOUT)
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn assert_ip_workers_reaped() {
    let state = IP.state.lock().unwrap();
    let (state, _) = IP
        .available
        .wait_timeout_while(state, QUEUE_TIMEOUT, |s| s.active > 0)
        .unwrap();
    assert_eq!(state.active, 0, "an ip worker still owns a child");
}

/// Supply one generated XFRM command over stdin. Never return batch output:
/// iproute2 can echo the entire input line (including keys) on failure.
pub(crate) fn batch(line: &str) -> Result<String, String> {
    if line.trim().is_empty() || line.len() > 2048 || line.contains(['\r', '\n', '\0']) {
        return Err("Invalid ip batch line".into());
    }
    IP.execute(
        "ip",
        &["-batch", "-"],
        Some(format!("{line}\n")),
        IP_TIMEOUT,
    )
}

pub(crate) fn ping(args: &[&str], timeout_ms: u64) -> Result<String, String> {
    let budget = Duration::from_millis(timeout_ms.clamp(1_000, 30_000) + 500);
    PING.execute("ping", args, None, budget)
}

fn is_wg_key(value: &str) -> bool {
    use base64::Engine;
    value.len() == 44
        && base64::engine::general_purpose::STANDARD
            .decode(value)
            .is_ok_and(|bytes| bytes.len() == 32 && bytes.iter().any(|byte| *byte != 0))
}

/// WireGuard's own helper accepts the private key solely on stdin. Never
/// surface command errors containing private input, or accept an echo as output.
pub(crate) fn wg_public_key(private: &str) -> Result<String, String> {
    static WG: Gate = Gate::new(4, Duration::from_secs(10));
    if !is_wg_key(private) {
        return Err("Invalid WireGuard private key".into());
    }
    let result = WG
        .execute("wg", &["pubkey"], Some(format!("{private}\n")), IP_TIMEOUT)
        .map_err(|_| "WireGuard key derivation failed. Check wireguard-tools.")?;
    let public = result.trim();
    if public == private || !is_wg_key(public) {
        return Err("Invalid WireGuard public key output".into());
    }
    Ok(public.into())
}

struct Gate {
    limit: usize,
    cooldown: Duration,
    state: Mutex<GateState>,
    available: Condvar,
}

struct GateState {
    active: usize,
    waiting: usize,
    retry_at: Option<Instant>,
}

struct Slot(&'static Gate);

impl Drop for Slot {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap_or_else(|p| p.into_inner());
        state.active -= 1;
        self.0.available.notify_one();
    }
}

impl Gate {
    const fn new(limit: usize, cooldown: Duration) -> Self {
        Self {
            limit,
            cooldown,
            state: Mutex::new(GateState {
                active: 0,
                waiting: 0,
                retry_at: None,
            }),
            available: Condvar::new(),
        }
    }

    fn acquire(&'static self, program: &str, wait: Duration) -> Result<Slot, String> {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let cooling = |s: &GateState| s.retry_at.is_some_and(|until| Instant::now() < until);
        // Bound queued callers as well as running commands. Reaping workers
        // keep their active slot even after their caller has timed out.
        if state.active >= self.limit && !cooling(&state) {
            if state.waiting >= self.limit {
                return Err(format!("{program} command queue full"));
            }
            state.waiting += 1;
            (state, _) = self
                .available
                .wait_timeout_while(state, wait, |s| s.active >= self.limit && !cooling(s))
                .unwrap_or_else(|p| p.into_inner());
            state.waiting -= 1;
        }
        if cooling(&state) {
            return Err(format!(
                "{program} temporarily paused after a command timeout"
            ));
        }
        if state.active >= self.limit {
            return Err(format!("{program} command slots exhausted"));
        }
        state.active += 1;
        Ok(Slot(self))
    }

    fn execute(
        &'static self,
        program: &'static str,
        args: &[&str],
        input: Option<String>,
        budget: Duration,
    ) -> Result<String, String> {
        let slot = self.acquire(program, QUEUE_TIMEOUT)?;
        let deadline = Instant::now() + budget;
        let mut cmd = Command::new(program);
        cmd.args(args).env("LC_ALL", "C");
        let (tx, rx) = mpsc::channel();
        thread::Builder::new()
            .name(format!("monitor-{program}"))
            .spawn(move || {
                let result = supervise(cmd, input, deadline);
                drop(slot);
                let _ = tx.send(result);
            })
            .map_err(|e| format!("Cannot supervise {program}: {e}"))?;

        // The deadline also covers spawn, pipe reads and kernel-side reaping.
        match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(Ok(output)) => Ok(output),
            Ok(Err(e)) if e.kind() != io::ErrorKind::TimedOut => Err(e.to_string()),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(format!("{program} worker stopped")),
            _ => {
                if !self.cooldown.is_zero() {
                    let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
                    state.retry_at = Some(Instant::now() + self.cooldown);
                    self.available.notify_all();
                }
                Err(format!(
                    "{program} timed out after {} ms",
                    budget.as_millis()
                ))
            }
        }
    }
}

// Only a slot-owning worker may block here. Always reap after a timeout,
// pipe setup failure, or I/O error, including a failure to start a reader.
struct Reap(Child);
impl Drop for Reap {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn read_bounded(pipe: impl Read, limit: usize) -> io::Result<String> {
    let mut bytes = Vec::new();
    pipe.take((limit + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::other(
            "Network command output exceeded its limit",
        ));
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn wait_until(child: &mut Child, deadline: Instant) -> io::Result<ExitStatus> {
    let mut interval = Duration::from_millis(1);
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        thread::sleep(interval.min(remaining));
        interval = (interval * 2).min(Duration::from_millis(25));
    }
}

fn supervise(mut cmd: Command, input: Option<String>, deadline: Instant) -> io::Result<String> {
    let public_key =
        cmd.get_program() == "wg" && cmd.get_args().eq([std::ffi::OsStr::new("pubkey")]);
    if input.is_some() {
        cmd.stdin(Stdio::piped())
            .stdout(if public_key {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stderr(Stdio::null());
    } else {
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
    }
    let expired = || io::Error::from(io::ErrorKind::TimedOut);
    thread::scope(|scope| {
        if Instant::now() >= deadline {
            return Err(expired());
        }
        let mut child = Reap(cmd.spawn().map_err(|e| {
            io::Error::other(format!(
                "Cannot start {}: {e}",
                cmd.get_program().to_string_lossy()
            ))
        })?);
        if let Some(line) = input {
            if Instant::now() >= deadline {
                return Err(expired());
            }
            let mut stdin = child
                .0
                .stdin
                .take()
                .ok_or_else(|| io::Error::other("No ip batch stdin"))?;
            stdin.write_all(line.as_bytes())?;
            drop(stdin);
            let status = wait_until(&mut child.0, deadline)?;
            if public_key && status.success() {
                let stdout = child
                    .0
                    .stdout
                    .take()
                    .ok_or_else(|| io::Error::other("Missing public key"))?;
                return read_bounded(stdout, 64);
            }
            return if status.success() {
                Ok(String::new())
            } else {
                Err(io::Error::other(format!(
                    "Private ip batch failed ({status})"
                )))
            };
        }
        // Drain concurrently, since a full stderr pipe can stall stdout and vice versa.
        let stdout = child
            .0
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("No command stdout"))?;
        let stderr = child
            .0
            .stderr
            .take()
            .ok_or_else(|| io::Error::other("No command stderr"))?;
        let out =
            thread::Builder::new().spawn_scoped(scope, move || read_bounded(stdout, MAX_OUTPUT))?;
        let err = thread::Builder::new().spawn_scoped(scope, move || read_bounded(stderr, 8192))?;
        let status = wait_until(&mut child.0, deadline)?;
        let stdout = out
            .join()
            .map_err(|_| io::Error::other("stdout reader failed"))??;
        let stderr = err
            .join()
            .map_err(|_| io::Error::other("stderr reader failed"))??;
        if status.success() {
            Ok(stdout)
        } else if !stderr.trim().is_empty() {
            Err(io::Error::other(stderr.trim().to_owned()))
        } else if cmd.get_program() == "ping" && status.code() == Some(1) {
            Err(io::Error::other("ping received no reply"))
        } else {
            Err(io::Error::other(format!(
                "Network command failed ({status})"
            )))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_malformed_wireguard_input_without_echo() {
        use base64::Engine;
        let key = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        assert!(is_wg_key(&key));
        for bad in [format!("{key}\n"), "test-secret".into(), "A".repeat(44)] {
            assert_eq!(
                wg_public_key(&bad).unwrap_err(),
                "Invalid WireGuard private key"
            );
        }
    }

    #[test]
    fn no_partial_output_or_multiline_batches() {
        assert_eq!(read_bounded(&b"abc"[..], 3).unwrap(), "abc");
        assert!(read_bounded(&b"abcd"[..], 3).is_err());
        for line in ["", "a\nb", "a\rb", "a\0b", &"x".repeat(2049)] {
            assert!(batch(line).unwrap_err().contains("Invalid"));
        }
    }

    #[test]
    fn saturation_limits_admission_until_a_slot_is_released() {
        static TEST: Gate = Gate::new(2, Duration::ZERO);
        let first = TEST.acquire("ip", Duration::ZERO).unwrap();
        let _second = TEST.acquire("ip", Duration::ZERO).unwrap();
        let full = TEST.acquire("ip", Duration::from_millis(20)).err().unwrap();
        assert!(full.contains("exhausted"));
        drop(first);
        let _next = TEST.acquire("ip", Duration::ZERO).unwrap();
        assert_eq!(TEST.state.lock().unwrap().active, 2);
        assert_eq!(TEST.state.lock().unwrap().waiting, 0);
    }

    #[test]
    fn queue_size_is_bounded_even_with_long_deadlines() {
        static TEST: Gate = Gate::new(1, Duration::ZERO);
        let held = TEST.acquire("ip", Duration::ZERO).unwrap();
        let waiter = thread::spawn(|| TEST.acquire("ip", Duration::from_secs(5)).unwrap());
        let deadline = Instant::now() + Duration::from_secs(2);
        while TEST.state.lock().unwrap().waiting == 0 {
            assert!(Instant::now() < deadline);
            thread::yield_now();
        }
        let error = TEST.acquire("ip", Duration::from_secs(5)).err().unwrap();
        assert!(error.contains("queue full"));
        drop(held);
        drop(waiter.join().unwrap());
        let state = TEST.state.lock().unwrap();
        assert_eq!((state.active, state.waiting), (0, 0));
    }

    #[cfg(unix)]
    #[test]
    fn captures_missing_state_and_hides_private_input() {
        static TEST: Gate = Gate::new(1, Duration::ZERO);
        let invoke = |script: &str, stdin| TEST.execute("sh", &["-c", script], stdin, IP_TIMEOUT);
        assert_eq!(invoke("printf %s \"$LC_ALL\"", None).unwrap(), "C");
        let missing = "RTNETLINK answers: No such file or directory";
        assert_eq!(
            invoke(&format!("echo '{missing}' >&2; exit 2"), None).unwrap_err(),
            missing
        );
        let line = || Some("test-secret\n".to_string());
        assert_eq!(
            invoke("read -r x; echo \"$x\"; echo \"$x\" >&2", line()).unwrap(),
            ""
        );
        let error = invoke("read -r x; echo \"$x\" >&2; exit 1", line()).unwrap_err();
        assert!(error.contains("batch failed"));
        assert!(!error.contains("test-secret"));
    }

    #[cfg(unix)]
    #[test]
    fn hung_child_trips_breaker_then_recovers() {
        static TEST: Gate = Gate::new(1, Duration::from_millis(200));
        let start = Instant::now();
        let error = TEST
            .execute(
                "sh",
                &["-c", "exec sleep 10"],
                None,
                Duration::from_millis(100),
            )
            .unwrap_err();
        assert!(error.contains("timed out"));
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(TEST
            .acquire("sh", Duration::ZERO)
            .err()
            .unwrap()
            .contains("paused"));
        thread::sleep(Duration::from_millis(250));
        assert_eq!(
            TEST.execute("sh", &["-c", "echo ok"], None, IP_TIMEOUT)
                .unwrap(),
            "ok\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn pipe_deadline_keeps_slot_until_reader_finishes() {
        static TEST: Gate = Gate::new(1, Duration::ZERO);
        let error = TEST
            .execute(
                "sh",
                &["-c", "sleep 1 & exit 0"],
                None,
                Duration::from_millis(200),
            )
            .unwrap_err();
        assert!(error.contains("timed out"));
        assert_eq!(TEST.state.lock().unwrap().active, 1);
        let _recovered = TEST.acquire("sh", QUEUE_TIMEOUT).unwrap();
    }
}

//! A connected UDP socket exists only inside an authenticated TCP session.
//! Require proof of the receiver socket before sending any bulk traffic.
use super::*;

const FRAME: usize = 1200;
const BODY: usize = FRAME - 32;
const MAX_PACKETS: usize = 160_000; // 100 Mb/s for 15 s + rounding

fn ensure_control_open(stream: &TcpStream) -> Result<(), String> {
    stream.set_nonblocking(true).map_err(io_error)?;
    let ready = stream.peek(&mut [0]);
    stream.set_nonblocking(false).map_err(io_error)?;
    match ready {
        Ok(0) => Err("Speed-test control connection closed.".into()),
        Err(e) if e.kind() != std::io::ErrorKind::WouldBlock => Err(io_error(e)),
        _ => Ok(()),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn transfer(
    stream: &TcpStream,
    socket: UdpSocket,
    session: &Session,
    request: &Request,
    sending: bool,
    progress: &AtomicU64,
    deadline: Instant,
    cancel: &Cancellation,
) -> Result<Report, String> {
    let ready = [&session.context[..], b"udp-ready"].concat();
    let mut packet = [0; FRAME + 1];
    let key = hmac::sign(&session.key, &[&session.context[..], b"udp-data"].concat());
    let key = hmac::Key::new(hmac::HMAC_SHA256, key.as_ref());
    socket
        .set_write_timeout(Some(Duration::from_millis(250)))
        .map_err(io_error)?;
    if sending {
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .map_err(io_error)?;
        let n = socket
            .recv(&mut packet)
            .map_err(|_| "UDP peer unavailable. Check the ephemeral port range on both peers.")?;
        hmac::verify(&session.key, &ready, &packet[..n])
            .map_err(|_| "Could not authenticate UDP receiver.")?;
        SystemRandom::new()
            .fill(&mut packet[12..BODY])
            .map_err(|_| "Cannot prepare UDP test payload.")?;
        let start = Instant::now();
        let mut count = 0_u32;
        let mut next_check = start;
        while start.elapsed() < request.duration() && (count as usize) < MAX_PACKETS {
            if cancel.cancelled() || Instant::now() >= deadline {
                return Err("UDP transfer stopped.".into());
            }
            if Instant::now() >= next_check {
                ensure_control_open(stream)?;
                next_check = Instant::now() + Duration::from_millis(100);
            }
            packet[..4].copy_from_slice(&count.to_be_bytes());
            packet[4..12].copy_from_slice(&(start.elapsed().as_nanos() as u64).to_be_bytes());
            let signature = hmac::sign(&key, &packet[..BODY]);
            packet[BODY..FRAME].copy_from_slice(signature.as_ref());
            if socket.send(&packet[..FRAME]).map_err(io_error)? != FRAME {
                return Err("Short UDP write.".into());
            }
            count += 1;
            progress.fetch_add(FRAME as u64, Ordering::Relaxed);
            pace(start, u64::from(count) * FRAME as u64, request.rate_bytes);
        }
        return Ok(Report {
            bytes: u64::from(count) * FRAME as u64,
            seconds: start.elapsed().as_secs_f64(),
            ..Default::default()
        });
    }
    socket
        .set_read_timeout(Some(Duration::from_millis(40)))
        .map_err(io_error)?;
    socket
        .send(hmac::sign(&session.key, &ready).as_ref())
        .map_err(io_error)?;
    let mut received = vec![false; MAX_PACKETS];
    let start = Instant::now();
    let mut end = (start + Duration::from_secs(2)).min(deadline);
    let mut bytes = 0;
    let mut first = None;
    let mut last = start;
    let mut next_check = start;
    let mut transit = None;
    let mut jitter = None;
    while Instant::now() < end {
        if cancel.cancelled() {
            return Err("UDP transfer stopped.".into());
        }
        if Instant::now() >= next_check {
            ensure_control_open(stream)?;
            next_check = Instant::now() + Duration::from_millis(100);
        }
        match socket.recv(&mut packet) {
            Ok(FRAME) => {}
            Ok(_) => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue
            }
            Err(e) => return Err(io_error(e)),
        }
        let arrived = Instant::now();
        if hmac::verify(&key, &packet[..BODY], &packet[BODY..FRAME]).is_err() {
            continue;
        }
        let sequence = u32::from_be_bytes(packet[..4].try_into().unwrap()) as usize;
        if sequence >= MAX_PACKETS || received[sequence] {
            continue;
        }
        received[sequence] = true;
        if first.is_none() {
            first = Some(arrived);
            end = (arrived + request.duration() + Duration::from_millis(350)).min(deadline);
        }
        last = arrived;
        let sent_ns = u64::from_be_bytes(packet[4..12].try_into().unwrap());
        // RFC 3550 interarrival jitter. Relative times remove the clock offset.
        let d = arrived.duration_since(start).as_secs_f64() * 1000.0 - sent_ns as f64 / 1e6;
        if let Some(previous) = transit {
            let current = jitter.unwrap_or(0.0_f64);
            let change: f64 = d - previous;
            jitter = Some(current + (change.abs() - current) / 16.0);
        }
        transit = Some(d);
        bytes += FRAME as u64;
        progress.fetch_add(FRAME as u64, Ordering::Relaxed);
    }
    let seconds = first
        .map(|t| last.duration_since(t).as_secs_f64())
        .unwrap_or(0.0);
    Ok(Report {
        bytes,
        seconds,
        jitter_ms: jitter,
        ..Default::default()
    })
}

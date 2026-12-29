//! Version 2 keeps the existing HMAC challenge, adds fresh client entropy
//! and proves the peer knows the shared token before starting a transfer.
//! All metadata, including the receiver's byte count, is authenticated.
//! Test data is random and contains no application/user data.
use super::*;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::net::UdpSocket;
use std::sync::Weak;

#[path = "datagrams.rs"]
mod datagrams;

pub(super) const PREFACE_V2: &[u8; PREFACE.len()] = b"IMONITOR-SPEED/2\n";
const MAX_CONTROL: usize = 1024;

#[derive(Debug, Default)]
pub struct Cancellation {
    cancelled: AtomicBool,
    sockets: Mutex<Vec<Weak<TcpStream>>>,
}

impl Cancellation {
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        if let Ok(mut sockets) = self.sockets.lock() {
            for stream in sockets.drain(..).filter_map(|s| s.upgrade()) {
                let _ = stream.shutdown(Shutdown::Both);
            }
        }
    }

    pub fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    fn track(&self, stream: &TcpStream) -> Result<Arc<TcpStream>, String> {
        let copy = Arc::new(stream.try_clone().map_err(io_error)?);
        let mut sockets = self
            .sockets
            .lock()
            .map_err(|_| "Cannot register speed session")?;
        if self.cancelled() {
            return Err("Speed test cancelled.".into());
        }
        sockets.retain(|s| s.strong_count() > 0);
        sockets.push(Arc::downgrade(&copy));
        Ok(copy)
    }
}

#[derive(Clone)]
pub struct Plan {
    pub device: String,
    pub duration: Duration,
    pub streams: usize,
    pub bandwidth_mbps: u32,
    pub udp: bool,
    pub cancel: Arc<Cancellation>,
}

#[derive(Clone, Default, Serialize, Deserialize, Debug)]
pub struct Resources {
    pub cpu_percent: Option<f64>,
    pub ram_percent: Option<f64>,
}

impl Resources {
    pub fn read(previous: Option<crate::platform::CpuTimes>) -> Self {
        let cpu_percent = previous.and_then(|before| {
            let now = crate::platform::read_cpu_times().ok()?;
            let ticks = now.total.checked_sub(before.total)?;
            let busy = ticks.checked_sub(now.idle.checked_sub(before.idle)?)?;
            (ticks > 0).then(|| 100.0 * busy as f64 / ticks as f64)
        });
        let ram_percent = crate::platform::read_meminfo()
            .ok()
            .and_then(|(total, used, _, _)| {
                (total > 0).then(|| 100.0 * used as f64 / total as f64)
            });
        Self {
            cpu_percent,
            ram_percent,
        }
    }
}

#[derive(Debug)]
pub struct ResultStats {
    pub bytes: u64,
    pub seconds: f64,
    pub mbps: f64,
    pub peer: Resources,
    pub retransmits: Option<u64>,
    pub loss: Option<f64>,
    pub jitter: Option<f64>,
}

#[derive(Serialize, Deserialize)]
struct Request {
    nonce: [u8; 32],
    upload: bool,
    duration_ms: u32,
    rate_bytes: u64,
    udp_port: Option<u16>,
}

impl Request {
    fn validate(&self) -> Result<(), String> {
        if !(100..=MAX_DURATION_MS).contains(&self.duration_ms)
            || self.rate_bytes > 1_250_000_000
            || (self.udp_port.is_some()
                && (!(125_000..=12_500_000).contains(&self.rate_bytes)
                    || self.udp_port.unwrap_or(0) < 1024))
        {
            return Err("Invalid transfer limits.".into());
        }
        Ok(())
    }

    fn duration(&self) -> Duration {
        Duration::from_millis(self.duration_ms as u64)
    }
}

#[derive(Serialize, Deserialize, Default)]
struct Report {
    bytes: u64,
    seconds: f64,
    cpu: Resources,
    retransmits: Option<u64>,
    jitter_ms: Option<f64>,
}

fn io_error(e: std::io::Error) -> String {
    e.to_string()
}

fn nonce() -> Result<[u8; 32], String> {
    let mut bytes = [0; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| "Speed session random source unavailable")?;
    Ok(bytes)
}

fn write_before(stream: &mut TcpStream, mut data: &[u8], deadline: Instant) -> Result<(), String> {
    while !data.is_empty() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("Speed-test write deadline exceeded.".into());
        }
        stream
            .set_write_timeout(Some(left.min(Duration::from_secs(3))))
            .map_err(io_error)?;
        let sent = stream.write(data).map_err(io_error)?;
        if sent == 0 {
            return Err("Speed-test session closed.".into());
        }
        data = &data[sent..];
    }
    Ok(())
}

struct Session {
    key: hmac::Key,
    context: Vec<u8>,
}

impl Session {
    fn new(token: &str, challenge: &[u8]) -> Self {
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, token.as_bytes()),
            context: [PREFACE_V2.as_slice(), challenge].concat(),
        }
    }

    fn send<T: Serialize>(
        &self,
        stream: &mut TcpStream,
        label: &[u8],
        data: &T,
        deadline: Instant,
    ) -> Result<(), String> {
        let encoded =
            serde_json::to_vec(data).map_err(|_| "Could not encode speed control message")?;
        if encoded.len() > MAX_CONTROL {
            return Err("Speed control message too long".into());
        }
        let signature = hmac::sign(&self.key, &[&self.context[..], label, &encoded].concat());
        let mut packet = (encoded.len() as u16).to_be_bytes().to_vec();
        packet.extend_from_slice(&encoded);
        packet.extend_from_slice(signature.as_ref());
        write_before(stream, &packet, deadline)
    }

    fn receive<T: DeserializeOwned>(
        &self,
        stream: &mut TcpStream,
        label: &[u8],
        deadline: Instant,
    ) -> Result<T, String> {
        let mut header = [0; 2];
        read_before(stream, &mut header, deadline)?;
        let size = u16::from_be_bytes(header) as usize;
        if size > MAX_CONTROL {
            return Err("Speed control message too long".into());
        }
        let mut data = vec![0; size + 32];
        read_before(stream, &mut data, deadline)?;
        let (encoded, signature) = data.split_at(size);
        hmac::verify(
            &self.key,
            &[&self.context[..], label, encoded].concat(),
            signature,
        )
        .map_err(|_| "Peer authentication failed. Verify the shared speed-test token.")?;
        serde_json::from_slice(encoded).map_err(|_| "Invalid speed-test metadata.".into())
    }
}

fn set_device(socket: &Socket, device: &str) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        socket.bind_device(Some(device.as_bytes())).map_err(|_| {
            format!("Cannot bind speed test to {device}. Check the interface and permissions.")
        })?;
        if socket.device().map_err(io_error)?.as_deref() != Some(device.as_bytes()) {
            return Err("Could not verify speed-test device binding.".into());
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, device);
        Err("Verified interface binding requires Linux.".into())
    }
}

fn udp_socket(local: IpAddr, device: Option<&str>) -> Result<UdpSocket, String> {
    let address = SocketAddr::new(local, 0);
    let socket = Socket::new(
        Domain::for_address(address),
        Type::DGRAM,
        Some(Protocol::UDP),
    )
    .map_err(io_error)?;
    if let Some(device) = device {
        set_device(&socket, device)?;
    }
    socket.bind(&address.into()).map_err(io_error)?;
    Ok(socket.into())
}

pub(super) fn serve(mut stream: TcpStream, token: &str, deadline: Instant) -> Result<(), String> {
    let challenge = nonce()?;
    write_before(&mut stream, &challenge, deadline)?;
    let mut session = Session::new(token, &challenge);
    let request: Request = session.receive(&mut stream, b"request", deadline)?;
    request.validate()?;
    session.context.extend_from_slice(&request.nonce);
    let udp = if let Some(port) = request.udp_port {
        let peer = stream.peer_addr().map_err(io_error)?.ip();
        let socket = udp_socket(stream.local_addr().map_err(io_error)?.ip(), None)?;
        socket
            .connect(SocketAddr::new(peer, port))
            .map_err(io_error)?;
        Some(socket)
    } else {
        None
    };
    let assigned = udp
        .as_ref()
        .map(|s| s.local_addr().map(|a| a.port()))
        .transpose()
        .map_err(io_error)?;
    session.send(&mut stream, b"ready", &assigned, deadline)?;
    session.receive::<()>(&mut stream, b"start", deadline)?;
    let start_cpu = crate::platform::read_cpu_times().ok();
    let deadline = Instant::now() + request.duration() + TRANSFER_DRAIN_GRACE;
    let mut report = transfer(
        &mut stream,
        udp,
        &session,
        &request,
        !request.upload,
        &AtomicU64::new(0),
        deadline,
        &Cancellation::default(),
    )?;
    report.cpu = Resources::read(start_cpu);
    session.send(&mut stream, b"result", &report, deadline)
}

fn pace(start: Instant, bytes: u64, rate: u64) {
    if rate == 0 {
        return;
    }
    let expected = Duration::from_secs_f64(bytes as f64 / rate as f64);
    let delay = expected.saturating_sub(start.elapsed());
    if !delay.is_zero() {
        thread::sleep(delay.min(Duration::from_millis(10)));
    }
}

#[cfg(target_os = "linux")]
fn retransmits(stream: &TcpStream) -> Option<u64> {
    use std::os::fd::AsRawFd;
    // Linux TCP_INFO exposes a per-connection cumulative sender counter.
    // A short kernel response is unavailable evidence, never a synthetic zero.
    let size = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    let mut len = size;
    let mut info = std::mem::MaybeUninit::<libc::tcp_info>::zeroed();
    // SAFETY: the stream owns this descriptor for the call. The kernel can
    // write only the supplied struct length into this suitably aligned object.
    unsafe {
        if libc::getsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            info.as_mut_ptr().cast(),
            &mut len,
        ) != 0
            || len < size
        {
            return None;
        }
        Some(u64::from(info.assume_init().tcpi_total_retrans))
    }
}
#[cfg(not(target_os = "linux"))]
fn retransmits(_: &TcpStream) -> Option<u64> {
    None
}

#[allow(clippy::too_many_arguments)]
fn transfer(
    stream: &mut TcpStream,
    udp: Option<UdpSocket>,
    session: &Session,
    request: &Request,
    sending: bool,
    progress: &AtomicU64,
    deadline: Instant,
    cancel: &Cancellation,
) -> Result<Report, String> {
    if let Some(socket) = udp {
        return datagrams::transfer(
            stream, socket, session, request, sending, progress, deadline, cancel,
        );
    }
    let mut buffer = payload_buffer()?;
    let mut bytes = 0_u64;
    let before = retransmits(stream);
    let start = Instant::now();
    if sending {
        // A length-prefixed block lets the sender return signed results on
        // this same connection without a second exposed control port.
        let size = if request.rate_bytes == 0 {
            BUFFER_SIZE
        } else {
            (request.rate_bytes / 100).clamp(1, BUFFER_SIZE as u64) as usize
        };
        let mut block = (size as u32).to_be_bytes().to_vec();
        block.extend_from_slice(&buffer[..size]);
        while start.elapsed() < request.duration() && bytes + size as u64 <= MAX_BYTES {
            write_before(stream, &block, deadline)?;
            bytes += size as u64;
            progress.fetch_add(size as u64, Ordering::Relaxed);
            pace(start, bytes, request.rate_bytes);
        }
        write_before(stream, &[0; 4], deadline)?;
    } else {
        loop {
            let mut size = [0; 4];
            read_before(stream, &mut size, deadline)?;
            let size = u32::from_be_bytes(size) as usize;
            if size == 0 {
                break;
            }
            if size > BUFFER_SIZE || bytes + size as u64 > MAX_BYTES {
                return Err("Peer exceeded speed-test block or byte limit.".into());
            }
            read_before(stream, &mut buffer[..size], deadline)?;
            bytes += size as u64;
            progress.fetch_add(size as u64, Ordering::Relaxed);
        }
    }
    let seconds = start.elapsed().as_secs_f64();
    let retransmits = before.and_then(|old| retransmits(stream)?.checked_sub(old));
    Ok(Report {
        bytes,
        seconds,
        retransmits,
        ..Default::default()
    })
}

#[allow(clippy::too_many_arguments)]
fn client(
    peer: SocketAddr,
    local: IpAddr,
    token: &str,
    direction: Direction,
    plan: &Plan,
    progress: &AtomicU64,
    deadline: Instant,
) -> Result<ResultStats, String> {
    if plan.cancel.cancelled() {
        return Err("Speed test cancelled.".into());
    }
    let socket = Socket::new(Domain::for_address(peer), Type::STREAM, Some(Protocol::TCP))
        .map_err(io_error)?;
    set_device(&socket, &plan.device)?;
    socket
        .bind(&SocketAddr::new(local, 0).into())
        .map_err(io_error)?;
    socket
        .connect_timeout(&peer.into(), Duration::from_secs(3))
        .map_err(|e| {
            format!(
                "Cannot reach {peer} on {}. Check peer listener and firewall. {e}",
                plan.device
            )
        })?;
    let mut stream: TcpStream = socket.into();
    let _guard = plan.cancel.track(&stream)?;
    configure_stream(&stream)?;
    let hello = Instant::now() + Duration::from_secs(3);
    write_before(&mut stream, PREFACE_V2, hello)?;
    let mut challenge = [0; 32];
    read_before(&mut stream, &mut challenge, hello)
        .map_err(|_| "A version 2 speed-test peer is required. Update both iMonitor nodes.")?;
    let mut session = Session::new(token, &challenge);
    let udp = if plan.udp {
        Some(udp_socket(local, Some(&plan.device))?)
    } else {
        None
    };
    let request = Request {
        nonce: nonce()?,
        upload: matches!(direction, Direction::Upload),
        duration_ms: plan.duration.as_millis() as u32,
        rate_bytes: u64::from(plan.bandwidth_mbps) * 125_000 / plan.streams as u64,
        udp_port: udp
            .as_ref()
            .map(|s| s.local_addr().map(|a| a.port()))
            .transpose()
            .map_err(io_error)?,
    };
    request.validate()?;
    session.send(&mut stream, b"request", &request, hello)?;
    session.context.extend_from_slice(&request.nonce);
    let port: Option<u16> = session
        .receive(&mut stream, b"ready", hello)
        .map_err(|_| "Peer did not authenticate. Verify both tokens and versions.")?;
    match (udp.as_ref(), port) {
        (Some(socket), Some(port)) if port >= 1024 => socket
            .connect(SocketAddr::new(peer.ip(), port))
            .map_err(io_error)?,
        (None, None) => {}
        _ => return Err("Peer did not confirm the requested transport.".into()),
    }
    session.send(&mut stream, b"start", &(), hello)?;
    let mine = transfer(
        &mut stream,
        udp,
        &session,
        &request,
        request.upload,
        progress,
        deadline,
        &plan.cancel,
    )?;
    let theirs: Report = session.receive(&mut stream, b"result", deadline)?;
    let (sender, receiver) = if request.upload {
        (&mine, &theirs)
    } else {
        (&theirs, &mine)
    };
    if receiver.bytes == 0
        || sender.bytes > MAX_BYTES
        || receiver.bytes > sender.bytes
        || (!plan.udp && receiver.bytes != sender.bytes)
    {
        return Err(
            "No measurable transfer or invalid receipt. Check the selected path and firewall."
                .into(),
        );
    }
    let seconds = receiver.seconds.max(sender.seconds);
    if !seconds.is_finite()
        || seconds <= 0.0
        || (seconds < plan.duration.as_secs_f64() * 0.8
            && sender.bytes + (BUFFER_SIZE as u64) < MAX_BYTES)
    {
        return Err("Peer closed the speed test early.".into());
    }
    Ok(ResultStats {
        bytes: receiver.bytes,
        seconds,
        mbps: 0.0,
        retransmits: sender.retransmits,
        loss: plan
            .udp
            .then(|| (sender.bytes - receiver.bytes) as f64 * 100.0 / sender.bytes as f64),
        jitter: receiver.jitter_ms,
        peer: theirs.cpu,
    })
}

pub fn measure_path(
    peer: SocketAddr,
    local: IpAddr,
    token: &str,
    direction: Direction,
    plan: &Plan,
    mut observe: impl FnMut(Sample),
) -> Result<ResultStats, String> {
    validate_token(token)?;
    validate_bind(peer)?;
    if !(1..=4).contains(&plan.streams)
        || !(100..=MAX_DURATION_MS as u128).contains(&plan.duration.as_millis())
        || plan.bandwidth_mbps > 10_000
        || (plan.udp && (plan.streams != 1 || !(1..=100).contains(&plan.bandwidth_mbps)))
        || plan.device.is_empty()
        || local.is_multicast()
        || local.is_unspecified()
        || local.is_ipv4() != peer.is_ipv4()
    {
        return Err("Unsupported speed-test limits, address or interface.".into());
    }
    if !acquire_slot(&CLIENT_TESTS, 2) {
        return Err("Speed-test capacity exhausted.".into());
    }
    let _slot = ClientSlot;
    let start = Instant::now();
    let deadline = start + plan.duration + Duration::from_secs(12);
    let progress = AtomicU64::new(0);
    let (tx, rx) = std::sync::mpsc::sync_channel(plan.streams);
    thread::scope(|scope| {
        for _ in 0..plan.streams {
            let tx = tx.clone();
            let count = &progress;
            thread::Builder::new()
                .spawn_scoped(scope, move || {
                    let _ = tx.send(client(peer, local, token, direction, plan, count, deadline));
                })
                .map_err(|_| "Could not start speed worker")?;
        }
        drop(tx);
        let mut last = start;
        let mut previous = 0;
        let mut received = Vec::new();
        while received.len() < plan.streams {
            match rx.recv_timeout(Duration::from_millis(50)) {
                Ok(result) => received.push(result?),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(_) => return Err("Speed worker failed.".into()),
            }
            if plan.cancel.cancelled() {
                return Err("Speed test cancelled.".into());
            }
            let now = Instant::now();
            if now >= deadline {
                return Err("Speed-test deadline exceeded.".into());
            }
            if now.duration_since(last) >= Duration::from_millis(250) {
                let bytes = progress.load(Ordering::Relaxed);
                let seconds = now.duration_since(start).as_secs_f64();
                observe(Sample {
                    seconds,
                    bytes,
                    current_mbps: (bytes - previous) as f64 * 8.0
                        / now.duration_since(last).as_secs_f64()
                        / 1e6,
                    average_mbps: bytes as f64 * 8.0 / seconds / 1e6,
                });
                last = now;
                previous = bytes;
            }
        }
        let mut total = received.remove(0);
        for result in received {
            total.bytes += result.bytes;
            total.seconds = total.seconds.max(result.seconds);
            total.retransmits = total
                .retransmits
                .zip(result.retransmits)
                .map(|(a, b)| a + b);
            total.peer = result.peer;
        }
        total.mbps = total.bytes as f64 * 8.0 / total.seconds / 1e6;
        Ok(total)
    })
}

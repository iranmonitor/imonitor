// Included by app.rs so legacy routes, WebSockets and v1 use the same registry.
const SPEED_HISTORY_LIMIT: usize = 100;
const TUNNEL_DIAGNOSTICS_PING_COUNT: u32 = 4;

#[derive(Clone, Debug, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
struct SpeedOptions {
    pub duration: u64,
    pub streams: usize,
    pub direction: String,
    pub bandwidth_mbps: u32,
    pub path: String,
    pub transport: String,
}

impl Default for SpeedOptions {
    fn default() -> Self {
        Self {
            duration: 10,
            streams: 4,
            direction: "both".into(),
            bandwidth_mbps: 0,
            path: "tunnel".into(),
            transport: "tcp".into(),
        }
    }
}

impl SpeedOptions {
    fn from_form(request: &Request) -> Result<Self, String> {
        let mut fields = serde_json::Map::new();
        for key in [
            "duration",
            "streams",
            "bandwidth_mbps",
            "direction",
            "path",
            "transport",
        ] {
            let text = request.form_value(key).trim();
            if text.is_empty() {
                continue;
            }
            let value = match key {
                "duration" | "streams" | "bandwidth_mbps" => json!(text
                    .parse::<u64>()
                    .map_err(|_| format!("Use a non-negative integer for {key}."))?),
                _ => json!(text),
            };
            fields.insert(key.into(), value);
        }
        serde_json::from_value(Value::Object(fields))
            .map_err(|_| "Invalid speed-test options.".into())
    }

    fn validate(&self) -> Result<(), String> {
        if !(1..=15).contains(&self.duration)
            || !(1..=4).contains(&self.streams)
            || self.bandwidth_mbps > 10_000
        {
            return Err(
                "Choose 1–15 seconds per direction, 1–4 streams and a limit of 0–10000 Mbps."
                    .into(),
            );
        }
        if !matches!(self.path.as_str(), "tunnel" | "direct")
            || !matches!(self.direction.as_str(), "upload" | "download" | "both")
            || !matches!(self.transport.as_str(), "tcp" | "udp")
        {
            return Err("Unsupported speed-test path, direction or transport.".into());
        }
        if self.transport == "udp"
            && (self.streams != 1 || !(1..=100).contains(&self.bandwidth_mbps))
        {
            return Err("UDP requires one stream and a limit of 1–100 Mbps.".into());
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
struct SpeedPath {
    local: IpAddr,
    peer: std::net::SocketAddr,
    device: String,
    ifindex: u64,
}

fn resolved_device(
    route: &str,
    expected: Option<&str>,
    excluded: Option<&str>,
) -> Result<String, String> {
    let rows: Vec<Value> = serde_json::from_str(route).map_err(|_| "Cannot inspect route JSON.")?;
    let [row] = rows.as_slice() else {
        return Err("No unambiguous route to the selected peer.".into());
    };
    let device = row["dev"].as_str().ok_or("Route has no outgoing device.")?;
    if device.is_empty()
        || device == "lo"
        || device.len() > 15
        || !device
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
        || row["type"].as_str().is_some_and(|ty| ty != "unicast")
        || Some(device) == excluded
    {
        return Err("Selected peer is local or its route cannot verify the requested path.".into());
    }
    if let Some(required) = expected {
        if device != required {
            return Err(format!("Peer route uses {device}, expected {required}. Check the tunnel and source routing."));
        }
    }
    Ok(device.to_owned())
}

fn verify_speed_path(check: &TunnelCheck, direct: bool) -> Result<SpeedPath, String> {
    let (local, peer, expected, excluded) = if direct {
        let outer = check
            .local_outer
            .as_deref()
            .ok_or("Direct tests require a saved local outer IP.")?;
        let remote = check
            .outer_remote
            .as_deref()
            .ok_or("Direct tests require a saved remote outer IP.")?;
        (
            outer,
            remote,
            check.source_interface.as_deref(),
            check.interface.as_deref(),
        )
    } else {
        let local = check
            .inner_local_cidr
            .as_deref()
            .and_then(|v| v.split('/').next())
            .ok_or("Set the local inner IP.")?;
        let peer = check
            .inner_probe
            .as_deref()
            .ok_or("Set the peer's inner IP.")?;
        let interface = check
            .interface
            .as_deref()
            .ok_or("A named tunnel interface is required to verify the speed-test path.")?;
        (local, peer, Some(interface), None)
    };
    let local = local
        .trim()
        .parse::<IpAddr>()
        .map_err(|_| "Invalid speed-test source IP.")?;
    let peer = peer
        .trim()
        .parse::<IpAddr>()
        .map_err(|_| "Use a literal saved IP for the selected speed-test peer.")?;
    if local == peer
        || local.is_ipv4() != peer.is_ipv4()
        || [local, peer]
            .iter()
            .any(|v| v.is_unspecified() || v.is_multicast() || v.is_loopback())
    {
        return Err(
            "Speed tests require distinct non-loopback endpoint IPs in the same address family."
                .into(),
        );
    }
    let route = crate::guarded_ip::run(&[
        "-j",
        "route",
        "get",
        &peer.to_string(),
        "from",
        &local.to_string(),
    ])?;
    let device = resolved_device(&route, expected, excluded)?;
    let addresses = crate::guarded_ip::run(&["-j", "-d", "address", "show", "dev", &device])?;
    let data: Vec<Value> =
        serde_json::from_str(&addresses).map_err(|_| "Cannot inspect device address JSON.")?;
    let [link] = data.as_slice() else {
        return Err("Speed-test device is unavailable.".into());
    };
    let matches_local = link["addr_info"].as_array().is_some_and(|list| {
        list.iter().any(|address| {
            address["local"]
                .as_str()
                .and_then(|v| v.parse::<IpAddr>().ok())
                == Some(local)
                && address["tentative"] != true
                && address["dadfailed"] != true
        })
    });
    if !matches_local
        || !link["flags"]
            .as_array()
            .is_some_and(|flags| flags.iter().any(|f| f == "UP"))
    {
        return Err(format!("Confirm that {device} is up and owns {local}."));
    }
    if direct
        && link["linkinfo"]["info_kind"].as_str().is_some_and(|k| {
            !matches!(
                k,
                "veth" | "bridge" | "bond" | "vlan" | "macvlan" | "ipvlan" | "team"
            )
        })
    {
        return Err("Direct comparisons require an outer network interface.".into());
    }
    Ok(SpeedPath {
        local,
        peer: std::net::SocketAddr::new(peer, check.speedtest_port),
        device,
        ifindex: link["ifindex"]
            .as_u64()
            .ok_or("No interface index for the selected device.")?,
    })
}

fn initial_speed_stage(enabled: bool, duration: u64) -> AdminTunnelIperfProgress {
    AdminTunnelIperfProgress {
        phase: if enabled { "pending" } else { "skipped" }.into(),
        current_mbps: None,
        avg_mbps: None,
        peak_mbps: None,
        min_mbps: None,
        bytes: None,
        retransmits: None,
        seconds: None,
        jitter_ms: None,
        packet_loss_percent: None,
        samples: Vec::new(),
        completed_seconds: 0,
        total_seconds: if enabled { duration } else { 0 },
        raw_output: String::new(),
        error: None,
    }
}

fn start_tunnel_diagnostics_job_with_options(
    context: &Arc<AppContext>,
    check_id: &str,
    options: SpeedOptions,
) -> Result<AdminTunnelDiagnosticsLivePayload, String> {
    options.validate()?;
    let (row, check) = load_tunnel_monitor(context, check_id)?;
    if !row.enabled {
        return Err("Enable the tunnel monitor before running diagnostics.".into());
    }
    validate_tunnel_speedtest(&check)?;
    if check.speedtest_token.is_none() {
        return Err("Set the same speed-test token on both managed peers.".into());
    }
    let path = verify_speed_path(&check, options.path == "direct")?;
    let job_id = format!("diag-{}", random_hex(16)?);
    let payload = AdminTunnelDiagnosticsLivePayload {
        job_id: job_id.clone(),
        check_id: check_id.into(),
        label: row.label,
        interface: Some(path.device.clone()),
        inner_probe: Some(path.peer.ip().to_string()),
        bind_ip: Some(path.local.to_string()),
        iperf_port: path.peer.port(),
        status: "running".into(),
        elapsed_seconds: 0,
        total_seconds: options.duration * if options.direction == "both" { 2 } else { 1 },
        started_at_unix: db::unix_now(),
        finished_at_unix: None,
        path: options.path,
        path_verified: false,
        protocol: check.protocol.as_str().into(),
        profile: crate::profiles::performance_name(&check).into(),
        duration: options.duration,
        streams: options.streams,
        bandwidth_mbps: options.bandwidth_mbps,
        transport: options.transport,
        local_cpu_percent: None,
        local_ram_percent: None,
        peer_cpu_percent: None,
        peer_ram_percent: None,
        history_error: None,
        cancel: Arc::default(),
        ping: AdminTunnelPingProgress {
            phase: "pending".into(),
            avg_latency_ms: None,
            min_latency_ms: None,
            max_latency_ms: None,
            jitter_ms: None,
            packet_loss_percent: None,
            sample_count: TUNNEL_DIAGNOSTICS_PING_COUNT,
            completed_samples: 0,
            raw_output: String::new(),
            error: None,
        },
        upload: initial_speed_stage(options.direction != "download", options.duration),
        download: initial_speed_stage(options.direction != "upload", options.duration),
        direction: options.direction,
    };
    {
        let mut jobs = context
            .tunnel_diagnostics_jobs
            .lock()
            .map_err(|_| "Speed registry unavailable.")?;
        if jobs.values().any(|job| job.finished_at_unix.is_none()) {
            return Err("A speed test is already running. Wait or cancel the active job.".into());
        }
        jobs.retain(|_, j| db::unix_now().saturating_sub(j.started_at_unix) <= 900);
        if jobs.len() >= 32 {
            if let Some(oldest) = jobs
                .values()
                .min_by_key(|j| j.started_at_unix)
                .map(|j| j.job_id.clone())
            {
                jobs.remove(&oldest);
            }
        }
        jobs.insert(job_id.clone(), payload.clone());
    }
    let worker = Arc::clone(context);
    let job = payload.clone();
    if thread::Builder::new()
        .name("speed-job".into())
        .spawn(move || run_speed_job(worker, job, check, path))
        .is_err()
    {
        if let Ok(mut jobs) = context.tunnel_diagnostics_jobs.lock() {
            jobs.remove(&job_id);
        }
        return Err("Could not start speed-test worker.".into());
    }
    Ok(payload)
}

fn update_tunnel_diagnostics_job(
    context: &Arc<AppContext>,
    id: &str,
    change: impl FnOnce(&mut AdminTunnelDiagnosticsLivePayload),
) -> Result<(), String> {
    let mut jobs = context
        .tunnel_diagnostics_jobs
        .lock()
        .map_err(|_| "Speed registry unavailable.")?;
    let job = jobs.get_mut(id).ok_or("Speed test was not found.")?;
    change(job);
    Ok(())
}

fn get_tunnel_diagnostics_job(
    context: &Arc<AppContext>,
    id: &str,
) -> Result<AdminTunnelDiagnosticsLivePayload, String> {
    if let Some(job) = context
        .tunnel_diagnostics_jobs
        .lock()
        .map_err(|_| "Speed registry unavailable.")?
        .get(id)
        .cloned()
    {
        return Ok(job);
    }
    let rows = context.db.query_json(&format!(
        "SELECT payload FROM speed_job_results WHERE job_id={} LIMIT 1;",
        db::sql_quote(id)
    ))?;
    let text = rows
        .first()
        .and_then(|r| r["payload"].as_str())
        .ok_or("Speed test was not found.")?;
    serde_json::from_str(text).map_err(|_| "Stored speed result unreadable.".into())
}

fn speed_job_history(
    context: &Arc<AppContext>,
) -> Result<Vec<AdminTunnelDiagnosticsLivePayload>, String> {
    let rows = context.db.query_json(&format!("SELECT payload FROM speed_job_results ORDER BY finished_at_unix DESC, rowid DESC LIMIT {SPEED_HISTORY_LIMIT};"))?;
    let mut history = BTreeMap::new();
    for row in rows {
        let job: AdminTunnelDiagnosticsLivePayload =
            serde_json::from_str(row["payload"].as_str().ok_or("Missing speed result.")?)
                .map_err(|_| "Stored speed result unreadable.")?;
        history.insert(job.job_id.clone(), job);
    }
    history.extend(
        context
            .tunnel_diagnostics_jobs
            .lock()
            .map_err(|_| "Speed registry unavailable.")?
            .clone(),
    );
    let mut history: Vec<_> = history.into_values().collect();
    history.sort_by_key(|job| {
        (
            job.finished_at_unix.is_some(),
            std::cmp::Reverse(job.started_at_unix),
        )
    });
    history.truncate(SPEED_HISTORY_LIMIT);
    Ok(history)
}

fn cancel_speed_job(
    context: &Arc<AppContext>,
    id: &str,
) -> Result<AdminTunnelDiagnosticsLivePayload, String> {
    update_tunnel_diagnostics_job(context, id, |job| {
        if job.finished_at_unix.is_none() {
            job.status = "cancelling".into();
            job.cancel.cancel();
        }
    })?;
    get_tunnel_diagnostics_job(context, id)
}

fn delete_speed_job(context: &Arc<AppContext>, id: &str) -> Result<(), String> {
    if get_tunnel_diagnostics_job(context, id)?
        .finished_at_unix
        .is_none()
    {
        return Err("Cancel the active speed test before removing it.".into());
    }
    let mut jobs = context
        .tunnel_diagnostics_jobs
        .lock()
        .map_err(|_| "Speed registry unavailable.")?;
    context.db.exec(&format!(
        "DELETE FROM speed_job_results WHERE job_id={};",
        db::sql_quote(id)
    ))?;
    jobs.remove(id);
    Ok(())
}

fn store_speed_result(
    db: &Database,
    job: &AdminTunnelDiagnosticsLivePayload,
) -> Result<(), String> {
    let text = serde_json::to_string(job).map_err(|_| "Speed result serialization failed.")?;
    db.exec(&format!("BEGIN IMMEDIATE;
      INSERT INTO speed_job_results (job_id, finished_at_unix, payload) VALUES ({}, {}, {});
      DELETE FROM speed_job_results WHERE rowid IN
        (SELECT rowid FROM speed_job_results ORDER BY finished_at_unix DESC, rowid DESC LIMIT -1 OFFSET {SPEED_HISTORY_LIMIT});
      COMMIT;", db::sql_quote(&job.job_id), job.finished_at_unix.ok_or("Result is still active.")?, db::sql_quote(&text)))
}

fn run_speed_job(
    context: Arc<AppContext>,
    job: AdminTunnelDiagnosticsLivePayload,
    check: TunnelCheck,
    path: SpeedPath,
) {
    let start = Instant::now();
    let mut ping_check = check.clone();
    ping_check.inner_probe = job.inner_probe.clone();
    ping_check.interface = job.interface.clone();
    ping_check.timeout_ms = ping_check.timeout_ms.clamp(1000, 2000);
    let ping_context = Arc::clone(&context);
    let ping_id = job.job_id.clone();
    let cancel = job.cancel.clone();
    let ping = thread::Builder::new()
        .name("speed-ping".into())
        .spawn(move || run_tunnel_ping_live_worker(&ping_context, &ping_id, &ping_check, &cancel));
    let mut ok = true;
    for reverse in [false, true] {
        if job.cancel.cancelled() {
            break;
        }
        if (reverse && job.direction == "upload") || (!reverse && job.direction == "download") {
            continue;
        }
        if !run_speed_direction(&context, &job, &check, &path, reverse, start) {
            ok = false;
            break;
        }
    }
    let ping_finished = ping.map(|h| h.join().is_ok()).unwrap_or(false);
    let _ = update_tunnel_diagnostics_job(&context, &job.job_id, |live| {
        let stopped = live.cancel.cancelled();
        live.status = if stopped {
            "cancelled"
        } else if ok {
            "completed"
        } else {
            "failed"
        }
        .into();
        for stage in [&mut live.upload, &mut live.download] {
            if stage.phase == "pending" || stage.phase == "running" {
                stage.phase = if stopped { "cancelled" } else { "skipped" }.into();
            }
        }
        if stopped && live.ping.phase != "completed" {
            live.ping.phase = "cancelled".into();
        } else if !ping_finished {
            live.ping.phase = "error".into();
            live.ping.error = Some("ICMP worker unavailable.".into());
        }
        live.elapsed_seconds = start.elapsed().as_secs();
        live.finished_at_unix = Some(db::unix_now());
        if store_speed_result(&context.db, live).is_err() {
            live.history_error =
                Some("Cannot save this result. Check database access and free space.".into());
        }
    });
}

fn run_speed_direction(
    context: &Arc<AppContext>,
    job: &AdminTunnelDiagnosticsLivePayload,
    check: &TunnelCheck,
    path: &SpeedPath,
    reverse: bool,
    start: Instant,
) -> bool {
    let plan = crate::speedtest::Plan {
        device: path.device.clone(),
        duration: Duration::from_secs(job.duration),
        streams: job.streams,
        bandwidth_mbps: job.bandwidth_mbps,
        udp: job.transport == "udp",
        cancel: job.cancel.clone(),
    };
    let _ = update_tunnel_diagnostics_job(context, &job.job_id, |live| {
        let stage = if reverse {
            &mut live.download
        } else {
            &mut live.upload
        };
        stage.phase = "running".into();
    });
    let initial_cpu = crate::platform::read_cpu_times().ok();
    let mut previous = initial_cpu;
    let result = (|| {
        let (_, current) = load_tunnel_monitor(context, &job.check_id).and_then(|(r, c)| {
            if r.enabled {
                Ok((r, c))
            } else {
                Err("Tunnel disabled during the test.".to_string())
            }
        })?;
        if current.speedtest_token != check.speedtest_token
            || current.protocol != check.protocol
            || verify_speed_path(&current, job.path == "direct")? != *path
        {
            return Err("The selected path or credentials changed. Start a new test.".to_string());
        }
        let stats = crate::speedtest::measure_path(
            path.peer,
            path.local,
            check.speedtest_token.as_deref().unwrap_or(""),
            if reverse {
                crate::speedtest::Direction::Download
            } else {
                crate::speedtest::Direction::Upload
            },
            &plan,
            |sample| {
                let resources = crate::speedtest::Resources::read(previous);
                previous = crate::platform::read_cpu_times().ok();
                let _ = update_tunnel_diagnostics_job(context, &job.job_id, |live| {
                    let stage = if reverse {
                        &mut live.download
                    } else {
                        &mut live.upload
                    };
                    stage.current_mbps = Some(sample.current_mbps);
                    stage.avg_mbps = Some(sample.average_mbps);
                    stage.bytes = Some(sample.bytes);
                    if sample.bytes > 0
                        && stage.samples.last().map(|p| p.bytes) != Some(sample.bytes)
                    {
                        stage.peak_mbps = Some(
                            stage
                                .peak_mbps
                                .map_or(sample.current_mbps, |v| v.max(sample.current_mbps)),
                        );
                        stage.min_mbps = Some(
                            stage
                                .min_mbps
                                .map_or(sample.current_mbps, |v| v.min(sample.current_mbps)),
                        );
                    }
                    stage.samples.push(crate::app_types::SpeedPoint {
                        seconds: sample.seconds,
                        current_mbps: sample.current_mbps,
                        bytes: sample.bytes,
                    });
                    stage.completed_seconds = (sample.seconds as u64).min(job.duration);
                    live.elapsed_seconds = start.elapsed().as_secs();
                    live.local_cpu_percent = resources.cpu_percent;
                    live.local_ram_percent = resources.ram_percent;
                });
            },
        )?;
        if verify_speed_path(check, job.path == "direct")? != *path {
            return Err("The route or interface changed during the test. Result rejected.".into());
        }
        Ok(stats)
    })();
    let ok = result.is_ok();
    let local = crate::speedtest::Resources::read(initial_cpu);
    let _ = update_tunnel_diagnostics_job(context, &job.job_id, |live| {
        let stage = if reverse {
            &mut live.download
        } else {
            &mut live.upload
        };
        live.local_cpu_percent = local.cpu_percent;
        live.local_ram_percent = local.ram_percent;
        live.elapsed_seconds = start.elapsed().as_secs();
        if live.cancel.cancelled() {
            stage.phase = "cancelled".into();
            stage.avg_mbps = None;
            stage.current_mbps = None;
            return;
        }
        match result {
            Ok(stats) => {
                live.path_verified = true;
                live.peer_cpu_percent = stats.peer.cpu_percent;
                live.peer_ram_percent = stats.peer.ram_percent;
                stage.phase = "completed".into();
                stage.current_mbps = None;
                stage.avg_mbps = Some(stats.mbps);
                stage.seconds = Some(stats.seconds);
                stage.retransmits = stats.retransmits;
                stage.packet_loss_percent = stats.loss;
                stage.jitter_ms = stats.jitter;
                stage.bytes = Some(stats.bytes);
                stage.completed_seconds = job.duration;
                stage.raw_output = format!(
                    "{} received bytes in {:.3}s on {} via {} ({} streams).",
                    stats.bytes, stats.seconds, path.device, job.transport, plan.streams
                );
            }
            Err(error) => {
                stage.phase = "error".into();
                stage.error = Some(error);
                stage.avg_mbps = None;
                stage.current_mbps = None;
                stage.bytes = None;
            }
        }
    });
    ok
}

fn load_tunnel_monitor(
    context: &Arc<AppContext>,
    id: &str,
) -> Result<(MonitorCheckRow, TunnelCheck), String> {
    if id.is_empty() || id.len() > 256 || id.chars().any(char::is_control) {
        return Err("Select a tunnel monitor.".into());
    }
    let row = context.db.get_check(id)?.ok_or("Monitor was not found.")?;
    match load_stored_check_definition(&row)
        .map_err(|_| "Stored monitor configuration is invalid.")?
    {
        CheckDefinition::Tunnel(check) => Ok((row, check)),
        _ => Err("Speed diagnostics require a tunnel monitor.".into()),
    }
}

fn handle_admin_tunnel_diagnostics_json(context: &Arc<AppContext>, request: Request) -> Response {
    let id = request.query_value("job_id").trim();
    let check_id = request.query_value("check_id").trim();
    let result = if request.query_value("history") == "1" {
        speed_job_history(context).map(|mut jobs| {
            if !check_id.is_empty() {
                jobs.retain(|job| job.check_id == check_id);
            }
            json!({"items": jobs})
        })
    } else if !id.is_empty() {
        get_tunnel_diagnostics_job(context, id).map(|job| json!(job))
    } else if request
        .headers
        .get("sec-fetch-site")
        .is_some_and(|s| s != "same-origin" && s != "none")
    {
        return Response::json(
            403,
            &json!({"error": "Cross-origin speed-test start refused."}),
        );
    } else {
        build_tunnel_diagnostics(context, check_id).map(|job| json!(job))
    };
    match result {
        Ok(payload) => Response::json(200, &payload),
        Err(error) => Response::json(400, &json!({"error":error})),
    }
    .with_header("Cache-Control", "no-store")
}

fn handle_admin_tunnel_diagnostics_start(context: &Arc<AppContext>, request: Request) -> Response {
    let id = request.form_value("job_id").trim();
    let result = match request.form_value("action") {
        "cancel" => cancel_speed_job(context, id).map(|j| json!(j)),
        "delete" => delete_speed_job(context, id).map(|_| json!({"job_id": id, "deleted":true})),
        "" | "start" => SpeedOptions::from_form(&request)
            .and_then(|options| {
                start_tunnel_diagnostics_job_with_options(
                    context,
                    request.form_value("check_id").trim(),
                    options,
                )
            })
            .map(|j| json!(j)),
        _ => Err("Unsupported speed-test action.".into()),
    };
    match result {
        Ok(payload) => Response::json(200, &payload),
        Err(error) => Response::json(400, &json!({"error":error})),
    }
    .with_header("Cache-Control", "no-store")
}

// Existing synchronous integrations receive the original shape. The transfer
// runs through exactly the same admission, authentication and path checks.
fn build_tunnel_diagnostics(
    context: &Arc<AppContext>,
    check_id: &str,
) -> Result<AdminTunnelDiagnosticsPayload, String> {
    let id = start_tunnel_diagnostics_job_with_options(context, check_id, SpeedOptions::default())?
        .job_id;
    let start = Instant::now();
    let job = loop {
        let job = get_tunnel_diagnostics_job(context, &id)?;
        if job.finished_at_unix.is_some() {
            break job;
        }
        if start.elapsed() > Duration::from_secs(90) {
            let _ = cancel_speed_job(context, &id);
            return Err("Speed-test deadline exceeded.".into());
        }
        thread::sleep(Duration::from_millis(150));
    };
    let summary = |stage: AdminTunnelIperfProgress| AdminTunnelIperfSummary {
        mbps: stage.avg_mbps,
        bytes: stage.bytes,
        retransmits: stage.retransmits,
        seconds: stage.seconds,
        raw_output: stage.raw_output,
        error: stage
            .error
            .or_else(|| (stage.phase != "completed").then_some(stage.phase)),
    };
    Ok(AdminTunnelDiagnosticsPayload {
        check_id: job.check_id,
        label: job.label,
        interface: job.interface,
        inner_probe: job.inner_probe,
        bind_ip: job.bind_ip,
        iperf_port: job.iperf_port,
        ping: AdminTunnelPingSummary {
            avg_latency_ms: job.ping.avg_latency_ms,
            min_latency_ms: job.ping.min_latency_ms,
            max_latency_ms: job.ping.max_latency_ms,
            packet_loss_percent: job.ping.packet_loss_percent,
            sample_count: job.ping.completed_samples,
            raw_output: job.ping.raw_output,
            error: job.ping.error,
        },
        upload: summary(job.upload),
        download: summary(job.download),
    })
}

fn run_tunnel_ping_live_worker(
    context: &Arc<AppContext>,
    id: &str,
    check: &TunnelCheck,
    cancel: &crate::speedtest::Cancellation,
) {
    let Some(target) = check.inner_probe.as_deref() else {
        return;
    };
    let mut latencies = Vec::new();
    let mut loss = 0_u32;
    let mut unknown = 0_u32;
    let mut diagnostics = Vec::new();
    for index in 1..=TUNNEL_DIAGNOSTICS_PING_COUNT {
        if cancel.cancelled() {
            return;
        }
        let text = match run_bounded_tunnel_ping(check, target, 1) {
            Ok(summary) => {
                if let Some(rtt) = parse_ping_aggregate_latencies(&summary).1 {
                    latencies.push(rtt);
                } else {
                    unknown += 1;
                }
                summary
            }
            Err(message) => {
                if message == "ping received no reply" {
                    loss += 1;
                } else {
                    unknown += 1;
                }
                message
            }
        };
        diagnostics.push(truncate_text(&text, 220));
        let _ = update_tunnel_diagnostics_job(context, id, |job| {
            let ping = &mut job.ping;
            ping.avg_latency_ms = (!latencies.is_empty())
                .then(|| latencies.iter().sum::<f64>() / latencies.len() as f64);
            ping.min_latency_ms = latencies.iter().copied().reduce(f64::min);
            ping.max_latency_ms = latencies.iter().copied().reduce(f64::max);
            ping.jitter_ms = (latencies.len() > 1).then(|| {
                latencies
                    .windows(2)
                    .map(|w| (w[1] - w[0]).abs())
                    .sum::<f64>()
                    / (latencies.len() - 1) as f64
            });
            ping.packet_loss_percent = (unknown == 0).then(|| loss as f64 * 100.0 / index as f64);
            ping.completed_samples = index;
            ping.raw_output = truncate_text(&diagnostics.join("\n"), 900);
            ping.phase = if index < TUNNEL_DIAGNOSTICS_PING_COUNT {
                "running"
            } else if latencies.is_empty() {
                "error"
            } else {
                "completed"
            }
            .into();
            if unknown > 0 {
                ping.error = Some("Some ICMP observations were unavailable. Check ping permissions and dependencies.".into());
            } else if ping.phase == "error" {
                ping.error = Some("Peer did not respond to ICMP.".into());
            }
        });
        if index < TUNNEL_DIAGNOSTICS_PING_COUNT {
            for _ in 0..10 {
                if cancel.cancelled() {
                    return;
                }
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

#[cfg(test)]
mod speed_job_tests {
    use super::*;
    #[test]
    fn validation_refuses_arbitrary_hosts_and_unsafe_rates() {
        assert!(serde_json::from_value::<SpeedOptions>(json!({"host":"example.invalid"})).is_err());
        let mut options = SpeedOptions::default();
        assert!(options.validate().is_ok());
        options.transport = "udp".into();
        assert!(options.validate().is_err());
        options.streams = 1;
        options.bandwidth_mbps = 101;
        assert!(options.validate().is_err());
        options.bandwidth_mbps = 20;
        assert!(options.validate().is_ok());
        options.duration = 16;
        assert!(options.validate().is_err());
    }
    #[test]
    fn speed_path_rejects_loopback_and_fallback_route() {
        let route = r#"[{"dev":"eth0","prefsrc":"192.0.2.10"}]"#;
        assert!(resolved_device(route, Some("wg0"), None).is_err());
        assert!(resolved_device(route, None, Some("eth0")).is_err());
        assert_eq!(resolved_device(route, Some("eth0"), None).unwrap(), "eth0");
        assert!(resolved_device(r#"[{"dev":"lo","type":"local"}]"#, Some("lo"), None).is_err());
    }
}

use super::*;

pub(super) fn request(method: &str, path: &str) -> Request {
    let path = format!("{PREFIX}{path}");
    Request {
        method: method.into(),
        raw_path: path.clone(),
        path,
        peer_ip: Some("127.0.0.1".parse().unwrap()),
        headers: BTreeMap::from([("content-type".into(), "application/json".into())]),
        cookies: BTreeMap::new(),
        form: BTreeMap::new(),
        query: BTreeMap::new(),
        body: vec![],
    }
}

#[test]
fn templates_prioritize_static_paths_and_reject_ambiguous_identifiers() {
    assert_eq!(
        resolve("POST", "/api/v1/tunnels/bulk").unwrap().route.path,
        "/tunnels/bulk"
    );
    assert_eq!(
        resolve("DELETE", "/api/v1/tunnels/bulk")
            .err()
            .unwrap()
            .status,
        405
    );
    assert_eq!(
        resolve("DELETE", "/api/v1/tunnels/%62ulk")
            .err()
            .unwrap()
            .status,
        405
    );
    let matched = resolve("PATCH", "/api/v1/tunnels/first%20peer").unwrap();
    assert_eq!(matched.params["id"], "first peer");
    for path in [
        "/api/v1/tunnels/%2F",
        "/api/v1/tunnels/..",
        "/api/v1/tunnels/%00",
        "/api/v1/tunnels/%7z",
        "/api/v1/tunnels/",
    ] {
        assert!(resolve("GET", path).is_err());
    }
    for route in routes() {
        let matched = resolve(route.method, &format!("{PREFIX}{}", route.path)).unwrap();
        assert_eq!(matched.route.path, route.path);
        assert_eq!(
            route.scope.is_empty(),
            matches!(route.path, "/auth/login" | "/openapi.json")
        );
    }
    for restricted in [
        "tokens:manage",
        "users:write",
        "updates:install",
        AUTHENTICATED,
        "",
    ] {
        assert!(!delegable_scopes().contains(&restricted));
    }
}

#[test]
fn validates_media_type_body_and_pagination() {
    let mut req = request("POST", "/auth/login");
    req.body = b"[]".to_vec();
    assert_eq!(parse_body(&req).unwrap_err().status, 400);
    req.body = b"{}".to_vec();
    req.headers.clear();
    assert_eq!(parse_body(&req).unwrap_err().status, 415);
    req.body.resize(MAX_JSON + 1, 0);
    assert_eq!(parse_body(&req).unwrap_err().status, 413);
    req.query = BTreeMap::from([
        ("sort".into(), "count".into()),
        ("order".into(), "desc".into()),
        ("q".into(), "NoDe".into()),
        ("limit".into(), "1".into()),
    ]);
    let rows = vec![
        json!({"name":"node 1","count":2}),
        json!({"name":"Node 2","count":12}),
        json!({"name":"other","count":100}),
    ];
    let (_, page) = paginate(&req, rows, &["count"]).unwrap();
    assert_eq!(page["total"], 2);
    assert_eq!(page["items"][0]["count"], 12);
    req.query.insert("limit".into(), "101".into());
    assert_eq!(paginate(&req, vec![], &[]).unwrap_err().status, 400);
    let error: ApiError = String::from("sensitive database query").into();
    assert!(!error.message.contains("sensitive"));
}

pub(super) fn fixture() -> (Arc<AppContext>, PathBuf) {
    let dir = std::env::temp_dir().join(format!("imonitor-api-{}", random_hex(12).unwrap()));
    std::fs::create_dir(&dir).unwrap();
    let db = Database::new(dir.join("test.db"));
    db.init().unwrap();
    init(&db).unwrap();
    init(&db).unwrap();
    let context = Arc::new(AppContext {
        pending: CheckQueue::default(),
        db,
        state_file: dir.join("state.json"),
        branding_dir: dir.clone(),
        runtime: Mutex::new(RuntimeState {
            monitor_state: PersistedState::default(),
            previous_cpu: None,
            previous_net: None,
        }),
        check_edits: Mutex::new(BTreeMap::new()),
        live_metrics: Mutex::new(DashboardLiveState {
            previous_cpu: None,
            previous_net: None,
        }),
        tunnel_diagnostics_jobs: Mutex::new(BTreeMap::new()),
    });
    (context, dir)
}

pub(super) fn send(context: &Arc<AppContext>, request: &Request, status: u16) -> Value {
    let response = handle(context, request);
    assert_eq!(
        response.status, status,
        "{} {}",
        request.method, request.path
    );
    let value: Value = serde_json::from_slice(&response.body).unwrap();
    let id = response
        .headers
        .iter()
        .find(|(k, _)| k == "X-Request-ID")
        .unwrap();
    assert_eq!(value["request_id"], id.1);
    assert_eq!(value.get("error").is_some(), status >= 400);
    value["data"].clone()
}

#[test]
fn auth_scopes_and_replay_use_real_sqlite_and_normal_dispatch() {
    let (context, dir) = fixture();
    let db = &context.db;
    let password = random_hex(16).unwrap();
    db.ensure_admin_user("operator", &create_password_hash(&password).unwrap())
        .unwrap();
    let mut login = request("POST", "/auth/login");
    login.body = json!({"username":"operator","password":password})
        .to_string()
        .into_bytes();
    let session = send(&context, &login, 200);
    let user_id = session["user_id"].as_i64().unwrap();
    let bearer = format!("Bearer {}", session["access_token"].as_str().unwrap());
    let mut create = request("POST", "/tokens");
    create.body = json!({"name":"observer","scopes":["monitoring:read"],"expires_in":300})
        .to_string()
        .into_bytes();
    send(&context, &create, 401);
    let cookie = random_hex(24).unwrap();
    db.create_session(user_id, &cookie, db::unix_now() + 3600)
        .unwrap();
    create
        .cookies
        .insert("im_admin_session".into(), cookie.clone());
    send(&context, &create, 403);
    create
        .headers
        .insert("X-iMonitor-Request".into(), "1".into());
    let mut forbidden = create.clone();
    forbidden.body = json!({"name":"escalation","scopes":["tokens:manage"],"expires_in":300})
        .to_string()
        .into_bytes();
    send(&context, &forbidden, 403);
    let token = send(&context, &create, 201);
    let text = token["access_token"].as_str().unwrap();
    let mut me = request("GET", "/auth/me");
    me.headers
        .insert("authorization".into(), format!("Bearer {text}"));
    assert_eq!(
        send(&context, &me, 200)["scopes"],
        json!(["monitoring:read"])
    );
    let limited = principal(&context, &me).unwrap();
    for route in routes().filter(|r| !matches!(r.scope, "" | AUTHENTICATED | "monitoring:read")) {
        let req = request(route.method, route.path);
        let matched = resolve(&req.method, &req.path).unwrap();
        assert_eq!(
            dispatch(&context, &req, &matched, &limited, "unauthorized")
                .unwrap_err()
                .status,
            403
        );
    }
    create
        .headers
        .insert("Authorization".into(), format!("Bearer {text}"));
    send(&context, &create, 403);
    create
        .headers
        .insert("Authorization".into(), "Bearer invalid".into());
    send(&context, &create, 401);
    let mut list = request("GET", "/tokens");
    list.headers.insert("authorization".into(), bearer.clone());
    let tokens = send(&context, &list, 200);
    assert_eq!(tokens["total"], 1);
    assert!(!tokens.to_string().contains(text));
    assert!(!format!("{:?}", db.query_json("SELECT * FROM api_tokens;").unwrap()).contains(text));
    assert!(
        !format!("{:?}", db.query_json("SELECT * FROM api_audit;").unwrap()).contains(&password)
    );
    let identity = principal(&context, &list).unwrap();
    let first = storage::idempotent(db, &create, "request1", &identity, "first", || {
        let error = storage::idempotent(db, &create, "request1", &identity, "second", || {
            panic!("duplicate write")
        })
        .unwrap_err();
        assert_eq!(error.status, 409);
        Ok((
            201,
            json!({"id":"resource","configured_secrets":["tunnel_key"]}),
        ))
    })
    .unwrap();
    let second = storage::idempotent(db, &create, "request1", &identity, "third", || {
        panic!("duplicate write")
    })
    .unwrap();
    assert_eq!(first, second);
    create.body.push(b' ');
    let error = storage::idempotent(db, &create, "request1", &identity, "fourth", || {
        panic!("different body")
    })
    .unwrap_err();
    assert_eq!(error.status, 409);
    let mut revoke = request(
        "DELETE",
        &format!("/tokens/{}", token["id"].as_str().unwrap()),
    );
    revoke
        .headers
        .insert("authorization".into(), bearer.clone());
    send(&context, &revoke, 200);
    send(&context, &me, 401);
    send(&context, &revoke, 404);
    create
        .headers
        .insert("Authorization".into(), bearer.clone());
    let expiring = send(&context, &create, 201);
    me.headers.insert(
        "authorization".into(),
        format!("Bearer {}", expiring["access_token"].as_str().unwrap()),
    );
    send(&context, &me, 200);
    db.exec("UPDATE api_tokens SET expires_at_unix=1 WHERE kind='delegated';")
        .unwrap();
    send(&context, &me, 401);
    let mut logout = request("POST", "/auth/logout");
    logout.headers.insert("authorization".into(), bearer);
    send(&context, &logout, 200);
    send(&context, &list, 401);
    let mut browser = request("GET", "/auth/me");
    browser.cookies.insert("im_admin_session".into(), cookie);
    send(&context, &browser, 200);
    db.exec("UPDATE admin_users SET password_hash='test-password-change';")
        .unwrap();
    send(&context, &browser, 401);
    std::fs::remove_dir_all(dir).unwrap();
}

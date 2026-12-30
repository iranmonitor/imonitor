//! OpenAPI is built from the dispatch table, including private operations.
//! Only static metadata goes here. No host inventory, stored rows or live jobs.
use super::{delegable_scopes, routes, Route};
use serde_json::{json, Value};

fn reference(name: &str) -> Value {
    json!({"$ref": format!("#/components/schemas/{name}")})
}

fn object(properties: Value, required: &[&str]) -> Value {
    json!({"type":"object", "properties":properties, "required":required})
}

fn array(items: Value) -> Value {
    json!({"type":"array", "items":items})
}

fn integer(min: u64, max: u64) -> Value {
    json!({"type":"integer","minimum":min,"maximum":max})
}

fn choice(values: &[&str]) -> Value {
    json!({"type":"string","enum":values})
}

fn secret() -> Value {
    json!({"type":"string","writeOnly":true,"format":"password","description":"Supply from a secret manager over HTTPS. Omit to retain the current value on an edit."})
}

fn protocol() -> Value {
    let ids = crate::profiles::PROTOCOLS.iter().map(|p| p.as_str()).collect::<Vec<_>>();
    choice(&ids)
}

fn tunnel_input() -> Value {
    let port = integer(1, 65535);
    let mut props = json!({
        "id":{"type":"string","description":"Unique check identifier on this node."},
        "label":{"type":"string"},
        "protocol":protocol(),
        "enabled":{"type":"boolean","description":"Set false to stage without starting."},
        "public_visible":{"type":"boolean","default":false},
        "auto_create_interface":{"type":"boolean","description":"False for an externally managed interface."},
        "interface":{"type":"string","maxLength":15},
        "local_outer":{"type":"string","description":"Local address on the underlay network."},
        "outer_remote":{"type":"string","description":"Reachable peer on the underlay network."},
        "source_interface":{"type":"string"},
        "inner_local_cidr":{"type":"string","description":"Local tunnel address with prefix length."},
        "inner_probe":{"type":"string","description":"Peer address inside the tunnel."},
        "interval_secs":integer(10,86400),
        "timeout_ms":integer(100,30000),
        "ip_version":choice(&["any","ipv4","ipv6"]),
        "mtu":integer(576,9000), "ttl":integer(1,255), "traffic_class":integer(0,255),
        "vni":integer(1,16777215), "tun_lanes":integer(1,8),
        "speedtest_token":secret(), "speedtest_port":port
    });
    let controls = json!({
        "tunnel_key":secret(),
        "esp_watchdog":{"type":"boolean","description":"False prevents repair writes. Only applies to ESP."},
        "esp_key_derivation":choice(&["hkdf_sha256"]),
        "esp_cipher":choice(&["aes_cbc_hmac_sha256"]),
        "tun_transport":{"type":"string"}, "transport_port":port, "listen_port":port,
        "l2tp_tunnel_id":{"type":"integer","minimum":1}, "l2tp_peer_tunnel_id":{"type":"integer","minimum":1},
        "l2tp_session_id":{"type":"integer","minimum":1}, "l2tp_peer_session_id":{"type":"integer","minimum":1},
        "l2tp_encapsulation":choice(&["udp","ip"]),
        "wireguard_private_key":secret(), "wireguard_peer_public_key":{"type":"string"},
        "wireguard_preshared_key":secret(), "wireguard_allowed_ips":{"type":"string"},
        "ssh_username":{"type":"string"}, "ssh_password":secret(), "ssh_private_key":secret(),
        "expected_operstate":{"type":"string"}, "require_bidirectional_traffic":{"type":"boolean"},
        "min_rx_packets_delta":{"type":"integer"}, "min_tx_packets_delta":{"type":"integer"},
        "performance_profile":choice(&["balanced","low_latency","high_throughput","low_resource","high_stability","custom"]),
        "security_profile":choice(&["standard","enhanced","strict","custom"])
    });
    if let (Some(props),Value::Object(more))=(props.as_object_mut(),controls) {
        props.extend(more);
    }
    object(props, &[])
}

fn components() -> Value {
    let string = json!({"type":"string"});
    let int = json!({"type":"integer"});
    let decimal = json!({"type":["number","null"]});
    let mut components = json!({
        "Error":object(json!({
            "error":object(json!({"code":string, "message":string}), &["code","message"]),
            "request_id":string
        }), &["error","request_id"]),
        "TunnelInput":tunnel_input(),
        "Tunnel":object(json!({
            "id":string, "label":string, "interface":{"type":["string","null"]}, "protocol":protocol(),
            "enabled":{"type":"boolean"}, "public_visible":{"type":"boolean"}, "configured_secrets":array(string.clone()),
            "status":string,"updated_at_unix":int
        }), &[]),
        "Token":object(json!({"id":string,"name":string,"scopes":array(string.clone()),"expires_at_unix":int,"created_at_unix":int}), &[]),
        "Grant":object(json!({
            "access_token":{"type":"string","description":"Secret shown only once. Never log or cache."},
            "token_type":{"const":"Bearer"},"expires_at_unix":int
        }), &["access_token","token_type","expires_at_unix"]),
        "Server":object(json!({
            "id":string,"name":string,"location":string,"address":{"type":["string","null"]},
            "status":string,"agent_status":string,"monitor_id":{"type":["string","null"]},
            "bound_at_unix":int,"agent_observed_at_unix":{"type":["integer","null"]},
            "system":{"anyOf":[reference("SystemSample"),{"type":"null"}]},
            "observed_at_unix":{"type":["integer","null"]}, "latency_ms":decimal
        }), &[]),
        "Monitor":object(json!({
            "id":string,"label":string,"kind":string,"status":string,"enabled":{"type":"boolean"},
            "interval_secs":int,"latency_ms":decimal,"observed_at_unix":{"type":["integer","null"]},
            "packet_loss_percent":decimal,"jitter_ms":decimal,"rx_bytes":decimal,"tx_bytes":decimal
        }), &[]),
        "Alert":object(json!({
            "id":string,"label":string,"status":string,"affected":array(string.clone()),"reason":string,
            "observed_at_unix":{"type":["integer","null"]}
        }), &[]),
        "SystemSample":object(json!({
            "observed_at_unix":int,"cpu_percent":decimal,"ram_percent":decimal,"disk_percent":decimal,
            "rx_bps":{"type":"number","description":"Received bytes per second."},
            "tx_bps":{"type":"number","description":"Transmitted bytes per second."}
        }), &[]),
        "Transfer":object(json!({"phase":string,"current_mbps":decimal,"avg_mbps":decimal,"peak_mbps":decimal,
            "bytes":decimal,"retransmits":decimal,"error":{"type":["string","null"]}}), &[]),
        "SpeedJob":object(json!({
            "job_id":string,"check_id":string,"status":string,"started_at_unix":int,
            "finished_at_unix":{"type":["integer","null"]},"elapsed_seconds":int,
            "ping":object(json!({"avg_latency_ms":decimal,"packet_loss_percent":decimal}), &[]),
            "upload":reference("Transfer"),"download":reference("Transfer")
        }), &[]),
        "Protocol":object(json!({"id":protocol(),"title":string,"description":string,"managed":{"type":"boolean"},
            "encrypted":{"type":"boolean"},"local_ready":{"type":"boolean"},"missing_tools":array(string.clone()),
            "security_profiles":array(string.clone()),"controls":array(string.clone()),"warning":{"type":["string","null"]}}), &[])
    });
    components["EventCommand"] = object(json!({
        "op":choice(&["subscribe","unsubscribe"]),
        "topics":{"type":"array","maxItems":12,"items":{"type":"string"}}
    }), &["op","topics"]);
    components["Event"] = object(json!({
        "type":{"const":"event"},"topic":string,"at":int,"data":{}
    }), &["type","topic","at","data"]);
    components
}

fn is_page(r: &Route) -> bool {
    r.method == "GET" && matches!(r.path,
        "/tokens" | "/audit" | "/tunnels" | "/tunnels/{id}/logs" | "/servers" |
        "/monitors" | "/alerts" | "/incidents" | "/speed-tests" | "/users" |
        "/roles" | "/folders" | "/backups/targets" | "/backups/jobs" | "/backups/records" |
        "/reports" | "/network/watchers" | "/network/speed-limits" | "/network/forwards" |
        "/network/source-ip" | "/network/sockets")
}

fn parameters(r: &Route) -> Vec<Value> {
    let mut p = Vec::new();
    let string = json!({"type":"string"});
    for segment in r.path.split('/') {
        if let Some(name) = segment.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            let schema = if name == "protocol" { protocol() } else { string.clone() };
            p.push(json!({"name":name,"in":"path","required":true,"schema":schema}));
        }
    }
    if r.method != "GET" {
        if !r.scope.is_empty() {
            p.push(json!({"name":"X-iMonitor-Request","in":"header","schema":{"type":"string","const":"1"},
                "description":"Required for writes authenticated by the panel session cookie."}));
        }
        if !r.path.starts_with("/auth/") && !r.path.starts_with("/tokens") {
            p.push(json!({"name":"Idempotency-Key","in":"header",
                "schema":{"type":"string","pattern":"^[A-Za-z0-9_.-]{8,128}$"},
                "description":"Reuse only when retrying the same request within 24 hours."}));
        }
        return p;
    }
    let mut query = |name: &str, schema: Value, required: bool, description: &str| {
        p.push(json!({"name":name,"in":"query","required":required,"schema":schema,"description":description}));
    };
    if is_page(r) {
        query("offset",json!({"type":"integer","minimum":0,"default":0}),false,"Rows to skip.");
        query("limit",json!({"type":"integer","minimum":1,"maximum":100,"default":25}),false,"Page size.");
        query("q", string.clone(),false,"Search the visible fields.");
        query("sort",string.clone(),false,"Field to sort by.");
        query("order",choice(&["asc","desc"]),false,"Sort direction.");
    }
    if r.path.ends_with("/history") || r.path.ends_with("/statistics") || r.path == "/incidents" {
        query("from_unix",json!({"type":"integer","minimum":0}),false,"Start in Unix seconds. Defaults to the last day.");
        query("to_unix",json!({"type":"integer","minimum":0}),false,"End in Unix seconds. Maximum window 31 days.");
        if r.path.ends_with("/history") {
            query("points",json!({"type":"integer","minimum":1,"maximum":1000,"default":120}),false,"Number of points requested.");
        }
    }
    match r.path {
        "/tunnels" => {
            query("protocol",protocol(),false,"Tunnel protocol.");
            query("enabled",json!({"type":"boolean"}),false,"Filter by configured state.");
        }
        "/servers" | "/monitors" | "/alerts" => {
            query("status",choice(&["up","down","degraded","disabled","pending","unverified"]),false,"Last known state.");
            if r.path == "/monitors" { query("kind",string,false,"Check type, for example icmp."); }
        }
        "/speed-tests/compare" => {
            query("left",string.clone(),true,"First job ID.");
            query("right",string,true,"Second job ID.");
        }
        _ => {}
    }
    p
}

fn infer_schema(value: &Value) -> Value {
    match value {
        Value::Bool(_) => json!({"type":"boolean"}),
        Value::Number(n) => json!({"type":if n.is_f64() {"number"} else {"integer"}}),
        Value::String(_) => json!({"type":"string"}),
        Value::Array(v) => array(v.first().map(infer_schema).unwrap_or(json!({}))),
        Value::Object(m) => {
            let mut props = json!({});
            for (name,v) in m {
                props[name] = if name.contains("password") || name.ends_with("_token") || name.contains("private_key") {
                    secret()
                } else { infer_schema(v) };
            }
            object(props, &[])
        }
        Value::Null => json!({}),
    }
}

fn request_schema(r: &Route, example: &Value) -> Value {
    let s = json!({"type":"string"});
    let b = json!({"type":"boolean"});
    match (r.method,r.path) {
        ("POST","/auth/login") => object(json!({"username":s,"password":secret()}), &["username","password"]),
        ("POST","/tokens") => object(json!({
            "name":s,"expires_in":integer(60,31536000),
            "scopes":{"type":"array","minItems":1,"uniqueItems":true,"items":choice(&delegable_scopes())}
        }), &["name","scopes","expires_in"]),
        ("POST","/servers") | ("PATCH","/servers/{id}") => {
            let text = json!({"type":"string","maxLength":100});
            object(json!({"name":text, "monitor_id":text, "location":text}), if r.method=="POST" {&["name","monitor_id"]} else {&[]})
        }
        ("POST","/monitors") => object(json!({"server_id":s,"id":s,"label":s,"interval_secs":integer(10,86400)}), &["server_id","id","label"]),
        ("PATCH","/monitors/{id}") => object(json!({"label":s,"enabled":b,"interval_secs":{"type":"integer","minimum":10}}), &[]),
        ("POST","/tunnels" | "/tunnels/import" | "/tunnels/validate" | "/tunnels/{id}/duplicate") |
        ("PATCH","/tunnels/{id}") => {
            let mut flat = reference("TunnelInput");
            if r.method == "POST" && r.path != "/tunnels/{id}/duplicate" {
                flat["required"] = json!(["id","protocol"]);
            } else if r.path == "/tunnels/{id}/duplicate" {
                flat["required"] = json!(["id"]);
            }
            if r.path == "/tunnels/validate" {
                flat["properties"] = json!({"original_check_id":s});
            }
            if matches!(r.path, "/tunnels" | "/tunnels/validate" | "/tunnels/{id}") {
                json!({"anyOf":[flat,object(json!({"form":{"type":"object","additionalProperties":{"type":"string"}}}), &["form"])]})
            } else { flat }
        }
        ("POST","/tunnels/bulk") => object(json!({"action":choice(&["start","stop","restart"]),"ids":array(s)}), &["action","ids"]),
        ("POST","/tunnels/available-port") => object(json!({"transport":choice(&["tcp","udp"]),"address":s}), &["transport"]),
        ("POST","/speed-tests") => object(json!({
            "check_id":s, "direction":choice(&["both","upload","download"]),
            "transport":choice(&["tcp","udp"]), "path":choice(&["direct","tunnel"]),
            "streams":integer(1,4),"duration":integer(1,15),"bandwidth_mbps":integer(0,10000)
        }), &["check_id"]),
        ("PATCH","/alerts/rules") => object(json!({"telegram_failure_threshold":integer(1,100)}), &["telegram_failure_threshold"]),
        ("PATCH","/notifications") => object(json!({"telegram_admin_chat_id":s,"telegram_bot_token":secret(),
            "telegram_socks5_host":s,"telegram_socks5_port":integer(1,65535),"telegram_socks5_username":s,
            "telegram_socks5_password":secret()}), &[]),
        ("POST","/notifications/test") => object(json!({"mode":choice(&["bot","proxy","delivery"])}), &["mode"]),
        ("PATCH","/users/{id}") => object(json!({"username":s,"new_password":secret(),"current_password":secret()}), &["current_password"]),
        _ => infer_schema(example)
    }
}

fn response_schema(r: &Route) -> Value {
    let s = json!({"type":"string"});
    let int = json!({"type":"integer"});
    let b = json!({"type":"boolean"});
    let decimal = json!({"type":["number","null"]});
    let generic = json!({"type":"object"});
    let data = match (r.method,r.path) {
        ("POST","/auth/login" | "/tokens") => reference("Grant"),
        ("POST","/auth/logout") => object(json!({"revoked":b}), &["revoked"]),
        ("GET","/auth/me") => object(json!({"user_id":int,"username":s,"scopes":array(s.clone()),"expires_at_unix":int}), &[]),
        ("GET","/tokens") => reference("Token"),
        ("GET","/servers" | "/servers/{id}" | "/servers/{id}/health") | ("POST","/servers") | ("PATCH","/servers/{id}") => reference("Server"),
        ("GET","/servers/{id}/agent") => object(json!({"id":s,"agent_status":s,"version":{"type":["string","null"]},
            "observed_at_unix":{"type":["integer","null"]}}), &[]),
        ("GET","/servers/{id}/resources") => object(json!({"id":s,"agent_status":s,"system":{"anyOf":[reference("SystemSample"),{"type":"null"}]},
            "rate_unit":s,"uptime_secs":decimal,"network":{"type":["object","null"]}}), &[]),
        ("POST","/servers/{id}/connectivity") => object(json!({"id":s,"method":s,"status":s,"latency_ms":decimal,"observed_at_unix":int}), &[]),
        ("GET","/monitors" | "/monitors/{id}") => reference("Monitor"),
        ("GET","/alerts") => reference("Alert"),
        ("GET","/incidents") => object(json!({"id":s,"label":s,"status":s,"started_at_unix":int,"ended_at_unix":{"type":["integer","null"]}}), &[]),
        ("GET","/metrics/live") => object(json!({
            "system":{"anyOf":[reference("SystemSample"),{"type":"null"}]},
            "checks":array(reference("Monitor")),"alerts":array(reference("Alert")),"servers":array(reference("Server"))
        }), &[]),
        ("GET","/servers/{id}/history" | "/metrics/history" | "/monitors/{id}/history") => object(json!({"points":array(generic)}), &[]),
        ("GET","/protocols") => array(reference("Protocol")),
        ("GET","/protocols/{protocol}") => reference("Protocol"),
        ("GET","/profiles") => object(json!({"performance":array(generic.clone()),"security":array(generic.clone())}), &[]),
        ("GET","/tunnels" | "/tunnels/{id}" | "/tunnels/{id}/export") | ("POST","/tunnels" | "/tunnels/import" | "/tunnels/{id}/duplicate") | ("PATCH","/tunnels/{id}") => reference("Tunnel"),
        ("POST","/tunnels/{id}/check") => object(json!({"id":s,"queued":b}), &["id","queued"]),
        ("POST","/tunnels/{id}/start" | "/tunnels/{id}/stop" | "/tunnels/{id}/restart") => object(json!({"id":s,"enabled":b,"changed":b}), &[]),
        ("POST","/tunnels/bulk") => object(json!({"items":array(object(json!({"id":s,"status":int,"ok":b,"error":s}),&[]))}), &["items"]),
        ("GET","/tunnels/{id}/traffic") => object(json!({"id":s,"status":s,"rx_bytes":decimal,"tx_bytes":decimal,"rx_packets":decimal,"tx_packets":decimal}), &[]),
        ("GET","/tunnels/{id}/logs") => object(json!({"observed_at_unix":int,"status":s,"duration_ms":decimal,"latency_ms":decimal}), &[]),
        ("POST","/tunnels/validate") => object(json!({"valid":b,"configuration":reference("Tunnel"),"outer_route":s}), &[]),
        ("POST","/tunnels/available-port") => object(json!({"port":integer(1,65535)}), &[]),
        ("POST","/tunnels/{id}/test") => object(json!({"reachable":{"type":["boolean","null"]},"avg_latency_ms":decimal,"packet_loss_percent":decimal}), &[]),
        ("GET","/tunnels/{id}/health") => object(json!({"status":s,"observed_at_unix":{"type":["integer","null"]},"details":generic}), &[]),
        ("GET" | "POST","/speed-tests") | ("GET","/speed-tests/{id}") | ("POST","/speed-tests/{id}/cancel") => reference("SpeedJob"),
        ("GET","/users" | "/users/{id}") => object(json!({"id":int,"username":s,"role":s,"created_at_unix":int}), &[]),
        ("GET","/roles") => object(json!({"name":s,"scopes":array(s.clone()),"allowed_scopes":array(s.clone())}), &[]),
        ("GET","/folders") => object(json!({"name":s,"logo_shape":s,"created_at_unix":int,"updated_at_unix":int,"members":int}), &[]),
        ("GET","/updates") | ("POST","/updates/install" | "/updates/check") => object(json!({"current":s,"latest":s,"available":b,"state":s}), &[]),
        ("GET","/speed-tests/compare") => object(json!({"left":reference("SpeedJob"),"right":reference("SpeedJob")}), &[]),
        ("GET" | "PATCH","/alerts/rules") => object(json!({"telegram_failure_threshold":integer(1,100)}), &[]),
        _ => generic,
    };
    let payload = if is_page(r) {
        object(json!({"items":array(data),"offset":int,"limit":int,"total":int}), &["items","offset","limit","total"])
    } else { data };
    object(json!({"data":payload,"request_id":s}), &["data","request_id"])
}

fn success_code(r: &Route) -> &'static str {
    match (r.method, r.path) {
        ("GET","/events") => "101",
        ("POST","/tokens" | "/servers" | "/monitors" | "/tunnels" | "/tunnels/import" | "/tunnels/{id}/duplicate" | "/folders") => "201",
        ("POST","/speed-tests" | "/tunnels/{id}/start" | "/tunnels/{id}/restart" | "/tunnels/{id}/check" | "/updates/install") => "202",
        _ => "200"
    }
}

fn responses(r: &Route) -> Value {
    let code = success_code(r);
    let mut responses = json!({});
    let mut body = json!({"schema":response_schema(r)});
    if is_page(r) {
        body["example"] = json!({"data":{"items":[],"offset":0,"limit":25,"total":0},"request_id":"example"});
    } else if r.path == "/openapi.json" {
        body = json!({"schema":{"type":"object","required":["openapi","info","paths"]}});
    } else if r.path == "/tunnels/available-port" {
        body["example"] = json!({"data":{"port":5201},"request_id":"example"});
    } else if r.path == "/auth/logout" {
        body["example"] = json!({"data":{"revoked":true},"request_id":"example"});
    }
    responses[code] = match code {
        "101" => json!({"description":"WebSocket established. Send a subscribe message."}),
        _ => json!({"description":match code {"201"=>"Created","202"=>"Accepted for processing",_=>"Success"},
                    "content":{"application/json":body}})
    };
    for (status, description) in [
        ("400","Check types, limits and required fields."),
        ("401","Sign in again or replace the expired bearer token."),
        ("403","Verify the required scope and session request header."),
        ("404","Check the resource ID and whether it is still available."),
        ("409","Resolve the conflict before retrying."),
        ("413","Reduce the request body to 256 KiB or less."),
        ("415","Set Content-Type to application/json."),
        ("422","Check field combinations and validation limits."),
        ("429","Wait for the Retry-After interval before retrying."),
        ("500","Record the request ID and check the service log."),
        ("503","Wait for the resource to become available.")
    ] {
        responses[status] = json!({"description":description,"content":{"application/json":{"schema":reference("Error")}}});
    }
    responses["429"]["headers"] = json!({"Retry-After":{"description":"Delay in seconds.","schema":{"type":"integer"}}});
    responses
}

fn description(r: &Route) -> &str {
    match (r.method,r.path) {
        ("GET","/events") => "WebSocket only. Supply a session cookie with a matching Origin or a scoped bearer in the handshake. Subscribe explicitly to each topic. No replay.",
        ("POST","/auth/login") => "Exchange username and password over HTTPS for a one-hour bearer. Do not log the response.",
        ("POST","/tokens") => "Create a scoped credential using a panel session or login bearer. Copy the secret once, then store it securely.",
        ("POST","/servers") => "Associate an enabled ICMP or TCP monitor targeting a literal IP. Registration does not install an agent.",
        ("POST","/tunnels/validate") => "Check configuration and local route evidence first. A successful check does not prove peer reachability.",
        ("POST","/tunnels" | "/tunnels/import" | "/tunnels/{id}/duplicate") => "Set enabled to false for staged deployment. Configure the other peer separately. Check health after starting the tunnel.",
        ("PATCH","/tunnels/{id}") => "Send only the changed fields. Leave secrets out to keep them unchanged.",
        ("POST","/speed-tests") => "Use an authorized peer running the authenticated listener. UDP requires one stream and 1–100 Mbps. A direct test requires a separately configured listener.",
        ("GET","/metrics/history" | "/servers/{id}/history") => "Use local for the dashboard node. Counters ending in _bps in system samples are bytes per second.",
        _ => r.summary
    }
}

pub(super) fn openapi() -> Value {
    let mut paths = json!({});
    let mut tags = Vec::new();
    for r in routes() {
        let method = r.method.to_ascii_lowercase();
        let id = format!("{}_{}",method,r.path.trim_start_matches('/').replace(['{','}'],"").replace(['/','-','.'],"_"));
        let security = if r.scope.is_empty() { json!([]) } else { json!([{"bearer":[]},{"panelSession":[]}]) };
        let mut op = json!({
            "operationId":id,"summary":r.summary,"description":description(r),"tags":[r.group],
            "security":security,"x-scope":r.scope,"parameters":parameters(r),"responses":responses(r)
        });
        if !r.example.is_empty() {
            if let Ok(example) = serde_json::from_str::<Value>(r.example) {
                op["requestBody"] = json!({"required":true,"content":{"application/json":{
                    "schema":request_schema(r,&example),"example":example
                }}});
            }
        }
        if !tags.contains(&r.group) { tags.push(r.group); }
        paths[r.path][&method] = op;
    }
    json!({
        "openapi":"3.1.0","info":{"title":"iMonitor node API","version":env!("CARGO_PKG_VERSION"),
            "description":"Use HTTPS and a scoped bearer. Session writes require X-iMonitor-Request: 1. Lists default to 25 rows, maximum 100. Each minute allow 120 requests per credential, 600 per source and 10 logins per source. Proxies share a source quota. Use Retry-After on 429."},
        "servers":[{"url":"/api/v1"}],
        "tags":tags.into_iter().map(|name| json!({"name":name})).collect::<Vec<_>>(),
        "paths":paths,"x-delegable-scopes":delegable_scopes(),
        "components":{
            "schemas":components(),
            "securitySchemes":{
                "bearer":{"type":"http","scheme":"bearer","description":"Login token or delegated API token. Check x-scope on each operation."},
                "panelSession":{"type":"apiKey","in":"cookie","name":"im_admin_session"}
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn spec_covers_dispatch_table_without_duplicate_ids_or_invalid_examples() {
        let doc = openapi();
        let matrix = include_str!("../../docs/api-coverage.md");
        let mut ids = HashSet::new();
        let count: usize = doc["paths"].as_object().unwrap().values().map(|v|v.as_object().unwrap().len()).sum();
        assert_eq!(count,routes().count());
        for r in routes() {
            let scope = if r.scope.is_empty() {"public"} else {r.scope};
            let line = format!("| {} | {} | `{} {}` | `{}` |",r.group,r.summary,r.method,r.path,scope);
            assert!(matrix.lines().any(|l| l==line),"update docs/api-coverage.md for {line}");
            let op = &doc["paths"][r.path][r.method.to_ascii_lowercase()];
            assert_eq!(op["x-scope"],r.scope);
            assert_eq!(op["summary"],r.summary);
            assert!(ids.insert(op["operationId"].as_str().unwrap()));
            assert!(op["responses"][success_code(r)].is_object());
            for segment in r.path.split('/').filter(|s| s.starts_with('{')) {
                assert!(op["parameters"].as_array().unwrap().iter().any(|p|
                    p["in"]=="path" && p["name"]==segment.trim_matches(['{','}']) && p["required"]==true));
            }
            if !r.example.is_empty() {
                let sample: Value = serde_json::from_str(r.example).unwrap();
                assert_eq!(op["requestBody"]["content"]["application/json"]["example"],sample);
            }
        }
    }

    #[test]
    fn every_reference_resolves_in_the_same_document() {
        fn visit(doc: &Value,v: &Value) {
            if let Some(r) = v["$ref"].as_str() {
                assert!(doc.pointer(r.strip_prefix('#').unwrap()).is_some(),"unresolved {r}");
            }
            match v {
                Value::Object(o) => o.values().for_each(|v|visit(doc,v)),
                Value::Array(a) => a.iter().for_each(|v|visit(doc,v)),
                _ => ()
            }
        }
        let doc = openapi();
        visit(&doc,&doc);
    }
}

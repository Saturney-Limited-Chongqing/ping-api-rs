mod dns;
mod measure;

use axum::{
    Json, Router,
    extract::{Path, RawQuery},
    http::StatusCode,
    routing::get,
};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{sync::Semaphore, time::Instant};

type Response = (StatusCode, Json<Value>);
static REQUESTS: Semaphore = Semaphore::const_new(16);

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await?;
    eprintln!("Listening on {}", listener.local_addr()?);
    axum::serve(listener, Router::new().route("/api/{module}", get(api))).await
}

async fn api(Path(module): Path<String>, RawQuery(query): RawQuery) -> Response {
    let error = |status: StatusCode, msg: &str| {
        (
            status,
            Json(json!({"code": status.as_u16(), "msg": msg, "data": null})),
        )
    };
    if !["ping", "tcping", "http", "dns", "traceroute"].contains(&module.as_str()) {
        return error(StatusCode::NOT_FOUND, "unknown_module");
    }
    let raw = query.as_deref().unwrap_or_default();
    if raw.len() > 8192 {
        return error(StatusCode::BAD_REQUEST, "query_too_long");
    }
    let mut params = HashMap::new();
    for (key, value) in url::form_urlencoded::parse(raw.as_bytes()) {
        if params
            .insert(key.into_owned(), value.into_owned())
            .is_some()
        {
            return error(StatusCode::BAD_REQUEST, "duplicate_parameter");
        }
    }
    let request = match Request::parse(&module, &params) {
        Ok(request) => request,
        Err(msg) => return error(StatusCode::BAD_REQUEST, msg),
    };
    let Ok(_permit) = REQUESTS.try_acquire() else {
        return error(StatusCode::TOO_MANY_REQUESTS, "probe_busy");
    };
    let deadline = Instant::now() + Duration::from_millis(request.timeout);
    let request_ref = &request;
    let module_ref = module.as_str();
    let run = |v6| async move {
        if request_ref.enabled(v6) {
            if module_ref == "dns" {
                Some(dns::run(request_ref, v6, deadline).await)
            } else {
                Some(measure::run(module_ref, request_ref, v6, deadline).await)
            }
        } else {
            None
        }
    };
    let (ipv4, ipv6) = tokio::join!(run(false), run(true));
    if request.legacy {
        let result = ipv4.as_ref().or(ipv6.as_ref()).unwrap();
        if let Some(rtt) = result["rtt_ms"].as_f64() {
            return (
                StatusCode::OK,
                Json(json!({"code":200,"msg":"数据请求成功","data":{
                "ip":result["ip"],"server":std::env::var("PROBE_NAME").unwrap_or_else(|_|"local".into()),
                "time":format!("{rtt:.3}ms"),"url":request.target}})),
            );
        }
    }
    let outcomes: Vec<&Value> = ipv4.iter().chain(ipv6.iter()).collect();
    let status = if outcomes.iter().all(|r| r["status"] == "ok") {
        "ok"
    } else if outcomes
        .iter()
        .any(|r| r["status"] == "ok" || r["status"] == "partial")
    {
        "partial"
    } else {
        "failed"
    };
    (
        StatusCode::OK,
        Json(json!({"code":200,"msg":status,"data":{
            "target":request.target,"timeout_ms":request.timeout,"ipv4":ipv4,"ipv6":ipv6
        }})),
    )
}

struct Request {
    target: String,
    host: String,
    literal: Option<IpAddr>,
    family: String,
    timeout: u64,
    port: u16,
    types: Vec<String>,
    resolver: Option<SocketAddr>,
    transport: String,
    trace_protocol: String,
    legacy: bool,
}

fn domain(value: &str, dns: bool) -> Result<String, &'static str> {
    let name = value.strip_suffix('.').unwrap_or(value);
    let ascii = if name.is_ascii() {
        name.to_ascii_lowercase()
    } else {
        url::Host::parse(name)
            .map_err(|_| "invalid_domain")?
            .to_string()
    };
    if ascii.is_empty()
        || ascii.len() > 253
        || !ascii.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || (dns && b == b'_'))
        })
    {
        return Err("invalid_domain");
    }
    Ok(if value.ends_with('.') {
        format!("{ascii}.")
    } else {
        ascii
    })
}

impl Request {
    fn parse(module: &str, p: &HashMap<String, String>) -> Result<Self, &'static str> {
        let get = |k: &str| p.get(k).map(String::as_str);
        let allowed: &[&str] = match module {
            "dns" => &["domain", "ip", "type", "resolver", "transport"],
            "ping" => &["domain", "ip", "url"],
            "tcping" => &["domain", "ip", "port"],
            "traceroute" => &["domain", "ip", "port", "protocol"],
            _ => &["url"],
        };
        if p.keys()
            .any(|k| !["timeout", "family"].contains(&k.as_str()) && !allowed.contains(&k.as_str()))
        {
            return Err("unknown_parameter");
        }
        let timeout = get("timeout")
            .unwrap_or("1000")
            .parse::<u64>()
            .ok()
            .filter(|n| (1..=120_000).contains(n))
            .ok_or("invalid_timeout")?;
        let family = get("family").unwrap_or("both");
        if !["both", "4", "6"].contains(&family) {
            return Err("invalid_family");
        }
        let legacy = module == "ping" && get("url").is_some();
        let (key, value) = match (get("domain"), get("ip"), get("url")) {
            (Some(s), None, None) => ("domain", s),
            (None, Some(s), None) => ("ip", s),
            (None, None, Some(s)) => ("url", s),
            _ => return Err("expected_one_target"),
        };
        let mut target = value.to_owned();
        let (host, literal) = if module == "http" {
            let url = url::Url::parse(value).map_err(|_| "invalid_url")?;
            if !["http", "https"].contains(&url.scheme())
                || !url.username().is_empty()
                || url.password().is_some()
            {
                return Err("invalid_url");
            }
            target = url.to_string();
            match url.host().ok_or("invalid_url")? {
                url::Host::Ipv4(ip) => (ip.to_string(), Some(ip.into())),
                url::Host::Ipv6(ip) => (ip.to_string(), Some(ip.into())),
                url::Host::Domain(name) => (domain(name, false)?, None),
            }
        } else if key == "ip" || legacy && value.parse::<IpAddr>().is_ok() {
            let ip = value.parse::<IpAddr>().map_err(|_| "invalid_ip")?;
            (ip.to_string(), Some(ip))
        } else {
            (domain(value, module == "dns")?, None)
        };
        if module != "dns"
            && literal.is_some_and(|ip| {
                (family == "4" && ip.is_ipv6()) || (family == "6" && ip.is_ipv4())
            })
        {
            return Err("family_mismatch");
        }
        let port = get("port")
            .unwrap_or("443")
            .parse::<u16>()
            .ok()
            .filter(|n| *n != 0)
            .ok_or("invalid_port")?;
        let types = if module == "dns" {
            dns::types(get("type"), literal.is_some())?
        } else {
            Vec::new()
        };
        let resolver = get("resolver").map(dns::resolver).transpose()?;
        if resolver.is_some_and(|addr| {
            (family == "4" && addr.is_ipv6()) || (family == "6" && addr.is_ipv4())
        }) {
            return Err("resolver_family_mismatch");
        }
        let transport = get("transport").unwrap_or("udp");
        if !["udp", "tcp"].contains(&transport) {
            return Err("invalid_transport");
        }
        let trace_protocol = get("protocol").unwrap_or("icmp");
        if !["icmp", "tcp"].contains(&trace_protocol)
            || (module == "traceroute" && get("port").is_some() && trace_protocol != "tcp")
        {
            return Err("invalid_trace_protocol");
        }
        Ok(Self {
            target,
            host,
            literal,
            family: family.into(),
            timeout,
            port,
            types,
            resolver,
            transport: transport.into(),
            trace_protocol: trace_protocol.into(),
            legacy,
        })
    }

    fn enabled(&self, v6: bool) -> bool {
        self.family != if v6 { "4" } else { "6" }
            && (if self.types.is_empty() {
                self.literal
            } else {
                None
            })
            .is_none_or(|ip| ip.is_ipv6() == v6)
    }
}

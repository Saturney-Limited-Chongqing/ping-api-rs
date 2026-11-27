use crate::Request;
use serde_json::{Value, json};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    process::Output,
    time::Duration,
};
use tokio::{
    net::{TcpStream, lookup_host},
    process::Command,
    time::{Instant, timeout_at},
};

pub(crate) fn failure(error: &str, stage: &str) -> Value {
    json!({"status":"error","error":error,"stage":stage})
}

pub(crate) fn io_error(err: &io::Error) -> &'static str {
    match err.kind() {
        io::ErrorKind::ConnectionRefused => "connection_refused",
        io::ErrorKind::NetworkUnreachable | io::ErrorKind::HostUnreachable => "network_unreachable",
        io::ErrorKind::PermissionDenied => "permission_denied",
        io::ErrorKind::TimedOut => "timeout",
        _ => "io_error",
    }
}

pub(crate) async fn command(
    program: &str,
    args: &[String],
    deadline: Instant,
    stage: &str,
) -> Result<Output, Value> {
    if Instant::now() >= deadline {
        return Err(failure("timeout", stage));
    }
    let child = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|err| {
            let mut result = failure(
                if err.kind() == io::ErrorKind::NotFound {
                    "dependency_missing"
                } else {
                    io_error(&err)
                },
                stage,
            );
            result["program"] = json!(program);
            result
        })?;
    timeout_at(deadline, child.wait_with_output())
        .await
        .map_err(|_| failure("timeout", stage))?
        .map_err(|err| failure(io_error(&err), stage))
}

fn millis(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

pub(crate) async fn run(module: &str, request: &Request, v6: bool, deadline: Instant) -> Value {
    if module == "http" {
        return http(request, v6, deadline).await;
    }
    let ip = match request.literal {
        Some(ip) => ip,
        None => {
            match timeout_at(deadline, lookup_host((request.host.as_str(), request.port))).await {
                Ok(Ok(mut addrs)) => match addrs.find(|addr| addr.is_ipv6() == v6) {
                    Some(addr) => addr.ip(),
                    None => return failure("no_address_for_family", "dns"),
                },
                Ok(Err(err)) => {
                    let mut result = failure("resolution_failed", "dns");
                    result["detail"] = json!(err.to_string());
                    return result;
                }
                Err(_) => return failure("timeout", "dns"),
            }
        }
    };
    let mut result = match module {
        "tcping" => tcp(ip, request.port, deadline).await,
        "ping" => ping(ip, deadline).await,
        _ => trace(ip, request, deadline).await,
    };
    result["ip"] = json!(ip);
    result
}

async fn tcp(ip: IpAddr, port: u16, deadline: Instant) -> Value {
    let start = Instant::now();
    let mut result = match timeout_at(deadline, TcpStream::connect(SocketAddr::new(ip, port))).await
    {
        Ok(Ok(_)) => json!({"status":"ok"}),
        Ok(Err(err)) => failure(io_error(&err), "connect"),
        Err(_) => failure("timeout", "connect"),
    };
    result["elapsed_ms"] = json!(millis(start.elapsed()));
    result["port"] = json!(port);
    result
}

async fn ping(ip: IpAddr, deadline: Instant) -> Value {
    let (program, args) = if cfg!(target_os = "macos") {
        if ip.is_ipv6() {
            ("ping6", vec!["-n", "-c", "1"])
        } else {
            ("ping", vec!["-n", "-c", "1"])
        }
    } else {
        (
            "ping",
            vec![if ip.is_ipv6() { "-6" } else { "-4" }, "-n", "-c", "1"],
        )
    };
    let mut args: Vec<String> = args.into_iter().map(String::from).collect();
    args.push(ip.to_string());
    match command(program, &args, deadline, "icmp").await {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let rtt = stdout.lines().find_map(|line| {
                let (_, value) = line
                    .split_once("time=")
                    .or_else(|| line.split_once("time<"))?;
                value.split_whitespace().next()?.parse::<f64>().ok()
            });
            match rtt {
                Some(rtt) => json!({"status":"ok","rtt_ms":rtt}),
                None => diagnostic(&out, "icmp", "no_icmp_reply"),
            }
        }
        Err(err) => err,
    }
}

fn diagnostic(out: &Output, stage: &str, default: &str) -> Value {
    let stderr = String::from_utf8_lossy(&out.stderr);
    let normalized = stderr.to_ascii_lowercase();
    let error = if normalized.contains("permission") || normalized.contains("not permitted") {
        "permission_denied"
    } else if normalized.contains("no route") || normalized.contains("unreachable") {
        "network_unreachable"
    } else {
        default
    };
    let mut result = failure(error, stage);
    result["exit_code"] = json!(out.status.code());
    result["detail"] = json!(stderr.chars().take(2048).collect::<String>());
    result
}

async fn http(request: &Request, v6: bool, deadline: Instant) -> Value {
    let seconds = deadline
        .saturating_duration_since(Instant::now())
        .saturating_sub(Duration::from_millis(25))
        .as_secs_f64()
        .max(0.001);
    let args = [
        "-q",
        if v6 { "-6" } else { "-4" },
        "--noproxy",
        "*",
        "--globoff",
        "--proto",
        "=http,https",
        "--silent",
        "--show-error",
        "--output",
        "/dev/null",
        "--max-time",
        &format!("{seconds:.3}"),
        "--max-filesize",
        "16777216",
        "--write-out",
        "%{json}",
        "--",
        &request.target,
    ]
    .map(String::from);
    let out = match command("curl", &args, deadline, "http").await {
        Ok(out) => out,
        Err(err) => return err,
    };
    let stats: Value = match serde_json::from_slice(&out.stdout) {
        Ok(stats) => stats,
        Err(_) => return diagnostic(&out, "http", "curl_output_unavailable"),
    };
    let time = |key: &str| stats[key].as_f64().map(|v| v * 1000.0);
    let elapsed = |end, start| Some((time(end)? - time(start)?).max(0.0));
    let positive = |key| time(key).filter(|v| *v > 0.0);
    let mut result = match out.status.code() {
        Some(0) => json!({"status":"ok"}),
        Some(6) => diagnostic(&out, "dns", "resolution_failed"),
        Some(7) => diagnostic(&out, "connect", "connection_failed"),
        Some(35 | 51 | 60 | 77) => diagnostic(&out, "tls", "tls_failed"),
        Some(28) => {
            let stage = if positive("time_connect").is_none() {
                if positive("time_namelookup").is_none() {
                    "dns"
                } else {
                    "connect"
                }
            } else if request.target.starts_with("https:") && positive("time_appconnect").is_none()
            {
                "tls"
            } else if positive("time_starttransfer").is_none() {
                "first_byte"
            } else {
                "download"
            };
            diagnostic(&out, stage, "timeout")
        }
        Some(63) => diagnostic(&out, "download", "body_limit"),
        _ => diagnostic(&out, "http", "curl_failed"),
    };
    result["ip"] = stats["remote_ip"].clone();
    result["http_status"] = json!(stats["http_code"].as_u64().filter(|v| *v > 0));
    result["location"] = stats["redirect_url"].clone();
    result["download_bytes"] = stats["size_download"].clone();
    result["timing_ms"] = json!({
        "dns":positive("time_namelookup"),
        "tcp":positive("time_connect").and_then(|_| elapsed("time_connect", "time_namelookup")),
        "tls":positive("time_appconnect").and_then(|_| elapsed("time_appconnect", "time_connect")),
        "ttfb":positive("time_starttransfer"), "total":time("time_total")
    });
    result
}

async fn trace(ip: IpAddr, request: &Request, deadline: Instant) -> Value {
    let remaining = deadline
        .saturating_duration_since(Instant::now())
        .as_millis();
    let mut args = [
        "--traceroute",
        "--json",
        "--no-rdns",
        "--data-provider",
        "disable-geoip",
        if ip.is_ipv6() { "-6" } else { "-4" },
        "--timeout",
    ]
    .map(String::from)
    .to_vec();
    args.push(remaining.clamp(1, 1000).to_string());
    if request.trace_protocol == "tcp" {
        args.extend(["--tcp".into(), "--port".into(), request.port.to_string()]);
    }
    args.push(ip.to_string());
    let program = std::env::var("PROBE_NEXTTRACE").unwrap_or_else(|_| {
        if std::path::Path::new("bin/nexttrace").is_file() {
            "bin/nexttrace".into()
        } else {
            "nexttrace".into()
        }
    });
    match command(&program, &args, deadline, "traceroute").await {
        Ok(out) if out.status.success() => {
            // Some NextTrace builds print a capability notice before the JSON.
            let stdout = String::from_utf8_lossy(&out.stdout);
            let payload = stdout
                .match_indices('{')
                .find(|(offset, _)| {
                    stdout[..*offset]
                        .rsplit('\n')
                        .next()
                        .is_some_and(|prefix| prefix.trim().is_empty())
                })
                .and_then(|(offset, _)| serde_json::from_str::<Value>(&stdout[offset..]).ok());
            match payload {
                Some(raw) if raw["Hops"].is_array() => {
                    json!({"status":"ok","stop_reason":raw["StopReason"],"nexttrace":raw})
                }
                _ => diagnostic(&out, "traceroute", "invalid_nexttrace_json"),
            }
        }
        Ok(out) => diagnostic(&out, "traceroute", "nexttrace_failed"),
        Err(mut err) => {
            err["has_partial_result"] = json!(false);
            err
        }
    }
}

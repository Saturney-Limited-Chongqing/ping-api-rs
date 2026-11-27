use crate::{
    Request,
    measure::{command, failure},
};
use serde_json::{Value, json};
use std::net::{IpAddr, SocketAddr};
use tokio::{
    sync::Semaphore,
    task::JoinSet,
    time::{Instant, timeout_at},
};

const DEFAULT_TYPES: &str = "A,AAAA,CNAME,TXT,MX,NS,SOA,CAA,HTTPS,SVCB";
static QUERIES: Semaphore = Semaphore::const_new(64);

pub(crate) fn types(spec: Option<&str>, is_ip: bool) -> Result<Vec<String>, &'static str> {
    let mut types = Vec::new();
    for value in spec
        .unwrap_or(if is_ip { "PTR" } else { DEFAULT_TYPES })
        .split(',')
    {
        let mut value = value.to_ascii_uppercase();
        if let Some(code) = value.strip_prefix("TYPE") {
            let code = code.parse::<u16>().map_err(|_| "invalid_record_type")?;
            if matches!(code, 0 | 41 | 249..=255 | 65535) {
                return Err("invalid_record_type");
            }
            value = format!("TYPE{code}");
        } else if ![
            "A",
            "AAAA",
            "CNAME",
            "TXT",
            "MX",
            "NS",
            "SOA",
            "CAA",
            "HTTPS",
            "SVCB",
            "PTR",
            "SRV",
            "DS",
            "DNSKEY",
            "RRSIG",
            "NSEC",
            "NSEC3",
            "NSEC3PARAM",
            "TLSA",
            "SSHFP",
            "NAPTR",
            "URI",
            "DNAME",
            "HINFO",
            "LOC",
            "RP",
            "CERT",
            "CDS",
            "CDNSKEY",
            "OPENPGPKEY",
            "SMIMEA",
            "ZONEMD",
            "CSYNC",
            "APL",
            "IPSECKEY",
        ]
        .contains(&value.as_str())
        {
            return Err("invalid_record_type");
        }
        if !types.contains(&value) {
            types.push(value);
        }
    }
    if types.len() > 32 || (is_ip && types != ["PTR"]) {
        return Err("invalid_record_types");
    }
    Ok(types)
}

pub(crate) fn resolver(value: &str) -> Result<SocketAddr, &'static str> {
    let addr = match value.parse::<IpAddr>() {
        Ok(ip) => SocketAddr::new(ip, 53),
        Err(_) => value.parse().map_err(|_| "invalid_resolver")?,
    };
    if addr.port() == 0 || addr.ip().is_unspecified() || addr.ip().is_multicast() {
        return Err("invalid_resolver");
    }
    Ok(addr)
}

fn configured_resolver(v6: bool) -> Option<SocketAddr> {
    let env = if v6 { "PROBE_DNS6" } else { "PROBE_DNS4" };
    if let Ok(value) = std::env::var(env) {
        return resolver(&value).ok().filter(|addr| addr.is_ipv6() == v6);
    }
    std::fs::read_to_string("/etc/resolv.conf")
        .ok()?
        .lines()
        .find_map(|line| {
            let mut parts = line.split_whitespace();
            if parts.next()? != "nameserver" {
                return None;
            }
            resolver(parts.next()?)
                .ok()
                .filter(|addr| addr.is_ipv6() == v6)
        })
}

fn reverse(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, d] = ip.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa.")
        }
        IpAddr::V6(ip) => {
            let mut name = String::new();
            for byte in ip.octets().iter().rev() {
                use std::fmt::Write;
                write!(name, "{:x}.{:x}.", byte & 15, byte >> 4).unwrap();
            }
            name + "ip6.arpa."
        }
    }
}

pub(crate) async fn run(request: &Request, v6: bool, deadline: Instant) -> Value {
    let server = match request.resolver {
        Some(server) => Some(server).filter(|addr| addr.is_ipv6() == v6),
        None => configured_resolver(v6),
    };
    let Some(server) = server else {
        return failure("resolver_not_configured", "dns");
    };
    let name = request
        .literal
        .map(reverse)
        .unwrap_or_else(|| format!("{}.", request.host.trim_end_matches('.')));
    let mut jobs = JoinSet::new();
    for (index, kind) in request.types.iter().enumerate() {
        let (name, kind, transport) = (name.clone(), kind.clone(), request.transport.clone());
        jobs.spawn(async move {
            let mut result = query(server, &name, &kind, &transport, deadline).await;
            result["type"] = json!(kind);
            (index, result)
        });
    }
    let mut results: Vec<_> = request
        .types
        .iter()
        .map(|kind| {
            let mut result = failure("query_task_failed", "dns");
            result["type"] = json!(kind);
            result
        })
        .collect();
    while let Some(result) = jobs.join_next().await {
        if let Ok((index, result)) = result {
            results[index] = result;
        }
    }
    let status = if results.iter().all(|r| r["status"] == "ok") {
        "ok"
    } else if results
        .iter()
        .any(|r| r["status"] == "ok" || r["status"] == "partial")
    {
        "partial"
    } else {
        "error"
    };
    json!({"status":status,"name":name,"resolver":server,"queries":results})
}

async fn query(
    server: SocketAddr,
    name: &str,
    kind: &str,
    transport: &str,
    deadline: Instant,
) -> Value {
    let Ok(Ok(_permit)) = timeout_at(deadline, QUERIES.acquire()).await else {
        return failure("timeout", "dns_queue");
    };
    let initial = attempt(server, name, kind, transport, deadline).await;
    if transport == "udp"
        && initial["flags"]
            .as_array()
            .is_some_and(|flags| flags.iter().any(|flag| flag == "tc"))
    {
        let final_result = attempt(server, name, kind, "tcp", deadline).await;
        let mut result = if final_result["status"] == "ok" {
            final_result.clone()
        } else {
            let mut partial = initial.clone();
            partial["status"] = json!("partial");
            partial
        };
        result["attempts"] = json!([initial, final_result]);
        result
    } else {
        initial
    }
}

async fn attempt(
    server: SocketAddr,
    name: &str,
    kind: &str,
    transport: &str,
    deadline: Instant,
) -> Value {
    let timeout_seconds = deadline
        .saturating_duration_since(Instant::now())
        .as_millis()
        .div_ceil(1000)
        .max(1);
    // Older dig versions accept numeric codes for newer record types.
    let wire_type = record_code(kind).map_or_else(|| kind.to_owned(), |code| format!("TYPE{code}"));
    let args = [
        if server.is_ipv6() { "-6" } else { "-4" },
        &format!("@{}", server.ip()),
        "-p",
        &server.port().to_string(),
        "-q",
        name,
        "-t",
        &wire_type,
        "-c",
        "IN",
        "+nosearch",
        "+noidnout",
        "+nomultiline",
        "+noall",
        "+comments",
        "+answer",
        "+authority",
        "+additional",
        "+stats",
        "+tries=1",
        "+ignore",
        "+fail",
        "+bufsize=1232",
        if transport == "tcp" { "+tcp" } else { "+notcp" },
        &format!("+time={timeout_seconds}"),
    ]
    .map(String::from);
    let mut result = match command("dig", &args, deadline, "dns").await {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout);
            match parse(&text, kind) {
                Some(result) => result,
                None => {
                    let detail = format!("{text}{}", String::from_utf8_lossy(&out.stderr));
                    let lower = detail.to_ascii_lowercase();
                    let error = if lower.contains("timed out") {
                        "timeout"
                    } else if lower.contains("unreachable") || lower.contains("no route") {
                        "network_unreachable"
                    } else if lower.contains("refused") {
                        "connection_refused"
                    } else {
                        "dns_query_failed"
                    };
                    let mut result = failure(error, "dns");
                    result["detail"] = json!(detail.chars().take(2048).collect::<String>());
                    result
                }
            }
        }
        Err(err) => err,
    };
    result["transport"] = json!(transport);
    result
}

fn parse(text: &str, kind: &str) -> Option<Value> {
    let mut rcode = None;
    let mut flags = Vec::new();
    let mut elapsed = None;
    let mut sections: [Vec<Value>; 3] = Default::default();
    let mut section = None;
    for line in text.lines() {
        if line.starts_with(";; ->>HEADER<<-") {
            rcode = line
                .split_once("status: ")
                .map(|(_, s)| s.split(',').next().unwrap_or(s));
        } else if let Some(value) = line.strip_prefix(";; flags: ") {
            flags = value
                .split(';')
                .next()
                .unwrap_or("")
                .split_whitespace()
                .collect();
        } else if let Some(value) = line.strip_prefix(";; Query time: ") {
            elapsed = value
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok());
        } else if line.starts_with(";;") {
            section = match line.trim_end() {
                ";; ANSWER SECTION:" => Some(0),
                ";; AUTHORITY SECTION:" => Some(1),
                ";; ADDITIONAL SECTION:" => Some(2),
                _ => None,
            };
        } else if let Some(index) = section {
            let mut fields = line.split_whitespace();
            if let (Some(name), Some(ttl), Some(class), Some(rr_type)) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            {
                let mut rest = line.trim_start();
                for _ in 0..4 {
                    rest = rest
                        .split_once(char::is_whitespace)
                        .map_or("", |(_, value)| value.trim_start());
                }
                sections[index].push(json!({
                    "name":name,"ttl":ttl.parse::<u32>().ok(),"class":class,"type":rr_type,"rdata":rest
                }));
            }
        }
    }
    let rcode = rcode?;
    let has_type = sections[0].iter().any(|record| {
        let rr_type = record["type"].as_str().unwrap_or_default();
        rr_type == kind || record_code(rr_type).is_some_and(|code| Some(code) == record_code(kind))
    });
    let outcome = match rcode {
        _ if flags.contains(&"tc") => "truncated",
        "NOERROR" if has_type => "answer",
        "NOERROR" => "no_data",
        "NXDOMAIN" => "nxdomain",
        "SERVFAIL" => "servfail",
        "REFUSED" => "refused",
        _ => "dns_error",
    };
    let cnames: Vec<&Value> = sections[0]
        .iter()
        .filter(|record| record["type"] == "CNAME")
        .collect();
    Some(
        json!({"status":"ok","outcome":outcome,"rcode":rcode,"flags":flags,"elapsed_ms":elapsed,
        "answer":sections[0],"authority":sections[1],"additional":sections[2],"cnames":cnames}),
    )
}

fn record_code(kind: &str) -> Option<u16> {
    let code = match kind {
        "A" => 1,
        "NS" => 2,
        "CNAME" => 5,
        "SOA" => 6,
        "PTR" => 12,
        "HINFO" => 13,
        "MX" => 15,
        "TXT" => 16,
        "RP" => 17,
        "AAAA" => 28,
        "LOC" => 29,
        "SRV" => 33,
        "NAPTR" => 35,
        "CERT" => 37,
        "DNAME" => 39,
        "APL" => 42,
        "DS" => 43,
        "SSHFP" => 44,
        "IPSECKEY" => 45,
        "RRSIG" => 46,
        "NSEC" => 47,
        "DNSKEY" => 48,
        "NSEC3" => 50,
        "NSEC3PARAM" => 51,
        "TLSA" => 52,
        "SMIMEA" => 53,
        "CDS" => 59,
        "CDNSKEY" => 60,
        "OPENPGPKEY" => 61,
        "CSYNC" => 62,
        "ZONEMD" => 63,
        "SVCB" => 64,
        "HTTPS" => 65,
        "URI" => 256,
        "CAA" => 257,
        _ => return kind.strip_prefix("TYPE")?.parse().ok(),
    };
    Some(code)
}

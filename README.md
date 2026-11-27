# Rust 单节点网络探针

在 Linux 上运行。需要 Rust、curl 7.70+、dig、iputils ping，以及 NextTrace / NextTrace Tiny v1.7.6。NextTrace 可放在项目的 `bin/nexttrace`，也可用 `PROBE_NEXTTRACE` 指定路径。Linux 上 NextTrace 的原始套接字可能需要 `CAP_NET_RAW`。权限不足会作为测量结果返回。

```sh
cargo run --locked
```

服务监听 `0.0.0.0:3000`。从本机访问 `http://127.0.0.1:3000`，从 Tailnet 访问时使用探针所在主机的 Tailscale IP。该监听地址覆盖所有 IPv4 接口，API 无内置鉴权，访问范围由主机防火墙和 Tailnet ACL 决定。

| 接口 | 示例 |
| --- | --- |
| ICMP | `/api/ping?domain=example.com` |
| TCP | `/api/tcping?domain=example.com&port=443` |
| HTTP | `/api/http?url=https%3A%2F%2Fexample.com%2F` |
| DNS | `/api/dns?domain=example.com&type=A,AAAA,HTTPS` |
| 路由 | `/api/traceroute?domain=example.com&timeout=15000` |

所有接口接受 `family=both|4|6` 和 `timeout=1..120000`，默认 `both` 和 `1000` 毫秒。IPv4 与 IPv6 分支共享同一个截止时间。连通性测项使用 IP 字面量时只运行对应分支。HTTP 不跟随重定向，下载量上限 16 MiB。Traceroute 支持 `protocol=icmp|tcp`，TCP 默认端口 443。IPv4／IPv6 原始路由结果保留在各自的 `nexttrace` 字段中。传统 NextTrace JSON 在结束时生成，因此整条路由被超时中止时可能没有部分路径。路由默认关闭地理位置查询。

DNS 默认查询 A、AAAA、CNAME、TXT、MX、NS、SOA、CAA、HTTPS、SVCB。用 `type=` 显式选择最多 32 个不同的记录类型，包括 PTR、SRV、DNSSEC 记录和 `TYPE<number>`。例如 `domain=_sip._tcp.example.com&type=SRV` 或 `ip=2001%3Adb8%3A%3A1&type=PTR`。DNS 的 `family` 控制查询解析器使用的地址族，和所查记录类型独立。可设置 `PROBE_DNS4`、`PROBE_DNS6`，未设置时从 `/etc/resolv.conf` 各选一个地址。也可传入单个 `resolver=`，接受 IP 或套接字地址，默认端口 53。使用 `transport=tcp` 强制 TCP，默认先发 UDP，收到截断响应后在剩余预算内重试 TCP。DNSSEC 标志来自解析器，供对照观察。

合法请求返回 `code`、`msg` 和 `data`。分别检查 `data.ipv4` 与 `data.ipv6` 的状态、错误阶段及实际目标地址。HTTP 测到目标返回 4xx 或 5xx 时，目标状态码在 `http_status` 中。部分成功的结果为 `partial`。旧式 `/api/ping?url=1.1.1.1` 继续接受 IP 参数，成功时返回 `ip`、`server`、`time` 和 `url`，节点名称取自 `PROBE_NAME`。

## 请求参数

| 接口 | 目标参数 | 其他参数 |
| --- | --- | --- |
| Ping | `domain` 或 `ip`，旧式请求支持 `url` | — |
| TCPing | `domain` 或 `ip` | `port`，默认 443 |
| HTTP | `url`，只接受 HTTP/HTTPS | — |
| DNS | `domain`，或传 `ip` 反查 PTR | `type`、`resolver`、`transport` |
| Traceroute | `domain` 或 `ip` | `protocol=icmp|tcp`，默认 ICMP。TCP 模式接受 `port` |

缺少目标、重复参数或参数不合法时返回 HTTP 400。模块不存在返回 404，并发额度满时返回 429。合法测量请求返回 HTTP 200，测量失败详情在对应地址族结果里。未执行的地址族为 `null`。

```sh
curl -G 'http://127.0.0.1:3000/api/http'   --data-urlencode 'url=https://example.com/'   --data-urlencode 'timeout=5000'
```

HTTP 结果在 `timing_ms` 中返回 DNS、TCP、TLS、首字节和总耗时。DNS 的每条查询包含 `rcode`、`outcome` 和 `answer`／`authority`／`additional`。Traceroute 的 `stop_reason` 区分到达目标与达到跳数上限。

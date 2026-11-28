# 功能说明

[编译开发](build.md) · [架构](architecture.md)

## 支持范围

DNSLab 是 Windows 10/11 x64 与 Linux x86_64 的 DNS 命令行工具，用于查询指定服务器、观察记录和耗时、比较普通 DNS 服务器。当前支持 A/AAAA、UDP/TCP、DoH/DoT、`compare` 和 JSON 报告。`v0.1.0` 标签提供单服务器查询，比较功能使用当前源码构建。

## 命令与选项

以下示例使用 Windows 根目录入口，Linux 将 `.\dnslab` 换为 `./dnslab`。

```text
.\dnslab query example.com -s 1.1.1.1
.\dnslab query example.com --doh https://cloudflare-dns.com/dns-query
.\dnslab query example.com --dot dns.google -t AAAA
.\dnslab compare example.com -s 1.1.1.1 -s 8.8.8.8 -o report.json
```

| 选项 | 用途及默认值 |
| --- | --- |
| `--server` / `-s` | 普通 DNS IP 端点，默认端口 53 |
| `--doh` | 缺省补 `https://` 和 `/dns-query`，默认端口 443 |
| `--dot` | 主机名或 IP 端点，默认端口 853 |
| `--type` / `-t` | A、AAAA，默认 A，值忽略大小写 |
| `--transport` / `-T` | `auto`、`udp`、`tcp`，默认 `auto`，仅普通 DNS 可用 |
| `--timeout-ms` | 每台服务器 100–30000 ms，默认 1500 ms |
| `--ca-file` | DoH/DoT 的 PEM CA 文件 |
| `--output` / `-o` | 保存完整 JSON 报告，父目录需已存在 |
| `--force` / `-f` | 配合 `--output` 允许覆盖已有文件 |
| `--help` / `-h` | 顶层或子命令帮助 |
| `--version` / `-V` | 顶层版本 |

`query` 要求一个名称，并从 `--server`、`--doh`、`--dot` 中选一。`compare` 要求一个名称及至少两个不同普通端点，通过重复 `-s` 传入。其他带值选项重复指定报错，加密查询显式指定 `--transport auto` 也报错。无参数显示帮助。

## 输入规则

| 输入 | 规则 |
| --- | --- |
| 查询名称 | 接受根名 `.`、ASCII 域名和一个可选尾点，保留大小写。标签 1–63 字节，总编码不超过 255 字节 |
| 标签字符 | 字母、数字及内部连字符。拒绝空标签、首尾连字符、纯数字与点组成的名称、Unicode、空白、下划线及 URL |
| 普通端点 | IPv4、`IPv4:port`、裸 IPv6、`[IPv6]:port`，显式 IP，拒绝主机名、无端口方括号和区域标识 |
| DoH | 缺协议时补 `https://`，路径为空或仅 `/` 时补 `/dns-query`；保留已有具体路径和查询参数，拒绝非 HTTPS、凭据、片段、反斜线及错误的百分号转义 |
| DoT | 主机名、IPv4/IPv6 及可选端口，接受无端口 `[IPv6]`，拒绝 URL、路径和区域标识 |
| 数字 | 端口 1–65535，超时 100–30000，均为 ASCII 十进制，可有前导零 |
| CA 文件 | 可读、非空普通文件，含成对 PEM 证书边界，路径及内容拒绝 NUL，后端继续检查证书内容 |

IPv4 必须四段十进制，地址段拒绝多位前导零。裸 IPv6 整体作为地址，重复端点按地址族、字节与端口判断，IPv4 与 IPv4 映射 IPv6 分开处理。同一 IP 的不同端口可比较。

加密主机名转小写并去尾点，拒绝 `127.1`、`2130706433`、`0x7f000001` 等含糊地址。输入不自动去空白、转换 IDN 或提取 URL 主机，Punycode 可直接使用。全局参数检查通过后才发起查询。

## 查询与比较行为

- `auto` 收到来源正确、完整且匹配的 UDP TC 响应后，进行一次 TCP 回退。UDP 超时结束查询，显式 UDP 保留 TC 响应。
- 每台查询共用一个预算，比较按顺序逐台执行，每台重新取得完整预算，局部失败继续后续查询。
- DoH 使用 HTTPS POST，DoT 使用 TLS 长度帧，严格验证证书，失败结束查询。加密查询禁用代理环境变量，服务器主机名解析可能使用本机 DNS。
- Windows 同步证书检索可能晚于预算返回，迟到响应按超时处理。实现边界见 [加密传输](architecture.md#doh-与-dot)。

## 输出与退出码

输出采用中文和 UTF-8，展示目标、问题、实际传输、耗时、响应码、ID、标志、三个记录区和尝试过程。记录包含名称、class、类型、TTL 和值，未知记录保留原始类型、长度及十六进制数据。

NOERROR 缺少原名称、类型和 class 的直接答案时显示缺少直接答案。CNAME 目标及附加区地址单独展示。比较以首个成功响应为参照展示差异，答案和 TTL 差异仅供观察。

| 退出码 | 含义 |
| --- | --- |
| `0` | 收到有效响应，或显示帮助、版本 |
| `1` | 查询超时、网络或证书失败、响应无效 |
| `2` | 参数或输入错误，含 CA 文件加载失败 |
| `3` | 内部错误、后端能力不足、输出或报告保存失败 |

NXDOMAIN、SERVFAIL、REFUSED 等有效 DNS 响应返回 `0`。比较全部取得有效响应时返回 `0`，任一查询失败返回 `1`，内部错误优先返回 `3`，已有结果和尝试始终保留。

## JSON 报告

`query` 和 `compare` 都可使用 `-o report.json`，同时保留终端输出。默认拒绝覆盖任何已有目标，`--force` 显式允许替换。单独 `--force` 是参数错误，返回 `2`。保存失败返回 `3`，优先于查询失败。

报告先完整写入同目录临时文件，再原子发布。并发创建时只有一个写入者成功，失败时清理本次临时文件，发布前的错误保留原报告。

| 字段 | 含义 |
| --- | --- |
| `schema_version`、`tool_version`、`command` | 结构版本、程序版本、query 或 compare |
| `started_at`、`duration_ms` | UTC RFC 3339 开始时间、查询或比较耗时，不计终端展示和文件保存 |
| `query`、`options` | 名称、数字类型和 class，超时、请求传输、CA 文件 |
| `results` | 按输入顺序保留全部成功及失败项 |

每项保存目标、实际传输、状态、耗时、ID、RCODE、原始 flags 与解释位、问题及三个记录区、错误和全部 `attempts`。失败时 `elapsed_ms`、ID、RCODE、flags 为 `null`，`duration_ms` 仍记录已花费时间。回退失败的 UDP 截断响应保留在首次尝试中。

名称使用 DNS 字节转义文本，类型与 class 保留数字，记录保存 TTL、`rdata_kind` 和 `value`。未知 RDATA 的值包含 `length` 和十六进制 `hex`。错误使用稳定字符串代码，保留系统码、后端码、HTTP 状态、阶段和偏移。

结构版本为 `1`，契约见 [JSON Schema](../schemas/report-v1.schema.json)，构建产物附带同名 Schema。破坏性调整提高结构版本。

## 功能边界

当前直接查询类型为 A/AAAA，加密服务器比较、DNSSEC 验证、IDN 转换及自动追踪 CNAME 尚未提供。更多类型、多轮采样、历史报告、批量输入和并发属于长期候选。

查询发送给用户指定的服务器，工具不收集遥测。系统 DNS/Hosts/路由修改、自动发现服务器、扫描、递归解析器和公共 DNS 排名不在项目范围内。

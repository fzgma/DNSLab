# 功能说明

[编译开发](build.md) · [架构](architecture.md)

## 支持范围

DNSLab 是 Windows 10/11 x64 与 Linux x86_64 的 DNS 命令行工具，用于查询指定服务器、观察记录和耗时、比较响应、诊断解析差异、追踪委派链并检查邮件 DNS 配置。[v1.0.0 正式版](https://github.com/fzgma/DNSLab/releases/tag/v1.0.0) 支持 A/AAAA/MX/TXT、UDP/TCP、DoH/DoT、`compare`、`diagnose`、`trace`、交互模式和 JSON 报告；[v1.1.1](https://github.com/fzgma/DNSLab/releases/tag/v1.1.1) 增加 `diagnose --trace`、`reverse`、PTR 和系统 DNS 默认值。[邮件体检](#邮件体检)和[国际化域名](#国际化域名)属于 v1.2.0 开发版，尚未发布。下载后的文件命名与启动方式见[快速开始](../README.md#2-快速开始)。

## 命令与选项

以下示例假定主程序在当前目录，Windows 使用 `.\dnslab`，Linux 换为 `./dnslab`。示例中的相对路径以当前目录为准。

```text
.\dnslab query example.com -s 1.1.1.1
.\dnslab query example.com -s dns.alidns.com:8443
.\dnslab query example.com --dot dns.google -t AAAA
.\dnslab compare example.com -s 1.1.1.1 -s 8.8.8.8 -o report.json
```

| 选项 | 用途及默认值 |
| --- | --- |
| `--server` / `-s` | 自动识别：IP 为普通 DNS（53），域名/HTTPS 为 DoH（443），均支持端口 |
| `--dot` | 主机名或 IP 端点，默认端口 853 |
| `--type` / `-t` | A、AAAA、MX、TXT、PTR，默认 A，值忽略大小写；`reverse` 和 `mail` 不接受此选项 |
| `--transport` / `-T` | `auto`、`udp`、`tcp`，默认 `auto`，仅普通 DNS 可用 |
| `--timeout-ms` | 每台服务器 100–30000 ms，默认 1500 ms |
| `--ca-file` | DoH/DoT 的 PEM CA 文件 |
| `--selector` | 仅 `mail`：要检查的 DKIM 选择器，可重复，最多 16 个 |
| `--no-guess` | 仅 `mail`：不尝试常见 DKIM 选择器 |
| `--output` / `-o` | 保存完整 JSON 报告，父目录需已存在 |
| `--force` / `-f` | 配合 `--output` 允许覆盖已有文件 |
| `--help` / `-h` | 顶层或子命令帮助 |
| `--version` / `-V` | 顶层版本 |

`query` 要求一个名称，`--server` 和 `--dot` 均可省略，但不能同时使用。`compare` 重复 `-s` 指定至少两个不同目标，支持普通 DNS 与 DoH 混合；DoT 保持独立查询入口。其他带值选项重复指定报错。加密单次查询显式指定 `--transport auto` 也报错；混合比较的 `-T` 仅影响其中 IP 目标，全为 DoH 时拒绝显式 `-T`。`compare --ca-file` 应用于全部 DoH 目标，没有 DoH 时拒绝。无参数且输入、输出均为终端时进入交互模式；重定向时显示帮助。

## 反向解析与系统 DNS

自 v1.1.1 起，`query`、`reverse` 按 **单次 `-s` / `--dot` → 会话 `server` → 系统 DNS** 的顺序选择服务器，v1.2.0 开发版的 `mail` 相同。v1.0.0 发布附件仍要求显式设置服务器，且没有 `reverse`。

```text
.\dnslab query example.com
.\dnslab reverse 192.0.2.34
.\dnslab reverse 2001:db8::1 -s 127.0.0.1:5353 -o reverse.json
.\dnslab query 34.2.0.192.in-addr.arpa -t PTR
```

`reverse` 仅接受不带端口、方括号或区域标识的 IPv4 / IPv6 地址，固定查 PTR，不接受 `-t`，其他选项与 `query` 相同。IPv4 按字节倒序追加 `in-addr.arpa.`，IPv6 展开后按十六进制位倒序追加 `ip6.arpa.`。`-t PTR` 也支持直接输入 IP 或已有的反向域名。报告保存实际问题名称和类型 `12`，PTR 答案以 `name` 表示。没有 PTR 记录并不说明该 IP 不可用。

每次默认查询读取 Windows 活动网络接口的 DNS 配置或 Linux `/etc/resolv.conf` 的 `nameserver`，选取首个支持的地址。使用明文 UDP/TCP 53 直接查询，不模拟系统缓存、分域解析或加密策略；本地代理地址可能不是最终上游。查询成功和失败都显示所选服务器。未找到地址时返回 `1`，不会改用内置公共 DNS。`compare`、`diagnose`、`trace` 的服务器选择方式不变。

## 交互模式

使用 `.\dnslab interactive` 进入，或在终端中直接运行 `.\dnslab`。会话仅保存在内存中，初始记录类型 A、超时 1500 毫秒，启动时显示系统 DNS 服务器。

```text
dns> server 223.5.5.5
dns> example.com
dns> type AAAA
dns> example.com
dns> server dns.alidns.com
dns> query example.com -t A
dns> compare example.com -s 223.5.5.5 -s dns.alidns.com
dns> show
dns> exit
```

| 命令 | 用途 |
| --- | --- |
| `<域名> [查询选项]` | 使用当前设置查询，等同于 `query <域名>` |
| `server <地址>` | 校验并设置普通 DNS / DoH 服务器，规则与 `-s` 相同 |
| `<IP>` / `reverse <IP>` | 使用当前服务器反向解析，固定查询 PTR |
| `mail <域名> [选项]` | 使用当前服务器检查邮件 DNS 配置 |
| `server system` | 清除会话服务器，恢复系统 DNS |
| `type A\|AAAA\|MX\|TXT\|PTR` | 设置默认记录类型，忽略大小写 |
| `timeout <毫秒>` | 设置默认预算，范围 100–30000 |
| `show` | 显示当前服务器、类型与超时 |
| `help [命令]` | 显示会话帮助或现有命令帮助 |
| `exit` | 退出会话 |

会话超时适用于全部查询命令，默认类型适用于 `reverse` 和 `mail` 以外的查询。会话服务器用于 `query`、`reverse` 和 `mail`；行内选项临时覆盖，不修改会话。compare 仍需显式提供服务器，diagnose 仍需配置文件，trace 使用根提示或显式根地址。

参数按空白分隔；单引号或双引号可包住带空格的路径，反斜线始终按字面保留，不支持 shell 转义、变量展开或外部命令。参数或查询失败后仍可继续，无效设置不覆盖原值。EOF 正常退出；会话正常退出码为 0，不沿用最后一次查询的错误码。脚本需要逐次退出码时使用单次命令。显式 `interactive` 支持 UTF-8 管道输入，此时不输出提示符。

终端编辑支持：

| 按键 | 行为 |
| --- | --- |
| ↑ / ↓ | 浏览最近 200 条会话历史，向下回到末尾恢复草稿；历史不写入磁盘 |
| ← / →、Home / End | 移动游标，支持中文输入和删除；长输入水平滚动 |
| Backspace / Delete | 删除游标前 / 后字符 |
| Tab | 补全命令、当前命令选项、记录类型、传输及配置/CA/报告路径；有歧义时显示候选 |
| Ctrl+C | 编辑时清空当前行；查询时取消整条 query / reverse / mail / compare / diagnose / trace，保留会话设置并返回提示符 |
| Ctrl+D / Ctrl+Z | 空行时退出 |

取消不会继续比较后续服务器或追踪其他分支，也不会把取消结果保存为完整报告。重定向输入按普通 UTF-8 文本读取，不解释方向键和 Tab。

## 输入规则

`-s` 按语法选择协议：完整 IP 端点使用普通 DNS，域名或 HTTPS URL 使用 DoH。端口不决定协议：`223.5.5.5:443` 仍是普通 DNS；IP 使用 DoH 必须显式写 `https://`。不通过网络探测或失败重试猜测协议。

| `-s` 输入示例 | 目标 |
| --- | --- |
| `223.5.5.5` / `223.5.5.5:5353` | UDP 53 / UDP 5353，默认保留截断后 TCP 回退 |
| `dns.alidns.com` | `https://dns.alidns.com:443/dns-query` |
| `dns.alidns.com:8443` | `https://dns.alidns.com:8443/dns-query` |
| `dns.alidns.com/custom?x=1` | DoH，保留路径和查询参数 |
| `https://223.5.5.5/dns-query` | 显式指定 IP 的 DoH |
| 裸 IPv6 / `[IPv6]:5353` | 普通 DNS 53 / 5353 |

`223.5.5.999`、`127.1`、非法端口和非 HTTPS URL 直接报错；错误 IP 不会退而解释为 DoH 域名。目标完整预检、规范化去重后才发起任何查询。

| 输入 | 规则 |
| --- | --- |
| 查询名称 | 接受根名 `.`、ASCII 域名和一个可选尾点，保留大小写。标签 1–63 字节，总编码不超过 255 字节。v1.2.0 开发版另接受[国际化域名](#国际化域名) |
| 标签字符 | 字母、数字及内部连字符。非 TXT 查询拒绝下划线；TXT 查询额外接受下划线；拒绝空标签、首尾连字符、纯数字与点组成的名称、空白及 URL。非 ASCII 字符只能出现在可转换的国际化域名中 |
| 普通端点 | IPv4、`IPv4:port`、裸 IPv6、`[IPv6]:port`，显式 IP，拒绝主机名、无端口方括号和区域标识 |
| DoH | 缺协议时补 `https://`，路径为空或仅 `/` 时补 `/dns-query`；保留已有具体路径和查询参数，拒绝非 HTTPS、凭据、片段、反斜线及错误的百分号转义 |
| DoT | 主机名、IPv4/IPv6 及可选端口，接受无端口 `[IPv6]`，拒绝 URL、路径和区域标识 |
| 数字 | 端口 1–65535，超时 100–30000，均为 ASCII 十进制，可有前导零 |
| CA 文件 | 可读、非空普通文件，含成对 PEM 证书边界，路径及内容拒绝 NUL，后端继续检查证书内容 |

IPv4 必须四段十进制，地址段拒绝多位前导零。裸 IPv6 整体作为地址，重复端点按地址族、字节与端口判断，IPv4 与 IPv4 映射 IPv6 分开处理。同一 IP 的不同端口可比较。

加密主机名转小写并去尾点，拒绝 `127.1`、`2130706433`、`0x7f000001` 等含糊地址。输入不自动去空白或提取 URL 主机；服务器地址不转换国际化域名，需直接写 Punycode。全局参数检查通过后才发起查询。

### 国际化域名

v1.2.0 开发版的所有命令都接受含非 ASCII 字符的查询名称，例如 `例子.中国`。名称由 libidn2 按 IDNA 2008 非过渡规则转换为 `xn--` 形式（输入先做 NFC 规范化），再按上表检查；报文、比较和 JSON 报告只使用 ASCII 形式。

- 中文句号、全角点和全角字母数字按 IDNA 映射处理，`例子。中国` 与 `例子.中国` 等价。含非 ASCII 字符的名称整体转为小写。
- 纯 ASCII 名称不经过转换，仍保留大小写；已有的 `xn--` 名称可直接使用。
- TXT 查询的下划线标签可与国际化域名组合，例如 `_dmarc.例子.中国`。
- 无法转换的名称（无效 UTF-8、控制字符、标签首尾连字符、空标签等）报“国际化域名无效”，返回 `2`，不发出查询。此类错误不给出字节偏移。
- 终端的“问题”行、追踪标题和邮件体检标题在 ASCII 形式后附上 Unicode 形式，例如 `xn--fsqu00a.xn--fiqs8s. (例子.中国.)`。只有能转换回同一 ASCII 名称的结果才会展示。记录区的名称、JSON 报告、`-s` / `--dot` 的服务器地址和 DKIM 选择器不做转换。

## MX 与 TXT

```text
.\dnslab query example.com -t MX -s 223.5.5.5
.\dnslab query _test.example.com -t TXT -s dns.alidns.com
.\dnslab trace example.com -t MX
```

MX 显示优先级和交换机名称，例如 `10 mail.example.com.`，支持压缩名称与 `0 .` 的 Null MX 表示。TXT 按同一条记录中的字符串分段加引号显示；空分段保留，控制字节与非 ASCII 字节用三位十进制转义，双引号和反斜线加反斜线转义。不同 TXT 记录不合并。

MX 比较忽略交换机名称的 ASCII 大小写，保留优先级差异；TXT 比较区分字节大小写和分段边界，TTL 仍独立比较。query、compare、diagnose、trace 和交互模式均支持新增类型。JSON 报告版本与记录表示保持不变，Schema 仅扩展允许的查询类型；MX/TXT 记录以 `rdata_kind=opaque` 保存完整 RDATA 长度和十六进制字节，包括压缩名称指针及 TXT 长度字节。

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

`compare` 的终端输出以首个成功响应为参照，只显示一份参照答案；其他服务器响应一致时省略其区块，末尾汇总一致数量。记录顺序、名称 ASCII 大小写、事务 ID、耗时和传输过程不作为响应差异。存在差异时仅显示变化的响应码、标志和记录：`-` 表示相对参照缺失，`+` 表示新增，`~` 表示可匹配记录的 TTL 变化。查询失败仍指出服务器与原因。JSON 报告始终保留每台服务器的完整结果与尝试。

## JSON 报告


`query`、`reverse` 和 `compare` 都可使用 `-o report.json`，同时保留终端输出。默认拒绝覆盖任何已有目标，`--force` 显式允许替换。单独 `--force` 是参数错误，返回 `2`。保存失败返回 `3`，优先于查询失败。

报告先完整写入同目录临时文件，再原子发布。并发创建时只有一个写入者成功，失败时清理本次临时文件，发布前的错误保留原报告。

| 字段 | 含义 |
| --- | --- |
| `schema_version`、`tool_version`、`command` | 结构版本、程序版本、query、reverse 或 compare |
| `started_at`、`duration_ms` | UTC RFC 3339 开始时间、查询或比较耗时，不计终端展示和文件保存 |
| `query`、`options` | 名称、数字类型和 class，超时、请求传输、CA 文件 |
| `results` | 按输入顺序保留全部成功及失败项 |

每项保存目标、实际传输、状态、耗时、ID、RCODE、原始 flags 与解释位、问题及三个记录区、错误和全部 `attempts`。失败时 `elapsed_ms`、ID、RCODE、flags 为 `null`，`duration_ms` 仍记录已花费时间。回退失败的 UDP 截断响应保留在首次尝试中。

名称使用 DNS 字节转义文本，类型与 class 保留数字，记录保存 TTL、`rdata_kind` 和 `value`。未知 RDATA 的值包含 `length` 和十六进制 `hex`。错误使用稳定字符串代码，保留系统码、后端码、HTTP 状态、阶段和偏移。

单服务器 query、reverse 和仅普通 DNS 的 compare 继续使用 [report-v1.schema.json](../schemas/report-v1.schema.json)。compare 包含任意 DoH 目标时使用 [report-v2.schema.json](../schemas/report-v2.schema.json)，`schema_version=2`、`options.transport=mixed`，并用 `options.plain_transport` 保存普通目标请求模式；CA 文件设置和全部实际结果均保留。两份 Schema 均可从[源码仓库](../schemas/)获取，GitHub Release 仅附主程序。

## 解析差异诊断

```powershell
.\dnslab diagnose example.com --profile examples/resolvers.json
.\dnslab diagnose example.com --profile examples/resolvers.json -t AAAA --timeout-ms 2000 -o diagnosis.json
```

`diagnose` 接受名称、必填 `--profile`、`-t/--type A|AAAA|MX|TXT`、`--timeout-ms`、`-o/--output`、`-f/--force`。传输与 CA 设置由每个目标单独提供。示例配置：

```json
{
  "version": 1,
  "targets": [
    {"id": "plain", "transport": "udp", "server": "1.1.1.1"},
    {"id": "https", "transport": "doh", "server": "cloudflare-dns.com"},
    {"id": "tls", "transport": "dot", "server": "dns.google"}
  ]
}
```

配置须为不超过 1 MiB 的 UTF-8 JSON 普通文件，版本为整数 `1`，包含 2–32 个目标。每目标必须有 `id`、`transport`、`server`，加密目标可增加 `ca_file`。所有文件路径相对于进程当前工作目录。拒绝未知字段、重复 JSON 键、重复 ID 和同一传输方式的规范化重复端点；同一 IP 的 UDP 与 TCP 可同时使用。

ID 为 1–64 字节 ASCII 字母、数字、点、下划线或连字符。`transport` 为 `auto`、`udp`、`tcp`、`doh` 或 `dot`。端点和 CA 使用现有查询校验规则，普通目标禁止指定 CA。配置契约见 [diagnostic-profile-v1.schema.json](../schemas/diagnostic-profile-v1.schema.json)；端点语义、唯一性和文件可读性由程序继续检查。

程序先校验全部配置、目标和 CA，再按配置顺序查询；每目标独立取得完整超时预算，局部失败继续后续目标，总时间可能超过单目标预算。加密失败不回退明文。

分组以 **RCODE 和答案区记录多重集合** 为准，忽略事务 ID、耗时、记录顺序、名称 ASCII 大小写和 TTL，保留重复记录数量。CNAME 名称和目标参与比较，本阶段不主动追踪别名。每个结果都会归入同等地位的答案组，不采用多数票或首个结果作为正确答案。权威区、附加区、标志及可匹配记录的 TTL 另作差异发现，逐对关联证据。

有效响应分别标注直接答案、NOERROR 无直接答案、NXDOMAIN 或其他非零 RCODE；无直接答案不自动断言为 NODATA。截断响应保留完整查询证据，但不参与完整答案分组和逐对差异比较。查询失败单独保留；可比较完整响应不足两个时明确提示。

终端先显示分组和发现，再按目标展示全部查询结果及尝试过程。终端证据序号从 1 开始，JSON 的 `result_indices` 从 0 开始。分组和发现不代表答案正确性，不根据差异自动判断污染、缓存陈旧或配置错误。

未追加追踪时，诊断报告使用独立 [diagnosis-v1.schema.json](../schemas/diagnosis-v1.schema.json)，结构版本为 `1`，不改变原有 query/compare Schema。除原查询报告字段外，增加与 `results` 顺序对应的 `targets`（规范目标配置）和 `diagnosis`（有效响应数量、答案分组和发现）。每条发现的稳定 `code` 与 `result_indices` 指向原始结果，原始结果保留完整响应、错误和全部尝试。`valid_responses` 包括有效截断响应，分组排除它们。

所有目标取得有效响应返回 `0`（包括 DNS 错误响应、答案差异及显式 UDP 截断），任一查询失败返回 `1`，配置或参数错误返回 `2`，内部错误或报告生成/保存失败优先返回 `3`。覆盖保护和原子保存与原报告一致。

### 诊断与追踪联动

v1.1.0 开发版支持 `diagnose --trace`（v1.0.0 发布附件不含此选项）。单次与交互模式用法相同：

```powershell
.\dnslab diagnose example.com --profile examples/resolvers.json --trace -o combined.json
.\dnslab diagnose example.com --profile examples/resolvers.json --trace --total-timeout-ms 5000 -v
```

所有目标、配置和追踪选项先一起预检。先按原规则查询全部目标，再对同一名称和类型独立执行一次[委派链追踪](#委派链追踪)，不会为每个目标重复追踪。即使目标全部使用 DoH/DoT，追踪也会用明文 UDP/TCP 向各级服务器发送完整查询名。不加 `--trace` 不发起这类请求。

- `--timeout-ms` 分别限制每个诊断目标和每次追踪事务。`--total-timeout-ms` 仅限制追踪阶段，不包含先前的诊断时间。
- `--root`、`--authority-port`、`--max-queries`、`--max-depth`、`--total-timeout-ms`、`-v/--verbose` 在诊断中必须与 `--trace` 同用，范围及默认值同独立追踪。
- 只对照完整答案组。追踪沿终点的父步骤提取成功路径的 CNAME 及终点对应类型的答案，不混入 NS 地址子问题、失败分支或 CNAME 响应附带的终点地址。按响应码、答案内容依次比较，忽略 TTL、标志、记录顺序及域名 ASCII 大小写，保留重复次数。
- 本机路径不能还原递归服务器的实际路径。缓存、查询来源和 CDN 调度可能导致差异；不据此判定污染、缓存过期或哪一方正确。

联动保存 [diagnosis-v2](../schemas/diagnosis-v2.schema.json) 报告。原目标和分组字段不变，顶层 `duration_ms` 为两阶段耗时之和；`trace_report` 内嵌完整的版本一追踪报告。离线校验时按 `$id` 注册 [diagnosis-v1](../schemas/diagnosis-v1.schema.json) 和 [trace-v1](../schemas/trace-v1.schema.json) 两个引用。

`trace_comparison.step_indices` 指向 `trace_report.trace.steps` 的 CNAME 和终点证据；`trace_comparison.groups` 按原答案组顺序列出 `result_indices`（指向顶层 `results`）和 `code`。JSON 索引从 0 开始，终端序号从 1 开始。

| `code` | 含义 |
| --- | --- |
| `match` | 响应码与答案一致，包括相同的 NXDOMAIN |
| `rcode_difference` | 响应码不同 |
| `answer_difference` | 响应码相同但答案不同 |
| `no_terminal_answer` | 追踪取得 NODATA，递归响应也无终点类型答案；不能仅凭空答案确认递归侧 NODATA |
| `trace_incomplete` | 未取得权威终点，`step_indices` 为空，保留所有已尝试步骤 |

差异本身不改变退出码。任一目标查询失败或追踪未完成返回 `1`，仍可保存联动报告；参数错误返回 `2`，内部错误或报告失败优先返回 `3`。交互中 Ctrl+C 取消整条命令，不发布部分报告。

## 委派链追踪

```powershell
.\dnslab trace example.com
.\dnslab trace example.com -t AAAA --timeout-ms 1500 --total-timeout-ms 15000 -o trace.json
# 私有实验环境：显式起始根与发现服务器的端口
.\dnslab trace www.example.test --root 127.0.0.1:1053 --authority-port 1053
```

`trace` 接受 A/AAAA/MX/TXT/PTR，使用普通 UDP，收到有效匹配的截断响应后回退 TCP；全部请求关闭 RD。默认从内置 13 组根服务器 IPv4/IPv6 提示开始，地址族交错排列，不使用系统 DNS 或递归服务器查 NS 地址。`--root` 可重复指定最多 26 个不同 IP 端点，替代全部内置提示，适合私有根和本地实验。此模式逐跳查询完整目标名称，不做 QNAME 最小化。

| 选项 | 默认值与含义 |
| --- | --- |
| `--timeout-ms` | `1500`，每次事务 100–30000 ms，含 UDP/TCP 回退 |
| `--total-timeout-ms` | `15000`，全程 100–30000 ms，含全部委派、地址依赖与 CNAME |
| `--max-queries` | `128`，全程 1–512 次 DNS 事务，UDP/TCP 回退计为一次 |
| `--max-depth` | `32`，允许 1–64，根深度为 0，委派、NS 地址依赖和 CNAME 均增加深度 |
| `--authority-port` | `53`，由 glue 或 NS 地址查询发现的服务器使用此端口；起始根仍使用自身端点端口 |
| `-o/--output`、`-f/--force` | 保存完整 JSON 追踪报告，覆盖保护和原子保存与原报告一致 |

程序从响应权威区选择包含问题名称、严格位于当前区域下方的最具体 NS 委派。仅直接采用 **委派区域内 NS 名称** 的匹配 IN A/AAAA glue，其他附加记录不作为跳转依据。区域外 NS 的附加地址会标记为忽略；没有可用 glue 的 NS 从根独立迭代查询 A/AAAA，保留地址来源及证据步骤。已经尝试过有效区域内 glue 的 NS 不会再次从根追问自身，以便保留备用路径的预算。每跳最多处理 32 个 NS 和 32 个 glue 地址，达到上限有过程记录。

候选超时、DNS 错误、无效或不推进委派、未提供可用权威信息、TCP 后仍截断等情况均保留原事务，并继续候选路径。NS 地址依赖和 CNAME 使用活动问题集合检测循环，分支失败可回退至同级其他候选。NS 地址解析成功后不在本次追踪之外缓存结果。

最终答案须为 AA 响应中匹配当前问题的 IN 记录。权威 CNAME 从根重新追踪目标，忽略同包中未经该目标区域独立追踪的终点地址；冲突 CNAME 或 CNAME 与直接答案并存时拒绝该候选。NXDOMAIN/NODATA 结束条件为 AA 和当前区域的 SOA；NOERROR 无匹配答案但没有这些证据时不宣称 NODATA。NXDOMAIN 同包包含 CNAME 时继续追踪目标，将终点名称与原名称区分。

默认每次查询一行，展示当前区域、服务器、耗时、下一委派或别名目标，保留失败原因和 UDP→TCP 回退；子问题变化时显示查询名称，末尾仅列最终问题的答案。使用 `-v/--verbose` 展开每跳完整响应、地址来源、深度、父步骤和全部传输尝试。`-o` 在两种显示模式下都保存完整证据。根提示和显式根尚未由 DNS 委派提供 NS 名称，其名称字段为 `.`。终端步骤从 1 开始，JSON 索引从 0 开始。

报告使用独立自包含 [trace-v1.schema.json](../schemas/trace-v1.schema.json)，保留全部事务的 `results` 与同序 `trace.steps`、额外分支事件、终点状态/名称/索引及实际根与限制。NS/SOA 在追踪报告中结构化输出；MX/TXT 保存原始 RDATA。原 query/compare/diagnose 版本一报告继续以原始不透明 RDATA 表示 NS/SOA，以保持既有 Schema 契约。

取得权威答案、NXDOMAIN 或 NODATA 返回 `0`，即使之前有失败候选；未完成、循环或达到限制返回 `1`，参数错误返回 `2`，内部错误或报告失败优先返回 `3`。中间失败不会被删除。

追踪记录本机直接查询权威体系的一条路径，权威身份依据查询路径和服务器的 AA 声明，尚未进行 DNSSEC 验证；它不能还原其他递归服务器的缓存或实际路径。受本机到权威服务器的 UDP/TCP 53 可达性影响，递归查询能成功不保证 trace 可完成。开发版可通过[诊断与追踪联动](#诊断与追踪联动)将两阶段证据保存在同一报告中。

## 邮件体检

v1.2.0 开发版提供 `mail`，一次检查域名收发邮件相关的 DNS 配置。单次与交互模式用法相同：

```powershell
.\dnslab mail example.com
.\dnslab mail example.com --selector google --selector s1
.\dnslab mail 例子.中国 -s 223.5.5.5 -o mail.json
```

`mail` 接受一个域名，即邮箱地址 `@` 之后的部分，不能是根名称。`-s/--server`、`--dot`、`-T/--transport`、`--timeout-ms`、`--ca-file`、`-o/--output`、`-f/--force` 的含义和服务器选择顺序与 `query` 相同，不接受 `-t`。`--selector` 可重复指定最多 16 个 DKIM 选择器，须为 ASCII 名称；`--no-guess` 关闭常见选择器猜测。全部参数检查通过后才发出查询。

| 分区 | 查询 | 检查内容 |
| --- | --- | --- |
| MX | 域名的 MX，各 MX 主机的 A/AAAA | 域名是否存在；空 MX（`0 .`）及其与其他 MX 并存；未发布 MX 时改查域名自身的地址；按优先级检查前 8 个主机是否有地址、是否为 CNAME |
| SPF | 域名的 TXT，`include` / `redirect` 目标的 TXT | 记录数量和语法；`all` 的限定符和位置；`ptr` 与宏；求值所需的 DNS 查询次数是否超过 10 次；引用目标缺失、语法错误或循环 |
| DMARC | `_dmarc.<域名>` 的 TXT | 记录数量和语法；`p`、`sp`、`pct`、`adkim`、`aspf` 的取值；`rua` / `ruf` 是否为 mailto 地址 |
| DKIM | `<选择器>._domainkey.<域名>` 的 TXT | 版本、密钥类型、公钥是否存在、是否已吊销（`p` 为空）、Base64 是否有效、测试标志 |
| MTA-STS | `_mta-sts.<域名>` 的 TXT | 是否发布、记录数量、`id` 是否有效 |
| TLS-RPT | `_smtp._tls.<域名>` 的 TXT | 是否发布、记录数量、`rua` 报告地址 |

每条发现带一个级别：

| 级别 | 含义 | 示例 |
| --- | --- | --- |
| 通过 | 该项符合预期 | `-all`、`p=reject`、MX 主机均有地址 |
| 提示 | 可选项未启用，或需要留意但不构成问题 | `p=none`、未启用 MTA-STS、猜测的选择器未命中 |
| 警告 | 可能削弱投递或防伪造效果 | 未发布 SPF 或 DMARC、`?all`、MX 主机是 CNAME |
| 错误 | 违反规范、配置失效或查询失败 | `+all`、多条 SPF 记录、MX 主机没有地址 |

执行规则：

- 查询按分区顺序逐个发出，全部使用同一台服务器，每次查询有独立的 `--timeout-ms` 预算，总耗时可能远超单次超时。全程最多 64 次查询；连续 3 次查询失败后跳过剩余查询，并在相应分区给出提示。
- 域名返回 NXDOMAIN 或首个 MX 查询失败时，只输出 MX 分区。
- SPF 的查询次数统计 `include`、`a`、`mx`、`ptr`、`exists` 和生效的 `redirect`，`all` 之后的项不计。`include` 和 `redirect` 递归展开，同一目标只查询一次，但每次引用都重复累计；带宏的目标不展开。只统计次数，不判定某个 IP 是否被允许。
- 域名顶点的 TXT 记录常常很多，部分解析器会裁剪过长的 UDP 响应且不置 TC。UDP 响应里没有 SPF 时，普通 DNS 的 `auto` 模式用 TCP 复查一次；指定 `-T udp` 或复查失败时报告“未能通过 TCP 复查”的警告，不断言未发布。DoH/DoT 和 `-T tcp` 的响应直接采信。
- DKIM 选择器无法从 DNS 枚举。默认在 `--selector` 之外依次尝试 `default`、`google`、`selector1`、`selector2`、`k1`、`s1`、`s2`、`dkim`、`mail`；猜测未命中只给一条提示，不含 `p` 标签的通配 TXT 不算命中。`--selector` 指定的选择器没有公钥记录时为错误。
- 未发布 DMARC 且名称超过两个标签时，提示接收方可能改用组织域的记录；上级域名不会被查询。

终端依次输出标题、所用 DNS 服务器、各分区的记录与发现、小结。同一条 TXT 的分段拼接后展示，可打印 ASCII 之外的字节转义为反斜线加三位十进制数字；超过 120 个字符的记录截断显示。查询失败的发现下一行给出失败原因。

存在错误级发现时返回 `1`，否则返回 `0`；查询失败一律计为错误级发现，不再区分失败类别。参数错误返回 `2`，报告生成或保存失败返回 `3`。

`-o` 保存 [mail-v1.schema.json](../schemas/mail-v1.schema.json) 报告，覆盖保护和原子保存与其他报告一致：

| 字段 | 含义 |
| --- | --- |
| `schema_version`、`command` | `1`、`mail` |
| `query` | 域名的 MX 问题，名称为 ASCII 形式 |
| `options` | 超时、请求传输、CA 文件，以及 `server`、`selectors`、`guess_selectors` |
| `results` | 按发出顺序保存全部查询（1–64 项），每项结构与查询报告相同 |
| `mail.lookups` | 与 `results` 同序，给出每次查询的用途 `purpose` 和问题 |
| `mail.sections` | 各分区的 `id`、完整 `records` 和 `findings` |
| `mail.summary` | 四个级别的发现数量 |

每条发现包含 `severity`（`pass`、`info`、`warning`、`error`）、稳定的 `code`、中文 `message`，以及指向 `results` 的 `lookups` 索引，从 0 开始。

体检只描述 DNS 中可观察的配置，不代表邮件能否送达：

- 不连接 SMTP，不检查端口、STARTTLS 或证书。
- 不抓取 MTA-STS 策略文件，只确认 DNS 中的版本和 `id`。
- 不使用公共后缀列表，不查找组织域的 DMARC 记录。
- 不检查 DANE/TLSA、DKIM RSA 密钥位数和 DMARC 外部报告地址的授权记录。

## 功能边界

当前直接查询类型为 A/AAAA/MX/TXT/PTR，普通 DNS 与 DoH 比较由 `compare` 提供，含 DoT 的混合诊断由 `diagnose` 提供；`trace` 支持委派与 CNAME 追踪，普通 `query` 不主动追踪 CNAME。DNSSEC 验证尚未提供；国际化域名转换只用于查询名称，`mail` 只检查 DNS 记录。更多类型、多轮采样、历史报告、批量输入和并发属于长期候选。

工具只读取系统 DNS 地址，不修改系统 DNS、Hosts 或路由，不收集遥测。扫描、递归解析器和公共 DNS 排名不在项目范围内。

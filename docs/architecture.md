# 架构

[编译开发](build.md) · [功能说明](cli.md)

## 模块

| 位置 | 职责 |
| --- | --- |
| `src/main.cpp` | 进程参数 UTF-8 转换、终端入口分派与异常兜底 |
| `src/cli/` | 可重复调用的命令解析执行、交互会话及中文结果展示 |
| `src/app/` | 事务准备、响应匹配、回退、比较、邮件体检和结果汇总 |
| `src/dns/` | 纯内存名称处理、国际化域名转换与 DNS 报文编解码 |
| `src/net/` | 端点、截止时间、套接字及加密收发 |
| `src/report/` | 结果序列化、JSON 报告及原子文件保存 |

应用层调用 DNS 与网络模块，展示层读取结果。DNS 协议核心由项目实现，普通传输使用自有非阻塞套接字，加密传输使用 libcurl，国际化域名转换使用 libidn2。

## 命令与交互会话

`cli::run_command` 每次创建独立 CLI11 解析器，接受 UTF-8 参数和可选 `QueryDefaults`，统一执行单次与会话命令。`cli::run_interactive` 维护服务器、类型、超时，拆分带引号输入后复用同一入口；完整命令的显式选项优先，解析器和报告选项不会跨次残留。Windows 进程参数在 main 转换为 UTF-8，终端使用 ReadConsoleInputW Unicode 事件，POSIX 使用临时非规范输入；管道使用 UTF-8 行输入。`LineEditor` 管理 UTF-8 游标、有界历史、草稿、上下文补全与水平滚动，`Terminal` 持有平台输入模式及信号处理器并在退出时恢复。

会话命令通过线程局部 `net::CancellationScope` 安装取消探针。控制事件仅置位；普通 DNS 的非阻塞等待以最多 50 ms 分片检查，curl 通过 multi 短轮询及进度回调响应取消，DoT 的 multi 句柄保留至 TLS 收发结束。检查点抛出的 `Cancelled` 在会话边界捕获，RAII 释放资源，避免被记录为超时或继续后续目标。单次 CLI 没有活动取消作用域，保留原传输流程。Windows 同步证书操作仍可能延后响应取消；报告原子发布期间不插入取消点。

## 查询流程

CLI 的 `-s` 统一交给 `net::parse_server_endpoint`：完整 IP 端点走普通 DNS，域名/HTTPS 地址复用 DoH 规范化，不按端口探测协议。`--dot` 保持独立。`QueryTarget` / `query_target` 统一执行普通与加密查询，供 query、reverse、mail、混合 compare 和 diagnose 共用。单服务器命令未显式指定目标时先采用会话设置，否则从 Windows `GetAdaptersAddresses` 或 Linux `/etc/resolv.conf` 读取 DNS 地址。`reverse` 将 IPv4 字节或 IPv6 半字节倒序，构造 PTR 问题后复用单次查询流程。`compare_targets` 完整预检、去重后再查询全部目标；原 `compare_servers` 仍保留普通端点接口。

1. 命令行预检名称、目标、选项、预算及 CA 文件，应用层复核公开接口参数。
2. 创建绝对截止时间，编码问题并准备事务 ID。普通查询及 DoT 默认生成 ID，DoH 默认使用零，也可由调用方指定。
3. 网络层收取完整消息，UDP 核对来源地址族、IP 和端口。
4. 解析消息，依次验证 QR、事务 ID、OPCODE、问题数量、名称、类型和 class。
5. `auto` 收到有效且匹配的 UDP TC 响应后，向同一端点进行一次 TCP 回退，复用报文、ID 和剩余预算。

`query_server` 编排普通查询，`query_encrypted` 编排 DoH/DoT，`query_udp` 是显式 UDP 的兼容入口。UDP 超时结束查询，TCP 响应带 TC 时结束回退。具体接口见 [应用层源码](../src/app/)。

普通查询忽略预算内的畸形或不匹配消息，TCP 非法帧长度立即失败。耗尽预算时，收到过可归属目标的坏响应则报 `InvalidResponse`，否则报 `Timeout`，后续网络失败保留自身原因。加密查询对畸形或不匹配响应直接报错。

## 名称与报文

- `DnsName` 保存原始字节标签，空列表表示根名。单标签最长 63 字节，展开编码含根终止字节最长 255 字节。
- 输入字符限制见功能说明。报文标签保留任意原始字节，比较仅折叠 ASCII 大小写，显示补尾点并将特殊字节转义为反斜线加三位十进制数字。
- `dns::parse_name` 是命令行名称的统一入口。纯 ASCII 输入直接交给原解析器，错误类别和偏移不变；含非 ASCII 字节的输入先由 libidn2 按 IDNA 2008 非过渡规则转换（输入做 NFC 规范化），再走同一解析器，任一步失败统一报告 `InvalidInternationalName`，偏移为 0。`DnsName` 和报文只保存 ASCII 形式。
- libidn2 的解码不校验码点。`format_display_name` 仅在名称含 `xn--` 标签，且解码结果能转换回同一名称时附加 Unicode 形式。
- 压缩指针相对完整报文起点，仅接受向后引用。迭代解码并记录已访问位置，检查循环、越界、保留编码和展开长度。原位置消耗 `consumed` 与展开长度独立计算。
- Header 为 12 字节，完整消息上限 65535 字节。按问题、回答、权威、附加区顺序解析，逐字段检查长度，拒绝计数不符及尾随字节，分配不依赖未验证的计数。
- IN A/AAAA 的 RDATA 必须为 4/16 字节。CNAME/NS/PTR 从完整报文解码名称，实际消耗必须等于 RDLENGTH。SOA 解码两个名称和五个 32 位字段，原路径严格限制在 RDATA 内；NS/SOA 同时保存原始 RDATA 以兼容旧报告。IN MX 解码优先级和压缩交换机名称；IN TXT 解码一个或多个长度前缀字符串，保留空分段与任意字节，拒绝越过 RDLENGTH。MX/TXT 同时保存原始 RDATA 供既有报告序列化。其他数据保留原始类型、class 和不透明字节。
- 查询编码支持单个 IN A/AAAA/MX/TXT/PTR/NS/SOA 问题，命令行支持 A/AAAA/MX/TXT/PTR；TXT 名称预检额外接受下划线，QNAME 无压缩，RD 可设置。错误保存稳定代码和相对整包的偏移，输入错误偏移相对原始输入。

`DnsMessage` 保存 Header 和四个独立集合，`RData` 使用 A、AAAA、名称、SOA、MX、TXT 与不透明数据的 variant。详细类型和错误枚举见 [DNS 源码](../src/dns/)。

## 传输与预算

`Socket` 唯一持有句柄，支持移动、重复关闭和 RAII 清理。创建即设为非阻塞，Windows 同时持有 Winsock 引用并禁止句柄继承，Linux 设置 `SOCK_CLOEXEC`。错误在清理前保存操作阶段、分类和原生代码。接口见 [网络源码](../src/net/)。

`Deadline` 基于 `steady_clock`，每台服务器只创建一次。报文编码、收发、连接、解析服务器名称和握手共用预算，部分收发、无关响应及回退继续使用原截止时间。剩余正毫秒向上取整，操作后再次检查到期，极端时间运算饱和处理。

UDP 一次发送完整数据报，保留完整消息及来源。TCP 和 DoT 使用两字节大端长度帧，正文为 12–65535 字节，部分收发继续执行，提前关闭返回错误。TCP 非阻塞连接完成后检查 `SO_ERROR`。

### DoH 与 DoT

libcurl 使用独立连接，要求 TLS 与 c-ares，DoH 还要求 HTTP/2 能力。DoH 使用 POST，接受 HTTP 200 和 `application/dns-message`，优先 HTTP/2，也允许 HTTP/1.1。DoT 使用 TLS connect-only 和长度帧，禁用 HTTP ALPN。

最低 TLS 1.2，严格验证证书链、有效期和目标身份。Windows 使用 Schannel 系统信任，Linux 使用运行环境的 CA 文件，私有 CA 由用户指定。代理、重定向及明文降级均关闭。加密服务器主机名的引导解析可能使用本机 DNS。

Windows Schannel 的同步证书检索可能晚于查询预算返回，返回后仍检查截止时间并拒绝迟到结果。CA 文件预检只检查可读普通文件、NUL、非空及 PEM 边界，X.509 语义由 TLS 后端验证。

## 结果与比较

`QueryResult` / `EncryptedQueryResult` 保存目标、问题、ID、实际传输、完整响应、耗时、忽略数和全部尝试。`QueryError` 保存分类、结构化详情及已有尝试。回退失败仍保留 UDP TC 响应和 TCP 失败，整体按最终尝试判定。

`compare_servers` 完整预检后按输入顺序串行查询，每台独立预算，局部失败继续保留。`compare_responses` 纯内存比较 RCODE、标志、三个记录区和 TTL，忽略事务 ID、耗时、记录顺序及名称的 ASCII 大小写，保留重复记录与原始数据。

记录按名称、类型、class 和数据匹配，TTL 先抵消相同值，再比较剩余实例，新增或缺失记录归为内容差异。`compare_records` 复用相同身份键生成多重集合增删与 TTL 配对。终端仅展示首个成功参照及其他响应的变化项，一致目标省略，失败保留原因；成功响应不足两个时提示无法比较。

## 解析差异诊断

`src/app/diagnose.*` 校验版本化配置和全部目标后，复用普通和加密查询用例，按输入顺序保留目标 ID、规范端点、请求传输、CA 和结果。每个目标获得独立预算，局部失败继续执行。诊断归纳为纯内存函数，与网络查询分开测试。

诊断按 RCODE 和答案多重集合分组，复用 `compare_responses` 的名称、重复记录和 TTL 语义；不根据首个响应或多数票判定正确答案。完整成功响应逐对比较，差异发现保留原结果索引；截断响应和失败不参与完整答案比较。

`src/cli/diagnose.*` 负责有大小与嵌套限制的配置读取、重复 JSON 字段检查、中文摘要、完整证据和退出码。`report::make_diagnostic_document` 复用原查询序列化，并增加规范目标、分组和发现。不追加追踪时保持版本一报告契约。

`diagnose --trace` 与独立追踪共用选项预检、状态机及路径展示。诊断完成后追加一次追踪，`compare_diagnostic_trace` 从终点沿父步骤回溯，仅收集成功路径上的 CNAME 和终点问题的匹配答案；地址依赖和失败候选仅作路径证据。每个完整答案组取一个代表，按原分组语义与该路径对照。联动报告复用完整追踪文档，并分开记录诊断结果索引和路径证据索引。

## 委派链追踪

`src/app/trace.*` 使用有界状态机从根提示开始直接查询，处理严格向下的委派、区域内 glue、独立 NS 地址依赖、CNAME 和权威否定响应。所有请求 RD=0，不调用系统解析器。应用层可注入查询器测试状态机，生产路径调用 `query_server_until`，将每事务与全程截止时间取较早值；回退继续使用原绝对截止时间。

区域判断按标签边界折叠 ASCII 大小写，只有匹配 NS 名称且位于被委派区域内的附加地址可直接使用；其他 NS 地址从根重新迭代解析。活动问题集合检测 NS/CNAME 依赖循环，严格委派推进和深度上限限制路径循环。每次事务消耗全程查询次数，候选和事件也有数量上限。

`TraceResult` 保存全部事务、当前区域、候选 NS/端点、地址来源、父/地址证据索引、分支决定和事件，失败分支不会在回退后丢失。CLI 和报告使用同一结果模型；追踪 Schema 独立于现有查询和诊断 Schema。

## 邮件体检

`src/app/mail_policy.*` 是纯函数规则层，识别并分析 SPF、DMARC、DKIM、MTA-STS 和 TLS-RPT 的记录文本，输出带级别和稳定标识的发现，不发起查询。来自 DNS 的文本先转义为可打印 ASCII，再进入终端和 JSON。

`src/app/mail.*` 是编排层。`check_mail` 通过注入的解析函数按 MX、SPF、DMARC、DKIM、MTA-STS、TLS-RPT 的顺序发出查询，每次查询连同用途保存在 `MailResult::lookups`，发现以索引引用这些证据。查询上限为 64 次，连续 3 次失败后其余查询标记为跳过；域名不存在或首个 MX 查询失败时不再检查其他分区。SPF 展开按当前引用路径检测循环，每个目标只查询和分析一次，重复引用重复累计查询次数，累计次数或深度超过 10 即停止展开。UDP 响应中没有 SPF 时，普通 DNS 的 `auto` 模式用 TCP 复查一次，复查不可用或失败只报告未能确认。

`src/cli/mail.*` 把解析函数绑定到 `query_target`，TCP 复查时复制目标并改用 TCP，同时负责中文输出、长记录截断和退出码。`report::make_mail_document` 复用查询结果序列化，增加用途、分区、发现和小结。规则层用纯内存用例测试，编排层用内存区域数据测试，命令行用例使用回环服务器。

## 文件保存

query、reverse 及仅普通 DNS 的 compare 使用报告版本一。PTR 与 CNAME 共用 `name` 记录表示，reverse 的问题类型固定为 12；包含 DoH 的 compare 使用独立 report-v2 Schema，保存 `mixed`、普通目标请求模式、CA 设置和全部实际结果。独立 diagnose/trace 继续使用各自的版本一 Schema；联动报告使用 diagnosis-v2，通过 `$id` 引用两份版本一契约。邮件体检使用自包含的 mail-v1 Schema，`results` 按发出顺序保存全部查询，`mail` 字段保存用途、分区、发现和小结。MX/TXT 在终端结构化显示，所有既有报告均保留它们的原始 RDATA，Schema 只扩展用户查询类型枚举，报告版本和记录表示不变。

命令入口记录查询条件和 UTC 开始时间，报告模块复用查询结果及尝试模型生成 JSON，覆盖普通、加密及比较结果。nlohmann_json 负责序列化和转义。[Schema](../schemas/) 随本地构建产物提供，GitHub Release 的两个主程序附件不包含 Schema。

保存时独占创建同目录临时文件，检查全部写入、刷新和关闭后发布。Windows 使用宽字符文件 API 和 MoveFileEx，Linux 使用 renameat2 的无覆盖语义，旧内核回退到原子硬链接创建。显式覆盖使用原子替换，失败路径通过资源所有者清理本次临时文件。

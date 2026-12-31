# DNSLab

DNSLab 是面向 Windows 10/11 x64 和 Linux x86_64 的 C++23 DNS 命令行工具。它可以查询指定服务器、对比不同解析结果，并从根服务器逐级追踪到权威响应，帮助学习 DNS 协议和排查解析问题。


## 1. 功能

| 命令 | 适用场景 |
| --- | --- |
| `interactive` | 连续查询，保留服务器、记录类型和超时；支持历史、Tab 补全和 Ctrl+C 取消 |
| `query` | 通过 UDP、TCP、DoH 或 DoT 查询 A、AAAA、MX、TXT、PTR，查看响应码、记录、TTL 和耗时 |
| `reverse` | 反向解析 IPv4 / IPv6 地址，固定查询 PTR |
| `compare` | 快速比较多个普通 DNS 或 DoH 目标，只展开与首个成功响应不同的部分 |
| `diagnose` | 按配置查询普通 DNS、DoH 和 DoT 目标，按答案分组，列出差异及对应的查询证据 |
| `trace` | 从根逐级追踪委派、NS 地址和 CNAME，保留失败分支与权威否定响应 |
| `mail` | 检查域名的邮件 DNS 配置（MX、SPF、DMARC、DKIM、MTA-STS、TLS-RPT），按通过、提示、警告、错误列出发现 |

`mail` 和国际化域名输入属于 [v1.2.0 开发版](#邮件体检与国际化域名v120-开发版)，尚未发布；其余命令已包含在 v1.1.1 发布附件中。所有查询类命令都可用 `-o` 保存 JSON 报告。比较和诊断不会因单台服务器失败而中止，也不根据多数票判定答案是否正确。

## 2. 快速开始

从 [GitHub Release](https://github.com/fzgma/DNSLab/releases/tag/v1.1.1) 下载对应平台的主程序，无需编译。以下命令在下载目录执行，假定目录中没有同名程序。版本输出应为 `DNSLab 1.1.1`。

### Windows（PowerShell）

```powershell
Rename-Item .\dnslab-windows-x86_64.exe dnslab.exe
.\dnslab --version
.\dnslab query example.com -s 1.1.1.1
.\dnslab interactive
```

### Linux

```bash
mv -n dnslab-linux-x86_64 dnslab
chmod +x ./dnslab
./dnslab --version
./dnslab query example.com -s 1.1.1.1
./dnslab interactive
```

### 交互查询

输入和输出均为终端时，直接运行程序也会进入交互模式。未设置服务器时使用系统 DNS，可直接输入域名或 IP；`server` 改用指定服务器：

```text
dns> server 1.1.1.1
dns> example.com
dns> type MX
dns> example.com
dns> exit
```

会话设置只保存在内存中。无参数运行且输入或输出被重定向时显示帮助；需要按行读取命令时显式使用 `interactive`。

## 3. 命令与选项

以下使用 Windows 写法，Linux 将 `.\dnslab` 替换为 `./dnslab`。

```powershell
# DoH 和 DoT
.\dnslab query example.com -s dns.alidns.com -t TXT
.\dnslab query example.com --dot dns.google -t AAAA

# 比较普通 DNS 与 DoH
.\dnslab compare example.com -s 1.1.1.1 -s dns.alidns.com

# 追踪委派链并保存报告
.\dnslab trace example.com -t A -o trace.json
```

### 诊断多个解析目标

Release 附件不含配置文件和 [JSON Schema](schemas/)。将[示例配置](examples/resolvers.json)保存为当前目录的 `resolvers.json`，或按 `diagnose --help` 中的示例创建配置，再运行：

```powershell
.\dnslab diagnose example.com --profile resolvers.json -o diagnosis.json
```

在源码仓库根目录可直接使用 `--profile examples/resolvers.json`。配置支持 `auto`、`udp`、`tcp`、`doh`、`dot`，详见[解析差异诊断](docs/cli.md#解析差异诊断)。

### 系统 DNS 和反向解析

自 v1.1.1 起，`query` 和 `reverse` 默认向系统配置的首个可用 DNS 地址发送明文 UDP/TCP 查询，输出显示实际服务器。可用 `-s` 或 `--dot` 覆盖。

```powershell
.\dnslab query example.com
.\dnslab reverse 192.0.2.1
.\dnslab reverse 2001:db8::1 -s 1.1.1.1 -o reverse.json
```

交互模式可直接输入域名或 IP，`show` 查看当前服务器，`server system` 恢复系统默认值。详见[反向解析与系统 DNS](docs/cli.md#反向解析与系统-dns)。

### 诊断与追踪联动（自 v1.1.0 起）

可在诊断结束时追加一次委派追踪，逐组对照本机查询到的权威答案。**v1.0.0 发布附件不支持此选项。**

```powershell
.\dnslab diagnose example.com --profile examples/resolvers.json --trace -o combined.json
```

即使配置仅含 DoH/DoT，`--trace` 也会额外通过明文 UDP/TCP 向各级服务器发送查询名。追踪未完成时保留原诊断和追踪过程，详见[联动规则](docs/cli.md#诊断与追踪联动)。

### 邮件体检与国际化域名（v1.2.0 开发版）

以下功能需从源码构建，`--version` 输出 `DNSLab 1.2.0`。`mail` 依次检查 MX、SPF、DMARC、DKIM、MTA-STS 和 TLS-RPT，每条发现标为通过、提示、警告或错误，存在错误级发现时退出码为 `1`。

```powershell
.\dnslab mail example.com
.\dnslab mail example.com --selector google --selector s1 -o mail.json
.\dnslab query 例子.中国
```

`mail` 只检查 DNS 记录，不连接 SMTP，也不抓取 MTA-STS 策略文件。DKIM 选择器无法枚举，默认尝试 9 个常见名称，未命中不代表未配置。各命令的查询名称接受中文等国际化域名，转换为 `xn--` 形式后发出，终端同时显示两种形式。详见[邮件体检](docs/cli.md#邮件体检)和[国际化域名](docs/cli.md#国际化域名)。

### 常用选项

| 选项 | 简写 | 用途 |
| --- | --- | --- |
| `--help` | `-h` | 查看顶层或子命令帮助 |
| `--version` | `-V` | 查看程序版本 |
| `--server <endpoint>` | `-s` | IP 使用普通 DNS，域名或 HTTPS 地址使用 DoH；`compare` 至少指定两个不同目标 |
| `--dot <host[:port]>` | — | 为 `query`、`reverse` 或 `mail` 指定 DoT 服务器，与 `-s` 互斥 |
| `--type A\|AAAA\|MX\|TXT\|PTR` | `-t` | 默认 A；`reverse` 固定为 PTR，`mail` 不接受此选项 |
| `--transport auto\|udp\|tcp` | `-T` | 普通 DNS 的传输方式，默认在有效 UDP 截断响应后回退 TCP |
| `--timeout-ms <n>` | — | 单目标预算，`trace` 中为单次事务预算，`mail` 中为每次查询的预算；默认 1500 毫秒 |
| `--total-timeout-ms <n>` | — | `trace` 全程预算，默认 15000 毫秒 |
| `--verbose` | `-v` | 展开 `trace` 每跳的完整响应和尝试过程 |
| `--ca-file <path>` | — | 为 `query`、`reverse`、`mail` 或 `compare` 的加密查询指定 CA 文件 |
| `--selector <name>` | — | 为 `mail` 指定要检查的 DKIM 选择器，可重复 |
| `--no-guess` | — | `mail` 不尝试常见 DKIM 选择器 |
| `--output <path>` | `-o` | 保存 JSON 报告，默认拒绝覆盖 |
| `--force` | `-f` | 配合 `--output` 允许覆盖 |

端口不决定协议。普通 DNS、DoH 和 DoT 的默认端口分别为 53、443 和 853。输入规则、组合限制和退出码见[命令行手册](docs/cli.md)。

## 4. 从源码构建

需要 CMake 3.25+、Ninja、支持 `std::expected` 和 `std::print` 的 C++23 工具链、CLI11、Catch2 v3、libcurl、libidn2、nlohmann_json 3.11+，测试还需 Python 3.10+ 和 jsonschema 4.18+。libcurl 必须支持 TLS、HTTP/2 和 c-ares 异步 DNS；libidn2 自 v1.2.0 开发版起用于国际化域名转换。

按[构建说明](docs/build.md)准备依赖并选择 `mingw-debug`、`msvc-debug` 或 `linux-debug` 预设。CTest 注册 10 个离线套件，不依赖公共 DNS。发布流程在 Windows MSVC 上构建并测试，Linux 只构建一次，再由 Ubuntu、Debian 和 Arch 测试同一份产物，详见 [CI 说明](docs/ci.md)。

## 5. 项目结构

```text
src/
├── main.cpp    # 进程入口与终端分派
├── cli/        # 命令解析、交互会话与结果展示
├── dns/        # 域名、国际化域名转换与 DNS 报文编解码
├── net/        # 端点、预算、取消及普通与加密传输
├── app/        # 查询、回退、比较、诊断、追踪与邮件体检
└── report/     # JSON 序列化与原子文件保存
tests/          # 冒烟、单元、离线集成及运行时测试
schemas/        # 报告与诊断配置的 JSON Schema
examples/       # 诊断配置示例
docs/           # 使用说明、架构和开发计划
```

## 6. 限制

- 直接查询类型为 A、AAAA、MX、TXT、PTR；不提供 DNSSEC 验证。
- 国际化域名转换属于 v1.2.0 开发版，只用于查询名称。DoH/DoT 服务器地址和 DKIM 选择器仍需 ASCII，JSON 报告只保存 ASCII 形式。
- `mail` 只依据 DNS 记录给出发现，顺序发出最多 64 次查询。它不连接 SMTP、不抓取 MTA-STS 策略文件、不查找组织域的 DMARC，也不检查 DANE 和 DKIM 密钥长度。
- 比较和诊断按顺序执行，每台服务器有独立预算，总耗时可能超过单台超时。`compare` 不支持 DoT，含 DoT 的混合目标请使用 `diagnose`。
- 加密连接严格校验证书和服务器身份，不使用代理环境变量，失败不降级为明文。加密服务器名称的初次解析可能使用本机 DNS。Windows 同步证书检索可能延迟返回，详见[传输与预算](docs/architecture.md#传输与预算)。
- `trace` 直接通过 UDP/TCP 查询各级服务器，需要相应网络可达。它仅记录本机观察到的一条路径，不能还原其他解析器的缓存和实际查询路径。

## 7. 文档

- [文档导航](docs/index.md) · [命令行接口与输入规则](docs/cli.md#输入规则)
- [架构设计](docs/architecture.md) · [构建与测试](docs/build.md) · [代码风格与提交约定](docs/build.md#开发规范)
- [当前状态](docs/now.md) · [迭代目标与待办](docs/todo.md)

## 8. 开源协议

[GNU General Public License v3.0](LICENSE)

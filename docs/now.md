# 当前状态与发布验收

更新于 2026-12-31。

当前源码版本为 **v1.2.0**，尚未发布。首次 CI 的 Windows 任务通过，Linux 构建失败。新增[邮件体检 `mail`](cli.md#邮件体检)和[国际化域名输入](cli.md#国际化域名)，并引入 libidn2。本地验证记录和未验证项见[功能与后续工作](#功能与后续工作)。

最新正式版 [DNSLab v1.1.1](https://github.com/fzgma/DNSLab/releases/tag/v1.1.1) 发布于 2026-12-29T16:18:02Z，包含 `diagnose --trace`、[IPv4/IPv6 反向解析和系统 DNS 默认值](cli.md#反向解析与系统-dns)。标签 `v1.1.1` 和[发布工作流](https://github.com/fzgma/DNSLab/actions/runs/52560424748)均指向 `123b4fa7d3ad3060268da03fb8c7909f57c5b147`，工作流的 7 个任务全部成功；Release 为正式版，非草稿、非预发布，仅两个主程序附件。

| v1.1.1 发布附件 | 大小（字节） | SHA-256 |
| --- | ---: | --- |
| `dnslab-windows-x86_64.exe` | 2714112 | `0fb1e152210e77d1f0ba31027f2d8f370538657c9c15f98441c30ab8cb93106b` |
| `dnslab-linux-x86_64` | 9305200 | `d7a510516f37e7ef0de3a092b63b1055d255532f16a9889aed1d6e510ac91bb7` |

v1.1.1 的摘要是 GitHub 公布值，没有下载附件复核。以下发布验收记录对应 v1.0.0。

[DNSLab v1.0.0](https://github.com/fzgma/DNSLab/releases/tag/v1.0.0) 已于 2026-12-04 正式发布。核对时远端 `main`、标签 `v1.0.0` 和[发布工作流](https://github.com/fzgma/DNSLab/actions/runs/47331194771)均指向 `d5f3e87f2effacd6181d4bd5d9701105c716af73`，CMake 项目版本为 `1.0.0`。

## 发布验收

发布工作流的 7 个任务全部成功：版本核对、Windows 构建与测试、Linux 构建、三个发行版的独立测试、发布可执行文件。

| 检查项 | 结果 |
| --- | --- |
| Windows x64 | MSVC 静态 Release 构建、系统 DLL 导入检查、独立启动及冒烟、单元、集成测试通过 |
| Linux x86_64 | manylinux 2.28 / GCC 15 构建一次，Ubuntu、Debian、Arch 分别校验并测试同一份产物，三类测试均通过 |
| GitHub Release | 正式版，非草稿、非预发布；仅两个主程序附件，下载流的 SHA-256 均与 GitHub 公布值一致 |

| 发布附件 | 大小（字节） | SHA-256 |
| --- | ---: | --- |
| `dnslab-windows-x86_64.exe` | 2699264 | `b43fbe3c4a34341aecbd62ed254154584d9316d862adb3bd27d3b0285fe88483` |
| `dnslab-linux-x86_64` | 12300224 | `cdf86d143c8044333ea86555276f78bfb8e9e3463bc56ff9292adb42f90878a0` |

摘要核对的是下载内容，不是下载后的运行测试。各平台运行结果来自发布流程，详见 [CI 说明](ci.md)。

## 本地补充验证

- 此前 Windows UCRT64 已通过系统 DLL 检查和全部 9 个离线套件，含 IPv6、TLS、中文输入、历史与补全、查询取消和会话恢复。
- 本次使用仓库根目录的 Windows `DNSLab 1.0.0` 程序复跑 CLI 冒烟及 6 个离线 CLI 集成套件，全部通过；核对了版本、各命令帮助及无参数重定向行为。[诊断示例](../examples/resolvers.json) 通过配置 Schema 校验。
- 使用仓库 TLS 夹具和仅接受 HTTP/2 的本地服务，服务端确认 ALPN 为 `h2`、请求为 `POST /dns-query`，客户端收到 `NOERROR` 并解析出预期 A 记录 `192.0.2.1`。这是本机程序的手工验证，不是发布附件或跨平台 CI 的 HTTP/2 验证。

## 功能与后续工作

v1.0.0 已包含交互会话、A/AAAA/MX/TXT 查询、普通 DNS 与 DoH 比较、混合目标诊断、委派链追踪和 JSON 报告。用法与边界见[命令行手册](cli.md)。v1.1.1 增加了 [diagnose --trace](cli.md#诊断与追踪联动)，可将答案组与本机权威查询证据关联，以及反向解析和系统 DNS 默认值。这些功能不在 v1.0.0 发布附件中。

v1.1.0 开发版在 Windows UCRT64 上重新运行全部 9 个离线套件，全部通过，覆盖 IPv6 回环、联动报告校验、别名与否定响应、超时、预检和交互取消。此前失败的 5 个 IPv6 用例单独复测也全部通过（161 条断言）。此结果不代表开发版已通过跨平台 CI 验收。

v1.1.1 开发版在 Windows UCRT64 上通过全部 9 个离线套件；在 WSL2 Ubuntu 26.04 上用 GCC 15 直接构建，通过 54 个非加密 CLI 用例，覆盖普通查询、交互、比较、诊断、追踪及报告。两端均通过各自的系统 DNS 实测 `example.com` 正向查询及 IPv4、IPv6 反向解析。WSL 未安装 CMake、Ninja，系统 libcurl 不带 c-ares，未验证 Linux 构建预设和加密查询。

v1.2.0 开发版在 Windows UCRT64（MinGW Debug，静态链接 libidn2 2.3.8）上通过全部 10 个离线套件。单元测试共 83 个用例、4221 条断言；新增的 `cli_mail` 套件 7 个用例，体检报告通过 `mail-v1` Schema 校验。在 WSL2 Ubuntu 26.04 上用 GCC 15.2.0 手工编译，动态链接系统的 libcurl 和 libidn2，通过 61 个非加密 CLI 用例。公网实测中，经 `223.5.5.5` 查询了中文域名并体检 `gmail.com`、`qq.com`，经 DoH `dns.alidns.com` 体检 `github.com`。

v1.2.0 [首次 CI](https://github.com/fzgma/DNSLab/actions/runs/52924153328)（`a32866f`）：

- Windows MSVC 静态构建、独立运行和全部 10 个测试套件通过。配置耗时 33 分 19 秒，其中 libiconv、libunistring、libidn2 同时构建 Debug 和 Release，合计约 28 分钟。项目编译耗时 3 分 2 秒。
- manylinux 已构建 libunistring，但 `aclocal` 报告缺少 `autoconf-archive`，导致 libidn2 配置失败，三个发行版的测试均跳过。
- Windows 仅构建 Release 依赖后的耗时和缓存复用、Linux 补齐宏包后的构建与测试待复验。WSL 未运行 Catch2 单元测试和加密用例。

同一台机器上，MinGW Release 主程序经 `strip --strip-unneeded` 后由 4306465 字节（v1.1.1 源码）增至 5944896 字节，增加 1638431 字节，来自 libidn2、libunistring 和邮件体检代码。这不代表 MSVC 或 Linux 发布产物的体积变化。

干净环境、开发预设、发布程序 HTTP/2 和公网示例的剩余检查统一维护在[构建待办](build.md#待办)。

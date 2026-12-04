# DNSLab

> 面向 Windows 和 Linux 的 C++23 DNS 命令行工具项目。

DNSLab 向用户指定的 DNS 服务器查询域名，展示响应、记录与耗时，帮助学习 DNS 协议和排查解析问题。

当前开发代码支持单服务器 **UDP、TCP、DoH 和 DoT 查询**、普通 DNS 与 DoH 目标的 **compare 比较**、混合目标的 **diagnose 差异诊断**，以及 **trace 委派链追踪**。支持保存带 Schema 的 JSON 报告。`v0.1.0` 标签提供单服务器查询，比较、诊断、追踪与报告功能请从当前源码构建。后续任务见[待办](docs/todo.md)。

## 1. 功能

- **交互会话**：连续查询，保留服务器、记录类型和超时；支持历史、Tab 补全和 Ctrl+C 取消。
- **域名查询**：查询 A、AAAA、MX、TXT，展示响应码、TTL、结构化记录和各组记录。
- **UDP 与 TCP**：支持显式选择传输，默认在有效 UDP 截断响应后回退 TCP。
- **DoH 与 DoT**：直接指定 HTTPS 地址或 TLS 服务器，严格校验证书和服务器身份，可指定私有 CA。
- **服务器比较**：依次查询不同 IP 或 DoH 目标，保留各自结果并展示响应差异；单台失败不取消后续查询。
- **JSON 报告**：保存完整响应、失败及回退过程，默认保护已有文件，可显式覆盖。
- **解析差异诊断**：通过配置查询普通 DNS、DoH、DoT 混合目标，按答案分组，展示带目标证据的差异摘要。
- **委派链追踪**：从根逐级查询到权威，展示 NS、glue、独立地址解析、CNAME、失败分支与否定响应。
- **有限等待**：整个查询共用一个超时预算，回退、握手和部分收发不重置计时。
- **过程与错误**：显示实际传输和尝试记录，区分参数错误、查询失败与 DNS 响应码。
- **帮助与版本**：支持顶层和查询帮助，`--version` / `-V` 显示版本。

## 2. 快速开始

先按照[构建说明](docs/build.md)从源码生成程序。构建产物默认位于独立的 `build-*` 目录。为了让使用命令不依赖具体编译器或构建预设，将生成的可执行文件复制到仓库根目录：Windows 命名为 `dnslab.exe`，Linux 命名为 `dnslab`。此后分别统一使用 `.\dnslab` 和 `./dnslab` 作为调用入口。以下命令均从仓库根目录执行。

### Windows

构建完成后，根据使用的工具链执行对应的复制命令。

```powershell
# MSYS2 UCRT64 GCC
Copy-Item .\build-mingw-debug\dnslab.exe .\dnslab.exe -Force

# MSVC（使用 MSVC 预设时）
# Copy-Item .\build-msvc-debug\dnslab.exe .\dnslab.exe -Force
```

之后统一使用 `.\dnslab` 调用 `dnslab.exe`（命令中省略 `.exe`）：

```powershell
# 交互模式（终端直接运行 .\dnslab 也可进入）
.\dnslab interactive

# 查看帮助
.\dnslab --help

# 查看版本
.\dnslab --version

# 普通 DNS 查询
.\dnslab query example.com --server 1.1.1.1

# DNS over HTTPS
.\dnslab query example.com -s dns.alidns.com

# DNS over TLS
.\dnslab query example.com --dot dns.google --type AAAA

# 比较多个 DNS 服务器
.\dnslab compare example.com -s 1.1.1.1 -s 8.8.8.8
```

### Linux

构建完成后，将程序复制到仓库根目录：

```bash
cp ./build-linux-debug/dnslab ./dnslab
chmod +x ./dnslab
```

之后统一使用 `./dnslab` 调用程序：

```bash
# 查看帮助
./dnslab --help

# 查看版本
./dnslab --version

# 普通 DNS 查询
./dnslab query example.com --server 1.1.1.1

# DNS over HTTPS
./dnslab query example.com -s dns.alidns.com

# DNS over TLS
./dnslab query example.com --dot dns.google --type AAAA

# 比较多个 DNS 服务器
./dnslab compare example.com -s 1.1.1.1 -s 8.8.8.8
```

版本输出示例：

```text
DNSLab 0.1.0
```

## 3. 命令与选项

开发版本新增解析差异诊断，配置示例见 [examples/resolvers.json](examples/resolvers.json)：

```powershell
.\dnslab diagnose example.com --profile examples/resolvers.json -o diagnosis.json
```

Linux 使用 `./dnslab`。配置支持 `auto`、`udp`、`tcp`、`doh`、`dot` 目标；诊断用法、分组语义和报告格式见[解析差异诊断](docs/cli.md#解析差异诊断)。

追踪从根到权威的委派链：

```powershell
.\dnslab trace example.com -t A -o trace.json
```

默认每跳一行并显示最终答案，使用 `--verbose` 展开完整过程。默认使用内置根提示，所有请求 RD=0，不使用系统 DNS 解析 NS 地址。命令和限制见[委派链追踪](docs/cli.md#委派链追踪)。`diagnose --help` 包含可直接照写的目标配置和运行示例。

下表仅列出当前已经实现的用法：

| 命令或选项 | 简写 | 用途 |
| --- | --- | --- |
| `--help` | `-h` | 显示帮助并退出 |
| `--version` | `-V` | 显示版本并退出 |
| 不带参数 | — | 显示帮助 |
| `query <name>` | — | 查询一个域名或根名称 |
| `compare <name>` | — | 比较至少两个不同 IP 或 DoH 目标 |
| `diagnose <name> --profile <file>` | — | 查询混合目标并生成有证据的差异诊断 |
| `trace <name>` | — | 从根逐级追踪委派到权威响应 |
| `--server <endpoint>` | `-s` | IP 自动使用普通 DNS，域名/HTTPS 自动使用 DoH；支持端口 |
| `--dot <host[:port]>` | — | 指定 DoT 服务器 |
| `--type A\|AAAA` | `-t` | 查询记录类型 |
| `--transport auto\|udp\|tcp` | `-T` | 普通 DNS 的传输方式 |
| `--timeout-ms <n>` | — | 查询总预算 |
| `--ca-file <path>` | — | 加密查询使用指定 CA 文件 |
| `--output <path>` | `-o` | 保存 JSON 报告 |
| `--force` | `-f` | 配合 `--output` 允许覆盖 |

`query` 在 `--server`、`--dot` 中选一；`compare` 重复指定 `--server`，可混合 IP 和 DoH 域名/HTTPS 地址。端口不决定协议：IP 的默认端口为 53，DoH 为 443，DoT 为 853。默认值、组合限制、输入规则和退出码见[命令行接口](docs/cli.md)。查询或比较后可加 `-o report.json` 保存报告，使用 `--force` 显式允许覆盖。

## 4. 从源码构建

要求 **CMake 3.25+、支持 C++23 的 `std::expected` 与 `std::print` 的编译器与标准库、CLI11、Catch2 v3、libcurl、nlohmann_json 3.11+，以及用于测试的 Python 3.10+ 和 jsonschema**。MSYS2 UCRT64 优先使用 pacman，Linux 本机使用发行版原生开发包，MSVC 使用仓库固定的 vcpkg 清单。libcurl 必须支持 TLS、HTTP/2 和 c-ares 异步 DNS，原生包能力不足时需另行准备。

按构建说明在 UCRT64 终端准备原生依赖和符合要求的 libcurl 后，Windows GCC 使用以下预设，自建依赖的路径配置见构建说明。

```bash
cmake --preset mingw-debug
cmake --build --preset mingw-debug --parallel
ctest --preset mingw-debug
```

Linux 使用 `linux-debug`，MSVC 使用 `msvc-debug`。依赖安装、VS Code 配置和测试用法见[构建与测试](docs/build.md)。所有测试离线运行，不访问公共 DNS，CTest 按 9 个套件执行。

[GitHub Actions](https://github.com/fzgma/DNSLab/actions/workflows/build-test.yml) 覆盖 Windows、Ubuntu、Arch、Debian，分别运行冒烟、单元和集成测试。Linux 编译一次后复用同一份产物，环境与版本策略见[持续集成](docs/build.md#持续集成)。

## 5. 项目结构

```text
.
├── src/
│   ├── main.cpp        # 程序入口与命令行选项
│   ├── cli/            # 终端结果与错误展示
│   ├── dns/            # 基础类型、字节工具、域名与报文处理
│   ├── net/            # 端点、查询预算与普通及加密传输
│   ├── app/            # 响应匹配、单服务器查询、自动回退与比较
│   └── report/         # JSON 报告序列化与文件保存
├── tests/
│   ├── main.cpp        # 测试入口与 Windows 中文参数处理
│   ├── unit/           # 报文、端点、预算及诊断状态机的纯内存测试
│   ├── integration/    # 本地模拟服务器查询测试
│   ├── support/        # 本地测试服务器辅助代码
│   ├── fixtures/       # 离线 TLS 测试证书
│   ├── runtime/        # 直接测试已有产物的入口
│   └── cli_smoke.cmake # 命令行基础行为测试
├── cmake/              # 工具链、版本信息与共享测试注册
├── .github/            # Windows/Linux 构建与测试流程
├── docs/               # 构建说明、设计与开发计划
├── CMakeLists.txt      # 构建与测试配置
├── CMakePresets.json   # Windows/Linux 共享构建预设
└── vcpkg.json          # 依赖声明
```

## 6. 限制

- `compare` 支持普通 DNS 与 DoH 混合；包含 DoT 的混合诊断使用 `diagnose`。暂不支持其他命令行查询类型、DNSSEC 验证和 IDN 自动转换。
- 比较按输入顺序逐台执行，每台有独立预算，总耗时可能超过单台超时；差异仅供观察，不代表答案正确性或服务器排名。
- DoH 使用 POST；DoT 不协商自定义 `dot` ALPN。加密连接失败不回退明文，也不使用代理环境变量。
- 查询会发送给指定服务器；加密服务器名称的初次解析可能使用本机配置的普通 DNS。
- Windows 的同步证书检索可能使实际返回晚于查询预算，迟到结果仍判为超时，详见[加密传输边界](docs/network.md#doh-与-dot)。

## 7. 文档

设计文档包含后续功能，具体支持范围以本页和程序帮助为准。

- [文档导航](docs/index.md)
- [构建与测试](docs/build.md)
- [待办任务](docs/todo.md)
- [命令行接口](docs/cli.md)
- [输入校验](docs/validation.md)
- [代码风格与提交约定](docs/style.md)

## 8. 开源协议

[GNU General Public License v3.0](LICENSE)

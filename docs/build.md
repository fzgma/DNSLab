# 编译开发

[架构](architecture.md) · [功能说明](cli.md)

## 环境与依赖

要求 CMake 3.25+、Ninja、支持 `std::expected`（含 `transform` / `transform_error`）和 `std::print` 的 C++23 工具链、CLI11、Catch2 3、libcurl、nlohmann_json 3.11+、Python 3.10+ 及测试包 jsonschema。libcurl 必须支持 TLS、HTTP/2 和 c-ares，配置阶段检查 C++23 编译及链接能力。

| 预设 | 环境 | 依赖 |
| --- | --- | --- |
| `mingw-debug` | Windows MSYS2 UCRT64 GCC | pacman 静态库，libcurl 单独构建 |
| `msvc-debug` | Windows x64 MSVC | vcpkg，`x64-windows-static` |
| `linux-debug` | Linux GCC | 发行版开发包 |

所有命令从仓库根目录执行，产物位于 `build-<预设名>`。切换工具链或依赖来源时首次配置加 `--fresh`，非默认依赖位置通过 `CMAKE_PREFIX_PATH` 指定。CLI11、Catch2、nlohmann_json 使用 Config 包，CURL 支持 Config 包及 FindCURL。

## MSYS2 UCRT64

在 UCRT64 终端按 MSYS2 提示完成系统更新，再准备依赖。

```bash
pacman -S --needed mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-cmake \
  mingw-w64-ucrt-x86_64-ninja mingw-w64-ucrt-x86_64-cli11 \
  mingw-w64-ucrt-x86_64-catch mingw-w64-ucrt-x86_64-curl \
  mingw-w64-ucrt-x86_64-nlohmann-json mingw-w64-ucrt-x86_64-python \
  mingw-w64-ucrt-x86_64-python-jsonschema
```

Windows 要求静态依赖。原生 curl 8.23.0 缺少 c-ares，且 `.dll.a` 只是导入库，需手动准备静态 libcurl。

```bash
pacman -S --needed perl tar mingw-w64-ucrt-x86_64-pkgconf \
  mingw-w64-ucrt-x86_64-c-ares mingw-w64-ucrt-x86_64-nghttp2
mkdir -p build-deps
curl -fL https://curl.se/download/curl-8.23.0.tar.xz -o build-deps/curl-8.23.0.tar.xz
tar -xf build-deps/curl-8.23.0.tar.xz -C build-deps
bash scripts/build-curl-ucrt64.sh build-deps/curl-8.23.0
cmake --preset mingw-debug --fresh -DCMAKE_PREFIX_PATH="$PWD/build-deps/curl-ucrt64-static"
cmake --build --preset mingw-debug --parallel
ctest --preset mingw-debug
cp build-mingw-debug/dnslab.exe ./dnslab.exe
```

脚本只编译指定源码，复用原生 c-ares、nghttp2 静态库，保留 Schannel、HTTP/2、c-ares 和 Unicode，关闭压缩、SSH、PSL 等可选依赖。主程序和测试程序静态链接 GCC/C++ 运行库及 winpthread，运行时无需第三方 DLL 或 UCRT64 PATH；仅使用 Windows 自带系统 DLL。

## MSVC

在 x64 Developer PowerShell 中准备 Ninja 和 vcpkg，首次安装按清单基线执行。

```powershell
git clone https://github.com/microsoft/vcpkg.git build-deps/vcpkg
$dnslabBaseline = (Get-Content vcpkg.json -Raw -Encoding UTF8 | ConvertFrom-Json).'builtin-baseline'
git -C build-deps/vcpkg checkout $dnslabBaseline
$env:VCPKG_ROOT = Join-Path $PWD 'build-deps/vcpkg'
& "$env:VCPKG_ROOT/bootstrap-vcpkg.bat" -disableMetrics
$dnslabPython = (Get-Command python -CommandType Application | Select-Object -First 1).Source
& $dnslabPython -m pip install jsonschema==4.23.0
cmake --preset msvc-debug "-DPython3_EXECUTABLE=$dnslabPython"
cmake --build --preset msvc-debug --parallel
ctest --preset msvc-debug
Copy-Item .\build-msvc-debug\dnslab.exe .\dnslab.exe -Force
```

已有 vcpkg 可设置 `VCPKG_ROOT`，默认入口为 `build-deps/vcpkg`。项目使用静态 MSVC Runtime，三个 EXE 链接后均检查 DLL 导入，仅允许 Windows 系统库和 API Set；MinGW 使用 objdump，MSVC 使用 dumpbin。

## Linux

使用系统 GCC 和开发包。Ubuntu/Debian 常见包名为 `g++`、`cmake`、`ninja-build`、`libcli11-dev`、`catch2`、`libcurl4-openssl-dev`、`nlohmann-json3-dev`、`python3`、`python3-jsonschema`，Arch 为 `gcc`、`cmake`、`ninja`、`cli11`、`catch2`、`curl`、`nlohmann-json`、`python`、`python-jsonschema`。安装前核对版本及 libcurl 的 c-ares 能力，缺失依赖由开发者准备。

```bash
cmake --preset linux-debug
cmake --build --preset linux-debug --parallel
ctest --preset linux-debug
cp build-linux-debug/dnslab ./dnslab
```

Windows 从根目录使用 `.\dnslab`，Linux 使用 `./dnslab`。VS Code 安装 CMake Tools，在具备工具链的环境启动，选择对应 Configure Preset。本机设置放入环境变量或 `CMakeUserPresets.json`。

## 测试

Windows 可在开发 PowerShell 中运行 `./scripts/test-windows-portable.ps1 -BuildDirectory build-mingw-debug`（MSVC 加 `-Configuration Debug` 并指定对应目录）。脚本将三个 EXE 和 Schema 复制到临时目录验证启动，再以仅含 Windows 系统目录的 PATH 执行三类测试，日志写入构建目录的 `test-results`。

测试离线执行，IPv4/IPv6 都需通过。CTest 按 9 个套件执行，内部保留逻辑案例、SECTION 与参数的失败详情。报告用例用 jsonschema 验证真实报告，覆盖并发发布、覆盖保护及写入失败。`smoke` 验证命令入口，`unit` 验证内存逻辑，`integration` 验证回环网络与 CLI，可用 `ctest --preset mingw-debug -L '^unit$'` 筛选。CLI 测试脚本支持 `--list-cases` 列出案例，使用 `--executable <程序路径> --case <案例名>` 单独运行。

TLS 测试固定占用 `127.0.0.1:18453` 提供撤销列表，同一套加密测试避免跨 CTest 进程并行运行。证书维护见 [TLS 夹具说明](../tests/fixtures/tls/README.md)。

## 持续集成

Windows 使用 MSVC 静态 Release，Linux 构建一次后在三个发行版测试。任务流程与产物说明见 [CI 说明](ci.md)。

## 开发规范

- 自有帮助、输出、诊断、注释和测试案例名称使用中文，命令与协议标识保留原名。
- 每个自有函数及成员接口写一句中文用途说明，C++ 使用 `///`，Python 使用文档字符串，CMake 使用紧邻定义的 `#` 注释。复杂匿名函数就近说明。
- 输出用 `std::print` / `std::println`，构造文本用 `std::format`，可恢复错误用 `std::expected`，连续数据用 `std::span`，资源按 RAII 管理。
- 调整行为时同步相关测试，检查错误分类、退出码、预算、UTF-8 输出及 Windows 中文路径。
- 提交固定三段，依次为 `type(scope): 中文概述`、主要改动、配套行为调整。只写实际改动，省略过程、测试结果与未来计划。
- 文档只维护一处规则，规划注明实现状态，待办只保留未完成事项。

## 待办

- [ ] 验证真实 HTTP/2 协商。
- [ ] 在干净 UCRT64 环境复验依赖准备，在 MSVC/Linux 目标环境复验预设与依赖发现。
- [ ] 发布前完成 Windows/Linux 全量验收，核对使用示例、发布产物及首版交付。

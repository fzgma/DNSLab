# 编译开发

[架构](architecture.md) · [功能说明](cli.md)

## 环境与依赖

要求 CMake 3.25+、Ninja、支持 `std::expected` 和 `std::print` 的 C++23 工具链、CLI11、Catch2 3、libcurl、nlohmann_json 3.11+、Python 3.10+ 及测试包 jsonschema。libcurl 必须支持 TLS、HTTP/2 和 c-ares，配置阶段检查 C++23 编译及链接能力。

| 预设 | 环境 | 依赖 |
| --- | --- | --- |
| `mingw-debug` | Windows MSYS2 UCRT64 GCC | pacman，能力不足的 libcurl 单独构建 |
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

`curl --version` 的 `AsynchDNS` 可能使用线程解析，项目要求 `curl_version_info()->ares` 非空。已核对的原生 curl 8.23.0 缺少 c-ares，需手动准备以下 libcurl。

```bash
pacman -S --needed perl tar mingw-w64-ucrt-x86_64-pkgconf \
  mingw-w64-ucrt-x86_64-c-ares mingw-w64-ucrt-x86_64-nghttp2
mkdir -p build-deps
curl -fL https://curl.se/download/curl-8.23.0.tar.xz -o build-deps/curl-8.23.0.tar.xz
tar -xf build-deps/curl-8.23.0.tar.xz -C build-deps
cmake -S build-deps/curl-8.23.0 -B build-deps/curl-build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$PWD/build-deps/curl-ucrt64" \
  -DBUILD_SHARED_LIBS=ON -DBUILD_STATIC_LIBS=OFF -DBUILD_CURL_EXE=ON \
  -DBUILD_TESTING=OFF -DCURL_USE_SCHANNEL=ON -DCURL_USE_OPENSSL=OFF \
  -DENABLE_ARES=ON -DUSE_NGHTTP2=ON -DENABLE_UNICODE=ON
cmake --build build-deps/curl-build --parallel
cmake --install build-deps/curl-build
export PATH="$PWD/build-deps/curl-ucrt64/bin:$PATH"
cmake --preset mingw-debug -DCMAKE_PREFIX_PATH="$PWD/build-deps/curl-ucrt64"
cmake --build --preset mingw-debug --parallel
ctest --preset mingw-debug
cp build-mingw-debug/dnslab.exe ./dnslab.exe
```

`ENABLE_UNICODE` 保证中文 CA 路径可用。运行时将自建 libcurl 的 `bin` 放在 UCRT64 `bin` 之前。若原生 libcurl 已满足全部要求，可直接使用原生包并省略上述独立构建及前缀设置。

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

已有 vcpkg 可设置 `VCPKG_ROOT`，默认入口为 `build-deps/vcpkg`。

## Linux

使用系统 GCC 和开发包。Ubuntu/Debian 常见包名为 `g++`、`cmake`、`ninja-build`、`libcli11-dev`、`catch2`、`libcurl4-openssl-dev`、`nlohmann-json3-dev`、`python3`、`python3-jsonschema`，Arch 为 `gcc`、`cmake`、`ninja`、`cli11`、`catch2`、`curl`、`nlohmann-json`、`python`、`python-jsonschema`。安装前核对版本及 libcurl 的 c-ares 能力，缺失依赖由开发者准备。

```bash
cmake --preset linux-debug
cmake --build --preset linux-debug --parallel
ctest --preset linux-debug
cp build-linux-debug/dnslab ./dnslab
```

Windows 从根目录使用 `.\dnslab`，Linux 使用 `./dnslab`。VS Code 安装 CMake Tools，在具备工具链和 DLL 搜索路径的环境启动，选择对应 Configure Preset。本机设置放入环境变量或 `CMakeUserPresets.json`。

## 测试

测试离线执行，IPv4/IPv6 都需通过。报告用例使用仓库内 Schema 和 jsonschema 验证真实命令输出，覆盖并发发布、覆盖保护及写入失败。`smoke` 验证命令入口，`unit` 验证内存逻辑，`integration` 验证回环网络与加密传输，可用 `ctest --preset mingw-debug -L '^unit$'` 筛选。单元及集成用例上限 10 秒，冒烟测试 30 秒。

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
- [ ] 在 Windows Actions 复验加密测试服务修复。
- [ ] 发布前完成 Windows/Linux 全量验收，核对使用示例、发布产物及首版交付。

# CI 流程

入口为 [构建与测试工作流](../.github/workflows/build-test.yml)，由 push、pull request 或手动触发。

## 任务关系

```mermaid
flowchart TD
    Start[触发工作流] --> Windows[Windows MSVC 构建与测试]
    Start --> Build[Linux manylinux 构建一次]
    Build --> Package[上传 Linux 测试包]
    Package --> Ubuntu[Ubuntu 测试]
    Package --> Debian[Debian 测试]
    Package --> Arch[Arch 测试]
```

| 任务 | 环境 | 输出 |
| --- | --- | --- |
| `windows` | `windows-latest`、MSVC x64 | Windows 程序与测试程序 |
| `linux-build` | manylinux 2.28、GCC Toolset 15 | 通用 x86_64 Release 测试包 |
| `linux-test` | Ubuntu rolling、Debian stable、Arch | 同一份 Linux 产物的测试结果 |

## Windows

1. 从 `vcpkg.json` 读取 baseline，检出并引导对应 vcpkg。
2. 准备 Python jsonschema，显式指定 vcpkg toolchain、`x64-windows-static` 和静态 Runtime，配置 Release。
3. 编译程序及两个测试程序，链接后检查 PE 导入，拒绝第三方 DLL。
4. 通过 `scripts/test-windows-portable.ps1` 将 EXE 和 Schema 单独复制到临时目录，以系统 PATH 验证启动，再执行 `smoke`、`unit`、`integration`。每类生成日志和 JUnit，一类测试失败后继续执行其余类别。
5. 编译成功时上传程序，失败时上传配置、测试和依赖构建日志。

## Linux

1. 构建 manylinux 镜像，准备 GCC 15、CMake、Ninja 和固定基线的 vcpkg。
2. 使用自定义 triplet 和 GCC toolchain 编译 Release，静态链接 C++ 运行库。
3. 检查 ELF 动态依赖，生成 SHA256 清单，打包程序、两个测试程序、报告 Schema 和版本元数据；测试直接调用程序，无需 Catch2 发现脚本。
4. 三个发行版分别下载同一个包，解压并校验 SHA256。
5. 检查 IPv6 回环，通过运行时 CMake 工程注册已有程序，依次执行三类测试并生成日志和 JUnit。

发行版任务独立判定，单个发行版或测试类别失败后仍收集其他结果。测试阶段直接运行已有产物。

## 测试与产物

构建和测试环境准备 jsonschema，报告用例验证交付 Schema、覆盖保护、并发发布及保存失败。Linux 额外验证部分写入失败和符号链接，Windows 验证目标被占用时的替换失败。

测试使用内存数据和本地 UDP、TCP、HTTPS、TLS 服务，覆盖 IPv4/IPv6、证书、中文路径、预算、回退和服务器比较。加密用例通过 CTest 资源锁协调本地撤销列表服务。

| Artifact | 内容 |
| --- | --- |
| `dnslab-windows-x86_64` | Windows 程序、两个测试程序及报告 Schema |
| `dnslab-linux-x86_64` | 供三个发行版复用的 Linux 测试包 |
| `logs-windows` | Windows 失败诊断 |
| `logs-linux-build` | Linux 镜像、配置、编译及依赖失败诊断 |
| `logs-linux-<发行版>` | 发行版运行日志、JUnit 和 CTest 失败诊断 |

Artifact 保留 14 天，日志包在失败时上传。产物上传表示构建完成，发布验收还需核对全部目标环境的测试结果。待验收事项见 [编译开发](build.md#待办)。

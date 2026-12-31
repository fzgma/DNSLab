# CI 流程

入口为 [构建与测试工作流](../.github/workflows/build-test.yml)，由非 `v*` 标签推送、pull request、手动或可复用调用触发。普通分支推送不会自动运行，`v*` 标签由独立发布流程处理。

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

1. 从 `vcpkg.json` 读取 baseline，检出并引导对应 vcpkg。使用 GitHub Actions 缓存 vcpkg 二进制包，缓存键包含 triplet、清单哈希和运行器镜像版本。未精确命中时恢复同一 triplet 的旧缓存，由 vcpkg 按 ABI 哈希复用兼容的包，缺失的包从源码构建。
2. 准备 Python jsonschema，目标和主机均使用 `x64-windows-static-release`，只构建 Release 依赖并静态链接运行库。不缓存项目构建目录或测试结果，本地 `msvc-debug` 预设不变。
3. 编译程序及两个测试程序，链接后检查 PE 导入，拒绝第三方 DLL。
4. 通过 `scripts/test-windows-portable.ps1` 将 EXE 和 Schema 单独复制到临时目录，以系统 PATH 验证启动，再执行 `smoke`、`unit`、`integration`。每类生成日志和 JUnit，一类测试失败后继续执行其余类别。
5. 编译成功时上传程序，失败时上传配置、测试和依赖构建日志。

## Linux

1. 构建 manylinux 镜像，准备 GCC 15、CMake、Ninja 和固定基线的 vcpkg。安装 `autoconf-archive`，为 libidn2 的 `autoreconf` 阶段提供宏。
2. 使用自定义 triplet 和 GCC toolchain 编译 Release，静态链接 C++ 运行库。项目启用 `-Os`、链接时优化（LTO）和未引用代码、数据段回收（`--gc-sections`）。
3. 仅对主程序执行 `strip --strip-unneeded`，记录处理前后的字节数，再检查 ELF 动态依赖、生成 SHA256 清单，打包主程序、两个测试程序、报告 Schema 和版本元数据。测试与发布使用同一份精简后的主程序。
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

Artifact 保留 14 天，日志包在失败时上传。产物上传只表示构建完成，发布验收还需核对全部目标环境的测试结果。当前版本的运行记录和附件摘要见[发布验收](now.md)，未覆盖的检查见[构建待办](build.md#待办)。

## 标签发布

[发布工作流](../.github/workflows/release.yml) 在推送 `v*` 标签时触发。先核对标签与 CMake 项目版本，再复用构建与测试流程；Windows 及三个 Linux 发行版全部成功后才创建 GitHub Release。

Release 只上传两个主程序：`dnslab-windows-x86_64.exe` 和 `dnslab-linux-x86_64`。不附带 ZIP、tar.gz、文档、Schema、测试程序或校验清单。Linux 程序从已验收的 CI 测试包中提取，上传前设置可执行权限，下载后可用 `chmod +x dnslab-linux-x86_64` 恢复权限。

构建任务仅有读取仓库权限，发布任务单独申请 `contents: write`。重复运行遇到同名 Release 会失败，不覆盖已有发布。创建本地标签不会触发 CI，需要将标签推送至远端。

# 当前状态

更新于 2026-12-04。

- “解析差异诊断”“委派链追踪”和 MX/TXT 记录查询均已实现。
- 新增 MX/TXT 查询，覆盖单次、比较、诊断和追踪。MX 解析优先级与压缩交换机名称，TXT 保留字符串分段并安全转义显示；TXT 查询允许下划线标签。现有 JSON 报告继续保存 MX/TXT 原始 RDATA，报告版本和记录表示不变，Schema 仅扩展查询类型枚举。
- `diagnose <name> --profile <file>` 支持普通 DNS、DoH、DoT 混合目标、答案分组与差异证据。帮助包含最小配置与字段规则，示例见 [resolvers.json](../examples/resolvers.json)。
- `trace <name> -t A|AAAA|MX|TXT` 从根开始非递归查询，处理委派、区域内 glue、独立 NS 地址查询、CNAME 和权威否定响应，并限制总耗时、查询次数与深度。默认每跳一行并显示最终答案，`-v/--verbose` 展开完整过程。
- NS/SOA 已结构化解析；trace 使用独立版本一 Schema，其他报告保留 NS/SOA 原始 RDATA。命令与限制见 [委派链追踪](cli.md#委派链追踪)。
- `compare` 显示一份成功参照，省略一致响应，仅列响应码、标志、记录增删和 TTL 的差异；保留失败原因，JSON 包含所有目标的完整证据。
- `query` / `compare` 的 `-s` 自动识别：IP 为普通 DNS，默认端口 53；域名或 HTTPS 地址为 DoH，默认端口 443；均支持指定端口。移除 `--doh`，DoT 保持独立 `--dot`。含 DoH 的比较使用报告版本二，query 和普通比较保持版本一。
- 测试按 9 个离线套件执行，合并重复案例并保留失败详情；新 Schema 已纳入 Windows/Linux 产物清单。

Windows UCRT64 构建及完整离线回归 9/9 套件通过，包含 IPv6、本地 TLS、MX/TXT 解析边界、UDP/TCP 查询、报告、诊断分组和委派追踪；静态链接与系统 DLL 检查通过。MSVC、Linux、远端 CI 和真实公网 trace 尚未验证。

本机静态 curl 位于 `build-deps/curl-ucrt64-static`；当前 c-ares 静态链接需要在本机 CMake 缓存的 `CMAKE_CXX_STANDARD_LIBRARIES` 末尾补 `-liphlpapi`。

诊断与追踪联动仍待实现，见 [迭代目标与待办](todo.md)。真实 HTTP/2 协商、干净环境依赖复验和跨平台发布验收见 [构建待办](build.md#待办)。

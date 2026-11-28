# 当前状态

更新于 2026-11-28。

- JSON 报告已实现，支持 query、compare、版本化 Schema、覆盖保护、原子保存和失败处理，保留全部服务器结果及回退过程。
- DoH 缺省补 `https://` 和 `/dns-query`，保留已有具体路径及查询参数；本次 145 项单元测试、21 项相关回归测试通过，根目录 EXE 已更新。
- 当前开发分支为 `feat/json-report`；此前远端验收版本为 `b2d5f6c`，分支为 `ci/json-report-09cbfd2`。
- 已完成 C++23 优先项调整：报告构造纳入保存异常边界，普通与加密查询共用收尾逻辑，UDP 适配使用 `expected` 映射，并增加编译能力检查。
- Windows 已静态链接 curl、c-ares、nghttp2 和 GCC/C++ 运行库。三个 EXE 的系统 DLL 检查、独立目录启动均通过；根目录程序已更新，纯系统 PATH 下公网 DNS 查询成功。
- 上轮静态链接验收累计 291/296 通过（截止时间用例单独复验通过）；剩余 5 项 IPv6 回环失败，连接错误含 `10013`（访问被拒绝）。TLS 用例需在隔离限制外运行。
- Windows CI 已加入 PE 导入检查及纯系统 PATH 验收，尚未远端运行。此前 MSVC 产物通过新增 DLL 白名单检查。
- 此前 JSON 报告版本的本机 296 项测试与全部 CI 已通过；本轮修改尚未运行 CI。见 [CI 结果](https://github.com/fzgma/DNSLab/actions/runs/45952627440)。
- 报告用法见 [功能说明](cli.md#json-报告)，格式见 [Schema](../schemas/report-v1.schema.json)。使用 `-o report.json` 保存，覆盖时加 `--force`。

剩余事项为本轮 Windows CI 验收、本机 IPv6 限制排查、真实 HTTP/2 协商及发布检查。Linux 构建流程保持不变。见 [待办](build.md#待办)。

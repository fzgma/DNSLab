#pragma once

namespace dnslab::cli {

/// 判断标准输入和输出是否均为可交互终端。
bool interactive_terminal();

/// 运行会话循环，命令失败后继续，退出或正常 EOF 返回零。
int run_interactive();

} // 命名空间 dnslab::cli

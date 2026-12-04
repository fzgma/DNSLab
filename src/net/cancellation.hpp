#pragma once

#include <exception>

namespace dnslab::net {

class Cancelled final : public std::exception {
public:
    /// 为会话边界提供可区分的协作取消信号。
    const char* what() const noexcept override { return "操作已取消"; }
};

using CancellationProbe = bool (*)() noexcept;

class CancellationScope {
public:
    /// 在当前线程安装取消探针，不影响其他查询线程。
    explicit CancellationScope(CancellationProbe probe) noexcept;
    /// 恢复进入作用域前的探针。
    ~CancellationScope();
    /// 禁止复制作用域，避免重复恢复探针。
    CancellationScope(const CancellationScope&) = delete;
    /// 禁止赋值覆盖活动作用域。
    CancellationScope& operator=(const CancellationScope&) = delete;
private:
    CancellationProbe previous_;
};

/// 判断当前线程是否处于可取消会话命令中。
bool cancellation_enabled() noexcept;
/// 查询取消状态，允许在不抛异常的 C 回调中使用。
bool cancellation_requested() noexcept;
/// 在 C++ 事务检查点取消任务，由 RAII 释放网络资源。
void check_cancellation();
/// 活动会话每隔至多 50 毫秒检查取消，普通调用保留原等待时长。
int cancellable_wait(int milliseconds) noexcept;

} // 命名空间 dnslab::net

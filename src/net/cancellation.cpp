#include "net/cancellation.hpp"

#include <algorithm>
#include <utility>

namespace dnslab::net {
namespace {
thread_local CancellationProbe current_probe = nullptr;
}

CancellationScope::CancellationScope(CancellationProbe probe) noexcept
    : previous_(std::exchange(current_probe, probe)) {}

CancellationScope::~CancellationScope() { current_probe = previous_; }

bool cancellation_enabled() noexcept { return current_probe != nullptr; }
bool cancellation_requested() noexcept { return current_probe && current_probe(); }
void check_cancellation() { if (cancellation_requested()) { throw Cancelled{}; } }
int cancellable_wait(int milliseconds) noexcept {
    return cancellation_enabled() ? std::min(milliseconds, 50) : milliseconds;
}

} // 命名空间 dnslab::net

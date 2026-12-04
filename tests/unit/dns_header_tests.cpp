#include "dns/types.hpp"

#include <catch2/catch_test_macros.hpp>

#include <cstdint>

namespace {

using namespace dnslab::dns;

constexpr DnsHeader compile_time_header{0x1234, 0xffff};
static_assert(compile_time_header.is_response() &&
              compile_time_header.opcode() == 15 &&
              compile_time_header.authoritative_answer() &&
              compile_time_header.truncated() &&
              compile_time_header.recursion_desired() &&
              compile_time_header.recursion_available() &&
              compile_time_header.authenticated_data() &&
              compile_time_header.checking_disabled() &&
              compile_time_header.rcode() == 15);
static_assert(noexcept(compile_time_header.is_response()) &&
              noexcept(compile_time_header.opcode()) &&
              noexcept(compile_time_header.authoritative_answer()) &&
              noexcept(compile_time_header.truncated()) &&
              noexcept(compile_time_header.recursion_desired()) &&
              noexcept(compile_time_header.recursion_available()) &&
              noexcept(compile_time_header.authenticated_data()) &&
              noexcept(compile_time_header.checking_disabled()) &&
              noexcept(compile_time_header.rcode()));

TEST_CASE("DNS 报文头各标志位只影响对应字段", "[dns_header]") {
    for (unsigned int bit = 0; bit < 16; ++bit) {
        const auto flags = static_cast<std::uint16_t>(1U << bit);
        const DnsHeader header{0xbeef, flags};
        CAPTURE(bit, flags);

        CHECK(header.is_response() == (bit == 15));
        CHECK(header.authoritative_answer() == (bit == 10));
        CHECK(header.truncated() == (bit == 9));
        CHECK(header.recursion_desired() == (bit == 8));
        CHECK(header.recursion_available() == (bit == 7));
        CHECK(header.authenticated_data() == (bit == 5));
        CHECK(header.checking_disabled() == (bit == 4));

        const auto expected_opcode = bit >= 11 && bit <= 14 ? 1U << (bit - 11) : 0U;
        const auto expected_rcode = bit < 4 ? 1U << bit : 0U;
        CHECK(header.opcode() == expected_opcode);
        CHECK(header.rcode() == expected_rcode);
    }
}

} // 命名空间

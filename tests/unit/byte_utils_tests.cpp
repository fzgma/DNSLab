#include "dns/byte_utils.hpp"
#include "dns/errors.hpp"
#include "dns/types.hpp"

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <span>

namespace {

using namespace dnslab::dns;

/// 断言读取以字段越界失败，并保留请求偏移。
template <typename T>
void require_out_of_bounds(const std::expected<T, DnsParseError>& result,
                           std::size_t offset) {
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error().code == DnsParseErrorCode::FieldOutOfBounds);
    CHECK(result.error().offset == offset);
}

/// 逐字节比较报文和期望值，并在失败时显示字节索引。
void check_bytes(const Packet& packet, std::span<const std::byte> expected) {
    REQUIRE(packet.size() == expected.size());
    for (std::size_t index = 0; index < expected.size(); ++index) {
        CAPTURE(index);
        CHECK(std::to_integer<unsigned int>(packet[index]) ==
              std::to_integer<unsigned int>(expected[index]));
    }
}

TEST_CASE("网络字节序读取及非零偏移", "[byte_utils]") {
    SECTION("read_u16_be 按网络字节序读取整数") {
        struct Sample {
            std::array<std::byte, 2> bytes;
            std::uint16_t value;
        };
        constexpr std::array samples{
            Sample{{std::byte{0x12}, std::byte{0x34}}, 0x1234},
            Sample{{std::byte{0x00}, std::byte{0x00}}, 0x0000},
            Sample{{std::byte{0x80}, std::byte{0x00}}, 0x8000},
            Sample{{std::byte{0xFF}, std::byte{0xFF}}, 0xFFFF},
        };

        for (const auto& sample : samples) {
            CAPTURE(sample.value);
            const auto result = read_u16_be(sample.bytes, 0);
            REQUIRE(result.has_value());
            CHECK(*result == sample.value);
        }
    }
    SECTION("read_u32_be 按网络字节序读取整数") {
        struct Sample {
            std::array<std::byte, 4> bytes;
            std::uint32_t value;
        };
        constexpr std::array samples{
            Sample{{std::byte{0x12}, std::byte{0x34}, std::byte{0x56}, std::byte{0x78}},
                   0x12345678U},
            Sample{{std::byte{0x00}, std::byte{0x00}, std::byte{0x00}, std::byte{0x00}},
                   0x00000000U},
            Sample{{std::byte{0x80}, std::byte{0x00}, std::byte{0x00}, std::byte{0x00}},
                   0x80000000U},
            Sample{{std::byte{0xFF}, std::byte{0xFF}, std::byte{0xFF}, std::byte{0xFF}},
                   0xFFFFFFFFU},
        };

        for (const auto& sample : samples) {
            CAPTURE(sample.value);
            const auto result = read_u32_be(sample.bytes, 0);
            REQUIRE(result.has_value());
            CHECK(*result == sample.value);
        }
    }
    SECTION("整数读取支持非零偏移并允许恰好到达报文末尾") {
        const Packet packet{std::byte{0xAA}, std::byte{0x12}, std::byte{0x34},
                            std::byte{0x56}, std::byte{0x78}};

        const auto first_word = read_u16_be(packet, 1);
        REQUIRE(first_word.has_value());
        CHECK(*first_word == 0x1234);

        const auto last_word = read_u16_be(packet, 3);
        REQUIRE(last_word.has_value());
        CHECK(*last_word == 0x5678);

        const auto whole_value = read_u32_be(packet, 1);
        REQUIRE(whole_value.has_value());
        CHECK(*whole_value == 0x12345678U);
    }
}

TEST_CASE("整数读取截断和越界偏移", "[byte_utils]") {
    SECTION("read_u16_be 拒绝所有截断字段") {
        const std::array packet{std::byte{0xAA}, std::byte{0x12}, std::byte{0x34}};
        const std::span<const std::byte> bytes{packet};

        for (std::size_t remaining = 0; remaining < 2; ++remaining) {
            CAPTURE(remaining);
            require_out_of_bounds(read_u16_be(bytes.first(remaining), 0), 0);
            require_out_of_bounds(read_u16_be(bytes.first(1 + remaining), 1), 1);
        }
    }
    SECTION("read_u32_be 拒绝所有截断字段") {
        const std::array packet{std::byte{0xAA}, std::byte{0x12}, std::byte{0x34},
                                std::byte{0x56}, std::byte{0x78}};
        const std::span<const std::byte> bytes{packet};

        for (std::size_t remaining = 0; remaining < 4; ++remaining) {
            CAPTURE(remaining);
            require_out_of_bounds(read_u32_be(bytes.first(remaining), 0), 0);
            require_out_of_bounds(read_u32_be(bytes.first(1 + remaining), 1), 1);
        }
    }
    SECTION("整数读取拒绝越界偏移且不发生溢出") {
        const Packet packet{std::byte{0x12}, std::byte{0x34}, std::byte{0x56},
                            std::byte{0x78}};
        constexpr auto max_offset = std::numeric_limits<std::size_t>::max();
        const std::array offsets{packet.size(), packet.size() + 1, max_offset - 1,
                                 max_offset};

        for (const auto offset : offsets) {
            CAPTURE(offset);
            require_out_of_bounds(read_u16_be(packet, offset), offset);
            require_out_of_bounds(read_u32_be(packet, offset), offset);
            require_out_of_bounds(read_u16_be({}, offset), offset);
            require_out_of_bounds(read_u32_be({}, offset), offset);
        }
    }
}

TEST_CASE("整数写入保留前缀及全部数值位", "[byte_utils]") {
    SECTION("append_u16_be 保留既有前缀和数值的全部位") {
        Packet packet{std::byte{0xAA}, std::byte{0x55}, std::byte{0xCC}};
        append_u16_be(packet, 0x1234);
        append_u16_be(packet, 0x0000);
        append_u16_be(packet, 0x8000);
        append_u16_be(packet, 0xFFFF);

        const std::array expected{
            std::byte{0xAA}, std::byte{0x55}, std::byte{0xCC},
            std::byte{0x12}, std::byte{0x34},
            std::byte{0x00}, std::byte{0x00},
            std::byte{0x80}, std::byte{0x00},
            std::byte{0xFF}, std::byte{0xFF},
        };
        check_bytes(packet, expected);
    }
    SECTION("append_u32_be 保留既有前缀和数值的全部位") {
        Packet packet{std::byte{0xAA}, std::byte{0x55}, std::byte{0xCC}};
        append_u32_be(packet, 0x12345678U);
        append_u32_be(packet, 0x00000000U);
        append_u32_be(packet, 0x80000000U);
        append_u32_be(packet, 0xFFFFFFFFU);

        const std::array expected{
            std::byte{0xAA}, std::byte{0x55}, std::byte{0xCC},
            std::byte{0x12}, std::byte{0x34}, std::byte{0x56}, std::byte{0x78},
            std::byte{0x00}, std::byte{0x00}, std::byte{0x00}, std::byte{0x00},
            std::byte{0x80}, std::byte{0x00}, std::byte{0x00}, std::byte{0x00},
            std::byte{0xFF}, std::byte{0xFF}, std::byte{0xFF}, std::byte{0xFF},
        };
        check_bytes(packet, expected);
    }
}


} // 命名空间

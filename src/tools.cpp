// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// tools.cpp
//
// Implementation of big-endian integer helpers. KNXnet/IP and cEMI use
// network byte order (most significant octet first) for multi-byte fields.
//

#include "knx/tools.h"

namespace ashprenger::knx {

    uint16_t get_word(const std::span<uint8_t>& data, const uint16_t offset) {
        if (offset >= data.size()) return 0;
        if (offset == data.size() - 1) {
            return static_cast<uint16_t>(static_cast<uint16_t>(data[offset]) << 8);
        }
        return static_cast<uint16_t>((static_cast<uint16_t>(data[offset]) << 8) |
                                     static_cast<uint16_t>(data[offset + 1]));
    }

    void push_word(const std::span<uint8_t>& data, const uint16_t offset, const uint16_t w) {
        if (offset > data.size() || data.size() - offset < 2) return;
        data[offset] = static_cast<uint8_t>((w >> 8) & 0xFF);
        data[offset + 1] = static_cast<uint8_t>(w & 0xFF);
    }

    uint32_t get_int(const std::span<uint8_t>& data, const uint16_t offset) {
        if (offset > data.size() || data.size() - offset < 4) return 0;
        return (static_cast<uint32_t>(data[offset]) << 24) |
               (static_cast<uint32_t>(data[offset + 1]) << 16) |
               (static_cast<uint32_t>(data[offset + 2]) << 8) |
               static_cast<uint32_t>(data[offset + 3]);
    }

    void push_int(const std::span<uint8_t>& data, const uint16_t offset, const uint32_t i) {
        if (offset > data.size() || data.size() - offset < 4) return;
        data[offset] = static_cast<uint8_t>((i >> 24) & 0xFF);
        data[offset + 1] = static_cast<uint8_t>((i >> 16) & 0xFF);
        data[offset + 2] = static_cast<uint8_t>((i >> 8) & 0xFF);
        data[offset + 3] = static_cast<uint8_t>(i & 0xFF);
    }

} // namespace ashprenger::knx

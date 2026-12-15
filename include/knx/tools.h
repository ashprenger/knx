// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// tools.h
//
// Small utility functions shared across the library: big-endian integer
// accessors for byte spans and strict parse helpers.
//

#ifndef KNX_TOOLS_H
#define KNX_TOOLS_H

#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace ashprenger::knx {

    // Exception thrown by all frame parsers when input violates the KNX
    // specification or is truncated.
    class parse_error : public std::runtime_error {
    public:
        explicit parse_error(const std::string& message) : std::runtime_error(message) {}
    };

    // Throws parse_error with the given message when condition is false.
    inline void require(const bool condition, const char* message) {
        if (!condition) throw parse_error(message);
    }

    // Throws parse_error when [offset, offset + length) is outside [0, total).
    inline void require_range(const std::size_t offset, const std::size_t length,
                              const std::size_t total, const char* message) {
        if (offset > total || length > total - offset) throw parse_error(message);
    }

    // Reads a big-endian 16-bit word at offset. Returns 0 if out of bounds;
    // parsers call require_range() before reading to detect truncation.
    uint16_t get_word(const std::span<uint8_t>& data, uint16_t offset);

    // Writes a big-endian 16-bit word at offset. No-op if out of bounds.
    void push_word(const std::span<uint8_t>& data, uint16_t offset, uint16_t w);

    // Reads a big-endian 32-bit integer at offset. Returns 0 if out of bounds.
    uint32_t get_int(const std::span<uint8_t>& data, uint16_t offset);

    // Writes a big-endian 32-bit integer at offset. No-op if out of bounds.
    void push_int(const std::span<uint8_t>& data, uint16_t offset, uint32_t i);

} // namespace ashprenger::knx

#endif // KNX_TOOLS_H

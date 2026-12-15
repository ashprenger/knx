// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// substruct.h
//
// Base class for KNXnet/IP length-prefixed structures (Core 2.1.3):
// the first octet is the total structure length, the second octet is a type
// or identifier, and the remaining octets depend on the structure.
//
// Two construction modes are supported:
//   - "new" mode: writes the length octet and validates buffer bounds;
//   - "read_existing" mode: reads and validates the length already present
//     in the input buffer without modifying it.
//

#ifndef KNX_SUBSTRUCT_H
#define KNX_SUBSTRUCT_H

#include <cstdint>
#include <span>
#include <vector>

#include "tools.h"

namespace ashprenger::knx {

    class substruct {
    public:
        // Tag type selecting the constructor that reads an existing length.
        struct read_existing {};

        // Creates a new structure in data at offset and writes the length.
        substruct(std::vector<uint8_t>& data, uint16_t offset, uint8_t length)
            : data_(init_new(data, offset, length)), offset_(offset) {}

        // Parses an existing structure: length = data[offset].
        substruct(std::vector<uint8_t>& data, uint16_t offset, read_existing)
            : data_(init_existing(data, offset)), offset_(offset) {}

        virtual ~substruct() = default;

        // Absolute offset of the structure inside the containing buffer.
        [[nodiscard]] uint16_t offset() const { return offset_; }

        // Absolute offset of the first octet after this structure.
        [[nodiscard]] uint16_t next_offset() const {
            return static_cast<uint16_t>(offset_ + length());
        }

        // Length stored in the first octet, including the length octet itself.
        [[nodiscard]] uint8_t length() const { return data_[0]; }

        // Raw view over the complete structure (length + payload).
        [[nodiscard]] std::span<uint8_t> raw() const { return data_; }

    protected:
        // Subspan covering exactly this structure.
        std::span<uint8_t> data_;
        // Absolute offset into the backing vector.
        uint16_t offset_;

    private:
        static std::span<uint8_t> init_new(std::vector<uint8_t>& data, const uint16_t offset,
                                           const uint8_t length) {
            require(length >= 1, "KNXnet/IP substructure length must be >= 1");
            require_range(offset, length, data.size(),
                          "KNXnet/IP substructure does not fit into frame");
            auto span = std::span<uint8_t>(data).subspan(offset, length);
            span[0] = length;
            return span;
        }

        static std::span<uint8_t> init_existing(std::vector<uint8_t>& data, const uint16_t offset) {
            require(offset < data.size(), "KNXnet/IP substructure offset out of range");
            const uint8_t len = data[offset];
            require(len >= 2, "KNXnet/IP substructure length invalid");
            require_range(offset, len, data.size(),
                          "KNXnet/IP substructure does not fit into frame");
            return std::span<uint8_t>(data).subspan(offset, len);
        }
    };

} // namespace ashprenger::knx

#endif // KNX_SUBSTRUCT_H

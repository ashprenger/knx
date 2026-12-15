// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// additional_info.h
//
// Additional Information blocks in cEMI frames (EMI/IMI 4.1.4.3).
//
// Each block is a TLV record:
//   [0] Type ID (t_add_info_type)
//   [1] Data Length (number of payload octets that follow)
//   [2..] Data
//
// Multiple blocks may be concatenated inside the Additional Information field
// and must appear sorted by Type ID in ascending order.
//

#ifndef KNX_ADDITIONAL_INFO_H
#define KNX_ADDITIONAL_INFO_H

#include <span>
#include <vector>

#include "knx_types.h"
#include "tools.h"

namespace ashprenger::knx {

    // View over a single Additional Information block.
    class add_info_block {
    public:
        // Parses a block from the cEMI span [offset, end).
        add_info_block(std::span<uint8_t> data, const uint16_t offset,
                       const uint16_t end)
            : data_(parse(data, offset, end)), offset_(offset) {}

        // Typed and raw type identifiers.
        [[nodiscard]] t_add_info_type type() const {
            return static_cast<t_add_info_type>(data_[0]);
        }
        [[nodiscard]] uint8_t type_id() const { return data_[0]; }

        // Payload length (excluding the 2-octet TLV header).
        [[nodiscard]] uint8_t data_length() const { return data_[1]; }

        // Total block length (2 + payload).
        [[nodiscard]] uint16_t structure_length() const {
            return static_cast<uint16_t>(2 + data_[1]);
        }

        // Offset of the next block relative to the same buffer.
        [[nodiscard]] uint16_t next_offset() const {
            return static_cast<uint16_t>(offset_ + structure_length());
        }

        // Payload bytes.
        [[nodiscard]] std::span<uint8_t> data() const { return data_.subspan(2); }

        // Complete TLV block including type and length octets.
        [[nodiscard]] std::span<uint8_t> raw() const { return data_; }

    private:
        static std::span<uint8_t> parse(std::span<uint8_t> data,
                                        const uint16_t offset,
                                        const uint16_t end) {
            require(offset < end && end <= data.size(),
                    "AddInfo offset out of range");
            require(static_cast<std::size_t>(end) - offset >= 2,
                    "Truncated AddInfo header");
            const uint8_t type = data[offset];
            const uint8_t len = data[offset + 1];
            const std::size_t total = static_cast<std::size_t>(2) + len;
            require(static_cast<std::size_t>(offset) + total <= end,
                    "AddInfo block exceeds Additional Information length");

            // Validate the fixed payload lengths defined by EMI/IMI Table in
            // clause 4.1.4.3.1.
            switch (type) {
                case static_cast<uint8_t>(t_add_info_type::pl_medium):
                    require(len == 2, "Invalid PL medium AddInfo length");
                    break;
                case static_cast<uint8_t>(t_add_info_type::rf_medium):
                    require(len == 8, "Invalid RF medium AddInfo length");
                    break;
                case static_cast<uint8_t>(t_add_info_type::busmonitor_status):
                    require(len == 1, "Invalid Busmonitor status AddInfo length");
                    break;
                case static_cast<uint8_t>(t_add_info_type::timestamp_relative):
                    require(len == 2, "Invalid relative timestamp AddInfo length");
                    break;
                case static_cast<uint8_t>(t_add_info_type::delay_time):
                    require(len == 4, "Invalid delay time AddInfo length");
                    break;
                case static_cast<uint8_t>(t_add_info_type::extended_timestamp):
                    require(len == 4, "Invalid extended timestamp AddInfo length");
                    break;
                case static_cast<uint8_t>(t_add_info_type::bi_bat):
                    require(len == 2, "Invalid BiBat AddInfo length");
                    break;
                case static_cast<uint8_t>(t_add_info_type::rf_multi):
                    require(len == 4, "Invalid RF Multi AddInfo length");
                    break;
                case static_cast<uint8_t>(t_add_info_type::preamble_postamble):
                    require(len == 3, "Invalid Preamble/Postamble AddInfo length");
                    break;
                case static_cast<uint8_t>(t_add_info_type::manufacturer_data):
                    // Manufacturer ID (2) + Subfunction ID (1) + data.
                    require(len >= 3, "Invalid manufacturer AddInfo length");
                    break;
                default:
                    break;
            }
            return std::span<uint8_t>(data).subspan(offset, total);
        }

        std::span<uint8_t> data_; // TLV block starting at the Type ID octet
        uint16_t offset_;         // absolute offset in the cEMI frame
    };

} // namespace ashprenger::knx

#endif // KNX_ADDITIONAL_INFO_H

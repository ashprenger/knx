// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// npdu.h
//
// Network Protocol Data Unit view inside a cEMI L_Data frame.
//
// Layout starting at cEMI Control Field 2:
//   [0]    Ctrl2: AT (bit 7), Hop Count (bits 6..4), EFF (bits 3..0)
//   [1..2] Source Individual Address
//   [3..4] Destination Address
//   [5]    Octet Count L (number of TPDU octets minus the first TPCI octet)
//   [6..]  TPDU, occupying L + 1 octets
//

#ifndef KNX_NPDU_H
#define KNX_NPDU_H

#include <span>
#include <vector>

#include "tpdu.h"

#define NPDU_OFFSET_TPDU 6
#define NPDU_OFFSET_CONTROL 0
#define NPDU_OFFSET_SOURCE_ADDRESS 1
#define NPDU_OFFSET_DESTINATION_ADDRESS 3
#define NPDU_OFFSET_OCTET_COUNT 5

namespace ashprenger::knx {

    class npdu {
    public:
        // Creates a view starting at `offset` inside a frame vector.
        npdu(std::vector<uint8_t>& data, const uint16_t offset)
            : npdu(offset_span(data, offset)) {}

        // Creates a view over a span that starts at Control Field 2.
        // Validates the minimum size and that the octet count matches the
        // remaining buffer length (NPDU size = 7 + octet_count).
        explicit npdu(const std::span<uint8_t> data)
            : data_(data),
              tpdu_(tpdu_span(data)) {
            require(data_.size() >= 7, "NPDU too short");
            require(data_.size() == static_cast<std::size_t>(7) + octet_count(),
                    "NPDU octet count does not match frame length");
        }

        // Destination address type flag (bit 7 of Ctrl2).
        [[nodiscard]] t_address address_type() const {
            return static_cast<t_address>(
                data_[NPDU_OFFSET_CONTROL] & static_cast<uint8_t>(group_address));
        }

        void address_type(const t_address value) const {
            data_[NPDU_OFFSET_CONTROL] = static_cast<uint8_t>(
                (data_[NPDU_OFFSET_CONTROL] &
                 ~static_cast<uint8_t>(group_address)) |
                static_cast<uint8_t>(value));
        }

        // Hop count (bits 6..4 of Ctrl2, value 0..7).
        [[nodiscard]] uint8_t hop_count() const {
            return static_cast<uint8_t>((data_[NPDU_OFFSET_CONTROL] >> 4) & 0x07u);
        }

        void hop_count(const uint8_t value) const {
            data_[NPDU_OFFSET_CONTROL] = static_cast<uint8_t>(
                (data_[NPDU_OFFSET_CONTROL] &
                 static_cast<uint8_t>(~(0x07u << 4))) |
                static_cast<uint8_t>((value & 0x07u) << 4));
        }

        // Extended Frame Format nibble (bits 3..0 of Ctrl2).
        [[nodiscard]] uint8_t extended_frame_format() const {
            return static_cast<uint8_t>(data_[NPDU_OFFSET_CONTROL] & 0x0Fu);
        }

        void extended_frame_format(const uint8_t value) const {
            data_[NPDU_OFFSET_CONTROL] = static_cast<uint8_t>(
                (data_[NPDU_OFFSET_CONTROL] & 0xF0u) | (value & 0x0Fu));
        }

        // Source and destination KNX addresses.
        [[nodiscard]] uint16_t source_address() const {
            return get_word(data_, NPDU_OFFSET_SOURCE_ADDRESS);
        }

        void source_address(const uint16_t value) const {
            push_word(data_, NPDU_OFFSET_SOURCE_ADDRESS, value);
        }

        [[nodiscard]] uint16_t destination_address() const {
            return get_word(data_, NPDU_OFFSET_DESTINATION_ADDRESS);
        }

        void destination_address(const uint16_t value) const {
            push_word(data_, NPDU_OFFSET_DESTINATION_ADDRESS, value);
        }

        // Octet count L (cEMI information length field).
        [[nodiscard]] uint8_t octet_count() const {
            return static_cast<uint8_t>(data_[NPDU_OFFSET_OCTET_COUNT]);
        }

        void octet_count(const uint8_t value) const {
            data_[NPDU_OFFSET_OCTET_COUNT] = value;
        }

        // Access to the TPDU and APDU views.
        [[nodiscard]] tpdu& get_tpdu() { return tpdu_; }
        [[nodiscard]] const tpdu& get_tpdu() const { return tpdu_; }
        [[nodiscard]] apdu& get_apdu() { return tpdu_.get_apdu(); }
        [[nodiscard]] const apdu& get_apdu() const { return tpdu_.get_apdu(); }

        // Raw view over the NPDU bytes (Ctrl2 onwards).
        [[nodiscard]] std::span<uint8_t> raw() const { return data_; }

    private:
        static std::span<uint8_t> offset_span(std::vector<uint8_t>& data,
                                              const uint16_t offset) {
            require(offset < data.size(), "NPDU offset out of range");
            return std::span<uint8_t>(data).subspan(offset);
        }

        static std::span<uint8_t> tpdu_span(const std::span<uint8_t> data) {
            require(data.size() >= NPDU_OFFSET_TPDU + 1, "NPDU too short");
            return data.subspan(NPDU_OFFSET_TPDU);
        }

        std::span<uint8_t> data_;
        tpdu tpdu_;
    };

} // namespace ashprenger::knx

#endif // KNX_NPDU_H

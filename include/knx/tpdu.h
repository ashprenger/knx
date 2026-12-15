// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// tpdu.h
//
// Transport Protocol Data Unit view (KNX Transport Layer clause 2).
//
// First TPDU octet (octet 6 of the link-layer frame):
//   bit 7     Data/Control flag (1 = control PDU, 0 = data PDU)
//   bit 6     Numbered flag
//   bits 5..2 Sequence number for numbered data / ACK / NAK PDUs
//   bits 1..0 Control PDU subtype for control PDUs, or the high two bits
//             of the 10-bit APCI for data PDUs
//
// Control PDU encodings:
//   T_Connect    0x80
//   T_Disconnect 0x81
//   T_ACK        0xC2 | (seq << 2)
//   T_NACK       0xC3 | (seq << 2)
//   T_Data_Connected 0x40 | (seq << 2) | APCI high bits
//

#ifndef KNX_TPDU_H
#define KNX_TPDU_H

#include <span>
#include <vector>

#include "apdu.h"

namespace ashprenger::knx {

    class tpdu {
    public:
        // Creates a view starting at `offset` inside a frame vector.
        explicit tpdu(std::vector<uint8_t>& data, const uint16_t offset)
            : data_(offset_span(data, offset)),
              apdu_(data_) {}

        // Creates a view over an existing span.
        explicit tpdu(const std::span<uint8_t> data)
            : data_(data),
              apdu_(data_) {
            require(data_.size() >= 1, "TPDU is empty");
        }

        // True if the numbered flag (bit 6) is set.
        [[nodiscard]] bool numbered() const { return (data_[0] & 0x40u) != 0; }

        // True if the data/control flag (bit 7) is set (control PDU).
        [[nodiscard]] bool control() const { return (data_[0] & 0x80u) != 0; }

        // 4-bit sequence number (bits 5..2).
        [[nodiscard]] uint8_t sequence_number() const {
            return static_cast<uint8_t>((data_[0] >> 2) & 0x0Fu);
        }

        // Decodes the transport PDU kind from the control octet.
        [[nodiscard]] t_tpdu type() const {
            if (control()) {
                if (numbered()) {
                    return (data_[0] & 0x01u) == 0 ? tpdu_ack : tpdu_nack;
                }
                return (data_[0] & 0x01u) == 0 ? tpdu_connect : tpdu_disconnect;
            }
            return numbered() ? tpdu_data_numbered : tpdu_data_unnumbered;
        }

        // Encodes a transport PDU kind into the control octet.
        void type(const t_tpdu type) const {
            switch (type) {
                case tpdu_data_unnumbered:
                    // Keep only the high two APCI bits in bits 1..0.
                    data_[0] = static_cast<uint8_t>(data_[0] & 0x03u);
                    break;
                case tpdu_data_numbered:
                    data_[0] = static_cast<uint8_t>((data_[0] & 0x3Fu) | 0x40u);
                    break;
                case tpdu_connect:
                    data_[0] = 0x80u;
                    break;
                case tpdu_disconnect:
                    data_[0] = 0x81u;
                    break;
                case tpdu_ack:
                    data_[0] = static_cast<uint8_t>((data_[0] & 0x3Cu) | 0xC2u);
                    break;
                case tpdu_nack:
                    data_[0] = static_cast<uint8_t>((data_[0] & 0x3Cu) | 0xC3u);
                    break;
            }
        }

        // Setters for individual TPCI bits.
        void numbered(const bool value) {
            if (value) data_[0] |= 0x40u;
            else data_[0] &= static_cast<uint8_t>(~0x40u);
        }

        void control(const bool value) {
            if (value) data_[0] |= 0x80u;
            else data_[0] &= static_cast<uint8_t>(~0x80u);
        }

        void sequence_number(const uint8_t value) {
            data_[0] = static_cast<uint8_t>(
                (data_[0] & ~(0x0Fu << 2)) | ((value & 0x0Fu) << 2));
        }

        // Access to the APDU view within this TPDU.
        [[nodiscard]] apdu& get_apdu() { return apdu_; }
        [[nodiscard]] const apdu& get_apdu() const { return apdu_; }

        // Raw view over all TPDU octets.
        [[nodiscard]] std::span<uint8_t> raw() const { return data_; }

    private:
        static std::span<uint8_t> offset_span(std::vector<uint8_t>& data,
                                              const uint16_t offset) {
            require(offset < data.size(), "TPDU offset out of range");
            return std::span<uint8_t>(data).subspan(offset);
        }

        std::span<uint8_t> data_;
        apdu apdu_;
    };

} // namespace ashprenger::knx

#endif // KNX_TPDU_H

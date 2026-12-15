// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// apdu.h
//
// Application Protocol Data Unit view (KNX Application Layer clause 2).
//
// The APDU is stored in the TPDU bytes starting at the TPCI octet:
//   - data_[0] bits 7..2 hold TPCI (not interpreted by this class)
//   - data_[0] bits 1..0 + data_[1] bits 7..0 form the 10-bit APCI
//   - short APDU form (2 octets total): low 6 bits of data_[1] carry a
//     6-bit value
//   - long APDU form (> 2 octets total): data octets start at data_[2]
//
// Note: this class is a non-owning view over the frame buffer. The setter
// methods modify the underlying bytes in place.
//

#ifndef KNX_APDU_H
#define KNX_APDU_H

#include <cstdint>
#include <span>
#include <vector>

#include "knx_types.h"
#include "tools.h"

namespace ashprenger::knx {

    class apdu {
    public:
        // Creates a view starting at `offset` inside a frame vector.
        explicit apdu(std::vector<uint8_t>& data, const uint16_t offset)
            : apdu(offset_span(data, offset)) {}

        // Creates a view over an existing span (starting at the TPDU octet).
        explicit apdu(const std::span<uint8_t> data) : data_(data) {
            require(data_.size() >= 1, "APDU is empty");
        }

        // Raw 10-bit APCI field as encoded on the wire.
        [[nodiscard]] uint16_t raw_apci() const {
            require(data_.size() >= 2, "APDU too short for APCI");
            return static_cast<uint16_t>(
                ((static_cast<uint16_t>(data_[0]) & 0x03u) << 8) |
                static_cast<uint16_t>(data_[1]));
        }

        // Decoded APCI service code.
        //
        // Codes below 0x1C8 use the short 4-bit APCI encoding; the code is
        // located in bits 9..6 and the low 6 bits are service data. Codes at
        // or above 0x1C8 use the complete 10-bit service code.
        [[nodiscard]] t_apdu type() const {
            const uint16_t raw = raw_apci();
            if (raw < 0x1C8u) {
                return static_cast<t_apdu>(raw & 0x03C0u);
            }
            return static_cast<t_apdu>(raw);
        }

        // Updates the APCI code while preserving the TPCI bits and, for the
        // short encoding, the existing 6-bit data value.
        void type(const t_apdu atype) const {
            const uint16_t raw = raw_apci();
            const uint16_t code = static_cast<uint16_t>(atype);
            uint16_t updated;
            if (code < 0x1C8u) {
                updated = static_cast<uint16_t>((raw & 0x003Fu) |
                                                (code & 0x03C0u));
            } else {
                updated = code;
            }
            data_[0] = static_cast<uint8_t>((data_[0] & 0xFCu) |
                                            ((updated >> 8) & 0x03u));
            data_[1] = static_cast<uint8_t>(updated & 0xFFu);
        }

        // Returns the APDU data:
        //   - short form: a single byte containing the 6-bit value;
        //   - long form: all octets following the APCI.
        [[nodiscard]] std::vector<uint8_t> value() const {
            require(data_.size() >= 2, "APDU too short for value");
            if (data_.size() == 2) {
                return {static_cast<uint8_t>(data_[1] & 0x3Fu)};
            }
            return std::vector<uint8_t>(data_.begin() + 2, data_.end());
        }

        // Writes APDU data into the existing buffer. The buffer length is
        // fixed when the frame is constructed; the value must fit.
        void value(const std::vector<uint8_t>& value) const {
            require(data_.size() >= 2, "APDU too short for value");
            if (data_.size() == 2) {
                if (value.empty()) {
                    throw std::invalid_argument("APDU value is empty");
                }
                data_[1] = static_cast<uint8_t>((data_[1] & 0xC0u) |
                                                (value[0] & 0x3Fu));
                return;
            }
            const std::size_t needed = data_.size() - 2;
            if (value.size() < needed) {
                throw std::invalid_argument("APDU value too short");
            }
            for (std::size_t i = 0; i < needed; ++i) {
                data_[2 + i] = value[i];
            }
        }

        // Raw view over the TPDU bytes that contain this APDU.
        [[nodiscard]] std::span<uint8_t> raw() const { return data_; }

    private:
        static std::span<uint8_t> offset_span(std::vector<uint8_t>& data,
                                              const uint16_t offset) {
            require(offset < data.size(), "APDU offset out of range");
            return std::span<uint8_t>(data).subspan(offset);
        }

        std::span<uint8_t> data_;
    };

} // namespace ashprenger::knx

#endif // KNX_APDU_H

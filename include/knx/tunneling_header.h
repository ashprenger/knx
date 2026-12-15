// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// tunneling_header.h
//
// Connection header used by KNXnet/IP Tunnelling services (Core 5.3,
// Tunnelling 5.4.5).
//
// Wire layout (4 octets):
//   [0] Structure Length = 0x04
//   [1] Communication Channel ID
//   [2] Sequence Counter (0..255)
//   [3] Reserved (0x00) in requests/features, or Status in TUNNELLING_ACK
//

#ifndef KNX_TUNNELING_HEADER_H
#define KNX_TUNNELING_HEADER_H

#include "knx_types.h"
#include "substruct.h"

#define TUNNELING_HEADER_LENGTH 4

namespace ashprenger::knx {

    class tunneling_header : public substruct {
    public:
        // Parses the connection header.
        explicit tunneling_header(std::vector<uint8_t>& data, const uint16_t offset)
            : substruct(data, offset, read_existing{}) {
            // The normative structure length is 4 octets (Figures 8 and 16,
            // clause 5.4.5). The binary example in Figure 15 of the standard
            // erroneously prints 06h, so both values are accepted; the header
            // itself always occupies exactly four octets.
            require(length() == TUNNELING_HEADER_LENGTH ||
                        length() == TUNNELING_HEADER_LENGTH + 2,
                    "Invalid Tunnelling connection header length");
        }

        // The next structure always starts four octets after this header,
        // regardless of the erratum value 06h accepted above.
        [[nodiscard]] uint16_t next_offset() const {
            return static_cast<uint16_t>(offset_ + TUNNELING_HEADER_LENGTH);
        }

        // Builds a new 4-octet connection header.
        tunneling_header(std::vector<uint8_t>& data, const uint16_t offset,
                         const uint8_t channel, const uint8_t sequence,
                         const t_tunneling_error status = th_e_no_error)
            : substruct(data, offset, TUNNELING_HEADER_LENGTH) {
            channel_id(channel);
            sequence_counter(sequence);
            this->status(status);
        }

        [[nodiscard]] static constexpr uint8_t default_length() {
            return TUNNELING_HEADER_LENGTH;
        }

        // Communication Channel ID assigned by the server.
        [[nodiscard]] uint8_t channel_id() const { return data_[1]; }

        // Per-channel sequence counter incremented for every request.
        [[nodiscard]] uint8_t sequence_counter() const { return data_[2]; }

        // Status for TUNNELLING_ACK.
        [[nodiscard]] t_tunneling_error status() const {
            return static_cast<t_tunneling_error>(data_[3]);
        }

        // Raw status octet; any non-zero value signals an error.
        [[nodiscard]] uint8_t status_byte() const { return data_[3]; }

        // Reserved octet in TUNNELLING_REQUEST and feature frames (must be 0).
        [[nodiscard]] uint8_t reserved() const { return data_[3]; }

        void channel_id(const uint8_t value) { data_[1] = value; }
        void sequence_counter(const uint8_t value) { data_[2] = value; }
        void status(const t_tunneling_error value) {
            data_[3] = static_cast<uint8_t>(value);
        }
    };

} // namespace ashprenger::knx

#endif // KNX_TUNNELING_HEADER_H

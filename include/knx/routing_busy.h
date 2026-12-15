// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// routing_busy.h
//
// ROUTING_BUSY frame (Routing 5.4, service type 0x0532).
//
// Body (BusyInfo, 6 octets):
//   [0]   Structure Length (0x06 per Figure 8)
//   [1]   DeviceState
//   [2..3] ROUTING_BUSY_WAIT_TIME in milliseconds (big endian)
//   [4..5] ROUTING_BUSY_CONTROL_FIELD (big endian, default 0x0000)
//
// Note: the binary example in Routing 6.3 prints 04h in the structure-length
// octet while still carrying all six octets; both values are accepted on
// input, and this library emits 06h.
//

#ifndef KNX_ROUTING_BUSY_H
#define KNX_ROUTING_BUSY_H

#include "ip_frame_container.h"

namespace ashprenger::knx {

    class routing_busy : public ip_frame_container {
    public:
        // Parses and validates a ROUTING_BUSY frame.
        explicit routing_busy(const std::shared_ptr<ip_frame>& frame)
            : ip_frame_container(frame) {
            validate_service(st_routing_busy);
            validate_body_size(6);
            require(structure_length() == 6 || structure_length() == 4,
                    "Invalid BusyInfo structure length");
        }

        // Builds a ROUTING_BUSY frame with a 6-octet BusyInfo structure.
        routing_busy(const uint8_t device_state, const uint16_t wait_time_ms,
                     const uint16_t control_field = 0)
            : ip_frame_container(6, st_routing_busy) {
            const uint16_t off = body_offset();
            data()[off] = 6;
            data()[off + 1] = device_state;
            push_word(std::span<uint8_t>(data()),
                      static_cast<uint16_t>(off + 2), wait_time_ms);
            push_word(std::span<uint8_t>(data()),
                      static_cast<uint16_t>(off + 4), control_field);
        }

        [[nodiscard]] uint8_t structure_length() const {
            return data()[body_offset()];
        }
        [[nodiscard]] uint8_t device_state() const {
            return data()[body_offset() + 1];
        }
        [[nodiscard]] uint16_t wait_time() const {
            return get_word(std::span<uint8_t>(data()),
                            static_cast<uint16_t>(body_offset() + 2));
        }
        [[nodiscard]] uint16_t control_field() const {
            return get_word(std::span<uint8_t>(data()),
                            static_cast<uint16_t>(body_offset() + 4));
        }
    };

} // namespace ashprenger::knx

#endif // KNX_ROUTING_BUSY_H

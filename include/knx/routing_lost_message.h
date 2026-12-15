// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// routing_lost_message.h
//
// ROUTING_LOST_MESSAGE frame (Routing 5.3, service type 0x0531).
//
// Body (LostMessageInfo, exactly 4 octets):
//   [0]   Structure Length = 0x04
//   [1]   DeviceState
//   [2..3] NumberOfLostMessages (big endian)
//

#ifndef KNX_ROUTING_LOST_MESSAGE_H
#define KNX_ROUTING_LOST_MESSAGE_H

#include "ip_frame_container.h"

namespace ashprenger::knx {

    class routing_lost_message : public ip_frame_container {
    public:
        // Parses and validates a ROUTING_LOST_MESSAGE frame.
        explicit routing_lost_message(const std::shared_ptr<ip_frame>& frame)
            : ip_frame_container(frame) {
            validate_service(st_routing_lost_message);
            validate_body_size(4);
            require(structure_length() == 4,
                    "Invalid LostMessageInfo structure length");
        }

        // Builds a ROUTING_LOST_MESSAGE frame.
        routing_lost_message(const uint8_t device_state,
                             const uint16_t lost_messages)
            : ip_frame_container(4, st_routing_lost_message) {
            const uint16_t off = body_offset();
            data()[off] = 4;
            data()[off + 1] = device_state;
            push_word(std::span<uint8_t>(data()),
                      static_cast<uint16_t>(off + 2), lost_messages);
        }

        [[nodiscard]] uint8_t structure_length() const {
            return data()[body_offset()];
        }
        [[nodiscard]] uint8_t device_state() const {
            return data()[body_offset() + 1];
        }
        [[nodiscard]] uint16_t number_of_lost_messages() const {
            return get_word(std::span<uint8_t>(data()),
                            static_cast<uint16_t>(body_offset() + 2));
        }
    };

} // namespace ashprenger::knx

#endif // KNX_ROUTING_LOST_MESSAGE_H

// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// state_response.h
//
// CONNECTIONSTATE_RESPONSE frame (Core 7.8.4, service type 0x0208).
//
// Body (exactly 2 octets):
//   [0] Communication Channel ID
//   [1] Status code (t_connection_error)
//

#ifndef KNX_STATE_RESPONSE_H
#define KNX_STATE_RESPONSE_H

#include "ip_frame_container.h"

#define KNX_IP_CONNECTION_STATE_RESPONSE_BODY_LENGTH 0x02

namespace ashprenger::knx {

    class state_response : public ip_frame_container {
    public:
        // Parses and validates an existing CONNECTIONSTATE_RESPONSE.
        explicit state_response(const std::shared_ptr<ip_frame>& frame)
            : ip_frame_container(frame) {
            validate_service(st_connection_state_response);
            validate_body_size(KNX_IP_CONNECTION_STATE_RESPONSE_BODY_LENGTH);
        }

        // Builds a CONNECTIONSTATE_RESPONSE.
        explicit state_response(const uint8_t channel,
                                const t_connection_error status = cr_e_no_error)
            : ip_frame_container(KNX_IP_CONNECTION_STATE_RESPONSE_BODY_LENGTH,
                                 st_connection_state_response) {
            channel_id(channel);
            this->status(status);
        }

        // Communication Channel ID.
        [[nodiscard]] uint8_t channel_id() const { return data()[body_offset()]; }

        // Connection state status code.
        [[nodiscard]] t_connection_error status() const {
            return static_cast<t_connection_error>(data()[body_offset() + 1]);
        }

        void channel_id(const uint8_t channel) { data()[body_offset()] = channel; }
        void status(const t_connection_error status) {
            data()[body_offset() + 1] = static_cast<uint8_t>(status);
        }
    };

} // namespace ashprenger::knx

#endif // KNX_STATE_RESPONSE_H

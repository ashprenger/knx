// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// disconnect_response.h
//
// DISCONNECT_RESPONSE frame (Core 7.8.6, service type 0x020A).
//
// Body (exactly 2 octets):
//   [0] Communication Channel ID
//   [1] Status code (t_connection_error)
//

#ifndef KNX_DISCONNECT_RESPONSE_H
#define KNX_DISCONNECT_RESPONSE_H

#include "ip_frame_container.h"

namespace ashprenger::knx {

    class disconnect_response : public ip_frame_container {
    public:
        // Parses and validates an existing DISCONNECT_RESPONSE.
        explicit disconnect_response(const std::shared_ptr<ip_frame>& frame)
            : ip_frame_container(frame) {
            validate_service(st_disconnect_response);
            validate_body_size(2);
        }

        // Builds a DISCONNECT_RESPONSE.
        explicit disconnect_response(const uint8_t channel,
                                     const t_connection_error status = cr_e_no_error)
            : ip_frame_container(2, st_disconnect_response) {
            channel_id(channel);
            this->status(status);
        }

        // Communication Channel ID.
        [[nodiscard]] uint8_t channel_id() const { return data()[body_offset()]; }

        // Disconnect status code.
        [[nodiscard]] t_connection_error status() const {
            return static_cast<t_connection_error>(data()[body_offset() + 1]);
        }

        void channel_id(const uint8_t channel) { data()[body_offset()] = channel; }
        void status(const t_connection_error status) {
            data()[body_offset() + 1] = static_cast<uint8_t>(status);
        }
    };

} // namespace ashprenger::knx

#endif // KNX_DISCONNECT_RESPONSE_H

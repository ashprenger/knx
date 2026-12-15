// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// disconnect_request.h
//
// DISCONNECT_REQUEST frame (Core 7.8.5, service type 0x0209).
//
// Body:
//   [0]   Communication Channel ID
//   [1]   Reserved (0x00)
//   HPAI of the client's control endpoint (8 octets)
//

#ifndef KNX_DISCONNECT_REQUEST_H
#define KNX_DISCONNECT_REQUEST_H

#include "hpai.h"
#include "ip_frame_container.h"

namespace ashprenger::knx {

    class disconnect_request : public ip_frame_container {
    public:
        // Parses and validates an existing DISCONNECT_REQUEST.
        explicit disconnect_request(const std::shared_ptr<ip_frame>& frame)
            : ip_frame_container(frame),
              hpai_(data(), body_offset() + 2) {
            validate_service(st_disconnect_request);
            require(data().size() == hpai_.next_offset(),
                    "Trailing bytes in DISCONNECT_REQUEST");
        }

        // Builds a DISCONNECT_REQUEST for a channel. The HPAI defaults to UDP
        // Route Back and can be filled in through get_hpai().
        explicit disconnect_request(const uint8_t channel)
            : ip_frame_container(2 + hpai::default_length(), st_disconnect_request),
              hpai_(data(), body_offset() + 2, ipv4_udp, 0, 0) {
            channel_id(channel);
            data()[body_offset() + 1] = 0; // reserved
        }

        // Communication Channel ID.
        [[nodiscard]] uint8_t channel_id() const { return data()[body_offset()]; }

        // Reserved octet (always zero when built by this library).
        [[nodiscard]] uint8_t reserved() const { return data()[body_offset() + 1]; }

        void channel_id(const uint8_t channel) { data()[body_offset()] = channel; }

        // Access to the client's control endpoint HPAI.
        hpai& get_hpai() { return hpai_; }
        const hpai& get_hpai() const { return hpai_; }

    private:
        hpai hpai_;
    };

} // namespace ashprenger::knx

#endif // KNX_DISCONNECT_REQUEST_H

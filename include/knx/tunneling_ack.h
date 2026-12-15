// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// tunneling_ack.h
//
// TUNNELLING_ACK frame (Tunnelling 5.4.7, service type 0x0421).
//
// Body: a single 4-octet Connection Header where the last octet carries the
// acknowledgement status (th_e_no_error on success).
//

#ifndef KNX_TUNNELING_ACK_H
#define KNX_TUNNELING_ACK_H

#include "ip_frame_container.h"
#include "tunneling_header.h"

namespace ashprenger::knx {

    class tunneling_request;

    class tunneling_ack : public ip_frame_container {
    public:
        // Parses a TUNNELLING_ACK frame.
        explicit tunneling_ack(const std::shared_ptr<ip_frame>& frame)
            : ip_frame_container(frame),
              tunneling_header_(data(), body_offset()) {
            validate_service(st_tunneling_ack);
            require(tunneling_header_.next_offset() == data().size(),
                    "Trailing bytes in TUNNELLING_ACK");
        }

        // Builds an acknowledgement (status = th_e_no_error) matching a
        // received TUNNELLING_REQUEST (same channel and sequence counter).
        explicit tunneling_ack(const tunneling_request& request);

        // Builds a TUNNELLING_ACK explicitly.
        explicit tunneling_ack(const uint8_t channel, const uint8_t sequence,
                               const t_tunneling_error status = th_e_no_error)
            : ip_frame_container(tunneling_header::default_length(), st_tunneling_ack),
              tunneling_header_(data(), body_offset(), channel, sequence, status) {}

        // Access to the connection header.
        tunneling_header& get_tunneling_header() { return tunneling_header_; }
        const tunneling_header& get_tunneling_header() const { return tunneling_header_; }

        // Convenience getters forwarded to the connection header.
        [[nodiscard]] t_tunneling_error status() const {
            return tunneling_header_.status();
        }
        [[nodiscard]] uint8_t channel_id() const {
            return tunneling_header_.channel_id();
        }
        [[nodiscard]] uint8_t sequence_counter() const {
            return tunneling_header_.sequence_counter();
        }

    private:
        tunneling_header tunneling_header_;
    };

} // namespace ashprenger::knx

#endif // KNX_TUNNELING_ACK_H

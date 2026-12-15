// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// tunneling_request.h
//
// TUNNELLING_REQUEST frame (Tunnelling 5.4.6, service type 0x0420).
//
// Body:
//   Connection Header (4 octets)
//   cEMI frame (variable length, occupies the rest of the frame)
//

#ifndef KNX_TUNNELING_REQUEST_H
#define KNX_TUNNELING_REQUEST_H

#include "cemi_frame.h"
#include "ip_frame_container.h"
#include "tunneling_header.h"

namespace ashprenger::knx {

    class tunneling_request : public ip_frame_container {
    public:
        // Parses a TUNNELLING_REQUEST and the embedded cEMI frame.
        explicit tunneling_request(const std::shared_ptr<ip_frame>& frame)
            : ip_frame_container(frame),
              tunneling_header_(data(), body_offset()),
              cemi_frame_(data(), tunneling_header_.next_offset()) {
            validate_service(st_tunneling_request);
        }

        // Builds a TUNNELLING_REQUEST carrying a copy of an existing cEMI frame.
        tunneling_request(const cemi_frame& frame, const uint8_t channel,
                          const uint8_t sequence,
                          const t_tunneling_error status = th_e_no_error)
            : ip_frame_container(
                  static_cast<uint16_t>(tunneling_header::default_length() +
                                        frame.data().size()),
                  st_tunneling_request),
              tunneling_header_(data(), body_offset(), channel, sequence, status),
              cemi_frame_(data(), tunneling_header_.next_offset(),
                          std::span<const uint8_t>(frame.data().data(),
                                                   frame.data().size())) {}

        // Access to the embedded cEMI frame.
        cemi_frame& get_cemi_frame() { return cemi_frame_; }
        const cemi_frame& get_cemi_frame() const { return cemi_frame_; }

        // Access to the Tunnelling connection header.
        tunneling_header& get_tunneling_header() { return tunneling_header_; }
        const tunneling_header& get_tunneling_header() const { return tunneling_header_; }

    private:
        tunneling_header tunneling_header_;
        cemi_frame cemi_frame_;
    };

} // namespace ashprenger::knx

#endif // KNX_TUNNELING_REQUEST_H

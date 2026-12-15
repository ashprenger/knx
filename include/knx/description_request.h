// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// description_request.h
//
// DESCRIPTION_REQUEST frame (Core 7.7.1, service type 0x0203).
//
// Body: HPAI of the client's control endpoint. UDP and Route Back TCP HPAIs
// are valid return addresses; a non-Route Back TCP HPAI is rejected.
//

#ifndef KNX_DESCRIPTION_REQUEST_H
#define KNX_DESCRIPTION_REQUEST_H

#include "hpai.h"
#include "ip_frame_container.h"

namespace ashprenger::knx {

    class description_request : public ip_frame_container {
    public:
        // Parses an existing DESCRIPTION_REQUEST frame.
        explicit description_request(const std::shared_ptr<ip_frame>& frame)
            : ip_frame_container(frame),
              hpai_(data(), body_offset()) {
            validate_service(st_description_request);
            require(data().size() == hpai_.next_offset(),
                    "Trailing bytes in DESCRIPTION_REQUEST");
        }

        // Builds a DESCRIPTION_REQUEST with the given return endpoint HPAI.
        explicit description_request(const uint32_t address = 0,
                                     const uint16_t port = 0,
                                     const t_ip_protocol protocol = ipv4_udp)
            : ip_frame_container(hpai::default_length(), st_description_request),
              hpai_(data(), body_offset(), protocol, address, port) {
            require(protocol == ipv4_udp || hpai_.is_route_back(),
                    "Invalid TCP HPAI in DESCRIPTION_REQUEST");
        }

        // Access to the return endpoint HPAI.
        hpai& get_hpai() { return hpai_; }
        const hpai& get_hpai() const { return hpai_; }

    private:
        hpai hpai_;
    };

} // namespace ashprenger::knx

#endif // KNX_DESCRIPTION_REQUEST_H

// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// search_request.h
//
// SEARCH_REQUEST frame (Core 7.6.1, service type 0x0201).
//
// Body: HPAI of the client's discovery endpoint. The discovery endpoint must
// use UDP; a request carrying a TCP HPAI is invalid and discarded by servers.
//

#ifndef KNX_SEARCH_REQUEST_H
#define KNX_SEARCH_REQUEST_H

#include "hpai.h"
#include "ip_frame_container.h"

namespace ashprenger::knx {

    class search_request : public ip_frame_container {
    public:
        // Parses an existing SEARCH_REQUEST frame.
        explicit search_request(const std::shared_ptr<ip_frame>& frame)
            : ip_frame_container(frame),
              hpai_(data(), body_offset()) {
            validate_service(st_search_request);
            require(data().size() == hpai_.next_offset(),
                    "Trailing bytes in SEARCH_REQUEST");
            require(hpai_.protocol() == ipv4_udp,
                    "SEARCH_REQUEST discovery endpoint must use IPV4_UDP");
        }

        // Builds a SEARCH_REQUEST with the given discovery endpoint HPAI.
        // Address and port default to zero (UDP Route Back).
        explicit search_request(const uint32_t address = 0,
                                const uint16_t port = 0,
                                const t_ip_protocol protocol = ipv4_udp)
            : ip_frame_container(hpai::default_length(), st_search_request),
              hpai_(data(), body_offset(), protocol, address, port) {
            require(protocol == ipv4_udp,
                    "SEARCH_REQUEST discovery endpoint must use IPV4_UDP");
        }

        // Access to the discovery endpoint HPAI.
        hpai& get_hpai() { return hpai_; }
        const hpai& get_hpai() const { return hpai_; }

    private:
        hpai hpai_;
    };

} // namespace ashprenger::knx

#endif // KNX_SEARCH_REQUEST_H

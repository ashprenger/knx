// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// connect_request.h
//
// CONNECT_REQUEST frame (Core 7.8.1, service type 0x0205).
//
// Body:
//   HPAI of the client's control endpoint
//   HPAI of the client's data endpoint
//   CRI (Basic or Extended) describing the requested connection
//
// A Route Back control endpoint requires a Route Back data endpoint.
//

#ifndef KNX_CONNECT_REQUEST_H
#define KNX_CONNECT_REQUEST_H

#include "cri.h"
#include "hpai.h"
#include "ip_frame_container.h"

namespace ashprenger::knx {

    class connect_request : public ip_frame_container {
    public:
        // Parses and validates an existing CONNECT_REQUEST frame.
        explicit connect_request(const std::shared_ptr<ip_frame>& frame)
            : ip_frame_container(frame),
              endpoint_control_(data(), body_offset()),
              endpoint_data_(data(), endpoint_control_.next_offset()),
              cri_(data(), endpoint_data_.next_offset()) {
            validate_service(st_connect_request);
            require(cri_.next_offset() == data().size(),
                    "Trailing bytes in CONNECT_REQUEST");
            if (endpoint_control_.is_route_back()) {
                require(endpoint_data_.is_route_back(),
                        "CONNECT_REQUEST: control endpoint Route Back requires "
                        "data endpoint Route Back");
            }
        }

        // Builds a CONNECT_REQUEST with a Basic CRI (4 octets).
        // Both endpoints are initialized as UDP Route Back; callers normally
        // fill in the actual addresses through control_hpai()/data_hpai().
        explicit connect_request(const t_connection type,
                                 const t_tunneling_layer layer)
            : ip_frame_container(2 * hpai::default_length() + cri::default_length(),
                                 st_connect_request),
              endpoint_control_(data(), body_offset(), ipv4_udp, 0, 0),
              endpoint_data_(data(), endpoint_control_.next_offset(), ipv4_udp, 0, 0),
              cri_(data(), endpoint_data_.next_offset(), type, layer) {}

        // Builds a CONNECT_REQUEST with an Extended CRI (6 octets) that
        // requests a specific KNX Individual Address for the tunnel.
        explicit connect_request(const t_connection type,
                                 const t_tunneling_layer layer,
                                 const uint16_t individual_address)
            : ip_frame_container(2 * hpai::default_length() +
                                     KNX_IP_CRI_EXTENDED_LENGTH,
                                 st_connect_request),
              endpoint_control_(data(), body_offset(), ipv4_udp, 0, 0),
              endpoint_data_(data(), endpoint_control_.next_offset(), ipv4_udp, 0, 0),
              cri_(data(), endpoint_data_.next_offset(), type, layer,
                   individual_address) {}

        // Access to the client's control endpoint HPAI.
        hpai& control_hpai() { return endpoint_control_; }
        const hpai& control_hpai() const { return endpoint_control_; }

        // Access to the client's data endpoint HPAI.
        hpai& data_hpai() { return endpoint_data_; }
        const hpai& data_hpai() const { return endpoint_data_; }

        // Access to the Connection Request Information structure.
        cri& get_cri() { return cri_; }
        const cri& get_cri() const { return cri_; }

    private:
        hpai endpoint_control_;
        hpai endpoint_data_;
        cri cri_;
    };

} // namespace ashprenger::knx

#endif // KNX_CONNECT_REQUEST_H

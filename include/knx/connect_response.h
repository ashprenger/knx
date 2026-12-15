// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// connect_response.h
//
// CONNECT_RESPONSE frame (Core 7.8.2, service type 0x0206).
//
// Successful response body (status = 0x00):
//   [0] Communication Channel ID
//   [1] Status = cr_e_no_error
//   HPAI of the server's data endpoint
//   CRD (type-specific, 4 octets for TUNNEL_CONNECTION)
//
// Failed response body:
//   [0] Communication Channel ID
//   [1] Non-zero status code
//   Nothing else.
//

#ifndef KNX_CONNECT_RESPONSE_H
#define KNX_CONNECT_RESPONSE_H

#include <optional>

#include "crd.h"
#include "hpai.h"
#include "ip_frame_container.h"

#define KNX_IP_CONNECT_RESPONSE_BODY_LENGTH 0x02

namespace ashprenger::knx {

    class connect_response : public ip_frame_container {
    public:
        // Parses and validates an existing CONNECT_RESPONSE frame.
        explicit connect_response(const std::shared_ptr<ip_frame>& frame)
            : ip_frame_container(frame) {
            validate_service(st_connect_response);
            require(data().size() >=
                        body_offset() + KNX_IP_CONNECT_RESPONSE_BODY_LENGTH,
                    "Truncated CONNECT_RESPONSE");
            channel_offset_ = body_offset();
            status_offset_ = static_cast<uint16_t>(channel_offset_ + 1);
            if (status() == cr_e_no_error) {
                endpoint_.emplace(
                    data(), static_cast<uint16_t>(
                                body_offset() + KNX_IP_CONNECT_RESPONSE_BODY_LENGTH));
                crd_.emplace(data(), endpoint_->next_offset());
                require(crd_->next_offset() == data().size(),
                        "Trailing bytes in CONNECT_RESPONSE");
            } else {
                require(data().size() ==
                            body_offset() + KNX_IP_CONNECT_RESPONSE_BODY_LENGTH,
                        "CONNECT_RESPONSE with error must not contain HPAI/CRD");
            }
        }

        // Builds a CONNECT_RESPONSE. On success a Route Back UDP HPAI and an
        // empty CRD of the requested connection type are preallocated; fill
        // them via get_hpai() and get_crd().
        connect_response(const t_connection type, const uint8_t channel,
                         const t_connection_error status)
            : ip_frame_container(body_length(type, status), st_connect_response) {
            channel_offset_ = body_offset();
            status_offset_ = static_cast<uint16_t>(channel_offset_ + 1);
            channel_id(channel);
            this->status(status);
            if (status == cr_e_no_error) {
                endpoint_.emplace(
                    data(),
                    static_cast<uint16_t>(
                        body_offset() + KNX_IP_CONNECT_RESPONSE_BODY_LENGTH),
                    ipv4_udp, 0, 0);
                crd_.emplace(data(), endpoint_->next_offset(), type);
            }
        }

        // Convenience overload with a TUNNEL_CONNECTION default.
        connect_response(const uint8_t channel, const t_connection_error status,
                         const t_connection type = tunnel_connection)
            : connect_response(type, channel, status) {}

        // Communication Channel ID.
        [[nodiscard]] uint8_t channel_id() const { return data()[channel_offset_]; }

        // Response status code.
        [[nodiscard]] t_connection_error status() const {
            return static_cast<t_connection_error>(data()[status_offset_]);
        }

        void channel_id(const uint8_t id) { data()[channel_offset_] = id; }
        void status(const t_connection_error status) {
            data()[status_offset_] = static_cast<uint8_t>(status);
        }

        // True only for successful responses (status == cr_e_no_error).
        [[nodiscard]] bool has_endpoint() const { return endpoint_.has_value(); }
        [[nodiscard]] bool has_crd() const { return crd_.has_value(); }

        // Access to the server data endpoint and CRD (successful responses).
        hpai& get_hpai() { return *endpoint_; }
        const hpai& get_hpai() const { return *endpoint_; }
        crd& get_crd() { return *crd_; }
        const crd& get_crd() const { return *crd_; }

    private:
        static uint16_t body_length(const t_connection type,
                                    const t_connection_error status) {
            if (status != cr_e_no_error) return KNX_IP_CONNECT_RESPONSE_BODY_LENGTH;
            return static_cast<uint16_t>(KNX_IP_CONNECT_RESPONSE_BODY_LENGTH +
                                         hpai::default_length() +
                                         crd::default_length(type));
        }

        uint16_t channel_offset_ = 0;
        uint16_t status_offset_ = 0;
        std::optional<hpai> endpoint_;
        std::optional<crd> crd_;
    };

} // namespace ashprenger::knx

#endif // KNX_CONNECT_RESPONSE_H

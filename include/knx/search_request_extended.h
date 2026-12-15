// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// search_request_extended.h
//
// SEARCH_REQUEST_EXTENDED frame (Core 7.6.3, service type 0x020B).
//
// Body: HPAI of the client's discovery endpoint (UDP only) followed by zero
// or more Search Request Parameter (SRP) blocks.
//

#ifndef KNX_SEARCH_REQUEST_EXTENDED_H
#define KNX_SEARCH_REQUEST_EXTENDED_H

#include <vector>

#include "hpai.h"
#include "ip_frame_container.h"
#include "srp.h"

namespace ashprenger::knx {

    class search_request_extended : public ip_frame_container {
    public:
        // Parses an existing SEARCH_REQUEST_EXTENDED frame and all SRPs.
        explicit search_request_extended(const std::shared_ptr<ip_frame>& frame)
            : ip_frame_container(frame),
              hpai_(data(), body_offset()) {
            validate_service(st_search_request_ext);
            require(hpai_.protocol() == ipv4_udp,
                    "SEARCH_REQUEST_EXTENDED discovery endpoint must use IPV4_UDP");
            uint16_t offset = hpai_.next_offset();
            const auto end = static_cast<uint16_t>(data().size());
            while (offset < end) {
                srps_.emplace_back(data(), offset);
                offset = srps_.back().next_offset();
            }
            require(offset == end, "Invalid SRP list in SEARCH_REQUEST_EXTENDED");
        }

        // Access to the discovery endpoint HPAI.
        hpai& get_hpai() { return hpai_; }
        const hpai& get_hpai() const { return hpai_; }

        // Number of SRP blocks in the request.
        [[nodiscard]] std::size_t srp_count() const { return srps_.size(); }

        // Mutable access to an SRP by index.
        [[nodiscard]] srp& get_srp(const std::size_t index) {
            require(index < srps_.size(), "SRP index out of range");
            return srps_[index];
        }

        // Const access to an SRP by index.
        [[nodiscard]] const srp& get_srp(const std::size_t index) const {
            require(index < srps_.size(), "SRP index out of range");
            return srps_[index];
        }

    private:
        hpai hpai_;
        std::vector<srp> srps_;
    };

} // namespace ashprenger::knx

#endif // KNX_SEARCH_REQUEST_EXTENDED_H

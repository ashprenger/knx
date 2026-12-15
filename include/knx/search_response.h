// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// search_response.h
//
// SEARCH_RESPONSE frame (Core 7.6.2, service type 0x0202).
//
// Body: HPAI of the server's control endpoint (always UDP, never Route Back)
// followed by at least a Device Information DIB and a Supported Service
// Families DIB. Additional DIBs are permitted.
//

#ifndef KNX_SEARCH_RESPONSE_H
#define KNX_SEARCH_RESPONSE_H

#include <optional>
#include <vector>

#include "dib.h"
#include "hpai.h"
#include "ip_frame_container.h"

namespace ashprenger::knx {

    class search_response : public ip_frame_container {
    public:
        // Parses and validates a SEARCH_RESPONSE frame.
        explicit search_response(const std::shared_ptr<ip_frame>& frame)
            : ip_frame_container(frame),
              hpai_(data(), body_offset()) {
            validate_service(st_search_response);
            require(hpai_.protocol() == ipv4_udp,
                    "SEARCH_RESPONSE control endpoint must use IPV4_UDP");
            require(!hpai_.is_route_back(),
                    "SEARCH_RESPONSE control endpoint cannot be Route Back");
            parse_dib_list(data(), hpai_.next_offset(),
                           static_cast<uint16_t>(data().size()), dibs_);
            require(find_dib_ptr(t_dib_type::device_info) != nullptr,
                    "SEARCH_RESPONSE missing Device Information DIB");
            require(find_dib_ptr(t_dib_type::supp_svc_families) != nullptr,
                    "SEARCH_RESPONSE missing Supported Service Families DIB");
        }

        // Access to the server control endpoint HPAI.
        hpai& get_hpai() { return hpai_; }
        const hpai& get_hpai() const { return hpai_; }

        // Number of DIBs in the response.
        [[nodiscard]] std::size_t dib_count() const { return dibs_.size(); }

        // Generic access to a DIB by index.
        [[nodiscard]] const dib& get_dib(const std::size_t index) const {
            require(index < dibs_.size(), "DIB index out of range");
            return dibs_[index];
        }

        // Typed accessors for the mandatory DIBs.
        [[nodiscard]] std::optional<device_info_dib> device_info() const {
            const dib* d = find_dib_ptr(t_dib_type::device_info);
            if (!d) return std::nullopt;
            return device_info_dib(data(), d->offset());
        }

        [[nodiscard]] std::optional<supported_service_families_dib> service_families() const {
            const dib* d = find_dib_ptr(t_dib_type::supp_svc_families);
            if (!d) return std::nullopt;
            return supported_service_families_dib(data(), d->offset());
        }

    private:
        const dib* find_dib_ptr(const t_dib_type type) const {
            for (const auto& block : dibs_) {
                if (block.type() == type) return &block;
            }
            return nullptr;
        }

        hpai hpai_;
        std::vector<dib> dibs_;
    };

} // namespace ashprenger::knx

#endif // KNX_SEARCH_RESPONSE_H

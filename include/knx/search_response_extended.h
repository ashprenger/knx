// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// search_response_extended.h
//
// SEARCH_RESPONSE_EXTENDED frame (Core 7.6.4, service type 0x020C).
//
// Body: HPAI of the server's control endpoint (UDP, not Route Back) followed
// by a list of DIBs. Unlike the basic response, each DIB type may appear at
// most once, and additional DIBs such as Extended Device Information and
// Tunnelling Information may be requested through SRPs.
//

#ifndef KNX_SEARCH_RESPONSE_EXTENDED_H
#define KNX_SEARCH_RESPONSE_EXTENDED_H

#include <optional>
#include <vector>

#include "dib.h"
#include "hpai.h"
#include "ip_frame_container.h"

namespace ashprenger::knx {

    class search_response_extended : public ip_frame_container {
    public:
        // Parses and validates a SEARCH_RESPONSE_EXTENDED frame.
        explicit search_response_extended(const std::shared_ptr<ip_frame>& frame)
            : ip_frame_container(frame),
              hpai_(data(), body_offset()) {
            validate_service(st_search_response_ext);
            require(hpai_.protocol() == ipv4_udp,
                    "SEARCH_RESPONSE_EXTENDED control endpoint must use IPV4_UDP");
            require(!hpai_.is_route_back(),
                    "SEARCH_RESPONSE_EXTENDED control endpoint cannot be Route Back");
            parse_dib_list(data(), hpai_.next_offset(),
                           static_cast<uint16_t>(data().size()), dibs_);
            // Each DIB type shall be present only once (Core 7.6.4.1).
            for (std::size_t i = 0; i < dibs_.size(); ++i) {
                for (std::size_t j = i + 1; j < dibs_.size(); ++j) {
                    require(dibs_[i].type_code() != dibs_[j].type_code(),
                            "Duplicate DIB in SEARCH_RESPONSE_EXTENDED");
                }
            }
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

        // Typed accessors for the DIBs commonly returned in extended responses.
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

        [[nodiscard]] std::optional<extended_device_info_dib> extended_device_info() const {
            const dib* d = find_dib_ptr(t_dib_type::extended_device_info);
            if (!d) return std::nullopt;
            return extended_device_info_dib(data(), d->offset());
        }

        [[nodiscard]] std::optional<tunneling_info_dib> tunneling_info() const {
            const dib* d = find_dib_ptr(t_dib_type::tunneling_info);
            if (!d) return std::nullopt;
            return tunneling_info_dib(data(), d->offset());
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

#endif // KNX_SEARCH_RESPONSE_EXTENDED_H

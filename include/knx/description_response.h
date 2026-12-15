// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// description_response.h
//
// DESCRIPTION_RESPONSE frame (Core 7.7.2, service type 0x0204).
//
// Body: a list of DIBs. A valid response always contains a Device Information
// DIB and a Supported Service Families DIB; optional DIBs (IP config, KNX
// addresses, manufacturer data, etc.) may follow in any order.
//

#ifndef KNX_DESCRIPTION_RESPONSE_H
#define KNX_DESCRIPTION_RESPONSE_H

#include <optional>
#include <vector>

#include "dib.h"
#include "ip_frame_container.h"

namespace ashprenger::knx {

    class description_response : public ip_frame_container {
    public:
        // Parses and validates a DESCRIPTION_RESPONSE frame.
        explicit description_response(const std::shared_ptr<ip_frame>& frame)
            : ip_frame_container(frame) {
            validate_service(st_description_response);
            parse_dib_list(data(), body_offset(),
                           static_cast<uint16_t>(data().size()), dibs_);
            require(find_dib_ptr(t_dib_type::device_info) != nullptr,
                    "DESCRIPTION_RESPONSE missing Device Information DIB");
            require(find_dib_ptr(t_dib_type::supp_svc_families) != nullptr,
                    "DESCRIPTION_RESPONSE missing Supported Service Families DIB");
        }

        // Number of DIBs in the response.
        [[nodiscard]] std::size_t dib_count() const { return dibs_.size(); }

        // Generic access to a DIB by index.
        [[nodiscard]] const dib& get_dib(const std::size_t index) const {
            require(index < dibs_.size(), "DIB index out of range");
            return dibs_[index];
        }

        // Typed accessors for common DIBs.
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

        [[nodiscard]] std::optional<manufacturer_data_dib> manufacturer_data() const {
            const dib* d = find_dib_ptr(t_dib_type::manufacturer_data);
            if (!d) return std::nullopt;
            return manufacturer_data_dib(data(), d->offset());
        }

        // Returns the first DIB of a given type, or nullptr if absent.
        [[nodiscard]] const dib* find_dib(const t_dib_type type) const {
            return find_dib_ptr(type);
        }

    private:
        const dib* find_dib_ptr(const t_dib_type type) const {
            for (const auto& block : dibs_) {
                if (block.type() == type) return &block;
            }
            return nullptr;
        }

        std::vector<dib> dibs_;
    };

} // namespace ashprenger::knx

#endif // KNX_DESCRIPTION_RESPONSE_H

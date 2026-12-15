// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// srp.h
//
// Search Request Parameter (SRP) block (Core 7.6.3.3).
//
// Wire layout:
//   [0] Structure Length (includes the two header octets)
//   [1] bit 7 = Mandatory (M) flag, bits 6..0 = Type Code
//   [2..] Type-specific data
//

#ifndef KNX_SRP_H
#define KNX_SRP_H

#include <array>
#include <span>
#include <vector>

#include "knx_types.h"
#include "substruct.h"

namespace ashprenger::knx {

    class srp : public substruct {
    public:
        // Parses and validates an SRP block at `offset`.
        explicit srp(std::vector<uint8_t>& data, const uint16_t offset)
            : substruct(data, offset, read_existing{}) {
            validate();
        }

        // True when bit 7 of the control octet is set.
        [[nodiscard]] bool mandatory() const { return (data_[1] & 0x80u) != 0; }

        // 7-bit SRP type code (bits 6..0 of the control octet).
        [[nodiscard]] uint8_t type_code() const {
            return static_cast<uint8_t>(data_[1] & 0x7Fu);
        }

        // Typed SRP type.
        [[nodiscard]] t_srp_type type() const {
            return static_cast<t_srp_type>(type_code());
        }

        // Raw type-specific payload (all octets after the header).
        [[nodiscard]] std::span<uint8_t> data() const { return data_.subspan(2); }

        // MAC address for Select By MAC Address SRP (6 octets).
        [[nodiscard]] std::array<uint8_t, 6> mac_address() const {
            require(type() == t_srp_type::select_by_mac_address,
                    "SRP is not Select By MAC Address");
            return {data_[2], data_[3], data_[4], data_[5], data_[6], data_[7]};
        }

        // Service family identifier for Select By Service SRP.
        [[nodiscard]] uint8_t service_family_id() const {
            require(type() == t_srp_type::select_by_service,
                    "SRP is not Select By Service");
            return data_[2];
        }

        // Minimum required service family version for Select By Service SRP.
        [[nodiscard]] uint8_t minimum_version() const {
            require(type() == t_srp_type::select_by_service,
                    "SRP is not Select By Service");
            return data_[3];
        }

        // List of requested DIB type codes (including optional 0 padding).
        [[nodiscard]] std::vector<uint8_t> description_types() const {
            require(type() == t_srp_type::request_dibs, "SRP is not Request DIBs");
            return std::vector<uint8_t>(data_.begin() + 2, data_.end());
        }

    private:
        void validate() const {
            require(length() >= 2, "Invalid SRP length");
            switch (type_code()) {
                case static_cast<uint8_t>(t_srp_type::select_by_programming_mode):
                    require(length() == 2,
                            "Invalid Select By Programming Mode SRP length");
                    break;
                case static_cast<uint8_t>(t_srp_type::select_by_mac_address):
                    require(length() == 8, "Invalid Select By MAC Address SRP length");
                    break;
                case static_cast<uint8_t>(t_srp_type::select_by_service):
                    require(length() == 4, "Invalid Select By Service SRP length");
                    break;
                case static_cast<uint8_t>(t_srp_type::request_dibs):
                    require(length() >= 4 && (length() % 2) == 0,
                            "Invalid Request DIBs SRP length");
                    break;
                default:
                    // Unknown/reserved SRPs are valid at the wire level; their
                    // handling is decided by the Mandatory bit on the server.
                    break;
            }
        }
    };

} // namespace ashprenger::knx

#endif // KNX_SRP_H

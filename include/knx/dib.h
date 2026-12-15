// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// dib.h
//
// Description Information Blocks (Core 7.5.4). Every DIB is a length-prefixed
// structure with an even total length:
//   [0]   Structure Length (even, includes these two header octets)
//   [1]   Description Type Code (see t_dib_type)
//   [2..] Type-specific payload
//
// Typed DIB classes validate their expected type and fixed length and expose
// named accessors for the individual fields.
//

#ifndef KNX_DIB_H
#define KNX_DIB_H

#include <array>
#include <optional>
#include <string>
#include <vector>

#include "knx_types.h"
#include "substruct.h"

namespace ashprenger::knx {

    // Generic, type-agnostic view over any DIB. Validates the common header
    // rules and the fixed/variable length constraints for known DIB types.
    class dib : public substruct {
    public:
        explicit dib(std::vector<uint8_t>& data, const uint16_t offset)
            : substruct(data, offset, read_existing{}) {
            require(length() >= 2, "Invalid DIB length");
            require((length() % 2) == 0, "DIB structure length must be even");
            require(type_code() != 0xFF, "DIB type 0xFF is not used");
            validate_structure();
        }

        // Raw type code octet.
        [[nodiscard]] uint8_t type_code() const { return data_[1]; }

        // Typed description type code.
        [[nodiscard]] t_dib_type type() const {
            return static_cast<t_dib_type>(data_[1]);
        }

        // Payload after the length and type octets.
        [[nodiscard]] std::span<uint8_t> payload() const { return data_.subspan(2); }

        // True if the DIB has the given type code.
        [[nodiscard]] bool is(const t_dib_type type) const {
            return type_code() == static_cast<uint8_t>(type);
        }

    private:
        // Enforces the mandatory lengths described in Core 7.5.4.
        void validate_structure() const {
            switch (type_code()) {
                case static_cast<uint8_t>(t_dib_type::device_info):
                    require(length() == 54, "Invalid Device Information DIB length");
                    break;
                case static_cast<uint8_t>(t_dib_type::supp_svc_families):
                    require(length() >= 2, "Invalid Supported Service Families DIB length");
                    break;
                case static_cast<uint8_t>(t_dib_type::ip_config):
                    require(length() == 16, "Invalid IP Config DIB length");
                    break;
                case static_cast<uint8_t>(t_dib_type::ip_cur_config):
                    require(length() == 20, "Invalid IP Current Config DIB length");
                    break;
                case static_cast<uint8_t>(t_dib_type::knx_addresses):
                    require(length() >= 4, "Invalid KNX Addresses DIB length");
                    break;
                case static_cast<uint8_t>(t_dib_type::tunneling_info):
                    require(length() >= 4 && ((length() - 4) % 4) == 0,
                            "Invalid Tunnelling Info DIB length");
                    break;
                case static_cast<uint8_t>(t_dib_type::extended_device_info):
                    require(length() >= 8,
                            "Invalid Extended Device Information DIB length");
                    break;
                case static_cast<uint8_t>(t_dib_type::manufacturer_data):
                    require(length() >= 4, "Invalid Manufacturer Data DIB length");
                    break;
                default:
                    // Unknown/reserved DIB types are accepted as generic blocks.
                    break;
            }
        }
    };

    // Device Information DIB (Core 7.5.4.2), fixed length 54 octets.
    //
    // Offsets: [2] KNX medium, [3] device status (bit 0 = programming mode),
    // [4..5] Individual Address, [6..7] project-installation identifier,
    // [8..13] KNX serial number, [14..17] routing multicast address,
    // [18..23] MAC address, [24..53] ISO-8859-1 friendly name (NUL padded).
    class device_info_dib : public dib {
    public:
        explicit device_info_dib(std::vector<uint8_t>& data, const uint16_t offset)
            : dib(data, offset) {
            require(type() == t_dib_type::device_info,
                    "DIB is not Device Information DIB");
        }

        [[nodiscard]] t_knx_medium medium() const {
            return static_cast<t_knx_medium>(data_[2]);
        }
        [[nodiscard]] uint8_t device_status() const { return data_[3]; }
        [[nodiscard]] bool programming_mode() const { return (data_[3] & 0x01u) != 0; }
        [[nodiscard]] uint16_t individual_address() const { return get_word(data_, 4); }
        [[nodiscard]] uint16_t project_installation_id() const { return get_word(data_, 6); }
        [[nodiscard]] std::span<uint8_t> serial_number() const { return data_.subspan(8, 6); }
        [[nodiscard]] uint32_t routing_multicast_address() const { return get_int(data_, 14); }
        [[nodiscard]] std::array<uint8_t, 6> mac_address() const {
            return {data_[18], data_[19], data_[20], data_[21], data_[22], data_[23]};
        }

        // Friendly name as a NUL-terminated ISO-8859-1 string.
        [[nodiscard]] std::string friendly_name() const {
            std::string name;
            for (std::size_t i = 24; i < 54; ++i) {
                if (data_[i] == 0) break;
                name.push_back(static_cast<char>(data_[i]));
            }
            return name;
        }

        // Setters mirror the getters.
        void medium(const t_knx_medium medium) { data_[2] = static_cast<uint8_t>(medium); }
        void device_status(const uint8_t status) { data_[3] = status; }
        void programming_mode(const bool enabled) {
            data_[3] = static_cast<uint8_t>((data_[3] & ~0x01u) |
                                            (enabled ? 0x01u : 0x00u));
        }
        void individual_address(const uint16_t addr) { push_word(data_, 4, addr); }
        void project_installation_id(const uint16_t id) { push_word(data_, 6, id); }
        void routing_multicast_address(const uint32_t addr) { push_int(data_, 14, addr); }
        void friendly_name(const std::string& name) {
            require(name.size() <= 30, "Friendly name too long");
            for (std::size_t i = 0; i < 30; ++i) {
                data_[24 + i] = (i < name.size()) ? static_cast<uint8_t>(name[i]) : 0;
            }
        }
    };

    // Supported Service Families DIB (Core 7.5.4.3).
    // Payload is a list of (Family ID, Version) pairs.
    class supported_service_families_dib : public dib {
    public:
        explicit supported_service_families_dib(std::vector<uint8_t>& data,
                                                 const uint16_t offset)
            : dib(data, offset) {
            require(type() == t_dib_type::supp_svc_families,
                    "DIB is not Supported Service Families DIB");
        }

        [[nodiscard]] std::size_t count() const { return (length() - 2) / 2; }

        [[nodiscard]] uint8_t family_id(const std::size_t index) const {
            require(index < count(), "Service family index out of range");
            return data_[2 + index * 2];
        }

        [[nodiscard]] uint8_t version(const std::size_t index) const {
            require(index < count(), "Service family index out of range");
            return data_[3 + index * 2];
        }

        // Returns the supported version of a family or nullopt if not present.
        [[nodiscard]] std::optional<uint8_t> find_version(const uint8_t family_code) const {
            for (std::size_t i = 0; i < count(); ++i) {
                if (family_id(i) == family_code) return version(i);
            }
            return std::nullopt;
        }

        // True if the device supports the family at least at min_version.
        [[nodiscard]] bool supports(const t_service_family family,
                                    const uint8_t min_version = 1) const {
            const auto v = find_version(static_cast<uint8_t>(family));
            return v.has_value() && *v >= min_version;
        }
    };

    // IP Config DIB (Core 7.5.4.4), fixed length 16 octets.
    class ip_config_dib : public dib {
    public:
        explicit ip_config_dib(std::vector<uint8_t>& data, const uint16_t offset)
            : dib(data, offset) {
            require(type() == t_dib_type::ip_config, "DIB is not IP Config DIB");
        }

        [[nodiscard]] uint32_t ip_address() const { return get_int(data_, 2); }
        [[nodiscard]] uint32_t subnet_mask() const { return get_int(data_, 6); }
        [[nodiscard]] uint32_t default_gateway() const { return get_int(data_, 10); }
        [[nodiscard]] uint8_t ip_capabilities() const { return data_[14]; }
        [[nodiscard]] uint8_t ip_assignment_method() const { return data_[15]; }
    };

    // IP Current Config DIB (Core 7.5.4.5), fixed length 20 octets.
    class ip_current_config_dib : public dib {
    public:
        explicit ip_current_config_dib(std::vector<uint8_t>& data, const uint16_t offset)
            : dib(data, offset) {
            require(type() == t_dib_type::ip_cur_config,
                    "DIB is not IP Current Config DIB");
        }

        [[nodiscard]] uint32_t current_ip_address() const { return get_int(data_, 2); }
        [[nodiscard]] uint32_t current_subnet_mask() const { return get_int(data_, 6); }
        [[nodiscard]] uint32_t current_default_gateway() const { return get_int(data_, 10); }
        [[nodiscard]] uint32_t dhcp_server() const { return get_int(data_, 14); }
        [[nodiscard]] uint8_t ip_assignment_method() const { return data_[18]; }
        [[nodiscard]] uint8_t reserved() const { return data_[19]; }
    };

    // KNX Addresses DIB (Core 7.5.4.6): a list of 2-octet Individual Addresses.
    class knx_addresses_dib : public dib {
    public:
        explicit knx_addresses_dib(std::vector<uint8_t>& data, const uint16_t offset)
            : dib(data, offset) {
            require(type() == t_dib_type::knx_addresses,
                    "DIB is not KNX Addresses DIB");
        }

        [[nodiscard]] std::size_t address_count() const { return (length() - 2) / 2; }

        [[nodiscard]] uint16_t address(const std::size_t index) const {
            require(index < address_count(), "KNX address index out of range");
            return get_word(data_, static_cast<uint16_t>(2 + index * 2));
        }
    };

    // Tunnelling Information DIB (Core 7.5.4.8).
    // Layout: [2..3] max APDU length for bus access, followed by 4-octet slots.
    class tunneling_info_dib : public dib {
    public:
        // Decoded 4-octet tunnelling slot.
        struct slot {
            uint16_t individual_address; // assigned Individual Address
            uint16_t status;             // bit 2 = usable, bit 1 = authorised, bit 0 = free

            [[nodiscard]] bool usable() const { return (status & 0x0004u) != 0; }
            [[nodiscard]] bool authorised() const { return (status & 0x0002u) != 0; }
            [[nodiscard]] bool free() const { return (status & 0x0001u) != 0; }
            [[nodiscard]] uint16_t reserved() const {
                return static_cast<uint16_t>(status & 0xFFF8u);
            }
        };

        explicit tunneling_info_dib(std::vector<uint8_t>& data, const uint16_t offset)
            : dib(data, offset) {
            require(type() == t_dib_type::tunneling_info,
                    "DIB is not Tunnelling Information DIB");
        }

        [[nodiscard]] uint16_t apdu_length() const { return get_word(data_, 2); }
        [[nodiscard]] std::size_t slot_count() const { return (length() - 4) / 4; }

        [[nodiscard]] slot get_slot(const std::size_t index) const {
            require(index < slot_count(), "Tunnelling slot index out of range");
            const uint16_t off = static_cast<uint16_t>(4 + index * 4);
            return slot{
                get_word(data_, off),
                get_word(data_, static_cast<uint16_t>(off + 2))
            };
        }
    };

    // Extended Device Information DIB (Core 7.5.4.9).
    class extended_device_info_dib : public dib {
    public:
        explicit extended_device_info_dib(std::vector<uint8_t>& data,
                                           const uint16_t offset)
            : dib(data, offset) {
            require(type() == t_dib_type::extended_device_info,
                    "DIB is not Extended Device Information DIB");
        }

        [[nodiscard]] uint8_t medium_status() const { return data_[2]; }
        [[nodiscard]] uint8_t reserved() const { return data_[3]; }
        [[nodiscard]] uint16_t max_local_apdu_length() const { return get_word(data_, 4); }
        [[nodiscard]] uint16_t device_descriptor_type_0() const { return get_word(data_, 6); }
    };

    // Manufacturer Data DIB (Core 7.5.4.7): Manufacturer ID + opaque data.
    class manufacturer_data_dib : public dib {
    public:
        explicit manufacturer_data_dib(std::vector<uint8_t>& data, const uint16_t offset)
            : dib(data, offset) {
            require(type() == t_dib_type::manufacturer_data,
                    "DIB is not Manufacturer Data DIB");
        }

        [[nodiscard]] uint16_t manufacturer_id() const { return get_word(data_, 2); }
        [[nodiscard]] std::span<uint8_t> data() const { return data_.subspan(4); }
    };

    // Parses a sequence of concatenated DIBs from [start, end) into out.
    // Throws parse_error if any DIB is malformed or crosses the region bound.
    inline void parse_dib_list(std::vector<uint8_t>& data, const uint16_t start,
                               const uint16_t end, std::vector<dib>& out) {
        require(start <= end && end <= data.size(), "Invalid DIB range");
        uint16_t offset = start;
        while (offset < end) {
            require(offset < end, "Truncated DIB list");
            dib block(data, offset);
            require(block.next_offset() <= end,
                    "DIB exceeds KNXnet/IP frame body");
            out.push_back(block);
            offset = block.next_offset();
        }
        require(offset == end, "DIB list length mismatch");
    }

} // namespace ashprenger::knx

#endif // KNX_DIB_H

// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// cri.h
//
// Connection Request Information (Core 7.5.2, Tunnelling 5.4.3).
//
// Basic CRI (4 octets):
//   [0] Structure Length = 0x04
//   [1] Connection Type (e.g. tunnel_connection = 0x04)
//   [2] KNX Layer (tl_data = 0x02, tl_raw = 0x04, tl_busmonitoring = 0x80)
//   [3] Reserved = 0x00
//
// Extended CRI (6 octets) adds a 2-octet KNX Individual Address at [4..5].
//

#ifndef KNX_CRI_H
#define KNX_CRI_H

#include "knx_types.h"
#include "substruct.h"

#define KNX_IP_CRI_LENGTH 0x4
#define KNX_IP_CRI_EXTENDED_LENGTH 0x6

namespace ashprenger::knx {

    class cri : public substruct {
    public:
        // Parses and validates an existing CRI structure.
        explicit cri(std::vector<uint8_t>& data, const uint16_t offset)
            : substruct(data, offset, read_existing{}) {
            validate();
        }

        // Builds a Basic CRI (4 octets).
        cri(std::vector<uint8_t>& data, const uint16_t offset,
            const t_connection type, const t_tunneling_layer layer)
            : substruct(data, offset, KNX_IP_CRI_LENGTH) {
            data_[1] = 0;
            data_[2] = 0;
            data_[3] = 0;
            this->type(type);
            this->layer(layer);
            validate();
        }

        // Builds an Extended CRI (6 octets) requesting a Tunnelling IA.
        cri(std::vector<uint8_t>& data, const uint16_t offset,
            const t_connection type, const t_tunneling_layer layer,
            const uint16_t individual_address)
            : substruct(data, offset, KNX_IP_CRI_EXTENDED_LENGTH) {
            data_[1] = 0;
            data_[2] = 0;
            data_[3] = 0;
            data_[4] = 0;
            data_[5] = 0;
            this->type(type);
            this->layer(layer);
            this->individual_address(individual_address);
            validate();
        }

        // Default Basic CRI length.
        [[nodiscard]] static constexpr uint8_t default_length() { return KNX_IP_CRI_LENGTH; }

        // Kept for API symmetry with crd; Basic CRI is used for every type.
        [[nodiscard]] static constexpr uint8_t default_length(const t_connection type) {
            (void)type;
            return KNX_IP_CRI_LENGTH;
        }

        // Connection type requested by the client.
        [[nodiscard]] t_connection type() const { return data_[1]; }

        // Requested tunnelling layer (valid for tunnel_connection).
        [[nodiscard]] t_tunneling_layer layer() const { return data_[2]; }

        // True for a 6-octet Extended CRI.
        [[nodiscard]] bool is_extended() const {
            return length() >= KNX_IP_CRI_EXTENDED_LENGTH;
        }

        // Requested Individual Address of an Extended CRI.
        [[nodiscard]] uint16_t individual_address() const {
            require(is_extended(), "Basic CRI has no Individual Address");
            return get_word(data_, 4);
        }

        // Setters for the CRI fields.
        void type(const t_connection type) { data_[1] = type; }
        void layer(const t_tunneling_layer layer) { data_[2] = layer; }
        void individual_address(const uint16_t addr) {
            require(is_extended(), "Basic CRI has no Individual Address");
            push_word(data_, 4, addr);
        }

    private:
        void validate() const {
            require(length() >= 2, "Invalid CRI structure length");
            if (type() == tunnel_connection) {
                require(length() == KNX_IP_CRI_LENGTH ||
                            length() == KNX_IP_CRI_EXTENDED_LENGTH,
                        "Invalid Tunnelling CRI length");
                const t_tunneling_layer knx_layer = layer();
                require(knx_layer == tl_data || knx_layer == tl_raw ||
                            knx_layer == tl_busmonitoring,
                        "Invalid Tunnelling layer in CRI");
            }
        }
    };

} // namespace ashprenger::knx

#endif // KNX_CRI_H

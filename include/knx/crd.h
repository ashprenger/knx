// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// crd.h
//
// Connection Response Data Block (Core 7.5.3, Tunnelling 5.4.4).
//
// For TUNNEL_CONNECTION (4 octets):
//   [0] Structure Length = 0x04
//   [1] Connection Type = 0x04
//   [2..3] KNX Individual Address assigned to this tunnel
//
// For all other connection types the CRD is 2 octets: length + type.
//

#ifndef KNX_CRD_H
#define KNX_CRD_H

#include "knx_types.h"
#include "substruct.h"

#define KNX_IP_CRD_TUNNEL_CONNECTION_LENGTH 0x4
#define KNX_IP_CRD_OTHER_CONNECTION_LENGTH 0x2

namespace ashprenger::knx {

    class crd : public substruct {
    public:
        // Parses and validates an existing CRD structure.
        explicit crd(std::vector<uint8_t>& data, const uint16_t offset)
            : substruct(data, offset, read_existing{}) {
            validate();
        }

        // Builds a CRD for the given connection type.
        crd(std::vector<uint8_t>& data, const uint16_t offset, const t_connection type)
            : substruct(data, offset, default_length(type)) {
            this->type(type);
            for (uint16_t i = 2; i < length(); ++i) data_[i] = 0;
        }

        // Builds a Tunnelling CRD including the assigned Individual Address.
        crd(std::vector<uint8_t>& data, const uint16_t offset,
            const t_connection type, const uint16_t address)
            : crd(data, offset, type) {
            require(this->type() == tunnel_connection,
                    "Address is only valid for Tunnelling CRD");
            this->address(address);
        }

        // CRD length is type dependent.
        [[nodiscard]] static constexpr uint8_t default_length(const t_connection type) {
            return (type == tunnel_connection) ? KNX_IP_CRD_TUNNEL_CONNECTION_LENGTH
                                               : KNX_IP_CRD_OTHER_CONNECTION_LENGTH;
        }

        // Connection type carried in the CRD.
        [[nodiscard]] t_connection type() const { return data_[1]; }

        // Individual Address assigned to the Tunnelling connection.
        [[nodiscard]] uint16_t address() const {
            require(length() >= KNX_IP_CRD_TUNNEL_CONNECTION_LENGTH,
                    "CRD has no Individual Address");
            return get_word(data_, 2);
        }

        // Setters.
        void type(const t_connection type) { data_[1] = type; }
        void address(const uint16_t value) {
            require(length() >= KNX_IP_CRD_TUNNEL_CONNECTION_LENGTH,
                    "CRD has no Individual Address");
            push_word(data_, 2, value);
        }

    private:
        void validate() const {
            require(length() >= 2, "Invalid CRD structure length");
            require(length() == default_length(data_[1]),
                    "Invalid CRD structure length for connection type");
        }
    };

} // namespace ashprenger::knx

#endif // KNX_CRD_H

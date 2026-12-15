// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// hpai.h
//
// Host Protocol Address Information (Core 7.5.1 and 8.6.2).
//
// Wire layout for IPv4 (8 octets):
//   [0]    Structure Length = 0x08
//   [1]    Host Protocol Code: 0x01 = IPV4_UDP, 0x02 = IPV4_TCP
//   [2..5] IPv4 address (4 octets, network order)
//   [6..7] UDP/TCP port number (2 octets, network order)
//
// An HPAI with all-zero address and port is the special "Route Back"
// encoding. Only Route Back is valid for IPV4_TCP (Core 8.6.2.2).
//

#ifndef KNX_HPAI_H
#define KNX_HPAI_H

#include <array>

#include "knx_types.h"
#include "substruct.h"

#define KNX_IP_HPAI_LENGTH 0x8

namespace ashprenger::knx {

    class hpai : public substruct {
    public:
        // Parses and validates an existing HPAI structure at `offset`.
        explicit hpai(std::vector<uint8_t>& data, const uint16_t offset)
            : substruct(data, offset, read_existing{}) {
            validate();
        }

        // Builds a new HPAI structure in data at `offset`.
        hpai(std::vector<uint8_t>& data, const uint16_t offset,
             const t_ip_protocol protocol, const uint32_t address, const uint16_t port)
            : substruct(data, offset, KNX_IP_HPAI_LENGTH) {
            data_[1] = 0;
            this->protocol(protocol);
            ip_address(address);
            ip_port(port);
        }

        // Fixed HPAI size in octets.
        [[nodiscard]] static constexpr uint8_t default_length() { return KNX_IP_HPAI_LENGTH; }

        // Host protocol code (ipv4_udp or ipv4_tcp).
        [[nodiscard]] t_ip_protocol protocol() const {
            return static_cast<t_ip_protocol>(data_[1]);
        }

        // IPv4 address as a 32-bit big-endian integer value, e.g. 0xC0A8C80C
        // represents 192.168.200.12.
        [[nodiscard]] uint32_t ip_address() const { return get_int(data_, 2); }

        // Transport port number.
        [[nodiscard]] uint16_t ip_port() const { return get_word(data_, 6); }

        // IPv4 address split into its four octets.
        [[nodiscard]] std::array<uint8_t, 4> ip_address_octets() const {
            return {data_[2], data_[3], data_[4], data_[5]};
        }

        // True if both address and port are zero (Route Back encoding).
        [[nodiscard]] bool is_route_back() const {
            return get_int(data_, 2) == 0 && get_word(data_, 6) == 0;
        }

        // Setters for individual HPAI fields.
        void protocol(const t_ip_protocol protocol) {
            data_[1] = static_cast<uint8_t>(protocol);
        }
        void ip_address(const uint32_t address) const { push_int(data_, 2, address); }
        void ip_port(const uint16_t port) const { push_word(data_, 6, port); }

        // Convenience setter accepting the four address octets separately.
        void ip_address_octets(const uint8_t o1, const uint8_t o2,
                               const uint8_t o3, const uint8_t o4) {
            data_[2] = o1;
            data_[3] = o2;
            data_[4] = o3;
            data_[5] = o4;
        }

        // Validates structure length, protocol code, Route Back consistency,
        // and the TCP restriction.
        void validate() const {
            require(length() == KNX_IP_HPAI_LENGTH, "Invalid HPAI structure length");
            const t_ip_protocol proto = protocol();
            require(proto == ipv4_udp || proto == ipv4_tcp,
                    "Unsupported HPAI host protocol");
            const bool address_zero = get_int(data_, 2) == 0;
            const bool port_zero = get_word(data_, 6) == 0;
            require(address_zero == port_zero,
                    "Invalid HPAI: only IP address or port is zero");
            if (proto == ipv4_tcp) {
                require(address_zero && port_zero,
                        "IPV4_TCP HPAI is only allowed in Route Back encoding");
            }
        }
    };

} // namespace ashprenger::knx

#endif // KNX_HPAI_H

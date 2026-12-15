// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// ip_header.h
//
// Common KNXnet/IP frame header (Core 2.3 and 7.1).
//
// Wire layout (6 octets):
//   [0]    Header Length = 0x06 (KNX_IP_HEADER_LENGTH)
//   [1]    Protocol Version = 0x10 (KNXnet/IP 1.0, BCD encoded)
//   [2..3] Service Type Identifier (big endian, see t_service)
//   [4..5] Total Length of the complete KNXnet/IP frame (big endian)
//

#ifndef KNX_IP_HEADER_H
#define KNX_IP_HEADER_H

#include "knx_types.h"
#include "substruct.h"

#define KNX_IP_HEADER_LENGTH 0x6
#define KNX_PROTOCOL_VERSION_1_0 0x10

namespace ashprenger::knx {

    // KNXnet/IP protocol versions. Only version 1.0 is defined by the standard.
    enum ip_version : uint8_t {
        knx_ip_1_0 = KNX_PROTOCOL_VERSION_1_0
    };

    // View over the common 6-octet header of a KNXnet/IP frame.
    class ip_header : public substruct {
    public:
        // Parses and validates an existing header at offset 0 of data.
        // Throws parse_error if the length byte, protocol version, or total
        // length field are invalid.
        explicit ip_header(std::vector<uint8_t>& data)
            : substruct(data, 0, read_existing{}) {
            validate_parsed();
        }

        // Initializes a new header in data. data must already be resized to the
        // total frame length because the total length field is written from
        // data.size().
        ip_header(std::vector<uint8_t>& data, const t_service type)
            : substruct(data, 0, KNX_IP_HEADER_LENGTH) {
            protocol_version(knx_ip_1_0);
            this->type(type);
            ip_frame_length(static_cast<uint16_t>(data.size()));
        }

        // Fixed size of a KNXnet/IP 1.0 header in octets.
        [[nodiscard]] static constexpr uint8_t default_length() { return KNX_IP_HEADER_LENGTH; }

        // Protocol version octet (BCD, 0x10 for KNXnet/IP 1.0).
        [[nodiscard]] ip_version protocol_version() const {
            return static_cast<ip_version>(data_[1]);
        }

        // Service type identifier (0x0201 .. 0x0532, see t_service).
        [[nodiscard]] t_service type() const {
            return static_cast<t_service>(get_word(data_, 2));
        }

        // Total frame length including the 6-octet header.
        [[nodiscard]] uint16_t ip_frame_length() const { return get_word(data_, 4); }

        // Setter for the protocol version field.
        void protocol_version(const ip_version version) {
            data_[1] = static_cast<uint8_t>(version);
        }

        // Setter for the service type identifier.
        void type(const t_service type) const {
            push_word(data_, 2, static_cast<uint16_t>(type));
        }

        // Setter for the total frame length field.
        void ip_frame_length(const uint16_t length) const { push_word(data_, 4, length); }

    private:
        void validate_parsed() const {
            require(length() == KNX_IP_HEADER_LENGTH, "Invalid KNXnet/IP header length");
            require(protocol_version() == knx_ip_1_0,
                    "Unsupported KNXnet/IP protocol version");
            require(ip_frame_length() >= KNX_IP_HEADER_LENGTH,
                    "Invalid KNXnet/IP total length");
        }
    };

} // namespace ashprenger::knx

#endif // KNX_IP_HEADER_H

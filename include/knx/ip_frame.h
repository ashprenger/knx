// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// ip_frame.h
//
// Owning representation of a complete KNXnet/IP frame: a common header
// followed by a service-specific body (Core 2.2). The frame owns its byte
// buffer; all service frame classes are lightweight views over this buffer.
//

#ifndef KNX_IP_FRAME_H
#define KNX_IP_FRAME_H

#include <memory>
#include <vector>

#include "ip_header.h"

namespace ashprenger::knx {

    class ip_frame {
    public:
        // Parses a frame from raw bytes. Validates the common header and checks
        // that the header's Total Length equals data.size().
        explicit ip_frame(const std::vector<uint8_t>& data)
            : data_(data),
              ip_header_(std::make_unique<ip_header>(data_)) {
            validate_parsed();
        }

        // Parses a frame from a span (copies input bytes).
        explicit ip_frame(const std::span<const uint8_t>& data)
            : ip_frame(std::vector<uint8_t>(data.begin(), data.end())) {}

        // Allocates a new frame with an empty body of `length` octets and
        // initializes the header for the given service type.
        ip_frame(const uint16_t length, const t_service type)
            : data_(static_cast<std::size_t>(ip_header::default_length()) + length),
              ip_header_(std::make_unique<ip_header>(data_, type)) {
            require(static_cast<std::size_t>(ip_header::default_length()) + length <= 0xFFFF,
                    "KNXnet/IP frame too long");
        }

        // Copy constructor re-parses the header over the copied buffer so the
        // header view never points into another frame's storage.
        ip_frame(const ip_frame& other)
            : data_(other.data_),
              ip_header_(std::make_unique<ip_header>(data_)) {}

        // Move constructor transfers the vector buffer and the header view.
        ip_frame(ip_frame&& other) noexcept
            : data_(std::move(other.data_)),
              ip_header_(std::move(other.ip_header_)) {}

        ip_frame& operator=(const ip_frame& other) {
            if (this != &other) {
                data_ = other.data_;
                ip_header_ = std::make_unique<ip_header>(data_);
            }
            return *this;
        }

        ip_frame& operator=(ip_frame&& other) noexcept {
            if (this != &other) {
                data_ = std::move(other.data_);
                ip_header_ = std::move(other.ip_header_);
            }
            return *this;
        }

        virtual ~ip_frame() = default;

        // Mutable access to the header view.
        [[nodiscard]] ip_header& get_ip_header() const { return *ip_header_; }

        // Mutable access to the raw frame bytes.
        [[nodiscard]] std::vector<uint8_t>& data() { return data_; }

        // Const access to the raw frame bytes.
        [[nodiscard]] const std::vector<uint8_t>& data() const { return data_; }

    private:
        void validate_parsed() const {
            require(ip_header_->ip_frame_length() == data_.size(),
                    "KNXnet/IP total length does not match frame size");
        }

        std::vector<uint8_t> data_;         // complete frame bytes
        std::unique_ptr<ip_header> ip_header_; // view over the first 6 octets
    };

} // namespace ashprenger::knx

#endif // KNX_IP_FRAME_H

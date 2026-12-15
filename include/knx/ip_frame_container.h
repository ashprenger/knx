// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// ip_frame_container.h
//
// Base class for all typed KNXnet/IP service frames. A container either wraps
// an existing shared ip_frame (parsing mode) or allocates a new one of a given
// body length and service type (building mode). Derived classes place their
// substructure views into the frame buffer in their constructors.
//

#ifndef KNX_IP_FRAME_CONTAINER_H
#define KNX_IP_FRAME_CONTAINER_H

#include <memory>

#include "ip_frame.h"

namespace ashprenger::knx {

    class ip_frame_container {
    public:
        // Wraps an already parsed frame. The frame must not be null.
        explicit ip_frame_container(const std::shared_ptr<ip_frame>& frame)
            : ip_frame_(frame) {
            require(ip_frame_ != nullptr, "Null KNXnet/IP frame");
        }

        // Allocates a new frame with a body of `length` octets.
        ip_frame_container(const uint16_t length, const t_service type)
            : ip_frame_(std::make_shared<ip_frame>(length, type)) {}

        virtual ~ip_frame_container() = default;

        // Access to the frame header.
        [[nodiscard]] ip_header& header() const { return ip_frame_->get_ip_header(); }

        // Access to the raw frame bytes.
        [[nodiscard]] std::vector<uint8_t>& data() const { return ip_frame_->data(); }

        // Shared ownership handle of the underlying frame.
        [[nodiscard]] const std::shared_ptr<ip_frame>& frame() const { return ip_frame_; }

    protected:
        // Verifies that the frame carries the expected KNXnet/IP service type.
        void validate_service(const t_service expected) const {
            require(header().type() == expected, "Unexpected KNXnet/IP service type");
        }

        // Verifies that the body length is exactly `expected` octets.
        void validate_body_size(const std::size_t expected) const {
            const auto header_len = header().length();
            require(data().size() >= header_len, "Truncated KNXnet/IP frame");
            require(data().size() - header_len == expected,
                    "Invalid KNXnet/IP body length");
        }

        // Offset of the first octet of the service body.
        [[nodiscard]] uint16_t body_offset() const { return header().next_offset(); }

        std::shared_ptr<ip_frame> ip_frame_;
    };

} // namespace ashprenger::knx

#endif // KNX_IP_FRAME_CONTAINER_H

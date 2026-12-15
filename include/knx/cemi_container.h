// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// cemi_container.h
//
// Owning container for a cEMI frame buffer with a cemi_frame view over it.
// Convenient for parsing standalone cEMI frames and for constructing new
// L_Data.req frames whose buffer is filled by cemi_data_req.
//
// Copy and move operations rebuild the view so its span always references
// the container's own vector storage.
//

#ifndef KNX_CEMI_CONTAINER_H
#define KNX_CEMI_CONTAINER_H

#include <cstdint>
#include <span>
#include <vector>

#include "cemi_frame.h"

// Base size used when allocating an empty L_Data.req frame:
// MC + AddIL + Ctrl1 + Ctrl2 + SA(2) + DA(2) + L = 9 octets plus the
// minimum 2-octet short APDU, represented as 10 before adding payload bytes.
#define CEMI_FRAME_EMPTY_LENGTH 10

namespace ashprenger::knx {

    class cemi_container {
    public:
        // Parses a copy of an existing cEMI frame.
        explicit cemi_container(const std::vector<uint8_t>& data)
            : data_(data),
              cemi_frame_(data_, 0) {}

        // Parses a copy of a cEMI frame from a span.
        explicit cemi_container(const std::span<uint8_t>& data)
            : data_(data.begin(), data.end()),
              cemi_frame_(data_, 0) {}

        // Allocates an empty L_Data.req with room for `data_length` payload
        // octets in the long APDU form (0 selects the short 6-bit form).
        explicit cemi_container(const uint8_t data_length)
            : data_(make_empty_data(data_length)),
              cemi_frame_(data_, 0) {}

        cemi_container(const cemi_container& other)
            : data_(other.data_),
              cemi_frame_(data_, 0) {}

        cemi_container(cemi_container&& other) noexcept
            : data_(std::move(other.data_)),
              cemi_frame_(data_, 0) {}

        cemi_container& operator=(const cemi_container& other) {
            if (this != &other) {
                data_ = other.data_;
                cemi_frame_ = cemi_frame(data_, 0);
            }
            return *this;
        }

        cemi_container& operator=(cemi_container&& other) noexcept {
            if (this != &other) {
                data_ = std::move(other.data_);
                cemi_frame_ = cemi_frame(data_, 0);
            }
            return *this;
        }

        virtual ~cemi_container() = default;

        // Forwarded cemi_frame accessors.
        [[nodiscard]] t_message_code message_code() const {
            return cemi_frame_.message_code();
        }
        void message_code(const t_message_code value) {
            cemi_frame_.message_code(value);
        }

        [[nodiscard]] uint16_t total_length() const {
            return cemi_frame_.total_length();
        }
        [[nodiscard]] uint8_t data_length() const {
            return cemi_frame_.data_length();
        }

        [[nodiscard]] t_frame_format frame_type() const {
            return cemi_frame_.frame_type();
        }
        void frame_type(const t_frame_format format) {
            cemi_frame_.frame_type(format);
        }

        [[nodiscard]] t_repetition repetition() const {
            return cemi_frame_.repetition();
        }
        void repetition(const t_repetition value) {
            cemi_frame_.repetition(value);
        }

        [[nodiscard]] t_system_broadcast system_broadcast() const {
            return cemi_frame_.system_broadcast();
        }
        void system_broadcast(const t_system_broadcast value) {
            cemi_frame_.system_broadcast(value);
        }

        [[nodiscard]] t_priority priority() const {
            return cemi_frame_.priority();
        }
        void priority(const t_priority value) {
            cemi_frame_.priority(value);
        }

        [[nodiscard]] t_ack_type ack() const { return cemi_frame_.ack(); }
        void ack(const t_ack_type value) { cemi_frame_.ack(value); }

        [[nodiscard]] t_confirm confirm() const { return cemi_frame_.confirm(); }
        void confirm(const t_confirm value) { cemi_frame_.confirm(value); }

        npdu& get_npdu() { return cemi_frame_.get_npdu(); }
        const npdu& get_npdu() const { return cemi_frame_.get_npdu(); }
        tpdu& get_tpdu() { return cemi_frame_.get_tpdu(); }
        const tpdu& get_tpdu() const { return cemi_frame_.get_tpdu(); }
        apdu& get_apdu() { return cemi_frame_.get_apdu(); }
        const apdu& get_apdu() const { return cemi_frame_.get_apdu(); }

        cemi_frame& get_cemi_frame() { return cemi_frame_; }
        const cemi_frame& get_cemi_frame() const { return cemi_frame_; }

        // Owned raw cEMI bytes.
        std::vector<uint8_t>& data() { return data_; }
        const std::vector<uint8_t>& data() const { return data_; }

    private:
        static std::vector<uint8_t> make_empty_data(const uint8_t data_length) {
            const std::size_t size =
                static_cast<std::size_t>(CEMI_FRAME_EMPTY_LENGTH) +
                data_length + 1;
            std::vector<uint8_t> data(size, 0);
            data[0] = static_cast<uint8_t>(l_data_req);
            data[1] = 0; // AddIL
            // L = TPDU length - 1 (first TPCI octet excluded).
            data[8] = static_cast<uint8_t>(1 + data_length);
            return data;
        }

        std::vector<uint8_t> data_;
        cemi_frame cemi_frame_;
    };

} // namespace ashprenger::knx

#endif // KNX_CEMI_CONTAINER_H

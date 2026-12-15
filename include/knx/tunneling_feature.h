// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// tunneling_feature.h
//
// KNXnet/IP Tunnelling v2 Feature services (Tunnelling clause 3 and
// clauses 5.4.8 .. 5.4.11):
//   TUNNELLING_FEATURE_GET      (0x0422)
//   TUNNELLING_FEATURE_RESPONSE (0x0423)
//   TUNNELLING_FEATURE_SET      (0x0424)
//   TUNNELLING_FEATURE_INFO     (0x0425)
//
// All four frames start with a 4-octet Tunnelling connection header,
// followed by a 1-octet Interface Feature Identifier and a 1-octet
// second field (reserved for GET/SET/INFO, return code for RESPONSE).
// SET, RESPONSE and INFO may append a variable-length feature value.
//

#ifndef KNX_TUNNELING_FEATURE_H
#define KNX_TUNNELING_FEATURE_H

#include <span>
#include <vector>

#include "ip_frame_container.h"
#include "tunneling_header.h"

namespace ashprenger::knx {

    // TUNNELLING_FEATURE_GET (0x0422): client requests a feature value.
    class tunneling_feature_get : public ip_frame_container {
    public:
        explicit tunneling_feature_get(const std::shared_ptr<ip_frame>& frame)
            : ip_frame_container(frame), header_(data(), body_offset()) {
            validate_service(st_tunneling_feature_get);
            require(data().size() == header_.next_offset() + 2,
                    "Invalid TUNNELLING_FEATURE_GET length");
        }

        tunneling_feature_get(const uint8_t channel, const uint8_t sequence,
                              const t_interface_feature feature)
            : ip_frame_container(
                  static_cast<uint16_t>(tunneling_header::default_length() + 2),
                  st_tunneling_feature_get),
              header_(data(), body_offset(), channel, sequence, th_e_no_error) {
            data()[header_.next_offset()] = static_cast<uint8_t>(feature);
            data()[header_.next_offset() + 1] = 0;
        }

        tunneling_header& get_tunneling_header() { return header_; }
        const tunneling_header& get_tunneling_header() const { return header_; }
        [[nodiscard]] uint8_t feature_id() const {
            return data()[header_.next_offset()];
        }
        [[nodiscard]] t_interface_feature feature() const {
            return static_cast<t_interface_feature>(feature_id());
        }
        [[nodiscard]] uint8_t reserved() const {
            return data()[header_.next_offset() + 1];
        }

    private:
        tunneling_header header_;
    };

    // TUNNELLING_FEATURE_RESPONSE (0x0423): server returns a feature value.
    class tunneling_feature_response : public ip_frame_container {
    public:
        explicit tunneling_feature_response(const std::shared_ptr<ip_frame>& frame)
            : ip_frame_container(frame), header_(data(), body_offset()) {
            validate_service(st_tunneling_feature_response);
            require(data().size() >= header_.next_offset() + 2,
                    "Invalid TUNNELLING_FEATURE_RESPONSE length");
        }

        tunneling_feature_response(const uint8_t channel, const uint8_t sequence,
                                   const t_interface_feature feature,
                                   const t_return_codes return_code,
                                   const std::vector<uint8_t>& value = {})
            : ip_frame_container(
                  static_cast<uint16_t>(tunneling_header::default_length() + 2 +
                                        value.size()),
                  st_tunneling_feature_response),
              header_(data(), body_offset(), channel, sequence, th_e_no_error) {
            data()[header_.next_offset()] = static_cast<uint8_t>(feature);
            data()[header_.next_offset() + 1] = static_cast<uint8_t>(return_code);
            for (std::size_t i = 0; i < value.size(); ++i) {
                data()[header_.next_offset() + 2 + i] = value[i];
            }
        }

        tunneling_header& get_tunneling_header() { return header_; }
        const tunneling_header& get_tunneling_header() const { return header_; }
        [[nodiscard]] uint8_t feature_id() const {
            return data()[header_.next_offset()];
        }
        [[nodiscard]] t_interface_feature feature() const {
            return static_cast<t_interface_feature>(feature_id());
        }
        [[nodiscard]] t_return_codes return_code() const {
            return static_cast<t_return_codes>(data()[header_.next_offset() + 1]);
        }
        [[nodiscard]] std::span<uint8_t> value() const {
            const std::size_t off = header_.next_offset() + 2;
            return std::span<uint8_t>(data()).subspan(off);
        }

    private:
        tunneling_header header_;
    };

    // TUNNELLING_FEATURE_SET (0x0424): client writes a feature value.
    class tunneling_feature_set : public ip_frame_container {
    public:
        explicit tunneling_feature_set(const std::shared_ptr<ip_frame>& frame)
            : ip_frame_container(frame), header_(data(), body_offset()) {
            validate_service(st_tunneling_feature_set);
            require(data().size() >= header_.next_offset() + 2,
                    "Invalid TUNNELLING_FEATURE_SET length");
        }

        tunneling_feature_set(const uint8_t channel, const uint8_t sequence,
                              const t_interface_feature feature,
                              const std::vector<uint8_t>& value)
            : ip_frame_container(
                  static_cast<uint16_t>(tunneling_header::default_length() + 2 +
                                        value.size()),
                  st_tunneling_feature_set),
              header_(data(), body_offset(), channel, sequence, th_e_no_error) {
            data()[header_.next_offset()] = static_cast<uint8_t>(feature);
            data()[header_.next_offset() + 1] = 0;
            for (std::size_t i = 0; i < value.size(); ++i) {
                data()[header_.next_offset() + 2 + i] = value[i];
            }
        }

        tunneling_header& get_tunneling_header() { return header_; }
        const tunneling_header& get_tunneling_header() const { return header_; }
        [[nodiscard]] uint8_t feature_id() const {
            return data()[header_.next_offset()];
        }
        [[nodiscard]] t_interface_feature feature() const {
            return static_cast<t_interface_feature>(feature_id());
        }
        [[nodiscard]] uint8_t reserved() const {
            return data()[header_.next_offset() + 1];
        }
        [[nodiscard]] std::span<uint8_t> value() const {
            const std::size_t off = header_.next_offset() + 2;
            return std::span<uint8_t>(data()).subspan(off);
        }

    private:
        tunneling_header header_;
    };

    // TUNNELLING_FEATURE_INFO (0x0425): server notifies a feature change.
    class tunneling_feature_info : public ip_frame_container {
    public:
        explicit tunneling_feature_info(const std::shared_ptr<ip_frame>& frame)
            : ip_frame_container(frame), header_(data(), body_offset()) {
            validate_service(st_tunneling_feature_info);
            require(data().size() >= header_.next_offset() + 2,
                    "Invalid TUNNELLING_FEATURE_INFO length");
        }

        tunneling_feature_info(const uint8_t channel, const uint8_t sequence,
                               const t_interface_feature feature,
                               const std::vector<uint8_t>& value)
            : ip_frame_container(
                  static_cast<uint16_t>(tunneling_header::default_length() + 2 +
                                        value.size()),
                  st_tunneling_feature_info),
              header_(data(), body_offset(), channel, sequence, th_e_no_error) {
            data()[header_.next_offset()] = static_cast<uint8_t>(feature);
            data()[header_.next_offset() + 1] = 0;
            for (std::size_t i = 0; i < value.size(); ++i) {
                data()[header_.next_offset() + 2 + i] = value[i];
            }
        }

        tunneling_header& get_tunneling_header() { return header_; }
        const tunneling_header& get_tunneling_header() const { return header_; }
        [[nodiscard]] uint8_t feature_id() const {
            return data()[header_.next_offset()];
        }
        [[nodiscard]] t_interface_feature feature() const {
            return static_cast<t_interface_feature>(feature_id());
        }
        [[nodiscard]] uint8_t reserved() const {
            return data()[header_.next_offset() + 1];
        }
        [[nodiscard]] std::span<uint8_t> value() const {
            const std::size_t off = header_.next_offset() + 2;
            return std::span<uint8_t>(data()).subspan(off);
        }

    private:
        tunneling_header header_;
    };

} // namespace ashprenger::knx

#endif // KNX_TUNNELING_FEATURE_H

// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// cemi_frame.cpp
//
// Implementation of the cEMI frame parser and field accessors (EMI/IMI
// clause 4.1). All offsets are relative to the start of this cEMI frame;
// no bounds-violating access is performed because every layout is checked
// in cemi_frame::initialize().
//

#include "knx/cemi_frame.h"

#include <algorithm>

namespace ashprenger::knx {

    cemi_frame::cemi_frame(std::vector<uint8_t>& data, const uint16_t offset) {
        require(offset < data.size(), "cEMI offset out of range");
        data_ = std::span<uint8_t>(data).subspan(offset);
        initialize();
    }

    cemi_frame::cemi_frame(std::vector<uint8_t>& data, const uint16_t offset,
                           const std::span<const uint8_t> source) {
        require(offset < data.size(), "cEMI offset out of range");
        require(data.size() - offset == source.size(),
                "cEMI source size does not match destination");
        data_ = std::span<uint8_t>(data).subspan(offset, source.size());
        std::ranges::copy(source, data_.begin());
        initialize();
    }

    // For all service families with AddInfo (L_Data, L_Raw, L_Busmon,
    // L_Poll_Data, T_Data) the payload starts right after the AddInfo field.
    uint16_t cemi_frame::payload_start() const {
        return static_cast<uint16_t>(2 + add_info_length_);
    }

    uint16_t cemi_frame::control_offset() const {
        require(is_data_message(), "cEMI message has no L_Data control field");
        return payload_start();
    }

    // Parses Additional Information TLVs from [start, start + len) and
    // verifies that they consume the field exactly and stay sorted by type.
    void cemi_frame::parse_add_info(const uint16_t start, const uint8_t len) {
        const uint16_t end = static_cast<uint16_t>(start + len);
        require(end <= data_.size(),
                "Additional Information exceeds cEMI frame");
        add_info_.clear();
        uint16_t offset = start;
        int previous_type = -1;
        while (offset < end) {
            add_info_block block(data_, offset, end);
            if (previous_type >= 0 && block.type_id() < previous_type) {
                throw parse_error(
                    "Additional Information blocks are not sorted by Type ID");
            }
            previous_type = block.type_id();
            add_info_.push_back(block);
            offset = block.next_offset();
        }
        require(offset == end, "Invalid Additional Information length");
    }

    // Dispatches on the message code, validates the exact layout of the
    // service information field, and creates the corresponding views.
    void cemi_frame::initialize() {
        require(!data_.empty(), "Empty cEMI frame");
        const t_message_code mc = message_code();
        add_info_.clear();
        npdu_.reset();
        tpdu_.reset();

        switch (mc) {
            // -------------------------------------------------------------
            // L_Data.req / .con / .ind
            // Layout after AddInfo:
            //   Ctrl1, Ctrl2, SA(2), DA(2), L(1), TPDU(L + 1)
            // -------------------------------------------------------------
            case l_data_req:
            case l_data_con:
            case l_data_ind: {
                require(data_.size() >= 2, "Truncated cEMI L_Data frame");
                has_add_info_field_ = true;
                add_info_length_ = data_[1];
                parse_add_info(2, add_info_length_);
                const uint16_t base = payload_start();
                require(data_.size() >= static_cast<std::size_t>(base) + 8,
                        "Truncated cEMI L_Data frame");
                const uint8_t l = data_[base + 6];
                require(data_.size() == static_cast<std::size_t>(base) + 8 + l,
                        "cEMI L_Data length field does not match frame size");
                // NPDU view starts at Ctrl2 (base + 1) and extends to the end.
                npdu_.emplace(data_.subspan(base + 1));
                break;
            }

            // -------------------------------------------------------------
            // L_Raw.req / .con / .ind and L_Busmon.ind
            // Layout after AddInfo: raw medium frame data (variable length).
            // -------------------------------------------------------------
            case l_raw_req:
            case l_raw_con:
            case l_raw_ind:
            case l_busmon_ind: {
                require(data_.size() >= 2, "Truncated cEMI raw/busmon frame");
                has_add_info_field_ = true;
                add_info_length_ = data_[1];
                parse_add_info(2, add_info_length_);
                const uint16_t base = payload_start();
                require(base < data_.size(), "cEMI raw/busmon frame has no raw data");
                raw_offset_ = base;
                raw_length_ = static_cast<uint16_t>(data_.size() - base);
                break;
            }

            // -------------------------------------------------------------
            // L_Poll_Data.req / .con
            // Layout after AddInfo: Ctrl1, Ctrl2, SA(2), DA(2), NoS.
            // L_Poll_Data.con appends the poll data bytes.
            // -------------------------------------------------------------
            case l_poll_data_req:
            case l_poll_data_con: {
                require(data_.size() >= 2, "Truncated cEMI L_Poll_Data frame");
                has_add_info_field_ = true;
                add_info_length_ = data_[1];
                parse_add_info(2, add_info_length_);
                const uint16_t base = payload_start();
                require(data_.size() >= static_cast<std::size_t>(base) + 7,
                        "Truncated cEMI L_Poll_Data frame");
                if (mc == l_poll_data_req) {
                    require(data_.size() == static_cast<std::size_t>(base) + 7,
                            "Trailing bytes in L_Poll_Data.req");
                }
                poll_slots_ = data_[base + 6];
                poll_data_offset_ = static_cast<uint16_t>(base + 7);
                poll_data_length_ =
                    static_cast<uint16_t>(data_.size() - poll_data_offset_);
                break;
            }

            // -------------------------------------------------------------
            // T_Data_Individual / T_Data_Connected
            // Layout after AddInfo:
            //   6 reserved octets, L(1), TPDU(L + 1)
            // The reserved field aligns L and TPDU with the L_Data layout.
            // -------------------------------------------------------------
            case t_data_individual_req:
            case t_data_individual_ind:
            case t_data_connected_req:
            case t_data_connected_ind: {
                require(data_.size() >= 2, "Truncated cEMI T_Data frame");
                has_add_info_field_ = true;
                add_info_length_ = data_[1];
                parse_add_info(2, add_info_length_);
                const uint16_t base = payload_start();
                require(data_.size() >= static_cast<std::size_t>(base) + 8,
                        "Truncated cEMI T_Data frame");
                const uint8_t l = data_[base + 6];
                require(data_.size() == static_cast<std::size_t>(base) + 8 + l,
                        "cEMI T_Data length field does not match frame size");
                tpdu_.emplace(data_.subspan(base + 7));
                break;
            }

            // -------------------------------------------------------------
            // M_Reset.req / .ind: message code only, no AddIL/AddInfo.
            // -------------------------------------------------------------
            case m_reset_req:
            case m_reset_ind: {
                has_add_info_field_ = false;
                add_info_length_ = 0;
                require(data_.size() == 1, "Trailing bytes in M_Reset frame");
                break;
            }

            // -------------------------------------------------------------
            // M_PropRead / M_PropWrite / M_PropInfo
            // Layout (no AddIL/AddInfo):
            //   [1..2] Interface Object Type (IOTH, IOTL)
            //   [3]    Object Instance (OI)
            //   [4]    Property ID (PID)
            //   [5..6] packed: bits 15..12 NoE (4 bits), bits 11..0 SIx (12 bits)
            //   [7..]  Data (service dependent)
            // -------------------------------------------------------------
            case m_prop_read_req:
            case m_prop_read_con:
            case m_prop_write_req:
            case m_prop_write_con:
            case m_prop_info_ind: {
                has_add_info_field_ = false;
                add_info_length_ = 0;
                require(data_.size() >= 7, "Truncated cEMI M_Prop frame");
                property_data_offset_ = 7;
                const uint8_t noe = number_of_elements();
                switch (mc) {
                    case m_prop_read_req:
                        require(noe > 0, "M_PropRead.req NoE must be > 0");
                        require(data_.size() == 7,
                                "M_PropRead.req must not contain data");
                        break;
                    case m_prop_write_req:
                        require(noe > 0, "M_PropWrite.req NoE must be > 0");
                        require(data_.size() > 7, "M_PropWrite.req has no data");
                        break;
                    case m_prop_read_con:
                        if (noe == 0) {
                            require(data_.size() == 8,
                                    "Negative M_PropRead.con must contain error code");
                        } else {
                            require(data_.size() > 7,
                                    "Positive M_PropRead.con has no data");
                        }
                        break;
                    case m_prop_write_con:
                        if (noe == 0) {
                            require(data_.size() == 8,
                                    "Negative M_PropWrite.con must contain error code");
                        } else {
                            require(data_.size() == 7,
                                    "Positive M_PropWrite.con must not contain data");
                        }
                        break;
                    case m_prop_info_ind:
                        require(noe > 0, "M_PropInfo.ind NoE must be > 0");
                        require(data_.size() > 7, "M_PropInfo.ind has no data");
                        break;
                    default:
                        break;
                }
                break;
            }
            default:
                throw parse_error("Unsupported cEMI message code");
        }
    }

    t_message_code cemi_frame::message_code() const {
        require(!data_.empty(), "Empty cEMI frame");
        return static_cast<t_message_code>(data_[0]);
    }

    void cemi_frame::message_code(const t_message_code msg_code) {
        require(!data_.empty(), "Empty cEMI frame");
        data_[0] = static_cast<uint8_t>(msg_code);
    }

    uint16_t cemi_frame::total_length() const {
        return static_cast<uint16_t>(data_.size());
    }

    uint8_t cemi_frame::data_length() const {
        if (is_data_message()) return get_npdu().octet_count();
        if (is_t_data_message()) return data_[payload_start() + 6];
        return 0;
    }

    t_frame_format cemi_frame::frame_type() const {
        return static_cast<t_frame_format>(
            data_[control_offset()] & static_cast<uint8_t>(standard_frame));
    }

    void cemi_frame::frame_type(const t_frame_format format) {
        const uint16_t off = control_offset();
        data_[off] = static_cast<uint8_t>(
            (data_[off] & static_cast<uint8_t>(~standard_frame)) |
            static_cast<uint8_t>(format));
    }

    t_repetition cemi_frame::repetition() const {
        return static_cast<t_repetition>(
            data_[control_offset()] & static_cast<uint8_t>(repetition_allowed));
    }

    void cemi_frame::repetition(const t_repetition rep) {
        const uint16_t off = control_offset();
        data_[off] = static_cast<uint8_t>(
            (data_[off] & static_cast<uint8_t>(~repetition_allowed)) |
            static_cast<uint8_t>(rep));
    }

    t_system_broadcast cemi_frame::system_broadcast() const {
        return static_cast<t_system_broadcast>(
            data_[control_offset()] & static_cast<uint8_t>(broadcast));
    }

    void cemi_frame::system_broadcast(const t_system_broadcast value) {
        const uint16_t off = control_offset();
        data_[off] = static_cast<uint8_t>(
            (data_[off] & static_cast<uint8_t>(~broadcast)) |
            static_cast<uint8_t>(value));
    }

    t_priority cemi_frame::priority() const {
        return static_cast<t_priority>(
            data_[control_offset()] & static_cast<uint8_t>(low_priority));
    }

    void cemi_frame::priority(const t_priority value) {
        const uint16_t off = control_offset();
        data_[off] = static_cast<uint8_t>(
            (data_[off] & static_cast<uint8_t>(~low_priority)) |
            static_cast<uint8_t>(value));
    }

    t_ack_type cemi_frame::ack() const {
        return static_cast<t_ack_type>(
            data_[control_offset()] & static_cast<uint8_t>(ack_requested));
    }

    void cemi_frame::ack(const t_ack_type value) {
        const uint16_t off = control_offset();
        data_[off] = static_cast<uint8_t>(
            (data_[off] & static_cast<uint8_t>(~ack_requested)) |
            static_cast<uint8_t>(value));
    }

    t_confirm cemi_frame::confirm() const {
        return static_cast<t_confirm>(
            data_[control_offset()] & static_cast<uint8_t>(confirm_error));
    }

    void cemi_frame::confirm(const t_confirm value) {
        const uint16_t off = control_offset();
        data_[off] = static_cast<uint8_t>(
            (data_[off] & static_cast<uint8_t>(~confirm_error)) |
            static_cast<uint8_t>(value));
    }

    npdu& cemi_frame::get_npdu() {
        require(is_data_message() && npdu_.has_value(),
                "cEMI message has no NPDU");
        return *npdu_;
    }

    const npdu& cemi_frame::get_npdu() const {
        require(is_data_message() && npdu_.has_value(),
                "cEMI message has no NPDU");
        return *npdu_;
    }

    tpdu& cemi_frame::get_tpdu() {
        if (is_data_message()) return get_npdu().get_tpdu();
        require(is_t_data_message() && tpdu_.has_value(),
                "cEMI message has no TPDU");
        return *tpdu_;
    }

    const tpdu& cemi_frame::get_tpdu() const {
        if (is_data_message()) return get_npdu().get_tpdu();
        require(is_t_data_message() && tpdu_.has_value(),
                "cEMI message has no TPDU");
        return *tpdu_;
    }

    apdu& cemi_frame::get_apdu() {
        return get_tpdu().get_apdu();
    }

    const apdu& cemi_frame::get_apdu() const {
        return get_tpdu().get_apdu();
    }

    const std::span<uint8_t>& cemi_frame::data() const {
        return data_;
    }

    bool cemi_frame::has_add_info_field() const {
        return has_add_info_field_;
    }

    uint8_t cemi_frame::add_info_length() const {
        return add_info_length_;
    }

    const std::vector<add_info_block>& cemi_frame::additional_info() const {
        return add_info_;
    }

    const add_info_block* cemi_frame::find_add_info(const t_add_info_type type) const {
        const uint8_t id = static_cast<uint8_t>(type);
        for (const auto& block : add_info_) {
            if (block.type_id() == id) return &block;
        }
        return nullptr;
    }

    std::optional<uint8_t> cemi_frame::busmonitor_error_flags() const {
        const add_info_block* b = find_add_info(t_add_info_type::busmonitor_status);
        if (!b) return std::nullopt;
        return b->data()[0];
    }

    std::optional<uint16_t> cemi_frame::timestamp_relative() const {
        const add_info_block* b = find_add_info(t_add_info_type::timestamp_relative);
        if (!b) return std::nullopt;
        return get_word(b->data(), 0);
    }

    std::optional<uint32_t> cemi_frame::extended_timestamp() const {
        const add_info_block* b = find_add_info(t_add_info_type::extended_timestamp);
        if (!b) return std::nullopt;
        return get_int(b->data(), 0);
    }

    std::span<uint8_t> cemi_frame::raw_data() const {
        require(is_raw_or_busmon_message(), "cEMI message has no raw data");
        return data_.subspan(raw_offset_, raw_length_);
    }

    uint8_t cemi_frame::raw_data_length() const {
        require(is_raw_or_busmon_message(), "cEMI message has no raw data");
        return static_cast<uint8_t>(raw_length_);
    }

    uint8_t cemi_frame::poll_slots() const {
        const t_message_code mc = message_code();
        require(mc == l_poll_data_req || mc == l_poll_data_con,
                "cEMI message is not L_Poll_Data");
        return poll_slots_;
    }

    std::span<uint8_t> cemi_frame::poll_data() const {
        const t_message_code mc = message_code();
        require(mc == l_poll_data_con, "cEMI message is not L_Poll_Data.con");
        return data_.subspan(poll_data_offset_, poll_data_length_);
    }

    uint16_t cemi_frame::interface_object_type() const {
        require(is_property_management_message(), "cEMI message is not M_Prop*");
        return get_word(data_, 1);
    }

    uint8_t cemi_frame::object_instance() const {
        require(is_property_management_message(), "cEMI message is not M_Prop*");
        return data_[3];
    }

    uint8_t cemi_frame::property_id() const {
        require(is_property_management_message(), "cEMI message is not M_Prop*");
        return data_[4];
    }

    uint8_t cemi_frame::number_of_elements() const {
        require(is_property_management_message(), "cEMI message is not M_Prop*");
        return static_cast<uint8_t>((get_word(data_, 5) >> 12) & 0x0Fu);
    }

    uint16_t cemi_frame::start_index() const {
        require(is_property_management_message(), "cEMI message is not M_Prop*");
        return static_cast<uint16_t>(get_word(data_, 5) & 0x0FFFu);
    }

    std::span<uint8_t> cemi_frame::property_data() const {
        require(is_property_management_message(), "cEMI message is not M_Prop*");
        return data_.subspan(property_data_offset_);
    }

    bool cemi_frame::is_data_message() const {
        if (data_.empty()) return false;
        const auto mc = static_cast<t_message_code>(data_[0]);
        return mc == l_data_req || mc == l_data_con || mc == l_data_ind;
    }

    bool cemi_frame::is_raw_or_busmon_message() const {
        if (data_.empty()) return false;
        const auto mc = static_cast<t_message_code>(data_[0]);
        return mc == l_raw_req || mc == l_raw_con || mc == l_raw_ind ||
               mc == l_busmon_ind;
    }

    bool cemi_frame::is_t_data_message() const {
        if (data_.empty()) return false;
        const auto mc = static_cast<t_message_code>(data_[0]);
        return mc == t_data_individual_req || mc == t_data_individual_ind ||
               mc == t_data_connected_req || mc == t_data_connected_ind;
    }

    bool cemi_frame::is_property_management_message() const {
        if (data_.empty()) return false;
        const auto mc = static_cast<t_message_code>(data_[0]);
        return mc == m_prop_read_req || mc == m_prop_read_con ||
               mc == m_prop_write_req || mc == m_prop_write_con ||
               mc == m_prop_info_ind;
    }

} // namespace ashprenger::knx

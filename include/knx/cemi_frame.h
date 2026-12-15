// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// cemi_frame.h
//
// cEMI frame view (EMI/IMI clause 4.1). A cEMI frame starts with a one-octet
// Message Code. Most service families then carry:
//   [1]      Additional Info Length (AddIL)
//   [2..]    Additional Information blocks (AddIL octets)
//   ...      Service-specific information
//
// Local device management services (M_Reset.*, M_Prop*) omit AddIL and the
// Additional Information field and start their payload immediately after the
// message code.
//
// Supported message families:
//   L_Data.req/con/ind, L_Raw.req/con/ind, L_Busmon.ind, L_Poll_Data.req/con,
//   T_Data_Individual.req/ind, T_Data_Connected.req/ind, M_Reset.req/ind,
//   M_PropRead.req/con, M_PropWrite.req/con, M_PropInfo.ind.
//

#ifndef KNX_CEMI_FRAME_H
#define KNX_CEMI_FRAME_H

#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include "additional_info.h"
#include "npdu.h"
#include "tpdu.h"

#define CEMI_OFFSET_CTRL 2
#define CEMI_OFFSET_DATA_LENGTH 8
#define CEMI_OFFSET_NPDU 3

namespace ashprenger::knx {

    class cemi_frame {
    public:
        // Parses a cEMI frame from data starting at `offset` up to the end
        // of the vector. The view does not own the buffer.
        cemi_frame(std::vector<uint8_t>& data, uint16_t offset);

        // Creates a cEMI frame by copying `source` into data at `offset`.
        // The remaining capacity must equal source.size().
        cemi_frame(std::vector<uint8_t>& data, uint16_t offset,
                   std::span<const uint8_t> source);

        // cEMI message code (first octet).
        [[nodiscard]] t_message_code message_code() const;
        void message_code(t_message_code msg_code);

        // Total length of the cEMI frame view in octets.
        [[nodiscard]] uint16_t total_length() const;

        // Octet count L for L_Data and T_Data messages; 0 for other kinds.
        [[nodiscard]] uint8_t data_length() const;

        // ----- L_Data control field 1 getters and setters -----
        // Bit 7: standard (1) or extended (0) frame.
        [[nodiscard]] t_frame_format frame_type() const;
        void frame_type(t_frame_format format);

        // Bit 5: repetition flag.
        [[nodiscard]] t_repetition repetition() const;
        void repetition(t_repetition value);

        // Bit 4: system broadcast or broadcast.
        [[nodiscard]] t_system_broadcast system_broadcast() const;
        void system_broadcast(t_system_broadcast value);

        // Bits 3..2: priority.
        [[nodiscard]] t_priority priority() const;
        void priority(t_priority value);

        // Bit 1: acknowledge request.
        [[nodiscard]] t_ack_type ack() const;
        void ack(t_ack_type value);

        // Bit 0: confirm flag (used in L_Data.con).
        [[nodiscard]] t_confirm confirm() const;
        void confirm(t_confirm value);

        // ----- Protocol layer views -----
        // NPDU is available for L_Data messages.
        [[nodiscard]] npdu& get_npdu();
        [[nodiscard]] const npdu& get_npdu() const;

        // TPDU is available for L_Data and T_Data messages.
        [[nodiscard]] tpdu& get_tpdu();
        [[nodiscard]] const tpdu& get_tpdu() const;

        // APDU from the TPDU.
        [[nodiscard]] apdu& get_apdu();
        [[nodiscard]] const apdu& get_apdu() const;

        // Raw cEMI frame bytes.
        [[nodiscard]] const std::span<uint8_t>& data() const;

        // ----- Additional Information -----
        // True for service families that include AddIL/AddInfo.
        [[nodiscard]] bool has_add_info_field() const;

        // Value of the AddIL octet (0 for management services).
        [[nodiscard]] uint8_t add_info_length() const;

        // Parsed list of Additional Information blocks.
        [[nodiscard]] const std::vector<add_info_block>& additional_info() const;

        // Finds the first block of a given type, or nullptr.
        [[nodiscard]] const add_info_block* find_add_info(t_add_info_type type) const;

        // Convenience decoders for common AddInfo payloads.
        [[nodiscard]] std::optional<uint8_t> busmonitor_error_flags() const;
        [[nodiscard]] std::optional<uint16_t> timestamp_relative() const;
        [[nodiscard]] std::optional<uint32_t> extended_timestamp() const;

        // ----- L_Raw / L_Busmon.ind raw frame payload -----
        [[nodiscard]] std::span<uint8_t> raw_data() const;
        [[nodiscard]] uint8_t raw_data_length() const;

        // ----- L_Poll_Data -----
        [[nodiscard]] uint8_t poll_slots() const;
        [[nodiscard]] std::span<uint8_t> poll_data() const;

        // ----- M_Prop* local property management -----
        [[nodiscard]] uint16_t interface_object_type() const;
        [[nodiscard]] uint8_t object_instance() const;
        [[nodiscard]] uint8_t property_id() const;
        [[nodiscard]] uint8_t number_of_elements() const;
        [[nodiscard]] uint16_t start_index() const;
        [[nodiscard]] std::span<uint8_t> property_data() const;

        // Message family predicates.
        [[nodiscard]] bool is_data_message() const;
        [[nodiscard]] bool is_raw_or_busmon_message() const;
        [[nodiscard]] bool is_t_data_message() const;
        [[nodiscard]] bool is_property_management_message() const;

    private:
        // Validates the layout according to the message code and creates the
        // protocol layer views.
        void initialize();

        // Parses AddInfo blocks from [start, start + len).
        void parse_add_info(uint16_t start, uint8_t len);

        // Offset after the message code and AddIL/AddInfo field.
        [[nodiscard]] uint16_t payload_start() const;

        // Offset of L_Data control field 1 (requires L_Data message).
        [[nodiscard]] uint16_t control_offset() const;

        std::span<uint8_t> data_;
        uint8_t add_info_length_ = 0;
        bool has_add_info_field_ = false;
        uint16_t raw_offset_ = 0;
        uint16_t raw_length_ = 0;
        uint16_t poll_data_offset_ = 0;
        uint16_t poll_data_length_ = 0;
        uint8_t poll_slots_ = 0;
        uint16_t property_data_offset_ = 0;
        std::vector<add_info_block> add_info_;
        std::optional<npdu> npdu_;
        // Used only for T_Data_*; L_Data TPDU lives inside npdu_.
        std::optional<tpdu> tpdu_;
    };

} // namespace ashprenger::knx

#endif // KNX_CEMI_FRAME_H

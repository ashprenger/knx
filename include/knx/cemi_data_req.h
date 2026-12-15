// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// cemi_data_req.h
//
// Convenience builder for cEMI L_Data.req frames.
//
// Defaults match a standard group communication request: standard frame,
// repetition allowed, broadcast, low priority, no acknowledge, group address
// NPDU with hop count 7, and an unnumbered data TPDU.
//
// The t_value_type argument determines the APDU size:
//   0             -> short APDU (6-bit value in one extra octet)
//   N > 0         -> long APDU with N payload octets
// -------------------------------------------------------------------------

#ifndef KNX_CEMI_DATA_REQ_H
#define KNX_CEMI_DATA_REQ_H

#include <vector>

#include "cemi_container.h"

namespace ashprenger::knx {

    class cemi_data_req : public cemi_container {
    public:
        // Creates an L_Data.req with default control fields and APDU size.
        explicit cemi_data_req(const t_value_type value_type)
            : cemi_container(static_cast<uint8_t>(value_type)) {
            message_code(l_data_req);
            frame_type(standard_frame);
            repetition(repetition_allowed);
            system_broadcast(broadcast);
            priority(low_priority);
            ack(ack_dont_care);

            get_npdu().address_type(group_address);
            get_npdu().hop_count(7);

            get_tpdu().type(tpdu_data_unnumbered);
        }

        // Creates an L_Data.req for a specific APDU service and payload size.
        explicit cemi_data_req(const t_apdu apdu_type,
                               const t_value_type value_type)
            : cemi_data_req(value_type) {
            get_apdu().type(apdu_type);
        }

        // Creates a request without payload (e.g. GroupValueRead).
        explicit cemi_data_req(const t_apdu apdu_type)
            : cemi_data_req(apdu_type, vt_nothing) {}

        // Creates a request addressed to a destination KNX address.
        explicit cemi_data_req(const t_apdu apdu_type,
                               const uint16_t address,
                               const t_value_type value_type)
            : cemi_data_req(apdu_type, value_type) {
            get_npdu().destination_address(address);
        }

        // Creates a request addressed to a destination without payload.
        explicit cemi_data_req(const t_apdu apdu_type, const uint16_t address)
            : cemi_data_req(apdu_type, address, vt_nothing) {}

        // Creates a fully populated request with payload value bytes.
        explicit cemi_data_req(const t_apdu apdu_type,
                               const uint16_t address,
                               const t_value_type value_type,
                               const std::vector<uint8_t>& value)
            : cemi_data_req(apdu_type, address, value_type) {
            get_apdu().value(value);
        }
    };

} // namespace ashprenger::knx

#endif // KNX_CEMI_DATA_REQ_H

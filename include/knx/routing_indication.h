// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// routing_indication.h
//
// ROUTING_INDICATION frame (Routing 5.2, service type 0x0530).
//
// Body: a cEMI frame. Per Routing 3.8 the embedded message must be an
// L_Data.ind (message code 0x29). This service is unconfirmed.
//

#ifndef KNX_ROUTING_INDICATION_H
#define KNX_ROUTING_INDICATION_H

#include "cemi_frame.h"
#include "ip_frame_container.h"

namespace ashprenger::knx {

    class routing_indication : public ip_frame_container {
    public:
        // Parses a ROUTING_INDICATION frame.
        explicit routing_indication(const std::shared_ptr<ip_frame>& frame)
            : ip_frame_container(frame),
              cemi_frame_(data(), body_offset()) {
            validate_service(st_routing_indication);
            require(cemi_frame_.message_code() == l_data_ind,
                    "ROUTING_INDICATION must contain cEMI L_Data.ind");
        }

        // Builds a ROUTING_INDICATION carrying a copy of a cEMI L_Data.ind.
        explicit routing_indication(const cemi_frame& frame)
            : ip_frame_container(static_cast<uint16_t>(frame.data().size()),
                                 st_routing_indication),
              cemi_frame_(data(), body_offset(),
                          std::span<const uint8_t>(frame.data().data(),
                                                   frame.data().size())) {
            require(cemi_frame_.message_code() == l_data_ind,
                    "ROUTING_INDICATION must contain cEMI L_Data.ind");
        }

        // Access to the embedded cEMI frame.
        cemi_frame& get_cemi_frame() { return cemi_frame_; }
        const cemi_frame& get_cemi_frame() const { return cemi_frame_; }

    private:
        cemi_frame cemi_frame_;
    };

} // namespace ashprenger::knx

#endif // KNX_ROUTING_INDICATION_H

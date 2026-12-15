// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// tunneling_ack.cpp
//
// Implementation of the TUNNELLING_ACK constructor that builds an
// acknowledgement for a received TUNNELLING_REQUEST.
//

#include "knx/tunneling_ack.h"
#include "knx/tunneling_request.h"

namespace ashprenger::knx {

    tunneling_ack::tunneling_ack(const tunneling_request& request)
        : ip_frame_container(tunneling_header::default_length(), st_tunneling_ack),
          tunneling_header_(data(), body_offset(),
                            request.get_tunneling_header().channel_id(),
                            request.get_tunneling_header().sequence_counter(),
                            th_e_no_error) {}

} // namespace ashprenger::knx

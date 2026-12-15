// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// knx.h
//
// Convenience umbrella header for the KNX library. Include this single header
// to get all KNXnet/IP Core, Tunnelling, Routing, and cEMI frame types.
//

#ifndef KNX_KNX_H
#define KNX_KNX_H

#include "additional_info.h"
#include "apdu.h"
#include "cemi_container.h"
#include "cemi_data_req.h"
#include "cemi_frame.h"
#include "connect_request.h"
#include "connect_response.h"
#include "crd.h"
#include "cri.h"
#include "description_request.h"
#include "description_response.h"
#include "dib.h"
#include "disconnect_request.h"
#include "disconnect_response.h"
#include "hpai.h"
#include "ip_frame.h"
#include "ip_frame_container.h"
#include "ip_header.h"
#include "knx_types.h"
#include "npdu.h"
#include "routing_busy.h"
#include "routing_indication.h"
#include "routing_lost_message.h"
#include "search_request.h"
#include "search_request_extended.h"
#include "search_response.h"
#include "search_response_extended.h"
#include "srp.h"
#include "state_request.h"
#include "state_response.h"
#include "substruct.h"
#include "tools.h"
#include "tpdu.h"
#include "tunneling_ack.h"
#include "tunneling_feature.h"
#include "tunneling_header.h"
#include "tunneling_request.h"

#endif // KNX_KNX_H

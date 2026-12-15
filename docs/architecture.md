# Architecture

## Overview

The library models KNXnet/IP frames as lightweight, strongly typed views over
a raw byte buffer. There is no hidden state machine, no I/O, and no network
stack: callers pass raw bytes in and receive parsed frame objects, or use
builder constructors to obtain serialized bytes.

```text
ip_frame (owns std::vector<uint8_t>)
  └── ip_header (view over the first 6 octets)
  └── service frame (e.g. tunneling_request, connect_request, ...)
        └── substructure views (hpai, cri, crd, dib, tunneling_header, ...)
              └── cemi_frame
                    └── npdu / tpdu / apdu / add_info_block
```

## Ownership and lifetimes

- `ip_frame` owns the complete KNXnet/IP byte buffer. Copying an `ip_frame`
  re-parses the header over the copy so no view can dangle.
- All typed KNXnet/IP frame classes derive from `ip_frame_container`, which
  holds a `std::shared_ptr<ip_frame>`. Constructed frames allocate a new
  `ip_frame`; parsed frames wrap the caller-supplied `shared_ptr`.
- Substructures (`hpai`, `cri`, `crd`, `dib`, `srp`, `tunneling_header`) and
  the cEMI protocol views (`npdu`, `tpdu`, `apdu`, `cemi_frame`) are non-owning
  `std::span` views. They are valid as long as the owning `ip_frame` or
  `cemi_container` stays alive and is not modified in size.
- `cemi_container` owns a standalone cEMI buffer and rebuilds its
  `cemi_frame` view on copy and move.

## Parsing model

A typical parse consists of two steps:

```cpp
const auto frame = std::make_shared<knx::ip_frame>(raw_bytes);
const knx::tunneling_request request(frame);
```

1. `ip_frame` validates:
   - at least 6 octets present;
   - header length byte is `0x06`;
   - protocol version is `0x10` (KNXnet/IP 1.0);
   - total length field equals the buffer size.
2. The service-specific constructor validates:
   - the service type identifier matches the class;
   - all substructures exist, have valid length fields, and fit exactly;
   - any service-specific cross-field constraints (for example HPAI Route
     Back rules, mandatory DIBs, `L_Data.ind` inside `ROUTING_INDICATION`,
     cEMI `L` matching the TPDU length).

Every validation failure throws `ashprenger::knx::parse_error`, which derives
from `std::runtime_error`. Unknown or unsupported fields are never accessed
out of bounds; fixed-length structures check their exact length first.

## Building frames

Service frame classes provide builder constructors that allocate the required
body length and initialize a valid template frame:

```cpp
knx::connect_request request(knx::tunnel_connection, knx::tl_data, 0x110A);
request.control_hpai().ip_address(0xC0A8C80C);
request.control_hpai().ip_port(3671);
request.data_hpai().ip_address(0xC0A8C80C);
request.data_hpai().ip_port(3671);

const auto& bytes = request.data();
```

For cEMI, `cemi_data_req` builds a ready-to-use `L_Data.req` with standard
defaults:

```cpp
knx::cemi_data_req req(knx::group_value_write, 0x0A01, knx::vt_dpt1);
req.get_npdu().source_address(0x1101);
req.get_apdu().value({0x01});
```

The APDU buffer size is fixed at construction, selected by `t_value_type`
(`vt_nothing`/`vt_dpt1..3` use the short 6-bit form; other values reserve
that many payload octets in the long form).

## Naming and layout

- Namespace: `ashprenger::knx`
- Types, methods, enumerators: `long_snake_case`
- Headers: `include/knx/<layer_or_frame>.h`, umbrella `include/knx/knx.h`
- Sources: `src/`
- Tests: `tests/`
- Examples: `examples/`
- Documentation: `docs/`

Each header contains a detailed file-level comment with the wire layout and
the relevant KNX Standard clause. Public classes and methods carry comments
describing their protocol meaning and validation rules.

## Standards strictness

The parsers reject malformed frames instead of silently accepting them, with
the following documented exceptions for known editorial mistakes in the
printed standard:

| Frame | Standard issue | Library behavior |
| --- | --- | --- |
| `TUNNELLING_REQUEST` | Figure 15 prints connection header length `06h`; normative value is `04h` | Accepts `04h` and `06h`, always advances 4 octets |
| `ROUTING_BUSY` | Figure 8 defines 6 octets; example 6.3 prints structure length `04h` | Accepts `04h` and `06h`; builder writes `06h` |

`DISCONNECT_RESPONSE` is parsed strictly as the 2-octet body defined by Core
7.8.6 (channel ID and status, no HPAI).

---

Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>

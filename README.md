# knx

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![C++20](https://img.shields.io/badge/C%2B%2B-20-blue.svg)](https://isocpp.org/)
[![CMake](https://img.shields.io/badge/build-CMake-064F8C.svg)](https://cmake.org/)
[![KNX Standard v3.0.0](https://img.shields.io/badge/KNX%20Standard-v3.0.0-0B6E4F.svg)](https://www.knx.org/)

A compact, dependency-free C++20 static library for parsing and building
**KNXnet/IP** frames (Core, Tunnelling, Routing) and **cEMI** (EMI/IMI) frames,
implemented strictly after the **KNX Standard v3.0.0**.

Suitable for KNXnet/IP clients, ETS-like commissioning tools, gateways,
routers, protocol analyzers, simulators, test harnesses, and embedded Linux
services that need to speak KNX IP directly from C++.

All public symbols live in the namespace `ashprenger::knx` and follow
`long_snake_case` naming.

**Search keywords:** KNX, KNXnet/IP, KNX IP, KNXnet/IP Core, KNXnet/IP
Tunnelling, KNXnet/IP Routing, TUNNELLING_REQUEST, ROUTING_INDICATION,
CONNECT_REQUEST, SEARCH_REQUEST, DESCRIPTION_RESPONSE, DIB, HPAI, CRI, CRD,
SRP, cEMI, EMI/IMI, L_Data.req, L_Data.ind, L_Busmon.ind, APDU, TPDU, NPDU,
TPCI, APCI, building automation, home automation, bus systems, C++20,
static library.

## Features

- KNXnet/IP Core frames
  - `SEARCH_REQUEST`, `SEARCH_RESPONSE`
  - `SEARCH_REQUEST_EXTENDED`, `SEARCH_RESPONSE_EXTENDED` with SRP support
  - `DESCRIPTION_REQUEST`, `DESCRIPTION_RESPONSE`
  - `CONNECT_REQUEST` / `CONNECT_RESPONSE` (Basic and Extended CRI)
  - `CONNECTIONSTATE_REQUEST` / `CONNECTIONSTATE_RESPONSE`
  - `DISCONNECT_REQUEST` / `DISCONNECT_RESPONSE`
  - All standard DIBs: Device Information, Supported Service Families,
    IP Config, IP Current Config, KNX Addresses, Tunnelling Information,
    Extended Device Information, Manufacturer Data
- KNXnet/IP Tunnelling
  - `TUNNELLING_REQUEST`, `TUNNELLING_ACK`
  - `TUNNELLING_FEATURE_GET`, `TUNNELLING_FEATURE_RESPONSE`,
    `TUNNELLING_FEATURE_SET`, `TUNNELLING_FEATURE_INFO`
- KNXnet/IP Routing
  - `ROUTING_INDICATION`, `ROUTING_LOST_MESSAGE`, `ROUTING_BUSY`
- cEMI (EMI/IMI)
  - `L_Data.req/con/ind`, `L_Raw.req/con/ind`, `L_Busmon.ind`,
    `L_Poll_Data.req/con`
  - `T_Data_Individual.req/ind`, `T_Data_Connected.req/ind`
  - `M_Reset.req/ind`, `M_PropRead.req/con`, `M_PropWrite.req/con`,
    `M_PropInfo.ind`
  - NPDU, TPDU, APDU decoding/encoding (including 4-bit and 10-bit APCI)
  - Additional Information TLV parsing and validation
- Strong input validation with `parse_error` exceptions
- Self-contained: no external dependencies, C++20 only

## Why this library

- **Strict standard coverage** — every frame type from KNXnet/IP Core,
  Tunnelling (including v2 Feature services), Routing, and the main cEMI
  service families, with byte-level validation and `parse_error` on malformed
  input.
- **Round-trip friendly** — parse existing frames and construct new ones with
  typed builders (`search_request`, `connect_request`, `tunneling_ack`,
  `cemi_data_req`, `routing_busy`, etc.).
- **Zero dependencies** — header-and-static-library design, C++20 only, easy
  to embed in desktop tools, gateways, and Linux services.
- **Documented and tested** — detailed protocol comments in headers, English
  documentation, four runnable examples, and a unit test suite covering all
  supported frame types.

## Requirements

- CMake 3.28 or newer
- A C++20 compiler (Clang, GCC, MSVC)

## Repository layout

```text
.
├── CMakeLists.txt
├── LICENSE
├── README.md
├── cmake/
│   └── knxConfig.cmake.in
├── docs/
│   ├── architecture.md
│   ├── cemi.md
│   ├── examples.md
│   └── knx-ip.md
├── examples/
│   ├── build_cemi_group_write.cpp
│   ├── discovery_and_connect.cpp
│   ├── parse_tunneling_request.cpp
│   └── routing_indication.cpp
├── include/knx/
│   ├── knx.h              (umbrella header)
│   └── ...                (one header per frame / layer)
├── src/
│   ├── cemi_frame.cpp
│   ├── tools.cpp
│   └── tunneling_ack.cpp
└── tests/
    └── knx_tests.cpp
```

## Building and testing

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

Run the examples:

```bash
./build/knx_example_parse_tunneling_request
./build/knx_example_build_cemi_group_write
./build/knx_example_routing_indication
./build/knx_example_discovery_and_connect
```

Build options:

| Option | Default | Description |
| --- | --- | --- |
| `KNX_BUILD_TESTS` | `ON` (top-level) | Build the `knx_tests` executable and register CTest |
| `KNX_BUILD_EXAMPLES` | `ON` (top-level) | Build the example programs |

## Installation and library usage

```bash
cmake --install build --prefix /usr/local
```

In another CMake project:

```cmake
find_package(knx CONFIG REQUIRED)

add_executable(my_app main.cpp)
target_link_libraries(my_app PRIVATE ashprenger::knx)
```

```cpp
#include <knx/knx.h>

#include <iostream>
#include <memory>

int main() {
    using namespace ashprenger::knx;

    const std::vector<uint8_t> raw = {
        0x06, 0x10, 0x04, 0x20, 0x00, 0x15,
        0x04, 0x15, 0x00, 0x00,
        0x11, 0x00, 0xBC, 0xE0, 0x11, 0x01, 0x0A, 0x01, 0x01, 0x00, 0x81
    };

    const auto frame = std::make_shared<ip_frame>(raw);
    const tunneling_request request(frame);

    const cemi_frame& cemi = request.get_cemi_frame();
    std::cout << "APCI 0x" << std::hex
              << static_cast<int>(cemi.get_apdu().type()) << std::dec << '\n';
    std::cout << "Destination 0x" << std::hex
              << cemi.get_npdu().destination_address() << std::dec << '\n';
}
```

All parsers throw `ashprenger::knx::parse_error` on malformed input. Wrap
parsing in `try/catch (const parse_error&)` when processing untrusted data.

## Examples

See [docs/examples.md](docs/examples.md) for a walkthrough of every example:

- `examples/parse_tunneling_request.cpp` — parse `TUNNELLING_REQUEST` and build
  `TUNNELLING_ACK`
- `examples/build_cemi_group_write.cpp` — build short/long APDU `L_Data.req`
  frames and embed one in a `TUNNELLING_REQUEST`
- `examples/routing_indication.cpp` — parse `ROUTING_INDICATION`,
  `ROUTING_LOST_MESSAGE`, `ROUTING_BUSY` and build `ROUTING_BUSY`
- `examples/discovery_and_connect.cpp` — build/parse discovery frames, read
  `DESCRIPTION_RESPONSE` DIBs, build an Extended CRI `CONNECT_REQUEST`

## Documentation

- [docs/architecture.md](docs/architecture.md) — design, ownership model,
  parsing flow, error handling
- [docs/knx-ip.md](docs/knx-ip.md) — supported KNXnet/IP Core,
  Tunnelling and Routing frames, DIBs, SRP, feature services
- [docs/cemi.md](docs/cemi.md) — cEMI message layout, protocol layers and
  Additional Information
- [docs/examples.md](docs/examples.md) — example programs

## Standards

The implementation follows the KNX Standard v3.0.0, in particular:

- 03_08_02 KNXnet/IP Core v01.06.02
- 03_08_04 KNXnet/IP Tunnelling v01.07.01
- 03_08_05 KNXnet/IP Routing v01.05.02
- 03_06_03 EMI/IMI (cEMI) v01.04.02
- 03_03_04 Transport Layer v01.02.03
- 03_03_07 Application Layer v02.01.01

Two editorial errata in the standard are tolerated on input and documented in
the corresponding headers:

- The Tunnelling connection header length is accepted as `0x06` (as printed in
  the Figure 15 binary example) while the header is still treated as the
  normative 4 octets.
- `ROUTING_BUSY` accepts structure length `0x04` from the Routing 6.3 example
  as well as the normative `0x06`; the builder emits `0x06`.

## Contact

Alexander Shprenger — [alexander@shprenger.com](mailto:alexander@shprenger.com)

## License

Distributed under the MIT License. See [LICENSE](LICENSE).

Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>

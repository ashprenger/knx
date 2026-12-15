// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// routing_indication.cpp
//
// Example: parse KNXnet/IP Routing frames (ROUTING_INDICATION,
// ROUTING_LOST_MESSAGE, ROUTING_BUSY) and build a ROUTING_BUSY frame.
//

#include <knx/knx.h>

#include <iomanip>
#include <iostream>
#include <memory>
#include <vector>

namespace {

    using namespace ashprenger::knx;

    void print_bytes(const std::vector<uint8_t>& bytes) {
        for (const uint8_t byte : bytes) {
            std::cout << std::hex << std::setw(2) << std::setfill('0')
                      << static_cast<int>(byte) << ' ';
        }
        std::cout << std::dec << '\n';
    }

} // namespace

int main() {
    try {
        // -----------------------------------------------------------------
        // ROUTING_INDICATION with a cEMI L_Data.ind carrying a group write.
        //   Header : 06 10 05 30 00 11  (total length 17 octets)
        //   cEMI   : 29 00 BC E0 11 01 0A 01 01 00 81
        // -----------------------------------------------------------------
        const std::vector<uint8_t> indication_raw = {
            0x06, 0x10, 0x05, 0x30, 0x00, 0x11,
            0x29, 0x00, 0xBC, 0xE0, 0x11, 0x01, 0x0A, 0x01, 0x01, 0x00, 0x81
        };
        const routing_indication indication(
            std::make_shared<ip_frame>(indication_raw));

        const cemi_frame& cemi = indication.get_cemi_frame();
        std::cout << "ROUTING_INDICATION\n";
        std::cout << "  Source       : 0x" << std::hex
                  << cemi.get_npdu().source_address() << std::dec << '\n';
        std::cout << "  Destination  : 0x" << std::hex
                  << cemi.get_npdu().destination_address() << std::dec << '\n';
        std::cout << "  Group value  : "
                  << static_cast<int>(cemi.get_apdu().value()[0]) << '\n';

        // -----------------------------------------------------------------
        // ROUTING_LOST_MESSAGE (example from Routing 6.2).
        // -----------------------------------------------------------------
        const std::vector<uint8_t> lost_raw = {
            0x06, 0x10, 0x05, 0x31, 0x00, 0x0A,
            0x04, 0x00, 0x00, 0x05
        };
        const routing_lost_message lost(std::make_shared<ip_frame>(lost_raw));
        std::cout << "ROUTING_LOST_MESSAGE\n";
        std::cout << "  Device state : "
                  << static_cast<int>(lost.device_state()) << '\n';
        std::cout << "  Lost count   : "
                  << lost.number_of_lost_messages() << '\n';

        // -----------------------------------------------------------------
        // ROUTING_BUSY (example from Routing 6.3, waiting 100 ms).
        // -----------------------------------------------------------------
        const std::vector<uint8_t> busy_raw = {
            0x06, 0x10, 0x05, 0x32, 0x00, 0x0C,
            0x04, 0x00, 0x00, 0x64, 0x00, 0x00
        };
        const routing_busy busy(std::make_shared<ip_frame>(busy_raw));
        std::cout << "ROUTING_BUSY\n";
        std::cout << "  Wait time    : " << busy.wait_time() << " ms\n";
        std::cout << "  Control      : 0x" << std::hex
                  << busy.control_field() << std::dec << '\n';

        // Build a new ROUTING_BUSY asking other devices to pause for 60 ms.
        const routing_busy built_busy(0x00, 60, 0x0000);
        std::cout << "Built ROUTING_BUSY bytes:\n  ";
        print_bytes(built_busy.data());
    } catch (const parse_error& error) {
        std::cerr << "Parse error: " << error.what() << '\n';
        return 1;
    }

    return 0;
}

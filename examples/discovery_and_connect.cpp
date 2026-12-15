// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// discovery_and_connect.cpp
//
// Example: build and parse a SEARCH_REQUEST, inspect a DESCRIPTION_RESPONSE
// (device information and supported service families), and create a
// Tunnelling CONNECT_REQUEST.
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
        // 1) Build and re-parse a SEARCH_REQUEST.
        //    192.168.200.12:3671 encoded as 0xC0A8C80C.
        // -----------------------------------------------------------------
        const search_request search(0xC0A8C80C, 3671);
        const search_request parsed_search(
            std::make_shared<ip_frame>(search.data()));

        std::cout << "SEARCH_REQUEST HPAI port: "
                  << parsed_search.get_hpai().ip_port() << '\n';
        const auto octets = parsed_search.get_hpai().ip_address_octets();
        std::cout << "  Discovery endpoint: "
                  << static_cast<int>(octets[0]) << '.'
                  << static_cast<int>(octets[1]) << '.'
                  << static_cast<int>(octets[2]) << '.'
                  << static_cast<int>(octets[3]) << '\n';

        // -----------------------------------------------------------------
        // 2) Parse a DESCRIPTION_RESPONSE with a Device Information DIB
        //    and a Supported Service Families DIB.
        //
        //    Device Information DIB (54 octets):
        //      medium TP1, programming mode, IA 1.1.0, name "DEMO"
        //    Supported Service Families DIB:
        //      Core v1, Device Management v1, Tunnelling v2, Routing v1
        // -----------------------------------------------------------------
        std::vector<uint8_t> device_dib = {
            0x36, 0x01,                    // length, DEVICE_INFO
            0x02, 0x01,                    // medium TP1, status (prog mode)
            0x11, 0x00,                    // Individual Address 1.1.0
            0x00, 0x01,                    // project-installation ID
            0x00, 0x01, 0x11, 0x11, 0x11, 0x11, // serial number
            0xE0, 0x00, 0x17, 0x0C,        // routing multicast 224.0.23.12
            0x45, 0x49, 0x42, 0x6E, 0x65, 0x74, // MAC address
            'D', 'E', 'M', 'O'             // friendly name
        };
        device_dib.resize(54, 0); // pad friendly name to 30 octets
        const std::vector<uint8_t> service_dib = {
            0x0A, 0x02,                    // length, SUPP_SVC_FAMILIES
            0x02, 0x01,                    // Core v1
            0x03, 0x01,                    // Device Management v1
            0x04, 0x02,                    // Tunnelling v2
            0x05, 0x01                     // Routing v1
        };

        // Build a complete KNXnet/IP DESCRIPTION_RESPONSE frame. The body is
        // simply the concatenation of the DIBs.
        const std::size_t total = 6 + device_dib.size() + service_dib.size();
        std::vector<uint8_t> response_raw = {
            0x06, 0x10, 0x02, 0x04,
            static_cast<uint8_t>((total >> 8) & 0xFF),
            static_cast<uint8_t>(total & 0xFF)
        };
        response_raw.insert(response_raw.end(),
                            device_dib.begin(), device_dib.end());
        response_raw.insert(response_raw.end(),
                            service_dib.begin(), service_dib.end());

        const description_response description(
            std::make_shared<ip_frame>(response_raw));
        const auto device = description.device_info();
        const auto services = description.service_families();

        std::cout << "DESCRIPTION_RESPONSE\n";
        if (device) {
            std::cout << "  Friendly name : " << device->friendly_name() << '\n';
            std::cout << "  Programming   : "
                      << (device->programming_mode() ? "yes" : "no") << '\n';
        }
        if (services) {
            std::cout << "  Tunnelling v2 : "
                      << (services->supports(t_service_family::tunneling, 2)
                              ? "yes" : "no") << '\n';
        }

        // -----------------------------------------------------------------
        // 3) Build a Tunnelling CONNECT_REQUEST with Extended CRI.
        // -----------------------------------------------------------------
        connect_request connect(tunnel_connection, tl_data, 0x110A);
        connect.control_hpai().ip_address(0xC0A8C80C);
        connect.control_hpai().ip_port(3671);
        connect.data_hpai().ip_address(0xC0A8C80C);
        connect.data_hpai().ip_port(3671);

        std::cout << "CONNECT_REQUEST bytes:\n  ";
        print_bytes(connect.data());
    } catch (const parse_error& error) {
        std::cerr << "Parse error: " << error.what() << '\n';
        return 1;
    }

    return 0;
}

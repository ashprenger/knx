// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// parse_tunneling_request.cpp
//
// Example: parse a KNXnet/IP TUNNELLING_REQUEST carrying a cEMI L_Data.req
// and answer it with a TUNNELLING_ACK.
//
// The raw bytes below describe a standard group value write of value 1 to
// group address 1/1/1 from individual address 1.1.1 using channel 0x15.
//

#include <knx/knx.h>

#include <iomanip>
#include <iostream>
#include <memory>
#include <vector>

namespace {

    using namespace ashprenger::knx;

    // Small helper to print a byte buffer as space-separated hexadecimal.
    void print_bytes(const std::vector<uint8_t>& bytes) {
        for (const uint8_t byte : bytes) {
            std::cout << std::hex << std::setw(2) << std::setfill('0')
                      << static_cast<int>(byte) << ' ';
        }
        std::cout << std::dec << '\n';
    }

} // namespace

int main() {
    // Complete TUNNELLING_REQUEST frame:
    //   KNXnet/IP header     : 06 10 04 20 00 15
    //   Connection header    : 04 15 00 00  (len, channel, sequence, reserved)
    //   cEMI L_Data.req      : 11 00 BC E0 11 01 0A 01 01 00 81
    const std::vector<uint8_t> raw = {
        0x06, 0x10, 0x04, 0x20, 0x00, 0x15,
        0x04, 0x15, 0x00, 0x00,
        0x11, 0x00, 0xBC, 0xE0, 0x11, 0x01, 0x0A, 0x01, 0x01, 0x00, 0x81
    };

    try {
        // Wrap the raw bytes into an owning ip_frame. All typed frames are
        // non-owning views over this shared frame buffer.
        const auto frame = std::make_shared<ip_frame>(raw);
        const tunneling_request request(frame);

        const tunneling_header& header = request.get_tunneling_header();
        std::cout << "TUNNELLING_REQUEST\n";
        std::cout << "  Channel ID : " << static_cast<int>(header.channel_id()) << '\n';
        std::cout << "  Sequence   : " << static_cast<int>(header.sequence_counter()) << '\n';

        const cemi_frame& cemi = request.get_cemi_frame();
        const npdu& npdu = cemi.get_npdu();
        const apdu& apdu = cemi.get_apdu();

        std::cout << "  cEMI code  : 0x" << std::hex
                  << static_cast<int>(cemi.message_code()) << std::dec << '\n';
        std::cout << "  Source IA  : 0x" << std::hex
                  << npdu.source_address() << std::dec << '\n';
        std::cout << "  Dest addr  : 0x" << std::hex
                  << npdu.destination_address() << std::dec << '\n';
        std::cout << "  APCI       : 0x" << std::hex
                  << static_cast<int>(apdu.type()) << std::dec << '\n';

        // A short APDU returns a single byte holding the 6-bit value.
        const std::vector<uint8_t> value = apdu.value();
        std::cout << "  Value      : " << static_cast<int>(value[0]) << '\n';

        // Confirm reception with a TUNNELLING_ACK using the same channel and
        // sequence counter.
        const tunneling_ack ack(request);
        std::cout << "TUNNELLING_ACK bytes: ";
        print_bytes(ack.data());
    } catch (const parse_error& error) {
        std::cerr << "Parse error: " << error.what() << '\n';
        return 1;
    }

    return 0;
}

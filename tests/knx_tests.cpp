// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// knx_tests.cpp
//
// Unit tests for the KNX library. Each test group builds raw frames (mostly
// from the binary examples in the KNX Standard v3.0.0), parses them through
// the public API, and verifies every decoded field. Round-trip construction
// and rejection of malformed frames are covered as well.
//

#include "knx/knx.h"

#include <array>
#include <cctype>
#include <chrono>
#include <cstring>
#include <iostream>
#include <sstream>
#include <string>
#include <type_traits>
#include <vector>

using namespace ashprenger::knx;

namespace {

    using bytes = std::vector<uint8_t>;

    int g_failures = 0;
    int g_checks = 0;
    const char* g_current_test = "";

    struct test_case {
        const char* name;
        void (*fn)();
    };

    std::vector<test_case>& registry() {
        static std::vector<test_case> tests;
        return tests;
    }

    struct registrar {
        registrar(const char* name, void (*fn)()) { registry().push_back({name, fn}); }
    };

    void fail(const char* expr, const char* file, int line) {
        std::cerr << "  FAIL [" << g_current_test << "] " << file << ":" << line << ": " << expr << "\n";
        ++g_failures;
    }

    template <typename T>
    std::string format_val(const T& v) {
        std::ostringstream os;
        if constexpr (std::is_enum_v<T>) os << static_cast<long long>(v);
        else os << v;
        return os.str();
    }

    bytes hex(const std::string& s) {
        bytes out;
        int hi = -1;
        for (char c : s) {
            if (std::isspace(static_cast<unsigned char>(c))) continue;
            int v;
            if (c >= '0' && c <= '9') v = c - '0';
            else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
            else throw std::runtime_error("invalid hex string");
            if (hi < 0) hi = v;
            else {
                out.push_back(static_cast<uint8_t>((hi << 4) | v));
                hi = -1;
            }
        }
        if (hi >= 0) throw std::runtime_error("Odd length hex string");
        return out;
    }

    void append(bytes& dst, const bytes& src) { dst.insert(dst.end(), src.begin(), src.end()); }

    bytes make_frame(t_service service, const bytes& body) {
        const std::size_t total = 6 + body.size();
        bytes f = {
            0x06, 0x10,
            static_cast<uint8_t>(static_cast<uint16_t>(service) >> 8),
            static_cast<uint8_t>(static_cast<uint16_t>(service) & 0xFF),
            static_cast<uint8_t>((total >> 8) & 0xFF),
            static_cast<uint8_t>(total & 0xFF)
        };
        append(f, body);
        return f;
    }

    std::shared_ptr<ip_frame> frame(const bytes& bytes) {
        return std::make_shared<ip_frame>(bytes);
    }

    uint32_t ip4(uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
        return (static_cast<uint32_t>(a) << 24) | (static_cast<uint32_t>(b) << 16) |
               (static_cast<uint32_t>(c) << 8) | static_cast<uint32_t>(d);
    }

    bytes make_device_info_dib(const std::string& friendly = "MYHOME",
                            const uint16_t ia = 0x1100,
                            const uint8_t medium = 0x02,
                            const uint8_t status = 0x01,
                            const uint16_t project = 0x0011) {
        bytes b = hex("36 01 02 01 11 00 00 11 00 01 11 11 11 11 E0 00 17 0C 45 49 42 6E 65 74");
        b.resize(24);
        b[2] = medium;
        b[3] = status;
        b[4] = static_cast<uint8_t>(ia >> 8);
        b[5] = static_cast<uint8_t>(ia & 0xFF);
        b[6] = static_cast<uint8_t>(project >> 8);
        b[7] = static_cast<uint8_t>(project & 0xFF);
        b.resize(54, 0);
        for (std::size_t i = 0; i < friendly.size() && i < 30; ++i) {
            b[24 + i] = static_cast<uint8_t>(friendly[i]);
        }
        return b;
    }

    bytes make_supp_svc_dib() {
        return hex("0A 02 02 01 03 01 04 01 05 01");
    }

    bytes make_hpai(uint8_t protocol, uint8_t a, uint8_t b, uint8_t c, uint8_t d,
                   uint16_t port) {
        return {
            0x08, protocol, a, b, c, d,
            static_cast<uint8_t>((port >> 8) & 0xFF),
            static_cast<uint8_t>(port & 0xFF)
        };
    }

    bytes make_cemi_l_data_req_group_write_dpt1() {
        // L_Data.req: MC, AddIL, Ctrl1=BC, Ctrl2=E0, Src=1101, Dst=0A01, L=01, tpdu 00 81
        return hex("11 00 BC E0 11 01 0A 01 01 00 81");
    }

} // namespace

#define TEST(name) \
    static void test_##name(); \
    static registrar registrar_##name(#name, &test_##name); \
    static void test_##name()

#define CHECK(cond) \
    do { \
        ++g_checks; \
        if (!(cond)) fail(#cond, __FILE__, __LINE__); \
    } while (0)

#define CHECK_EQ(a, b) \
    do { \
        ++g_checks; \
        const auto _va = (a); \
        const auto _vb = (b); \
        if (!(_va == _vb)) { \
            std::cerr << "  FAIL [" << g_current_test << "] " << __FILE__ << ":" << __LINE__ \
                      << ": " #a " == " #b << " (actual: " << format_val(_va) << ", expected: " << format_val(_vb) << ")\n"; \
            ++g_failures; \
        } \
    } while (0)

#define CHECK_THROWS(expr) \
    do { \
        ++g_checks; \
        bool threw = false; \
        try { \
            (void)(expr); \
        } catch (const parse_error&) { \
            threw = true; \
        } catch (const std::exception& e) { \
            std::cerr << "  FAIL [" << g_current_test << "] " << __FILE__ << ":" << __LINE__ \
                      << ": unexpected exception type for " #expr ": " << e.what() << "\n"; \
            ++g_failures; \
            threw = true; \
        } \
        if (!threw) { \
            std::cerr << "  FAIL [" << g_current_test << "] " << __FILE__ << ":" << __LINE__ \
                      << ": expected parse_error from " #expr "\n"; \
            ++g_failures; \
        } \
    } while (0)

// ---------------------------------------------------------------------------
TEST(tools_word_int) {
    bytes buf = {0x12, 0x34, 0x56, 0x78};
    CHECK_EQ(get_word(buf, 0), 0x1234);
    CHECK_EQ(get_word(buf, 1), 0x3456);
    CHECK_EQ(get_word(buf, 3), 0x7800);
    CHECK_EQ(get_word(buf, 4), 0x0000);
    CHECK_EQ(get_int(buf, 0), 0x12345678u);
    CHECK_EQ(get_int(buf, 1), 0x0000u); // less than 4 bytes -> 0
    push_word(buf, 1, 0xABCD);
    CHECK_EQ(buf[1], 0xAB);
    CHECK_EQ(buf[2], 0xCD);
    push_int(buf, 0, 0xDEADBEEFu);
    CHECK_EQ(get_int(buf, 0), 0xDEADBEEFu);
}

// ---------------------------------------------------------------------------
TEST(ip_header_and_frame) {
    bytes raw = hex("06 10 02 01 00 0E 08 01 C0 A8 C8 0C 0E 57");
    auto f = frame(raw);
    CHECK_EQ(f->get_ip_header().length(), 6);
    CHECK_EQ(static_cast<int>(f->get_ip_header().protocol_version()), 0x10);
    CHECK(f->get_ip_header().type() == st_search_request);
    CHECK_EQ(f->get_ip_header().ip_frame_length(), 14);
    CHECK_EQ(f->data().size(), 14u);

    // Copying an ip_frame must keep its header view pointing at the copy.
    ip_frame copy(*f);
    CHECK_EQ(copy.get_ip_header().type(), st_search_request);
    CHECK_EQ(copy.data().size(), 14u);

    // Strict header validation: truncated header, bad length byte, unsupported
    // protocol version, and mismatched total length must all be rejected.
    CHECK_THROWS(ip_frame(bytes{0x06, 0x10}));
    CHECK_THROWS(ip_frame(hex("05 10 02 01 00 0E 08 01 C0 A8 C8 0C 0E 57")));
    CHECK_THROWS(ip_frame(hex("06 11 02 01 00 0E 08 01 C0 A8 C8 0C 0E 57")));
    CHECK_THROWS(ip_frame(hex("06 10 02 01 00 0F 08 01 C0 A8 C8 0C 0E 57")));
    CHECK_THROWS(ip_frame(hex("06 10 02 01 00 0D 08 01 C0 A8 C8 0C 0E 57")));
}

// ---------------------------------------------------------------------------
TEST(search_request) {
    // Standard binary example from Core 8.8.1 (SEARCH_REQUEST).
    bytes raw = hex("06 10 02 01 00 0E 08 01 C0 A8 C8 0C 0E 57");
    search_request req(frame(raw));
    CHECK(req.header().type() == st_search_request);
    CHECK(req.get_hpai().protocol() == ipv4_udp);
    CHECK_EQ(req.get_hpai().ip_address(), ip4(192, 168, 200, 12));
    CHECK_EQ(req.get_hpai().ip_port(), 3671);
    auto octets = req.get_hpai().ip_address_octets();
    CHECK_EQ(octets[0], 192);
    CHECK_EQ(octets[1], 168);
    CHECK_EQ(octets[2], 200);
    CHECK_EQ(octets[3], 12);
    CHECK(!req.get_hpai().is_route_back());

    // Construction of the same frame must produce identical bytes.
    search_request built(ip4(192, 168, 200, 12), 3671);
    CHECK(built.data() == raw);

    // UDP Route Back is allowed for a discovery request.
    search_request route_back;
    CHECK(route_back.get_hpai().is_route_back());
    CHECK_EQ(route_back.get_hpai().protocol(), ipv4_udp);

    // An HPAI using TCP is rejected in SEARCH_REQUEST.
    bytes bad = make_frame(st_search_request, make_hpai(ipv4_tcp, 0, 0, 0, 0, 0));
    CHECK_THROWS(search_request(frame(bad)));
    // Invalid HPAI: address is zero while port is non-zero.
    bytes bad2 = make_frame(st_search_request, make_hpai(ipv4_udp, 0, 0, 0, 0, 3671));
    CHECK_THROWS(search_request(frame(bad2)));
    // Trailing bytes after the HPAI are rejected.
    bytes bad3 = make_frame(st_search_request, make_hpai(ipv4_udp, 192, 168, 200, 12, 3671));
    bad3.push_back(0x00);
    bad3[5] = static_cast<uint8_t>(bad3.size());
    CHECK_THROWS(search_request(frame(bad3)));
}

// ---------------------------------------------------------------------------
TEST(search_response) {
    bytes body;
    append(body, make_hpai(ipv4_udp, 192, 168, 200, 12, 50100));
    append(body, make_device_info_dib());
    append(body, make_supp_svc_dib());
    bytes raw = make_frame(st_search_response, body);
    CHECK_EQ(raw.size(), 78u); // matches the 78-octet example in Core 8.8.2

    search_response resp(frame(raw));
    CHECK(resp.get_hpai().protocol() == ipv4_udp);
    CHECK_EQ(resp.get_hpai().ip_address(), ip4(192, 168, 200, 12));
    CHECK_EQ(resp.get_hpai().ip_port(), 50100);
    CHECK_EQ(resp.dib_count(), 2u);

    auto dev = resp.device_info();
    CHECK(dev.has_value());
    CHECK(dev->length() == 54);
    CHECK(dev->medium() == t_knx_medium::tp1);
    CHECK_EQ(dev->device_status(), 0x01);
    CHECK(dev->programming_mode());
    CHECK_EQ(dev->individual_address(), 0x1100);
    CHECK_EQ(dev->project_installation_id(), 0x0011);
    auto serial = dev->serial_number();
    CHECK_EQ(serial.size(), 6u);
    CHECK_EQ(serial[0], 0x00);
    CHECK_EQ(serial[1], 0x01);
    CHECK_EQ(serial[2], 0x11);
    CHECK_EQ(serial[5], 0x11);
    CHECK_EQ(dev->routing_multicast_address(), ip4(224, 0, 23, 12));
    auto mac = dev->mac_address();
    CHECK_EQ(mac[0], 0x45);
    CHECK_EQ(mac[1], 0x49);
    CHECK_EQ(mac[2], 0x42);
    CHECK_EQ(mac[3], 0x6E);
    CHECK_EQ(mac[4], 0x65);
    CHECK_EQ(mac[5], 0x74);
    CHECK_EQ(dev->friendly_name(), std::string("MYHOME"));

    auto svc = resp.service_families();
    CHECK(svc.has_value());
    CHECK_EQ(svc->count(), 4u);
    CHECK_EQ(svc->family_id(0), 0x02);
    CHECK_EQ(svc->version(0), 0x01);
    CHECK_EQ(svc->family_id(1), 0x03);
    CHECK_EQ(svc->family_id(2), 0x04);
    CHECK_EQ(svc->family_id(3), 0x05);
    CHECK(svc->supports(t_service_family::core, 1));
    CHECK(svc->supports(t_service_family::tunneling, 1));
    CHECK(!svc->supports(t_service_family::security, 1));

    // A response without the mandatory DIBs is rejected.
    bytes only_hpai = make_frame(st_search_response, make_hpai(ipv4_udp, 192, 168, 200, 12, 50100));
    CHECK_THROWS(search_response(frame(only_hpai)));
    // Route Back is not allowed for the server control endpoint in a response.
    bytes rb_body = make_hpai(ipv4_udp, 0, 0, 0, 0, 0);
    append(rb_body, make_device_info_dib());
    append(rb_body, make_supp_svc_dib());
    CHECK_THROWS(search_response(frame(make_frame(st_search_response, rb_body))));
}

// ---------------------------------------------------------------------------
TEST(description_request_response) {
    // DESCRIPTION_REQUEST example from Core 8.8.3.
    bytes req_raw = hex("06 10 02 03 00 0E 08 01 C0 A8 C8 0C C3 B4");
    description_request dreq(frame(req_raw));
    CHECK(dreq.get_hpai().protocol() == ipv4_udp);
    CHECK_EQ(dreq.get_hpai().ip_address(), ip4(192, 168, 200, 12));
    CHECK_EQ(dreq.get_hpai().ip_port(), 50100);
    description_request dreq_built(ip4(192, 168, 200, 12), 50100);
    CHECK(dreq_built.data() == req_raw);

    // DESCRIPTION_RESPONSE example from Core 8.8.4 (includes MFR_DATA).
    bytes body;
    append(body, make_device_info_dib());
    append(body, make_supp_svc_dib());
    append(body, hex("08 FE 00 01 4E 31 34 36")); // MFR_DATA: ID=0001, "N146"
    bytes resp_raw = make_frame(st_description_response, body);
    CHECK_EQ(resp_raw.size(), 78u);

    description_response resp(frame(resp_raw));
    CHECK_EQ(resp.dib_count(), 3u);
    CHECK(resp.device_info().has_value());
    CHECK_EQ(resp.device_info()->friendly_name(), std::string("MYHOME"));
    CHECK(resp.service_families().has_value());
    CHECK_EQ(resp.service_families()->count(), 4u);
    auto mfr = resp.manufacturer_data();
    CHECK(mfr.has_value());
    CHECK_EQ(mfr->manufacturer_id(), 0x0001);
    auto data = mfr->data();
    CHECK_EQ(data.size(), 4u);
    CHECK_EQ(data[0], 'N');
    CHECK_EQ(data[1], '1');
    CHECK_EQ(data[2], '4');
    CHECK_EQ(data[3], '6');

    // Missing mandatory Supported Service Families DIB.
    bytes no_svc = make_frame(st_description_response, make_device_info_dib());
    CHECK_THROWS(description_response(frame(no_svc)));
    // DIB lengths must be even.
    bytes odd_body = make_device_info_dib();
    append(odd_body, make_supp_svc_dib());
    append(odd_body, hex("03 03 00"));
    odd_body[54 + 10] = 0x03;
    CHECK_THROWS(description_response(frame(make_frame(st_description_response, odd_body))));
    // DIB crossing the frame boundary is rejected.
    bytes trunc = make_frame(st_description_response, make_device_info_dib());
    trunc[5] = static_cast<uint8_t>(trunc.size() - 4);
    trunc.resize(trunc.size() - 4);
    CHECK_THROWS(description_response(frame(trunc)));
}

// ---------------------------------------------------------------------------
TEST(extended_discovery) {
    // SEARCH_REQUEST_EXTENDED carrying four different SRP blocks.
    bytes srps = hex(
        "02 81 "                         // Select By Programming Mode, M=1
        "08 82 01 02 03 04 05 06 "       // Select By MAC, M=1
        "04 03 04 02 "                   // Select By Service: tunneling min v2, M=0
        "06 84 01 02 07 00"              // Request DIBs, M=1: device_info, SuppSvc, tunneling_info, pad
    );
    bytes body;
    append(body, make_hpai(ipv4_udp, 192, 168, 200, 12, 3671));
    append(body, srps);
    bytes raw = make_frame(st_search_request_ext, body);
    search_request_extended req(frame(raw));
    CHECK(req.get_hpai().protocol() == ipv4_udp);
    CHECK_EQ(req.srp_count(), 4u);

    CHECK(req.get_srp(0).mandatory());
    CHECK(req.get_srp(0).type() == t_srp_type::select_by_programming_mode);
    CHECK_EQ(req.get_srp(0).length(), 2);

    CHECK(req.get_srp(1).mandatory());
    CHECK(req.get_srp(1).type() == t_srp_type::select_by_mac_address);
    auto mac = req.get_srp(1).mac_address();
    CHECK_EQ(mac[0], 0x01);
    CHECK_EQ(mac[5], 0x06);

    CHECK(!req.get_srp(2).mandatory());
    CHECK(req.get_srp(2).type() == t_srp_type::select_by_service);
    CHECK_EQ(req.get_srp(2).service_family_id(), 0x04);
    CHECK_EQ(req.get_srp(2).minimum_version(), 0x02);

    CHECK(req.get_srp(3).mandatory());
    CHECK(req.get_srp(3).type() == t_srp_type::request_dibs);
    auto types = req.get_srp(3).description_types();
    CHECK_EQ(types.size(), 4u);
    CHECK_EQ(types[0], 0x01);
    CHECK_EQ(types[1], 0x02);
    CHECK_EQ(types[2], 0x07);
    CHECK_EQ(types[3], 0x00);

    // SEARCH_RESPONSE_EXTENDED with Device Info, Service Families, Extended
    // Device Info, and Tunnelling Info DIBs.
    bytes ext_body;
    append(ext_body, make_hpai(ipv4_udp, 192, 168, 200, 12, 3671));
    append(ext_body, make_device_info_dib());
    append(ext_body, make_supp_svc_dib());
    // Extended Device Information DIB: len=08, type=08, medium status=00, reserved=00,
    // max local apdu=003C, descriptor type0=07B0
    append(ext_body, hex("08 08 00 00 00 3C 07 B0"));
    // tunneling Information DIB: len=0C, type=07, apdu len=00F0, 2 slots
    append(ext_body, hex("0C 07 00 F0 11 0A FF FE 11 0B FF FB"));

    search_response_extended resp(frame(make_frame(st_search_response_ext, ext_body)));
    CHECK_EQ(resp.dib_count(), 4u);
    CHECK(resp.device_info().has_value());
    CHECK(resp.service_families().has_value());
    auto edi = resp.extended_device_info();
    CHECK(edi.has_value());
    CHECK_EQ(edi->medium_status(), 0x00);
    CHECK_EQ(edi->max_local_apdu_length(), 0x003C);
    CHECK_EQ(edi->device_descriptor_type_0(), 0x07B0);
    auto tid = resp.tunneling_info();
    CHECK(tid.has_value());
    CHECK_EQ(tid->apdu_length(), 0x00F0);
    CHECK_EQ(tid->slot_count(), 2u);
    auto s1 = tid->get_slot(0);
    CHECK_EQ(s1.individual_address, 0x110A);
    CHECK(s1.usable());
    CHECK(s1.authorised());
    CHECK(!s1.free());
    auto s2 = tid->get_slot(1);
    CHECK_EQ(s2.individual_address, 0x110B);
    CHECK(!s2.usable());
    CHECK(s2.free());

    // Duplicate DIB types are rejected in SEARCH_RESPONSE_EXTENDED.
    bytes dup_body = ext_body;
    append(dup_body, make_supp_svc_dib());
    CHECK_THROWS(search_response_extended(frame(make_frame(st_search_response_ext, dup_body))));

    // Invalid SRP length is rejected.
    bytes bad_srp_body;
    append(bad_srp_body, make_hpai(ipv4_udp, 192, 168, 1, 1, 3671));
    append(bad_srp_body, hex("03 81 00"));
    CHECK_THROWS(search_request_extended(frame(make_frame(st_search_request_ext, bad_srp_body))));
}

// ---------------------------------------------------------------------------
TEST(dibs_config_and_addresses) {
    bytes body;
    append(body, make_device_info_dib());
    append(body, make_supp_svc_dib());
    // IP Config DIB len=10h type=03
    append(body, hex("10 03 C0 A8 01 01 FF FF FF 00 C0 A8 01 FE 0C 02"));
    // IP Current Config DIB len=14h type=04
    append(body, hex("14 04 C0 A8 01 0A FF FF FF 00 C0 A8 01 FE C0 A8 01 01 02 00"));
    // KNX Addresses DIB len=06h type=05: 1100, 1101
    append(body, hex("06 05 11 00 11 01"));

    description_response resp(frame(make_frame(st_description_response, body)));
    CHECK_EQ(resp.dib_count(), 5u);

    ip_config_dib ipcfg(resp.data(), resp.get_dib(2).offset());
    CHECK_EQ(ipcfg.ip_address(), ip4(192, 168, 1, 1));
    CHECK_EQ(ipcfg.subnet_mask(), ip4(255, 255, 255, 0));
    CHECK_EQ(ipcfg.default_gateway(), ip4(192, 168, 1, 254));
    CHECK_EQ(ipcfg.ip_capabilities(), 0x0C);
    CHECK_EQ(ipcfg.ip_assignment_method(), 0x02);

    ip_current_config_dib ipcur(resp.data(), resp.get_dib(3).offset());
    CHECK_EQ(ipcur.current_ip_address(), ip4(192, 168, 1, 10));
    CHECK_EQ(ipcur.current_subnet_mask(), ip4(255, 255, 255, 0));
    CHECK_EQ(ipcur.current_default_gateway(), ip4(192, 168, 1, 254));
    CHECK_EQ(ipcur.dhcp_server(), ip4(192, 168, 1, 1));
    CHECK_EQ(ipcur.ip_assignment_method(), 0x02);
    CHECK_EQ(ipcur.reserved(), 0x00);

    knx_addresses_dib addrs(resp.data(), resp.get_dib(4).offset());
    CHECK_EQ(addrs.address_count(), 2u);
    CHECK_EQ(addrs.address(0), 0x1100);
    CHECK_EQ(addrs.address(1), 0x1101);

    // Wrong IP Config DIB length is rejected.
    bytes bad = hex("0E 03 C0 A8 01 01 FF FF FF 00 C0 A8 01 FE 0C 02");
    bytes bbody;
    append(bbody, make_device_info_dib());
    append(bbody, make_supp_svc_dib());
    append(bbody, bad);
    CHECK_THROWS(description_response(frame(make_frame(st_description_response, bbody))));
}

// ---------------------------------------------------------------------------
TEST(connect_request_response) {
    // Standard binary example from Core 8.8.5 (Basic CRI, TUNNEL_CONNECTION).
    bytes raw = hex(
        "06 10 02 05 00 1A "
        "08 01 C0 A8 C8 0C C3 B4 "
        "08 01 C0 A8 C8 14 C3 B4 "
        "04 04 02 00"
    );
    connect_request req(frame(raw));
    CHECK(req.control_hpai().protocol() == ipv4_udp);
    CHECK_EQ(req.control_hpai().ip_address(), ip4(192, 168, 200, 12));
    CHECK_EQ(req.control_hpai().ip_port(), 50100);
    CHECK_EQ(req.data_hpai().ip_address(), ip4(192, 168, 200, 20));
    CHECK_EQ(req.data_hpai().ip_port(), 50100);
    CHECK_EQ(req.get_cri().type(), tunnel_connection);
    CHECK_EQ(req.get_cri().layer(), tl_data);
    CHECK(!req.get_cri().is_extended());
    CHECK_THROWS(req.get_cri().individual_address());

    // Extended CRI carrying the requested Individual Address.
    bytes ext_body;
    append(ext_body, make_hpai(ipv4_udp, 192, 168, 200, 12, 50100));
    append(ext_body, make_hpai(ipv4_udp, 192, 168, 200, 20, 50100));
    append(ext_body, hex("06 04 02 00 11 0A"));
    connect_request ext_req(frame(make_frame(st_connect_request, ext_body)));
    CHECK(ext_req.get_cri().is_extended());
    CHECK_EQ(ext_req.get_cri().length(), 6);
    CHECK_EQ(ext_req.get_cri().individual_address(), 0x110A);

    // Construction of Basic and Extended CRI frames.
    connect_request built(tunnel_connection, tl_data);
    built.control_hpai().ip_address(ip4(192, 168, 200, 12));
    built.control_hpai().ip_port(50100);
    built.data_hpai().ip_address(ip4(192, 168, 200, 20));
    built.data_hpai().ip_port(50100);
    CHECK(built.data() == raw);

    connect_request built_ext(tunnel_connection, tl_data, 0x110A);
    CHECK_EQ(built_ext.get_cri().length(), 6);
    CHECK_EQ(built_ext.get_cri().individual_address(), 0x110A);

    // Malformed HPAI/CRI combinations are rejected.
    bytes bad_cri_body;
    append(bad_cri_body, make_hpai(ipv4_udp, 192, 168, 200, 12, 50100));
    append(bad_cri_body, make_hpai(ipv4_udp, 192, 168, 200, 20, 50100));
    append(bad_cri_body, hex("05 04 02 00 00")); // invalid Tunnelling CRI length
    CHECK_THROWS(connect_request(frame(make_frame(st_connect_request, bad_cri_body))));

    // Control endpoint Route Back requires data endpoint Route Back.
    bytes rb_body;
    append(rb_body, make_hpai(ipv4_udp, 0, 0, 0, 0, 0));
    append(rb_body, make_hpai(ipv4_udp, 192, 168, 200, 20, 50100));
    append(rb_body, hex("04 04 02 00"));
    CHECK_THROWS(connect_request(frame(make_frame(st_connect_request, rb_body))));

    // Unsupported tunnelling layer is rejected.
    bytes bad_layer;
    append(bad_layer, make_hpai(ipv4_udp, 192, 168, 200, 12, 50100));
    append(bad_layer, make_hpai(ipv4_udp, 192, 168, 200, 20, 50100));
    append(bad_layer, hex("04 04 03 00"));
    CHECK_THROWS(connect_request(frame(make_frame(st_connect_request, bad_layer))));

    // Standard binary example from Core 8.8.6 (CONNECT_RESPONSE).
    bytes resp_raw = hex(
        "06 10 02 06 00 14 "
        "15 00 "
        "08 01 C0 A8 C8 14 C3 B4 "
        "04 04 11 0A"
    );
    connect_response resp(frame(resp_raw));
    CHECK_EQ(resp.channel_id(), 0x15);
    CHECK(resp.status() == cr_e_no_error);
    CHECK(resp.has_endpoint());
    CHECK(resp.has_crd());
    CHECK_EQ(resp.get_hpai().ip_address(), ip4(192, 168, 200, 20));
    CHECK_EQ(resp.get_hpai().ip_port(), 50100);
    CHECK_EQ(resp.get_crd().type(), tunnel_connection);
    CHECK_EQ(resp.get_crd().address(), 0x110A);

    // Error response contains only channel ID and status (no HPAI/CRD).
    connect_response err(frame(hex("06 10 02 06 00 08 15 24")));
    CHECK_EQ(err.channel_id(), 0x15);
    CHECK(err.status() == cr_e_no_more_connections);
    CHECK(!err.has_endpoint());
    CHECK(!err.has_crd());

    // Construction of the same frame must produce identical bytes.
    connect_response built_resp(tunnel_connection, 0x15, cr_e_no_error);
    built_resp.get_hpai().ip_address(ip4(192, 168, 200, 20));
    built_resp.get_hpai().ip_port(50100);
    built_resp.get_hpai().ip_address_octets(192, 168, 200, 20);
    built_resp.get_crd().address(0x110A);
    CHECK(built_resp.data() == resp_raw);
    CHECK_EQ(built_resp.data().size(), 20u);

    connect_response built_err(0x15, cr_e_no_more_connections);
    CHECK_EQ(built_err.data().size(), 8u);
    CHECK_EQ(built_err.channel_id(), 0x15);
    CHECK(built_err.status() == cr_e_no_more_connections);

    // Error cases: truncated response and error response with trailing bytes.
    connect_response built_noerr(tunnel_connection, 0x01, cr_e_no_error);
    CHECK_EQ(built_noerr.data().size(), 20u);
    // Truncated successful response is rejected.
    bytes truncated = resp_raw;
    truncated.resize(truncated.size() - 2);
    truncated[5] = static_cast<uint8_t>(truncated.size());
    CHECK_THROWS(connect_response(frame(truncated)));
    // Error response with extra bytes is rejected.
    CHECK_THROWS(connect_response(frame(hex("06 10 02 06 00 0C 15 24 00 00 00 00"))));
}

// ---------------------------------------------------------------------------
TEST(state_request_response) {
    bytes req_raw = hex("06 10 02 07 00 10 15 00 08 01 C0 A8 C8 0C C3 B4");
    state_request req(frame(req_raw));
    CHECK_EQ(req.channel_id(), 0x15);
    CHECK_EQ(req.reserved(), 0x00);
    CHECK_EQ(req.get_hpai().ip_address(), ip4(192, 168, 200, 12));
    CHECK_EQ(req.get_hpai().ip_port(), 50100);

    state_request built_req(0x15);
    built_req.get_hpai().ip_address(ip4(192, 168, 200, 12));
    built_req.get_hpai().ip_port(50100);
    built_req.get_hpai().ip_address_octets(192, 168, 200, 12);
    CHECK(built_req.data() == req_raw);

    bytes resp_raw = hex("06 10 02 08 00 08 15 00");
    state_response resp(frame(resp_raw));
    CHECK_EQ(resp.channel_id(), 0x15);
    CHECK(resp.status() == cr_e_no_error);
    state_response built_resp(0x15);
    CHECK(built_resp.data() == resp_raw);
    CHECK_EQ(built_resp.header().type(), st_connection_state_response);

    state_response err(frame(hex("06 10 02 08 00 08 15 21")));
    CHECK(err.status() == cr_e_connection_id);

    CHECK_THROWS(state_request(frame(hex("06 10 02 07 00 0E 15 00 08 01 C0 A8 C8 0C"))));
    CHECK_THROWS(state_response(frame(hex("06 10 02 08 00 0A 15 00 00 00"))));
}

// ---------------------------------------------------------------------------
TEST(disconnect_request_response) {
    bytes req_raw = hex("06 10 02 09 00 10 15 00 08 01 C0 A8 C8 0C C3 B4");
    disconnect_request req(frame(req_raw));
    CHECK_EQ(req.channel_id(), 0x15);
    CHECK_EQ(req.reserved(), 0x00);
    CHECK_EQ(req.get_hpai().ip_address(), ip4(192, 168, 200, 12));
    CHECK_EQ(req.get_hpai().ip_port(), 50100);

    disconnect_request built_req(0x15);
    built_req.get_hpai().ip_address(ip4(192, 168, 200, 12));
    built_req.get_hpai().ip_port(50100);
    CHECK(built_req.data() == req_raw);

    bytes resp_raw = hex("06 10 02 0A 00 08 15 00");
    disconnect_response resp(frame(resp_raw));
    CHECK_EQ(resp.channel_id(), 0x15);
    CHECK(resp.status() == cr_e_no_error);
    CHECK_EQ(resp.data().size(), 8u);

    disconnect_response built_resp(0x15, cr_e_no_error);
    CHECK(built_resp.data() == resp_raw);
    CHECK_EQ(built_resp.header().type(), st_disconnect_response);

    disconnect_response err(frame(hex("06 10 02 0A 00 08 15 2E")));
    CHECK(err.status() == cr_e_connection_in_use);

    // DISCONNECT_RESPONSE body must not contain an HPAI (Core 7.8.6).
    CHECK_THROWS(disconnect_response(frame(
        hex("06 10 02 0A 00 10 15 00 08 01 C0 A8 C8 0C C3 B4"))));
}

// ---------------------------------------------------------------------------
TEST(tunneling_request_ack) {
    // TUNNELLING_REQUEST carrying a cEMI L_Data.req (connection header length 4).
    bytes raw = hex(
        "06 10 04 20 00 15 "
        "04 15 00 00 "
        "11 00 BC E0 11 01 0A 01 01 00 81"
    );
    tunneling_request req(frame(raw));
    CHECK_EQ(req.get_tunneling_header().channel_id(), 0x15);
    CHECK_EQ(req.get_tunneling_header().sequence_counter(), 0x00);
    CHECK_EQ(req.get_tunneling_header().reserved(), 0x00);
    CHECK_EQ(req.get_tunneling_header().length(), 4);

    cemi_frame& cemi = req.get_cemi_frame();
    CHECK(cemi.message_code() == l_data_req);
    CHECK(cemi.frame_type() == standard_frame);
    CHECK(cemi.repetition() == repetition_allowed);
    CHECK(cemi.system_broadcast() == broadcast);
    CHECK(cemi.priority() == low_priority);
    CHECK(cemi.ack() == ack_dont_care);
    CHECK(cemi.confirm() == confirm_no_error);
    CHECK_EQ(static_cast<int>(cemi.data_length()), 1);
    CHECK_EQ(cemi.total_length(), 11);
    CHECK(cemi.get_npdu().address_type() == group_address);
    CHECK_EQ(cemi.get_npdu().hop_count(), 6);
    CHECK_EQ(cemi.get_npdu().source_address(), 0x1101);
    CHECK_EQ(cemi.get_npdu().destination_address(), 0x0A01);
    CHECK_EQ(static_cast<int>(cemi.get_npdu().octet_count()), 1);
    CHECK(cemi.get_tpdu().type() == tpdu_data_unnumbered);
    CHECK(cemi.get_tpdu().get_apdu().type() == group_value_write);
    CHECK(cemi.get_tpdu().get_apdu().value() == bytes{0x01});

    // Accept the 06h erratum in Figure 15 while still treating the header as 4 octets.
    bytes figure15 = raw;
    figure15[6] = 0x06;
    tunneling_request req15(frame(figure15));
    CHECK_EQ(req15.get_tunneling_header().channel_id(), 0x15);
    CHECK(req15.get_cemi_frame().message_code() == l_data_req);
    CHECK(req15.get_cemi_frame().get_apdu().type() == group_value_write);

    // Construction through cemi_data_req must match the raw frame.
    cemi_data_req cemi_req(group_value_write, 0x0A01, vt_dpt1);
    cemi_req.get_npdu().source_address(0x1101);
    cemi_req.get_npdu().hop_count(6);
    cemi_req.get_apdu().value({0x01});
    CHECK(cemi_req.data() == make_cemi_l_data_req_group_write_dpt1());
    tunneling_request built(cemi_req.get_cemi_frame(), 0x15, 0x00);
    CHECK(built.data() == raw);
    CHECK_EQ(built.header().type(), st_tunneling_request);

    // TUNNELLING_REQUEST with a long APDU (DPT9, 2 payload octets).
    bytes long_raw = hex(
        "06 10 04 20 00 17 "
        "04 15 01 00 "
        "29 00 BC E0 11 01 0A 01 03 00 80 0C 1A"
    );
    tunneling_request long_req(frame(long_raw));
    CHECK_EQ(long_req.get_tunneling_header().sequence_counter(), 1);
    auto& lc = long_req.get_cemi_frame();
    CHECK(lc.message_code() == l_data_ind);
    CHECK_EQ(static_cast<int>(lc.data_length()), 3);
    CHECK(lc.get_apdu().type() == group_value_write);
    CHECK(lc.get_apdu().value() == (bytes{0x0C, 0x1A}));
    CHECK_EQ(lc.get_apdu().raw_apci(), 0x080);

    // TUNNELLING_ACK example from Tunnelling 6.2.
    bytes ack_raw = hex("06 10 04 21 00 0A 04 15 00 00");
    tunneling_ack ack(frame(ack_raw));
    CHECK_EQ(ack.channel_id(), 0x15);
    CHECK_EQ(ack.sequence_counter(), 0x00);
    CHECK(ack.status() == th_e_no_error);
    tunneling_ack ack_from_req(req);
    CHECK(ack_from_req.data() == ack_raw);
    tunneling_ack explicit_ack(0x15, 0x00, th_e_no_error);
    CHECK(explicit_ack.data() == ack_raw);

    // Error cases: truncated response and error response with trailing bytes.
    bytes bad_len = raw;
    bad_len[6] = 0x05;
    CHECK_THROWS(tunneling_request(frame(bad_len)));
    bytes trailing_ack = ack_raw;
    trailing_ack.push_back(0x00);
    trailing_ack[5] = static_cast<uint8_t>(trailing_ack.size());
    CHECK_THROWS(tunneling_ack(frame(trailing_ack)));
    bytes wrong_service = raw;
    wrong_service[3] = 0x21;
    CHECK_THROWS(tunneling_request(frame(wrong_service)));
}

// ---------------------------------------------------------------------------
TEST(tunneling_feature_services) {
    // GET
    bytes get_raw = hex("06 10 04 22 00 0C 04 15 03 00 01 00");
    tunneling_feature_get get_req(frame(get_raw));
    CHECK_EQ(get_req.get_tunneling_header().channel_id(), 0x15);
    CHECK_EQ(get_req.get_tunneling_header().sequence_counter(), 0x03);
    CHECK(get_req.feature() == t_interface_feature::supported_emi_type);
    CHECK_EQ(get_req.feature_id(), 0x01);
    CHECK_EQ(get_req.reserved(), 0x00);
    tunneling_feature_get get_built(0x15, 0x03, t_interface_feature::supported_emi_type);
    CHECK(get_built.data() == get_raw);

    // RESPONSE
    bytes resp_raw = hex("06 10 04 23 00 0E 04 15 03 00 06 00 11 0A");
    tunneling_feature_response resp(frame(resp_raw));
    CHECK(resp.feature() == t_interface_feature::interface_individual_address);
    CHECK(resp.return_code() == success);
    CHECK_EQ(resp.value().size(), 2u);
    CHECK_EQ(resp.value()[0], 0x11);
    CHECK_EQ(resp.value()[1], 0x0A);
    tunneling_feature_response resp_built(0x15, 0x03,
                                        t_interface_feature::interface_individual_address,
                                        success, {0x11, 0x0A});
    CHECK(resp_built.data() == resp_raw);

    // SET
    bytes set_raw = hex("06 10 04 24 00 0E 04 15 04 00 06 00 11 0B");
    tunneling_feature_set set_req(frame(set_raw));
    CHECK(set_req.feature() == t_interface_feature::interface_individual_address);
    CHECK_EQ(set_req.reserved(), 0x00);
    CHECK_EQ(set_req.value().size(), 2u);
    CHECK_EQ(set_req.value()[0], 0x11);
    CHECK_EQ(set_req.value()[1], 0x0B);
    tunneling_feature_set set_built(0x15, 0x04,
                                  t_interface_feature::interface_individual_address,
                                  {0x11, 0x0B});
    CHECK(set_built.data() == set_raw);

    // INFO
    bytes info_raw = hex("06 10 04 25 00 0D 04 15 05 00 03 00 01");
    tunneling_feature_info info(frame(info_raw));
    CHECK(info.feature() == t_interface_feature::bus_connection_status);
    CHECK_EQ(info.reserved(), 0x00);
    CHECK_EQ(info.value().size(), 1u);
    CHECK_EQ(info.value()[0], 0x01);
    tunneling_feature_info info_built(0x15, 0x05,
                                    t_interface_feature::bus_connection_status, {0x01});
    CHECK(info_built.data() == info_raw);

    // RESPONSE carrying an error return code and no value.
    bytes err_resp_raw = hex("06 10 04 23 00 0C 04 15 03 00 06 FB");
    tunneling_feature_response err_resp(frame(err_resp_raw));
    CHECK(err_resp.feature() == t_interface_feature::interface_individual_address);
    CHECK(err_resp.return_code() == access_read_only);
    CHECK_EQ(err_resp.value().size(), 0u);

    // GET with an extra trailing byte is rejected.
    bytes bad_get = get_raw;
    bad_get.push_back(0x00);
    bad_get[5] = static_cast<uint8_t>(bad_get.size());
    CHECK_THROWS(tunneling_feature_get(frame(bad_get)));
}

// ---------------------------------------------------------------------------
TEST(routing_indication) {
    // ROUTING_INDICATION with a cEMI L_Data.ind (group value write, DPT1).
    bytes cemi_raw = hex("29 00 BC E0 11 01 0A 01 01 00 81");
    bytes raw = make_frame(st_routing_indication, cemi_raw);
    CHECK_EQ(raw.size(), 17u);
    routing_indication ind(frame(raw));
    auto& cemi = ind.get_cemi_frame();
    CHECK(cemi.message_code() == l_data_ind);
    CHECK(cemi.get_npdu().address_type() == group_address);
    CHECK_EQ(cemi.get_npdu().source_address(), 0x1101);
    CHECK_EQ(cemi.get_npdu().destination_address(), 0x0A01);
    CHECK(cemi.get_apdu().type() == group_value_write);
    CHECK(cemi.get_apdu().value() == bytes{0x01});

    // Construction from a cemi_frame carrying L_Data.ind.
    cemi_container container(cemi_raw);
    routing_indication built(container.get_cemi_frame());
    CHECK(built.data() == raw);
    CHECK_EQ(built.header().type(), st_routing_indication);

    // Extended frame (FT=0), system priority, individual addressing.
    bytes extended_cemi = hex("29 00 00 74 11 01 12 05 01 00 00"); // Extended frame, System priority, IA
    bytes ext_route = make_frame(st_routing_indication, extended_cemi);
    routing_indication ext_ind(frame(ext_route));
    CHECK(ext_ind.get_cemi_frame().frame_type() == extended_frame);
    CHECK(ext_ind.get_cemi_frame().priority() == system_priority);
    CHECK(ext_ind.get_cemi_frame().get_npdu().address_type() == individual_address);
    CHECK_EQ(ext_ind.get_cemi_frame().get_npdu().destination_address(), 0x1205);
    CHECK(ext_ind.get_cemi_frame().get_apdu().type() == group_value_read);

    // A cEMI L_Data.req is rejected inside ROUTING_INDICATION.
    bytes cemi_req = make_cemi_l_data_req_group_write_dpt1();
    CHECK_THROWS(routing_indication(frame(make_frame(st_routing_indication, cemi_req))));

    // Truncated cEMI inside ROUTING_INDICATION is rejected.
    bytes bad = make_frame(st_routing_indication, bytes{0x29, 0x00});
    CHECK_THROWS(routing_indication(frame(bad)));
}

// ---------------------------------------------------------------------------
TEST(routing_lost_and_busy) {
    // ROUTING_LOST_MESSAGE example from Routing 6.2.
    bytes lost_raw = hex("06 10 05 31 00 0A 04 00 00 05");
    routing_lost_message lost(frame(lost_raw));
    CHECK_EQ(lost.structure_length(), 4);
    CHECK_EQ(lost.device_state(), 0x00);
    CHECK_EQ(lost.number_of_lost_messages(), 5);
    routing_lost_message built_lost(0x00, 5);
    CHECK(built_lost.data() == lost_raw);

    // ROUTING_BUSY example from Routing 6.3 (erratum: Structure Length = 04h).
    bytes busy_raw = hex("06 10 05 32 00 0C 04 00 00 64 00 00");
    routing_busy busy(frame(busy_raw));
    CHECK_EQ(busy.structure_length(), 0x04);
    CHECK_EQ(busy.device_state(), 0x00);
    CHECK_EQ(busy.wait_time(), 100);
    CHECK_EQ(busy.control_field(), 0x0000);

    routing_busy built_busy(0x00, 100);
    CHECK_EQ(built_busy.structure_length(), 0x06);
    CHECK_EQ(built_busy.data().size(), 12u);
    CHECK_EQ(built_busy.wait_time(), 100);
    CHECK_EQ(built_busy.control_field(), 0);

    // Normative structure length 06h with non-zero wait/control fields.
    routing_busy busy6(frame(hex("06 10 05 32 00 0C 06 01 00 50 12 34")));
    CHECK_EQ(busy6.structure_length(), 0x06);
    CHECK_EQ(busy6.device_state(), 0x01);
    CHECK_EQ(busy6.wait_time(), 80);
    CHECK_EQ(busy6.control_field(), 0x1234);

    CHECK_THROWS(routing_lost_message(frame(hex("06 10 05 31 00 0A 03 00 00 05"))));
    CHECK_THROWS(routing_lost_message(frame(hex("06 10 05 31 00 0A 04 00 00 05 00"))));
    CHECK_THROWS(routing_busy(frame(hex("06 10 05 32 00 0B 06 00 00 64 00 00"))));
    CHECK_THROWS(routing_busy(frame(hex("06 10 05 32 00 0C 05 00 00 64 00 00"))));
}

// ---------------------------------------------------------------------------
TEST(cemi_data_req_build) {
    // DPT1 group write short form
    cemi_data_req dpt1(group_value_write, 0x0A01, vt_dpt1);
    dpt1.get_npdu().source_address(0x1101);
    dpt1.get_npdu().hop_count(6);
    dpt1.get_apdu().value({1});
    CHECK(dpt1.data() == hex("11 00 BC E0 11 01 0A 01 01 00 81"));
    CHECK_EQ(dpt1.total_length(), 11);
    CHECK_EQ(dpt1.frame_type(), standard_frame);
    CHECK_EQ(dpt1.repetition(), repetition_allowed);
    CHECK_EQ(dpt1.system_broadcast(), broadcast);
    CHECK_EQ(dpt1.priority(), low_priority);
    CHECK_EQ(dpt1.ack(), ack_dont_care);
    CHECK_EQ(dpt1.get_npdu().address_type(), group_address);
    CHECK_EQ(dpt1.get_npdu().hop_count(), 6);
    CHECK_EQ(dpt1.get_tpdu().get_apdu().type(), group_value_write);
    CHECK(dpt1.get_apdu().value() == bytes{1});

    // DPT14 (4 payload bytes) uses the long APDU form.
    cemi_data_req dpt14(group_value_write, 0x0A01, vt_dpt14, {0x3F, 0x80, 0x00, 0x00});
    CHECK_EQ(dpt14.total_length(), 15);
    CHECK_EQ(static_cast<int>(dpt14.data_length()), 5);
    CHECK_EQ(dpt14.data()[8], 5);      // L = 4 + 1
    CHECK_EQ(dpt14.data()[9], 0x00);   // TPCI + APCI high
    CHECK_EQ(dpt14.data()[10], 0x80);  // APCI low = group_value_write
    CHECK_EQ(dpt14.data()[11], 0x3F);
    CHECK_EQ(dpt14.data()[14], 0x00);
    CHECK_EQ(dpt14.get_apdu().type(), group_value_write);
    CHECK(dpt14.get_apdu().value() == (bytes{0x3F, 0x80, 0x00, 0x00}));

    // group_value_read has no payload (short APDU).
    cemi_data_req read(group_value_read, 0x0A01);
    read.get_npdu().source_address(0x1101);
    read.get_npdu().hop_count(6);
    CHECK(read.data() == hex("11 00 BC E0 11 01 0A 01 01 00 00"));
    CHECK(read.get_apdu().type() == group_value_read);
    CHECK(read.get_apdu().value() == bytes{0});
    CHECK(read.get_tpdu().type() == tpdu_data_unnumbered);

    // Individual Address Write broadcast using individual addressing.
    cemi_data_req ia_write(individual_address_write, 0x0000, vt_dpt7, {0x11, 0x0A});
    ia_write.get_npdu().address_type(individual_address);
    ia_write.get_npdu().source_address(0x0000);
    ia_write.priority(system_priority);
    CHECK_EQ(ia_write.get_apdu().type(), individual_address_write);
    CHECK(ia_write.get_apdu().value() == (bytes{0x11, 0x0A}));
    CHECK_EQ(ia_write.get_npdu().address_type(), individual_address);
    CHECK_EQ(ia_write.priority(), system_priority);

    // Copy and move of cemi_container preserve a valid view.
    cemi_container copy(dpt1);
    CHECK(copy.get_apdu().type() == group_value_write);
    CHECK(copy.data() == dpt1.data());
    cemi_container moved(std::move(copy));
    CHECK(moved.get_npdu().destination_address() == 0x0A01);
}

// ---------------------------------------------------------------------------
TEST(cemi_l_data_variants) {
    // L_Data.con with the confirm error flag set.
    cemi_container con(hex("2E 00 BD E0 11 01 0A 01 01 00 41"));
    CHECK(con.message_code() == l_data_con);
    CHECK(con.confirm() == confirm_error);
    CHECK(con.priority() == low_priority);
    CHECK(con.get_apdu().type() == group_value_response);
    CHECK(con.get_apdu().value() == bytes{1});

    // L_Data.req setters/getters
    cemi_container req(hex("11 00 BC E0 11 01 0A 01 01 00 81"));
    req.frame_type(extended_frame);
    CHECK(req.frame_type() == extended_frame);
    req.frame_type(standard_frame);
    req.repetition(no_repetition);
    CHECK(req.repetition() == no_repetition);
    req.system_broadcast(sys_broadcast);
    CHECK(req.system_broadcast() == sys_broadcast);
    req.priority(urgent_priority);
    CHECK(req.priority() == urgent_priority);
    req.priority(normal_priority);
    CHECK(req.priority() == normal_priority);
    req.ack(ack_requested);
    CHECK(req.ack() == ack_requested);
    req.confirm(confirm_error);
    CHECK(req.confirm() == confirm_error);
    req.get_npdu().hop_count(7);
    CHECK_EQ(req.get_npdu().hop_count(), 7);
    req.get_npdu().extended_frame_format(0x01);
    CHECK_EQ(req.get_npdu().extended_frame_format(), 1);
    req.get_npdu().address_type(individual_address);
    CHECK(req.get_npdu().address_type() == individual_address);
    req.get_npdu().address_type(group_address);
    CHECK(req.get_npdu().address_type() == group_address);
    req.get_npdu().destination_address(0x1234);
    CHECK_EQ(req.get_npdu().destination_address(), 0x1234);
    req.get_npdu().source_address(0xABCD);
    CHECK_EQ(req.get_npdu().source_address(), 0xABCD);

    // L_Data.ind with RF medium Additional Information (type 02, length 8).
    bytes rf_cemi = hex(
        "29 0A "
        "02 08 80 01 02 03 04 05 06 07 "
        "BC E0 11 01 0A 01 02 00 80 0A"
    );
    cemi_container rf(rf_cemi);
    CHECK(rf.message_code() == l_data_ind);
    CHECK_EQ(rf.get_cemi_frame().add_info_length(), 10);
    CHECK_EQ(rf.get_cemi_frame().additional_info().size(), 1u);
    CHECK(rf.get_cemi_frame().additional_info()[0].type() == t_add_info_type::rf_medium);
    CHECK_EQ(rf.get_cemi_frame().additional_info()[0].data_length(), 8);
    CHECK_EQ(rf.get_cemi_frame().additional_info()[0].data()[0], 0x80);
    CHECK_EQ(rf.get_cemi_frame().additional_info()[0].data()[7], 0x07);
    CHECK_EQ(rf.data_length(), 2);
    CHECK(rf.get_apdu().type() == group_value_write);
    CHECK(rf.get_apdu().value() == bytes{0x0A});
}

// ---------------------------------------------------------------------------
TEST(cemi_additional_info) {
    // L_Busmon.ind with AddInfo: status (03), relative timestamp (04),
    // and extended timestamp (06), sorted by type.
    bytes busmon = hex(
        "2B 0D "
        "03 01 8B "
        "04 02 12 34 "
        "06 04 01 02 03 04 "
        "BC 11 01 0A 01 01 00 81"
    );
    cemi_container c(busmon);
    CHECK(c.message_code() == l_busmon_ind);
    CHECK_EQ(c.get_cemi_frame().add_info_length(), 0x0D);
    CHECK_EQ(c.get_cemi_frame().additional_info().size(), 3u);
    CHECK_EQ(c.get_cemi_frame().busmonitor_error_flags().value(), 0x8B);
    CHECK_EQ(c.get_cemi_frame().timestamp_relative().value(), 0x1234);
    CHECK_EQ(c.get_cemi_frame().extended_timestamp().value(), 0x01020304u);
    CHECK_EQ(c.get_cemi_frame().raw_data_length(), 8);
    auto raw = c.get_cemi_frame().raw_data();
    CHECK_EQ(raw[0], 0xBC);
    CHECK_EQ(raw[7], 0x81);
    CHECK_EQ(c.get_cemi_frame().total_length(), 23);

    // Additional Information validation errors.
    // AddIL extends beyond the frame.
    CHECK_THROWS(cemi_container(bytes{0x2B, 0x7F, 0x03, 0x01, 0x00}));
    // Unsorted types (04 before 03) are rejected.
    CHECK_THROWS(cemi_container(hex("2B 07 04 02 00 01 03 01 00 BC")));
    // Wrong status payload length (must be 1) is rejected.
    CHECK_THROWS(cemi_container(hex("2B 08 03 02 00 00 04 02 00 01 BC")));
    // Block crossing the AddIL boundary is rejected.
    CHECK_THROWS(cemi_container(hex("2B 04 03 01 00 04 02")));
    // Unknown/reserved types are accepted as generic TLV blocks.
    cemi_container unknown(hex("2B 05 09 03 00 00 00 BC"));
    CHECK_EQ(unknown.get_cemi_frame().additional_info().size(), 1u);
    CHECK(unknown.get_cemi_frame().additional_info()[0].type() == t_add_info_type::preamble_postamble);

    // Manufacturer data AddInfo (FE, len >= 3)
    bytes mfr_cemi = hex("29 06 FE 04 00 01 0A BC BC E0 11 01 0A 01 01 00 81");
    cemi_container m(mfr_cemi);
    CHECK_EQ(m.get_cemi_frame().additional_info().size(), 1u);
    CHECK(m.get_cemi_frame().additional_info()[0].type() == t_add_info_type::manufacturer_data);
    CHECK_EQ(m.get_cemi_frame().additional_info()[0].data()[0], 0x00);
    CHECK_THROWS(cemi_container(hex("29 04 FE 02 00 01 BC E0 11 01 0A 01 01 00 81")));
}

// ---------------------------------------------------------------------------
TEST(cemi_raw_and_busmon) {
    // L_Raw.ind
    bytes raw_ind = hex("2D 00 BC 11 01 0A 01 01 00 81");
    cemi_container ind(raw_ind);
    CHECK(ind.message_code() == l_raw_ind);
    CHECK_EQ(ind.get_cemi_frame().add_info_length(), 0);
    CHECK_EQ(ind.get_cemi_frame().raw_data_length(), 8);
    {
        auto raw_span = ind.get_cemi_frame().raw_data();
        CHECK_EQ(raw_span.size(), 8u);
        for (std::size_t i = 0; i < 8; ++i) CHECK_EQ(raw_span[i], ind.data()[2 + i]);
    }
    CHECK_EQ(ind.data_length(), 0);

    // L_Raw.req with a delay time AddInfo block (type 05, 4 bytes).
    bytes raw_req = hex("10 06 05 04 00 00 00 00 AA BB CC");
    cemi_container req(raw_req);
    CHECK(req.message_code() == l_raw_req);
    CHECK_EQ(req.get_cemi_frame().add_info_length(), 6);
    CHECK_EQ(req.get_cemi_frame().additional_info().size(), 1u);
    CHECK(req.get_cemi_frame().additional_info()[0].type() == t_add_info_type::delay_time);
    CHECK_THROWS(req.get_apdu()); // get_apdu is not available for L_Raw
    (void)raw_ind;
}

// ---------------------------------------------------------------------------
TEST(cemi_poll_data) {
    // L_Poll_Data.req: MC=13, AddIL=00, Ctrl1, Ctrl2, Src, Dst, NoS
    bytes req_raw = hex("13 00 3C 00 11 01 00 00 0F");
    cemi_container req(req_raw);
    CHECK(req.message_code() == l_poll_data_req);
    CHECK_EQ(req.get_cemi_frame().poll_slots(), 0x0F);
    CHECK_THROWS(req.get_cemi_frame().poll_data());

    // L_Poll_Data.con with two Poll Data bytes.
    bytes con_raw = hex("25 00 3C 00 11 01 00 00 02 AA BB");
    cemi_container con(con_raw);
    CHECK(con.message_code() == l_poll_data_con);
    CHECK_EQ(con.get_cemi_frame().poll_slots(), 0x02);
    auto pd = con.get_cemi_frame().poll_data();
    CHECK_EQ(pd.size(), 2u);
    CHECK_EQ(pd[0], 0xAA);
    CHECK_EQ(pd[1], 0xBB);

    // Trailing bytes in the request are rejected.
    CHECK_THROWS(cemi_container(hex("13 00 3C 00 11 01 00 00 0F 00")));
}

// ---------------------------------------------------------------------------
TEST(cemi_tdata) {
    // T_Data_Individual.req carrying property_value_read (APCI 0x3D5).
    bytes ind_raw = hex("4A 00 00 00 00 00 00 00 01 03 D5");
    cemi_container ind(ind_raw);
    CHECK(ind.message_code() == t_data_individual_req);
    CHECK(ind.get_cemi_frame().is_t_data_message());
    CHECK_EQ(ind.get_cemi_frame().data_length(), 1);
    CHECK_EQ(ind.get_cemi_frame().get_tpdu().type(), tpdu_data_unnumbered);
    CHECK(ind.get_apdu().type() == property_value_read);
    CHECK_EQ(ind.get_apdu().raw_apci(), 0x3D5);

    // T_Data_Connected.req with numbered transfer and sequence number 2.
    bytes conn_raw = hex("41 00 00 00 00 00 00 00 01 48 80");
    cemi_container conn(conn_raw);
    CHECK(conn.message_code() == t_data_connected_req);
    CHECK(conn.get_cemi_frame().get_tpdu().type() == tpdu_data_numbered);
    CHECK_EQ(conn.get_cemi_frame().get_tpdu().sequence_number(), 2);
    CHECK(conn.get_apdu().type() == group_value_write);

    // T_Data_Individual.ind
    cemi_container ind2(hex("94 00 00 00 00 00 00 00 01 03 D6"));
    CHECK(ind2.message_code() == t_data_individual_ind);
    CHECK(ind2.get_apdu().type() == property_value_response);

    // T_Data_Connected.ind
    cemi_container conn2(hex("89 00 00 00 00 00 00 00 01 40 80"));
    CHECK(conn2.message_code() == t_data_connected_ind);
    CHECK(conn2.get_cemi_frame().get_tpdu().type() == tpdu_data_numbered);
}

// ---------------------------------------------------------------------------
TEST(cemi_reset_and_properties) {
    // M_Reset.req / ind
    cemi_container reset_req(bytes{0xF1});
    CHECK(reset_req.message_code() == m_reset_req);
    CHECK_EQ(reset_req.total_length(), 1);
    CHECK(!reset_req.get_cemi_frame().has_add_info_field());
    CHECK_EQ(reset_req.get_cemi_frame().add_info_length(), 0);
    CHECK_THROWS(reset_req.get_apdu());
    cemi_container reset_ind(bytes{0xF0});
    CHECK(reset_ind.message_code() == m_reset_ind);
    CHECK_THROWS(cemi_container(bytes{0xF1, 0x00}));

    // M_PropRead.req: IOT=0001, OI=01, PID=0D, NoE=1, SIx=0
    cemi_container pread_req(hex("FC 00 01 01 0D 10 00"));
    CHECK(pread_req.message_code() == m_prop_read_req);
    CHECK_EQ(pread_req.get_cemi_frame().interface_object_type(), 0x0001);
    CHECK_EQ(pread_req.get_cemi_frame().object_instance(), 0x01);
    CHECK_EQ(pread_req.get_cemi_frame().property_id(), 0x0D);
    CHECK_EQ(pread_req.get_cemi_frame().number_of_elements(), 1);
    CHECK_EQ(pread_req.get_cemi_frame().start_index(), 0);
    CHECK_EQ(pread_req.get_cemi_frame().property_data().size(), 0u);

    // M_PropRead.con positive: NoE=1, SIx=0, data=12 34
    cemi_container pread_con(hex("FB 00 01 01 0D 10 00 12 34"));
    CHECK(pread_con.message_code() == m_prop_read_con);
    CHECK_EQ(pread_con.get_cemi_frame().number_of_elements(), 1);
    auto pdata = pread_con.get_cemi_frame().property_data();
    CHECK_EQ(pdata.size(), 2u);
    CHECK_EQ(pdata[0], 0x12);
    CHECK_EQ(pdata[1], 0x34);

    // M_PropRead.con negative: NoE=0, SIx=2, Error=07 (Void DP)
    cemi_container pread_err(hex("FB 00 01 01 0D 00 02 07"));
    CHECK_EQ(pread_err.get_cemi_frame().number_of_elements(), 0);
    CHECK_EQ(pread_err.get_cemi_frame().start_index(), 2);
    CHECK_EQ(pread_err.get_cemi_frame().property_data().size(), 1u);
    CHECK_EQ(pread_err.get_cemi_frame().property_data()[0], 0x07);

    // M_PropWrite.req: NoE=1, SIx=1, data=AA BB
    cemi_container pwrite_req(hex("F6 00 01 01 0D 10 01 AA BB"));
    CHECK(pwrite_req.message_code() == m_prop_write_req);
    CHECK_EQ(pwrite_req.get_cemi_frame().number_of_elements(), 1);
    CHECK_EQ(pwrite_req.get_cemi_frame().start_index(), 1);
    CHECK_EQ(pwrite_req.get_cemi_frame().property_data().size(), 2u);

    // Positive M_PropWrite.con carries no data.
    cemi_container pwrite_con(hex("F5 00 01 01 0D 10 01"));
    CHECK(pwrite_con.message_code() == m_prop_write_con);
    CHECK_EQ(pwrite_con.get_cemi_frame().number_of_elements(), 1);
    CHECK_EQ(pwrite_con.get_cemi_frame().start_index(), 1);
    CHECK_EQ(pwrite_con.get_cemi_frame().property_data().size(), 0u);

    // M_PropWrite.con negative: NoE=0, SIx=1, Error=05
    cemi_container pwrite_err(hex("F5 00 01 01 0D 00 01 05"));
    CHECK_EQ(pwrite_err.get_cemi_frame().number_of_elements(), 0);
    CHECK_EQ(pwrite_err.get_cemi_frame().property_data()[0], 0x05);

    // M_PropInfo.ind: NoE=2, SIx=3, data=01
    cemi_container pinfo(hex("F7 00 01 01 0D 20 03 01"));
    CHECK(pinfo.message_code() == m_prop_info_ind);
    CHECK_EQ(pinfo.get_cemi_frame().number_of_elements(), 2);
    CHECK_EQ(pinfo.get_cemi_frame().start_index(), 3);
    CHECK_EQ(pinfo.get_cemi_frame().property_data().size(), 1u);

    // Error cases: truncated response and error response with trailing bytes.
    CHECK_THROWS(cemi_container(hex("FC 00 01 01 0D 10 00 00")));   // trailing byte in Read.req
    CHECK_THROWS(cemi_container(hex("FC 00 01 01 0D 00 00")));      // NoE=0 in Read.req
    CHECK_THROWS(cemi_container(hex("F5 00 01 01 0D 10 01 00")));   // data in positive Write.con
    CHECK_THROWS(cemi_container(hex("FB 00 01 01 0D 00 02")));      // missing error code
    CHECK_THROWS(cemi_container(hex("F6 00 01 01 0D 10 01")));      // missing data in Write.req
}

// ---------------------------------------------------------------------------
TEST(apdu_decoding) {
    auto apdu_type = [](std::initializer_list<uint8_t> values) {
        bytes b(values);
        apdu a(b, 0);
        return a.type();
    };

    // Short 4-bit APCI service codes.
    CHECK(apdu_type({0x00, 0x00}) == group_value_read);
    CHECK(apdu_type({0x00, 0x40}) == group_value_response);
    CHECK(apdu_type({0x00, 0x80}) == group_value_write);
    CHECK(apdu_type({0x00, 0x80 | 0x3F}) == group_value_write);
    CHECK(apdu_type({0x00, 0xC0}) == individual_address_write);
    CHECK(apdu_type({0x01, 0x00}) == individual_address_read);
    CHECK(apdu_type({0x01, 0x40}) == individual_address_response);
    CHECK(apdu_type({0x01, 0x80}) == adc_read);
    CHECK(apdu_type({0x01, 0xC0}) == adc_response);

    // Long 10-bit APCI service codes.
    CHECK(apdu_type({0x01, 0xC8}) == system_network_parameter_read);
    CHECK(apdu_type({0x01, 0xC9}) == system_network_parameter_response);
    CHECK(apdu_type({0x01, 0xCA}) == system_network_parameter_write);
    CHECK(apdu_type({0x01, 0xFB}) == memory_ext_write);
    CHECK(apdu_type({0x01, 0xFD}) == memory_ext_read);
    CHECK(apdu_type({0x02, 0x00}) == memory_read);
    CHECK(apdu_type({0x02, 0x40}) == memory_response);
    CHECK(apdu_type({0x02, 0x80}) == memory_write);
    CHECK(apdu_type({0x03, 0x00}) == device_descriptor_read);
    CHECK(apdu_type({0x03, 0xD5}) == property_value_read);
    CHECK(apdu_type({0x03, 0xD6}) == property_value_response);
    CHECK(apdu_type({0x03, 0xD7}) == property_value_write);
    CHECK(apdu_type({0x03, 0xF1}) == secure_service);
    CHECK(apdu_type({0x03, 0xE0}) == domain_address_write);

    // Short form: 6-bit value in the second octet.
    bytes short_buf = {0x00, 0x80 | 0x15};
    apdu short_apdu(short_buf, 0);
    CHECK(short_apdu.type() == group_value_write);
    CHECK(short_apdu.raw_apci() == 0x095);
    CHECK(short_apdu.value() == bytes{0x15});
    short_apdu.value({0x0A});
    CHECK_EQ(short_buf[1], 0x80 | 0x0A);
    CHECK(short_apdu.type() == group_value_write);

    // Changing the service type must not overwrite short-form data bits.
    short_apdu.type(group_value_response);
    CHECK(short_apdu.type() == group_value_response);
    CHECK_EQ(short_buf[1], 0x40 | 0x0A);

    // Long form: payload starts after the 2-octet APCI.
    bytes long_buf = {0x00, 0x80, 0x0C, 0x1A};
    apdu long_apdu(long_buf, 0);
    CHECK(long_apdu.type() == group_value_write);
    CHECK(long_apdu.value() == (bytes{0x0C, 0x1A}));
    long_apdu.value({0x11, 0x22});
    CHECK(long_buf[2] == 0x11 && long_buf[3] == 0x22);
    CHECK(long_apdu.value() == (bytes{0x11, 0x22}));

    // type setter for a long 10-bit APCI.
    long_apdu.type(memory_read);
    CHECK(long_apdu.type() == memory_read);
    CHECK_EQ(static_cast<int>(long_buf[0] & 0x03), 2);
    CHECK_EQ(long_buf[1], 0x00);

    // Error cases: truncated response and error response with trailing bytes.
    bytes empty_buf;
    CHECK_THROWS(apdu(std::span<uint8_t>(empty_buf)));
    bytes one = {0x00};
    CHECK_THROWS(apdu(one, 0).type());
    CHECK_THROWS(apdu(one, 0).value());
}

// ---------------------------------------------------------------------------
TEST(tpdu_and_npdu) {
    // tpdu control PDU
    bytes ctrl = {0x80};
    tpdu connect_pdu(ctrl, 0);
    CHECK(connect_pdu.control());
    CHECK(!connect_pdu.numbered());
    CHECK(connect_pdu.type() == tpdu_connect);

    bytes disc = {0x81};
    tpdu disc_pdu(disc, 0);
    CHECK(disc_pdu.type() == tpdu_disconnect);

    bytes ack = {0xC2 | (5 << 2), 0x00};
    tpdu ack_pdu(ack, 0);
    CHECK(ack_pdu.type() == tpdu_ack);
    CHECK_EQ(ack_pdu.sequence_number(), 5);

    bytes nak = {0xC3 | (7 << 2), 0x00};
    tpdu nak_pdu(nak, 0);
    CHECK(nak_pdu.type() == tpdu_nack);
    CHECK_EQ(nak_pdu.sequence_number(), 7);

    // Numbered data transfer (T_Data_Connected).
    bytes numbered = {0x40 | (3 << 2), 0x80};
    tpdu num_pdu(numbered, 0);
    CHECK(num_pdu.type() == tpdu_data_numbered);
    CHECK(num_pdu.numbered());
    CHECK(!num_pdu.control());
    CHECK_EQ(num_pdu.sequence_number(), 3);
    CHECK(num_pdu.get_apdu().type() == group_value_write);
    num_pdu.sequence_number(9);
    CHECK_EQ(num_pdu.sequence_number(), 9);
    CHECK(num_pdu.type() == tpdu_data_numbered);
    CHECK(num_pdu.get_apdu().type() == group_value_write);

    // Transport PDU type changes and bit setters.
    tpdu mutate(numbered, 0);
    mutate.type(tpdu_data_unnumbered);
    CHECK(mutate.type() == tpdu_data_unnumbered);
    mutate.type(tpdu_connect);
    CHECK(mutate.type() == tpdu_connect);
    CHECK_EQ(mutate.raw()[0], 0x80);
    mutate.type(tpdu_disconnect);
    CHECK_EQ(mutate.raw()[0], 0x81);
    mutate.type(tpdu_ack);
    CHECK(mutate.type() == tpdu_ack);
    mutate.type(tpdu_nack);
    CHECK(mutate.type() == tpdu_nack);
    mutate.control(false);
    CHECK(!mutate.control());
    mutate.numbered(true);
    CHECK(mutate.numbered());

    // npdu
    bytes npdu_buf = hex("E0 11 01 0A 01 01 00 81");
    npdu npdu_frame{std::span<uint8_t>(npdu_buf)};
    CHECK(npdu_frame.address_type() == group_address);
    CHECK_EQ(npdu_frame.hop_count(), 6);
    CHECK_EQ(npdu_frame.extended_frame_format(), 0);
    CHECK_EQ(npdu_frame.source_address(), 0x1101);
    CHECK_EQ(npdu_frame.destination_address(), 0x0A01);
    CHECK_EQ(npdu_frame.octet_count(), 1);
    CHECK(npdu_frame.get_tpdu().type() == tpdu_data_unnumbered);
    CHECK(npdu_frame.get_apdu().type() == group_value_write);

    npdu_frame.address_type(individual_address);
    CHECK(npdu_frame.address_type() == individual_address);
    npdu_frame.hop_count(7);
    CHECK_EQ(npdu_frame.hop_count(), 7);
    npdu_frame.extended_frame_format(0x04);
    CHECK_EQ(npdu_frame.extended_frame_format(), 4);
    npdu_frame.source_address(0x2222);
    npdu_frame.destination_address(0x3333);
    CHECK_EQ(npdu_frame.source_address(), 0x2222);
    CHECK_EQ(npdu_frame.destination_address(), 0x3333);
    npdu_frame.octet_count(1);
    CHECK_EQ(npdu_frame.octet_count(), 1);

    // NPDU octet count mismatch is rejected.
    bytes bad_npdu = hex("E0 11 01 0A 01 02 00 81");
    CHECK_THROWS(npdu(std::span<uint8_t>(bad_npdu)));
    bytes empty_tpdu;
    CHECK_THROWS(tpdu(empty_tpdu, 0));
}

// ---------------------------------------------------------------------------
TEST(strict_rejections) {
    // Unknown cEMI message code.
    CHECK_THROWS(cemi_container(bytes{0x99, 0x00, 0x00}));
    // L_Data: L does not match the frame size.
    CHECK_THROWS(cemi_container(hex("11 00 BC E0 11 01 0A 01 02 00 81")));
    CHECK_THROWS(cemi_container(hex("11 00 BC E0 11 01 0A 01 01 00")));
    // Truncated L_Data frame.
    CHECK_THROWS(cemi_container(hex("11 00 BC E0 11 01 0A")));
    // TUNNELLING_REQUEST without a cEMI frame.
    CHECK_THROWS(tunneling_request(frame(hex("06 10 04 20 00 0A 04 15 00 00"))));
    // Wrong service type for the frame class.
    CHECK_THROWS(search_request(frame(hex("06 10 02 02 00 0E 08 01 C0 A8 C8 0C 0E 57"))));
    CHECK_THROWS(connect_response(frame(hex("06 10 02 05 00 14 15 00 08 01 C0 A8 C8 14 C3 B4 04 04 11 0A"))));
    // HPAI: TCP is not Route Back.
    CHECK_THROWS([] {
        bytes b = make_hpai(ipv4_tcp, 192, 168, 1, 1, 3671);
        hpai h(b, 0);
        return h.protocol();
    }());
    // hpai: protocol=0
    CHECK_THROWS([] {
        bytes b = make_hpai(0, 192, 168, 1, 1, 3671);
        hpai h(b, 0);
        return h.protocol();
    }());
    // CRD: length does not match connection type.
    CHECK_THROWS([] {
        bytes b = hex("04 03 00 00");
        crd c(b, 0);
        return c.length();
    }());
    // CRI: Basic form has no Individual Address.
    CHECK_THROWS([] {
        bytes b = hex("04 04 02 00");
        cri cri(b, 0);
        return cri.individual_address();
    }());
    // DIB type 0xFF is not used.
    bytes dib_bad = make_device_info_dib();
    dib_bad[1] = 0xFF;
    bytes body;
    append(body, dib_bad);
    append(body, make_supp_svc_dib());
    CHECK_THROWS(description_response(frame(make_frame(st_description_response, body))));
}

// ---------------------------------------------------------------------------
int main() {
    for (const auto& test : registry()) {
        g_current_test = test.name;
        const int before = g_failures;
        test.fn();
        std::cout << (g_failures == before ? "[ OK ] " : "[FAIL] ") << test.name << "\n";
    }
    std::cout << "\nTotal checks: " << g_checks << ", failures: " << g_failures << "\n";
    return g_failures == 0 ? 0 : 1;
}

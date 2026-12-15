// Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>
// SPDX-License-Identifier: MIT
//
// knx_types.h
//
// Protocol constants, enumerations, and small value types used by the KNX
// library. The numeric values follow the KNX Standard v3.0.0:
//   - 03_08_02 Core (KNXnet/IP)
//   - 03_08_04 Tunnelling
//   - 03_08_05 Routing
//   - 03_06_03 EMI/IMI (cEMI)
//   - 03_03_04 Transport Layer
//   - 03_03_07 Application Layer
//

#ifndef KNX_TYPES_H
#define KNX_TYPES_H

#include <cstdint>

namespace ashprenger::knx {

    // -------------------------------------------------------------------------
    // cEMI value types for building L_Data.req frames.
    //
    // The numeric value of each enumerator is the number of payload octets
    // that follow the 10-bit APCI in the long APDU form. A value of 0 selects
    // the optimized short APDU form, where a single 6-bit value is stored in
    // the low six bits of the second TPDU octet.
    // -------------------------------------------------------------------------
    enum t_value_type : uint8_t {
        vt_nothing = 0x00, // no payload (e.g. GroupValueRead)
        vt_dpt1 = 0x00,
        vt_dpt2 = 0x00,
        vt_dpt3 = 0x00,
        vt_dpt4 = 0x01,
        vt_dpt5 = 0x01,
        vt_dpt6 = 0x01,
        vt_dpt7 = 0x02,
        vt_dpt8 = 0x02,
        vt_dpt9 = 0x02,
        vt_dpt10 = 0x03,
        vt_dpt11 = 0x03,
        vt_dpt12 = 0x04,
        vt_dpt13 = 0x04,
        vt_dpt14 = 0x04,
        vt_dpt15 = 0x04,
        vt_dpt16 = 0x0e,
        vt_dpt17 = 0x01,
        vt_dpt18 = 0x01,
        vt_dpt19 = 0x08,
        vt_dpt20 = 0x01,
        vt_dpt232 = 0x03,
        vt_dpt251 = 0x06
    };

    // -------------------------------------------------------------------------
    // Application Layer Control Information (APCI), 10 bits.
    //
    // Values below 0x1C8 use the short 4-bit APCI encoding in which the
    // lower 6 bits of the 10-bit field may carry data. Values from 0x1C8
    // onward always use the full 10-bit service code.
    // -------------------------------------------------------------------------
    enum t_apdu : uint16_t {
        // Group communication services (multicast communication mode).
        group_value_read = 0x000,
        group_value_response = 0x040,
        group_value_write = 0x080,
        group_value_unknown = 0x0ff,

        // Broadcast communication mode services.
        individual_address_write = 0x0c0,
        individual_address_read = 0x100,
        individual_address_response = 0x140,
        individual_address_serial_number_read = 0x3dc,
        individual_address_serial_number_response = 0x3dd,
        individual_address_serial_number_write = 0x3de,

        // System broadcast communication mode services.
        system_network_parameter_read = 0x1c8,
        system_network_parameter_response = 0x1c9,
        system_network_parameter_write = 0x1ca,

        // Open media specific system broadcast services.
        domain_address_write = 0x3e0,
        domain_address_read = 0x3e1,
        domain_address_response = 0x3e2,
        domain_address_selective_read = 0x3e3,
        domain_address_serial_number_read = 0x3ec,
        domain_address_serial_number_response = 0x3ed,
        domain_address_serial_number_write = 0x3ee,

        // Point-to-point and connection-oriented services.
        adc_read = 0x180,
        adc_response = 0x1C0,
        property_value_ext_read = 0x1CC,
        property_value_ext_response = 0x1CD,
        property_value_ext_write_con = 0x1CE,
        property_value_ext_write_con_response = 0x1CF,
        property_value_ext_write_un_con = 0x1D0,
        property_ext_description_read = 0x1D2,
        property_ext_description_response = 0x1D3,
        function_property_ext_command = 0x1D4,
        function_property_ext_state = 0x1D5,
        function_property_ext_state_response = 0x1D6,
        memory_ext_write = 0x1FB,
        memory_ext_write_response = 0x1FC,
        memory_ext_read = 0x1FD,
        memory_ext_read_response = 0x1FE,
        memory_read = 0x200,
        memory_response = 0x240,
        memory_write = 0x280,
        user_memory_read = 0x2C0,
        user_memory_response = 0x2C1,
        user_memory_write = 0x2C2,
        user_manufacturer_info_read = 0x2C5,
        user_manufacturer_info_response = 0x2C6,
        function_property_command = 0x2C7,
        function_property_state = 0x2C8,
        function_property_state_response = 0x2C9,
        device_descriptor_read = 0x300,
        device_descriptor_response = 0x340,
        restart = 0x380,
        restart_master_reset = 0x381,
        routing_table_open = 0x3C0,
        routing_table_read = 0x3C1,
        routing_table_read_response = 0x3C2,
        routing_table_write = 0x3C3,
        memory_router_write = 0x3CA,
        memory_router_read_response = 0x3C9,
        authorize_request = 0x3d1,
        authorize_response = 0x3d2,
        key_write = 0x3d3,
        key_response = 0x3d4,
        property_value_read = 0x3d5,
        property_value_response = 0x3d6,
        property_value_write = 0x3d7,
        property_description_read = 0x3d8,
        property_description_response = 0x3d9,

        // KNX Data Security service.
        secure_service = 0x3F1
    };

    // -------------------------------------------------------------------------
    // Transport Layer PDU kinds (decoded from the first TPDU octet).
    // -------------------------------------------------------------------------
    enum t_tpdu {
        tpdu_data_unnumbered, // T_Data_Group / T_Data_Broadcast / T_Data_Individual
        tpdu_data_numbered,   // T_Data_Connected
        tpdu_connect,         // T_Connect
        tpdu_disconnect,      // T_Disconnect
        tpdu_ack,             // T_ACK
        tpdu_nack             // T_NACK
    };

    // Address type flag stored in bit 7 of the NPDU control field (cEMI Ctrl2).
    enum t_address : uint8_t {
        individual_address = 0x00,
        group_address = 0x80
    };

    // -------------------------------------------------------------------------
    // KNXnet/IP connection types (Core 7.8.1, Table 7).
    // -------------------------------------------------------------------------
    typedef uint8_t t_connection;
    enum : uint8_t {
        device_mgmt_connection = 3, // device configuration connection
        tunnel_connection = 4,      // KNX telegram tunnelling connection
        remlog_connection = 6,      // remote logging
        remconf_connection = 7,     // remote configuration
        objsvr_connection = 8       // object server
    };

    // KNX layer requested in a Tunnelling Connection Request Information (CRI).
    typedef uint8_t t_tunneling_layer;
    enum : uint8_t {
        tl_data = 0x02,         // data link layer tunnel
        tl_raw = 0x04,          // cEMI raw tunnel
        tl_busmonitoring = 0x80 // busmonitor tunnel
    };

    // -------------------------------------------------------------------------
    // cEMI message codes (EMI/IMI Table 1).
    // -------------------------------------------------------------------------
    enum t_message_code : uint8_t {
        // L_Data services.
        l_data_req = 0x11,
        l_data_con = 0x2E,
        l_data_ind = 0x29,

        // L_Raw services.
        l_raw_req = 0x10,
        l_raw_ind = 0x2D,
        l_raw_con = 0x2F,

        // L_Busmon service.
        l_busmon_ind = 0x2B,

        // L_Poll_Data services.
        l_poll_data_req = 0x13,
        l_poll_data_con = 0x25,

        // cEMI Transport Layer services.
        t_data_individual_req = 0x4A,
        t_data_individual_ind = 0x94,
        t_data_connected_req = 0x41,
        t_data_connected_ind = 0x89,

        // Local device management: value properties.
        m_prop_read_req = 0xFC,
        m_prop_read_con = 0xFB,
        m_prop_write_req = 0xF6,
        m_prop_write_con = 0xF5,
        m_prop_info_ind = 0xF7,

        // Local device management: function properties.
        m_func_prop_command_req = 0xF8,
        m_func_prop_command_con = 0xFA,
        m_func_prop_state_read_req = 0xF9,
        m_func_prop_state_read_con = 0xFA,

        // Further cEMI management services.
        m_reset_req = 0xF1,
        m_reset_ind = 0xF0
    };

    // Frame format flag (bit 7 of cEMI control field 1).
    enum t_frame_format : uint8_t {
        extended_frame = 0x00,
        standard_frame = 0x80
    };

    // Priority field (bits 3..2 of cEMI control field 1).
    enum t_priority : uint8_t {
        low_priority = 0xC,    // normal group communication
        normal_priority = 0x4, // central functions
        urgent_priority = 0x8, // alarms
        system_priority = 0x0  // device programming and management
    };

    // Repeat flag (bit 5 of cEMI control field 1).
    enum t_repetition : uint8_t {
        no_repetition = 0,
        was_repeated = 0,
        repetition_allowed = 0x20,
        was_not_repeated = 0x20
    };

    // System broadcast flag (bit 4 of cEMI control field 1).
    enum t_system_broadcast : uint8_t {
        sys_broadcast = 0x00,
        broadcast = 0x10
    };

    // Acknowledge request flag (bit 1 of cEMI control field 1).
    enum t_ack_type : uint8_t {
        ack_dont_care = 0x00,
        ack_requested = 0x02
    };

    // Confirm flag (bit 0 of cEMI control field 1, L_Data.con only).
    enum t_confirm : uint8_t {
        confirm_no_error = 0,
        confirm_error = 1
    };

    // Host protocol codes used in HPAI structures (Core 8.6.2.1).
    typedef uint8_t t_ip_protocol;
    enum : uint8_t {
        ipv4_udp = 1,
        ipv4_tcp = 2
    };

    // -------------------------------------------------------------------------
    // KNXnet/IP service type identifiers.
    // -------------------------------------------------------------------------
    enum t_service : uint16_t {
        st_search_request = 0x201,
        st_search_response = 0x202,
        st_description_request = 0x203,
        st_description_response = 0x204,
        st_connect_request = 0x205,
        st_connect_response = 0x206,
        st_connection_state_request = 0x207,
        st_connection_state_response = 0x208,
        st_disconnect_request = 0x209,
        st_disconnect_response = 0x20A,
        st_search_request_ext = 0x20B,
        st_search_response_ext = 0x20C,
        st_device_configuration_request = 0x310,
        st_device_configuration_ack = 0x311,
        st_tunneling_request = 0x420,
        st_tunneling_ack = 0x421,
        st_tunneling_feature_get = 0x422,
        st_tunneling_feature_response = 0x423,
        st_tunneling_feature_set = 0x424,
        st_tunneling_feature_info = 0x425,
        st_routing_indication = 0x530,
        st_routing_lost_message = 0x531,
        st_routing_busy = 0x532
    };

    // Status and error codes returned in KNXnet/IP service responses.
    enum t_connection_error : uint8_t {
        cr_e_no_error = 0x00,
        cr_e_host_protocol_type = 0x01,
        cr_e_version_not_supported = 0x02,
        cr_e_sequence_number = 0x04,
        cr_e_error = 0x0F,
        cr_e_connection_id = 0x21,
        cr_e_connection_type = 0x22,
        cr_e_connection_option = 0x23,
        cr_e_no_more_connections = 0x24,
        cr_e_no_more_unique_connections = 0x25,
        cr_e_data_connection = 0x26,
        cr_e_knx_connection = 0x27,
        cr_e_authorisation_error = 0x28,
        cr_e_tunneling_layer = 0x29,
        cr_e_no_tunneling_address = 0x2D,
        cr_e_connection_in_use = 0x2E
    };

    // Status field carried in a TUNNELLING_ACK connection header.
    enum t_tunneling_error : uint8_t {
        th_e_no_error = 0x00
    };

    // -------------------------------------------------------------------------
    // Unified return codes for Tunnelling Feature services (Tunnelling v2).
    // -------------------------------------------------------------------------
    enum t_return_codes : uint8_t {
        success = 0x00,
        success_with_crc = 0x01,
        memory_error = 0xF1,
        invalid_command = 0xF2,
        impossible_command = 0xF3,
        exceeds_max_apdu_length = 0xF4,
        data_overflow = 0xF5,
        out_of_min_range = 0xF6,
        out_of_max_range = 0xF7,
        data_void = 0xF8,
        temporarily_not_available = 0xF9,
        access_write_only = 0xFA,
        access_read_only = 0xFB,
        access_denied = 0xFC,
        address_void = 0xFD,
        data_type_conflict = 0xFE,
        generic_error = 0xFF
    };

    // -------------------------------------------------------------------------
    // Description Information Block (DIB) type codes (Core 7.5.4).
    // -------------------------------------------------------------------------
    enum class t_dib_type : uint8_t {
        device_info = 0x01,
        supp_svc_families = 0x02,
        ip_config = 0x03,
        ip_cur_config = 0x04,
        knx_addresses = 0x05,
        secured_services = 0x06,
        tunneling_info = 0x07,
        extended_device_info = 0x08,
        manufacturer_data = 0xFE
    };

    // KNX medium codes used in the Device Information DIB (Table 2).
    enum class t_knx_medium : uint8_t {
        reserved_01 = 0x01,
        tp1 = 0x02,
        pl110 = 0x04,
        reserved_08 = 0x08,
        rf = 0x10,
        knx_ip = 0x20
    };

    // KNXnet/IP service family identifiers (Core Table 3).
    enum class t_service_family : uint8_t {
        core = 0x02,
        device_management = 0x03,
        tunneling = 0x04,
        routing = 0x05,
        remote_logging = 0x06,
        remote_configuration = 0x07,
        object_server = 0x08,
        security = 0x09
    };

    // Tunnelling v2 interface feature identifiers (Tunnelling 3.6).
    enum class t_interface_feature : uint8_t {
        supported_emi_type = 0x01,
        device_descriptor_type_0 = 0x02,
        bus_connection_status = 0x03,
        manufacturer_code = 0x04,
        active_emi_type = 0x05,
        interface_individual_address = 0x06,
        max_apdu_length = 0x07,
        feature_info_service_enable = 0x08
    };

    // Search Request Parameter (SRP) type codes (Core Table 6).
    enum class t_srp_type : uint8_t {
        invalid = 0x00,
        select_by_programming_mode = 0x01,
        select_by_mac_address = 0x02,
        select_by_service = 0x03,
        request_dibs = 0x04
    };

    // Additional Information type identifiers (EMI/IMI Table, 4.1.4.3.1).
    enum class t_add_info_type : uint8_t {
        reserved = 0x00,
        pl_medium = 0x01,
        rf_medium = 0x02,
        busmonitor_status = 0x03,
        timestamp_relative = 0x04,
        delay_time = 0x05,
        extended_timestamp = 0x06,
        bi_bat = 0x07,
        rf_multi = 0x08,
        preamble_postamble = 0x09,
        rf_fast_ack = 0x0A,
        manufacturer_data = 0xFE,
        reserved_ff = 0xFF
    };

    // Error codes of cEMI local property management services (Table 14).
    enum t_property_error : uint8_t {
        prop_err_unspecified = 0x00,
        prop_err_out_of_range = 0x01,
        prop_err_out_of_max_range = 0x02,
        prop_err_out_of_min_range = 0x03,
        prop_err_memory_error = 0x04,
        prop_err_read_only = 0x05,
        prop_err_illegal_command = 0x06,
        prop_err_void_dp = 0x07,
        prop_err_type_conflict = 0x08,
        prop_err_index_range_error = 0x09,
        prop_err_value_temporarily_not_writable = 0x0A
    };

} // namespace ashprenger::knx

#endif // KNX_TYPES_H

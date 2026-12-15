# KNXnet/IP frames

All frames share the 6-octet header parsed by `knx::ip_header`:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | Header Length = `0x06` |
| 1 | 1 | Protocol Version = `0x10` |
| 2 | 2 | Service Type Identifier (big endian) |
| 4 | 2 | Total Length (big endian) |

## Core services

| Service | ID | Class | Body |
| --- | --- | --- | --- |
| `SEARCH_REQUEST` | `0x0201` | `search_request` | HPAI (discovery endpoint, UDP) |
| `SEARCH_RESPONSE` | `0x0202` | `search_response` | HPAI (control endpoint) + DIBs |
| `DESCRIPTION_REQUEST` | `0x0203` | `description_request` | HPAI (control endpoint) |
| `DESCRIPTION_RESPONSE` | `0x0204` | `description_response` | DIBs |
| `CONNECT_REQUEST` | `0x0205` | `connect_request` | HPAI control + HPAI data + CRI |
| `CONNECT_RESPONSE` | `0x0206` | `connect_response` | Channel ID + Status (+ HPAI data + CRD on success) |
| `CONNECTIONSTATE_REQUEST` | `0x0207` | `state_request` | Channel ID + Reserved + HPAI control |
| `CONNECTIONSTATE_RESPONSE` | `0x0208` | `state_response` | Channel ID + Status |
| `DISCONNECT_REQUEST` | `0x0209` | `disconnect_request` | Channel ID + Reserved + HPAI control |
| `DISCONNECT_RESPONSE` | `0x020A` | `disconnect_response` | Channel ID + Status |
| `SEARCH_REQUEST_EXTENDED` | `0x020B` | `search_request_extended` | HPAI + SRP list |
| `SEARCH_RESPONSE_EXTENDED` | `0x020C` | `search_response_extended` | HPAI + DIB list (unique types) |

### HPAI (`knx::hpai`)

8 octets: length (`0x08`), host protocol (`ipv4_udp = 1`, `ipv4_tcp = 2`),
4-octet IPv4 address, 2-octet port.

Validation rules:

- only `ipv4_udp` and `ipv4_tcp` protocol codes are accepted;
- address and port must either both be zero (Route Back) or both be non-zero;
- `ipv4_tcp` is only valid in Route Back encoding.

### CRI and CRD

- `knx::cri` — Basic (4 octets) or Extended (6 octets, with Individual
  Address). Tunnelling CRIs validate the layer (`tl_data`, `tl_raw`,
  `tl_busmonitoring`).
- `knx::crd` — 4 octets for `tunnel_connection` (includes assigned Individual
  Address), 2 octets for other connection types.

### DIBs

| Type | ID | Class | Length |
| --- | --- | --- | --- |
| Device Information | `0x01` | `device_info_dib` | 54 |
| Supported Service Families | `0x02` | `supported_service_families_dib` | 2 + 2×N |
| IP Config | `0x03` | `ip_config_dib` | 16 |
| IP Current Config | `0x04` | `ip_current_config_dib` | 20 |
| KNX Addresses | `0x05` | `knx_addresses_dib` | 2 + 2×N |
| Tunnelling Information | `0x07` | `tunneling_info_dib` | 4 + 4×N |
| Extended Device Information | `0x08` | `extended_device_info_dib` | 8 |
| Manufacturer Data | `0xFE` | `manufacturer_data_dib` | >= 4 |

`device_info_dib` exposes medium, device status/programming mode, Individual
Address, project-installation ID, serial number, multicast address, MAC
address, and NUL-terminated friendly name. Tunnelling Information slots
decode usable/authorised/free bits.

### Search Request Parameters (`knx::srp`)

Second octet holds the Mandatory bit (bit 7) and the 7-bit type code:

| Type | Code | Length | Payload |
| --- | --- | --- | --- |
| Select By Programming Mode | `0x01` | 2 | none |
| Select By MAC Address | `0x02` | 8 | 6-octet MAC |
| Select By Service | `0x03` | 4 | family ID + minimum version |
| Request DIBs | `0x04` | even >= 4 | list of DIB type codes |

## Tunnelling services

| Service | ID | Class | Body |
| --- | --- | --- | --- |
| `TUNNELLING_REQUEST` | `0x0420` | `tunneling_request` | Connection Header + cEMI frame |
| `TUNNELLING_ACK` | `0x0421` | `tunneling_ack` | Connection Header (last octet = status) |
| `TUNNELLING_FEATURE_GET` | `0x0422` | `tunneling_feature_get` | Header + Feature ID + Reserved |
| `TUNNELLING_FEATURE_RESPONSE` | `0x0423` | `tunneling_feature_response` | Header + Feature ID + Return Code + Value |
| `TUNNELLING_FEATURE_SET` | `0x0424` | `tunneling_feature_set` | Header + Feature ID + Reserved + Value |
| `TUNNELLING_FEATURE_INFO` | `0x0425` | `tunneling_feature_info` | Header + Feature ID + Reserved + Value |

The connection header (`knx::tunneling_header`) is 4 octets: length (`0x04`),
channel ID, sequence counter, reserved (or status in `TUNNELLING_ACK`).
`tunneling_ack(request)` creates an acknowledgement with the same channel and
sequence counter.

Interface feature identifiers are provided by `t_interface_feature` (values
`0x01`..`0x08`) and return codes by `t_return_codes`.

## Routing services

| Service | ID | Class | Body |
| --- | --- | --- | --- |
| `ROUTING_INDICATION` | `0x0530` | `routing_indication` | cEMI `L_Data.ind` |
| `ROUTING_LOST_MESSAGE` | `0x0531` | `routing_lost_message` | Structure Length `0x04` + DeviceState + LostCount(2) |
| `ROUTING_BUSY` | `0x0532` | `routing_busy` | Structure Length + DeviceState + WaitTime(2) + Control(2) |

`routing_indication` rejects cEMI frames whose message code is not
`l_data_ind` (`0x29`), as required by Routing 3.8.

---

Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>

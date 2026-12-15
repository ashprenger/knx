# cEMI frames

cEMI (Common EMI, KNX EMI/IMI clause 4.1) is the medium-independent frame
format carried inside `TUNNELLING_REQUEST` and `ROUTING_INDICATION`.

## Generic structure

Services with Additional Information (all L_* and T_Data services):

| Field | Size | Description |
| --- | --- | --- |
| Message Code | 1 | see `t_message_code` |
| Additional Info Length | 1 | octets occupied by Additional Information |
| Additional Information | variable | concatenated TLV blocks, sorted by Type ID |
| Service Information | variable | type-specific payload |

Local device management services (`M_Reset.*`, `M_Prop*`) omit the AddIL and
Additional Information fields; their payload starts immediately after the
Message Code.

## Supported message codes

| Family | Codes | Description |
| --- | --- | --- |
| `L_Data` | `0x11`, `0x2E`, `0x29` | `req`, `con`, `ind` — control fields, addresses, TPDU/APDU |
| `L_Raw` | `0x10`, `0x2F`, `0x2D` | `req`, `con`, `ind` — raw medium frame |
| `L_Busmon` | `0x2B` | `ind` — raw frame plus busmonitor AddInfo |
| `L_Poll_Data` | `0x13`, `0x25` | `req`, `con` — polling slots and poll data |
| `T_Data_Individual` | `0x4A`, `0x94` | `req`, `ind` |
| `T_Data_Connected` | `0x41`, `0x89` | `req`, `ind` |
| `M_Reset` | `0xF1`, `0xF0` | `req`, `ind` |
| `M_PropRead` | `0xFC`, `0xFB` | property read request/confirmation |
| `M_PropWrite` | `0xF6`, `0xF5` | property write request/confirmation |
| `M_PropInfo` | `0xF7` | property info indication |

## L_Data layout

Offsets relative to the cEMI start (AddIL = Additional Info Length):

| Offset | Field |
| --- | --- |
| `0` | Message Code |
| `1` | AddIL |
| `2 .. 1+AddIL` | Additional Information |
| `2+AddIL` | Control Field 1 (`frame_type`, `repetition`, `system_broadcast`, `priority`, `ack`, `confirm`) |
| `3+AddIL` | Control Field 2 (`address_type`, `hop_count`, EFF) |
| `4+AddIL` | Source Address (2) |
| `6+AddIL` | Destination Address (2) |
| `8+AddIL` | L — octet count (TPDU length minus first octet) |
| `9+AddIL` | TPDU / APDU (L + 1 octets) |

### NPDU, TPDU, APDU views

- `knx::npdu` starts at Control Field 2 and exposes `address_type()`,
  `hop_count()`, `extended_frame_format()`, `source_address()`,
  `destination_address()`, `octet_count()`, `get_tpdu()`, `get_apdu()`.
  It validates `size == 7 + octet_count`.
- `knx::tpdu` decodes `tpdu_connect`, `tpdu_disconnect`, `tpdu_ack`,
  `tpdu_nack`, `tpdu_data_numbered`, and `tpdu_data_unnumbered`, together with
  `sequence_number()`, `numbered()`, and `control()`.
- `knx::apdu` decodes 4-bit short APCI codes (below `0x1C8`, with 6-bit
  payload) and 10-bit APCI codes. `value()` returns the 6-bit value for the
  short form or the payload octets following the APCI for the long form.

## Additional Information

`add_info_block` parses one TLV record and validates known fixed lengths:

| Type ID | Enum | Length |
| --- | --- | --- |
| `0x01` | `pl_medium` | 2 |
| `0x02` | `rf_medium` | 8 |
| `0x03` | `busmonitor_status` | 1 |
| `0x04` | `timestamp_relative` | 2 |
| `0x05` | `delay_time` | 4 |
| `0x06` | `extended_timestamp` | 4 |
| `0x07` | `bi_bat` | 2 |
| `0x08` | `rf_multi` | 4 |
| `0x09` | `preamble_postamble` | 3 |
| `0xFE` | `manufacturer_data` | >= 3 |
| `0x0A` | `rf_fast_ack` | variable |

Blocks must be sorted by Type ID in non-decreasing order; otherwise parsing
fails with `parse_error`. `cemi_frame` provides convenience accessors
`busmonitor_error_flags()`, `timestamp_relative()`, and
`extended_timestamp()`.

## Construction helpers

- `knx::cemi_container` owns a cEMI byte buffer and exposes a `cemi_frame`
  view; it can parse raw bytes/span or allocate an empty L_Data.req template.
- `knx::cemi_data_req` builds an L_Data.req with standard control defaults:

```cpp
knx::cemi_data_req req(knx::group_value_write, 0x0A01, knx::vt_dpt14,
                       {0x3F, 0x80, 0x00, 0x00});
req.get_npdu().source_address(0x1101);
```

## Library-specific checks

Beyond structural bounds, the cEMI parser enforces:

- `L` matches the exact TPDU size (`TPDU size == L + 1`);
- `M_PropRead.req` has no data and `NoE > 0`;
- positive `M_PropWrite.con` carries no data;
- negative confirmations carry exactly one error-code octet;
- `M_Reset` frames contain only the message code;
- unknown message codes raise `parse_error`.

The 4-bit `NoE` and 12-bit `SIx` fields of property services are decoded from
the packed 16-bit big-endian word at offsets `5..6`.

---

Copyright (c) 2026 Alexander Shprenger <alexander@shprenger.com>

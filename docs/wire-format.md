# Wire format — binary protocol v3 (DEST v2)

One envelope for every message. Byte order is big-endian.

## 1. Envelope

```
 0       1       2      3        4        6        8        12       16
 +-------+-------+------+--------+--------+--------+--------+--------+
 | 'H'   | 'C'   | ver=3| msg    | total  | group  | node_id| boot_id|
 +-------+-------+------+--------+--------+--------+--------+--------+
 16       20               28       32      33      34       38      46    54  56
 +--------+----------------+--------+-------+-------+--------+-------+-----+--------+
 | seq    | ts (u64)       | epoch  | hs_st | role  | tenure | ah[8] |ack[8]|ext_len|
 +--------+----------------+--------+-------+-------+--------+-------+-----+--------+
 |  TLV block (ext_len bytes)  |  MAC (16 bytes, truncated HMAC-SHA256)              |
 +--------------------------------------------------------------------------------+
```

- Header = 56 bytes (`DHAC_PULSE_HDR_LEN`); MAC = 16 bytes; minimum packet = 72.
- Max packet = 1400 bytes (`DHAC_PULSE_MAX_LEN`).
- `total` = 56 + ext_len + 16.
- MAC = first 16 bytes of `HMAC-SHA256(key, header || TLV)`; key = group key
  (channel 0) or observer key (channel 1).

## 2. Message types (`msg_type`, byte 3)

| Value | Name | Notes |
|---|---|---|
| `0x01` | `PULSE` | cluster heartbeat |
| `0x02` | `PROBE_REQ` | FD probe |
| `0x03` | `PROBE_REP` | FD probe reply |
| `0x04` | `STATE_REQ` | state request |
| `0x05` | `STATE_REP` | state reply |
| `0x10` | `OBSERVER_STATE` | former `PROXY_STATE` |
| `0x11` | `OBSERVER_ACK` | former `PROXY_ACK` |
| `0x12` | `OBSERVER_CMD` | former `PROXY_CMD` |

## 3. TLV

`Tag (1) | Len (2, BE) | Value (Len)`. Tag bit `0x80` (`DHAC_TLV_CRITICAL`) on
an unknown tag drops the packet; `0x40..0x7F` is the application range
(`DHAC_TLV_EXPERIMENTAL`), ignored by all.

| Tag | Name | Payload |
|---|---|---|
| `0x01` | `TENURE_VECTOR` | `count` + `count × (node_id u32, tenure u32)` |
| `0x02` | `RECOVERY_FROM` | `node_id u32` (single declarant) |
| `0x03` | `RECOVERYS_FROM` | `count` + `count × node_id u32` (multi) |
| `0x04` | `RECOVERY_FINISH` | `recovered u32, initiator u32, cmd_id u32` |
| `0x05` | `LOAD` | `cpu_idle_pct u8, session_limit u16 [, calls u16 [, loadavg u16]]` |
| `0x06` | `DEST` (ver=2) | see §4 |
| `0x07` | `CFG_HASH` | 8 bytes |
| `0x08` | `CAPS` | `u32` bitmask |
| `0x09` | `MAP_VIEW` | `count` + `count × (node_id u32, role u8)` |
| `0x0A` | `CMD` | `cmd_id u32, op u8, initiator u32, target u32, ts u64` |
| `0x0B` | `CMD_ACK` | `cmd_id u32, ts u64` |
| `0x0C` | `SESSIONS` | `u16` (0xFFFF = saturated) |

## 4. DEST v2 (`0x06`, `ver = 2`)

Fixed header (13 bytes) then up to `DHAC_DEST_MAX_SUB` (4) nested containers.

```
ver u8 | flags u8 | priority u8 | weight u16 | maxload u16 | setid u8 |
interval u32 | sub_count u8
```

Then, for each sub descriptor, a nested container
`DHAC_TLV_DEST_SUB_ITEM (0x10)` with a 2-byte length whose body is a sequence
of **string sub-TLVs** (`Len` = 1 byte, no NUL):

| Sub-tag | Meaning |
|---|---|
| `0x01` `PROFILE` | profile/service name |
| `0x02` `URI` | primary URI |
| `0x03` `BIND_URI` | bind URI |
| `0x04` `WS_BIND` | WS bind URI |
| `0x05` `WSS_BIND` | WSS bind URI |

An empty string is not emitted. A descriptor that would overflow the packet is
dropped and `sub_count` is patched to the number actually written, so an
over-long list degrades to a shorter valid DEST rather than failing the packet.

`priority`, `weight` and `maxload` are reserved (0) in v1.

## 5. DEST flags

`0x01` DRAIN, `0x02` MAINTENANCE, `0x04` QUARANTINE, `0x08` BACKUP.

## 6. CAPS bits

`0x01` LOAD, `0x02` CFG_HASH, `0x04` DEST, `0x08` MAP_VIEW, `0x10` RECOVERY,
`0x20` CMD, `0x40` SESSIONS.

# Integration guide

## 1. Threading contract

`libdhac` is a **single-threaded state machine**. There are **no mutexes**
inside the library. The host must serialize **all** calls for one `dhac_ctx_t`
with its own lock:

- `dhac_engine_on_packet()`
- `dhac_engine_tick()`
- `dhac_ctx_reload()`, `dhac_ctx_set_maintenance()`, `dhac_ctx_set_safe_mode()`
- all getters

Callbacks (`on_event`, `on_failover_consider`, `on_recovery_batch`,
`on_peer_telemetry`) run **inside** `tick` / `on_packet`, i.e. under the host
lock. If a handler needs to call back into host APIs, buffer the work and
dispatch it after releasing the lock, or use a non-blocking queue.

A typical host runs two threads: a `recv` thread calling
`dhac_engine_on_packet()` and a `tick` thread calling `dhac_engine_tick()`
every 50–100 ms — both taking the same lock.

## 2. Time

The library never reads a clock. Two timestamps are passed in:

- `now_mono_ms` — a monotonic millisecond clock, used for **liveness**.
- `now_wall_ms` — wall-clock milliseconds, used for the wire `ts` field and the
  skew check.

Any age computation goes through the `dhac_age_ms(now, seen)` guard, which
returns 0 when `seen` is 0 or in the future, so a concurrent update can never
wrap to `2^64 - 1`.

## 3. Callbacks

| Callback | Required | Purpose |
|---|---|---|
| `send_udp` | yes | Send a datagram. `channel` 0 = cluster, 1 = observer. |
| `log` | no | Receives `(level, msg)`. |
| `on_event` | no | Per-transition discrete events (`dhac_event_t`). |
| `on_failover_consider` | no | A MASTER failed; here is the `dhac_redist_result_t`. |
| `on_recovery_batch` | no | Aggregated snapshot of active recovery declarations. |
| `on_peer_telemetry` | no | Observer mode: per-peer availability (hysteresis applied). |
| `get_local_metrics` | no | Fill `dhac_metrics_t` for LOAD/SESSIONS. |
| `get_local_endpoints` | no | Fill up to 4 `dhac_endpoint_t` for DEST. |
| `encode_app_tlv` / `on_app_tlv` | no | Custom TLV extension. |

## 4. Driving the engine

```c
/* recv thread */
status = dhac_engine_on_packet(ctx, channel, buf, len, src_ip, src_port,
                               now_mono_ms, now_wall_ms);

/* tick thread, every 50-100 ms */
dhac_engine_tick(ctx, now_mono_ms, now_wall_ms);
```

`dhac_engine_on_packet()` returns a `dhac_pkt_status_t` and updates the
`dhac_stats_t` counters accordingly (short, magic, legacy v2, ver, len, mac,
tlv, critical, group, unknown node, self loopback, dup, skew, type).

## 5. Maintenance, SAFE_MODE and reload

- `dhac_ctx_set_maintenance(ctx, 1)` — park the node: it becomes
  `MAINTENANCE`, frees its MASTER slot and re-enters at the tail on exit.
- `dhac_ctx_set_safe_mode(ctx, reason)` — **terminal** protective state. There
  is no `clear`: recover by destroying and recreating the context.
- `dhac_ctx_reload(ctx, new_cfg, ...)` — applies live fields (members, keys,
  consensus/timers, observer tuning/targets) and returns
  `DHAC_ERR_RELOAD_DEFERRED` if a transport-identity field changed
  (`node_mode`, `group_name`, `self_*`, `unicast_only`, `multicast_address`,
  `port`, `ttl`, `observer.enabled`, `observer.port`).

## 6. Observer mode

Set `cfg.node_mode = DHAC_NODE_OBSERVER`. The library then:

- disables FD/handshake/roles and never sends PULSE/PROBE;
- decodes incoming `OBSERVER_STATE` (`0x10`) with `observer.security_key`;
- keeps a per-node table and applies hysteresis: after `observer.dead_misses`
  missed intervals a node is marked unavailable, after
  `observer.recover_pulses` valid packets it is available again;
- calls `on_peer_telemetry(..., is_available, last_seen_age_ms, flags, setid,
  interval_ms, metrics, endpoints, endpoint_count)`.

A **member** node with `observer.enabled = 1` periodically emits
`OBSERVER_STATE` to `observer.targets[]`, carrying DEST (v2), LOAD, SESSIONS
and CFG_HASH.

A pure **listener** (Kamailio/balancer) sets `observer.listen_only = 1` (and
`node_mode = DHAC_NODE_OBSERVER`): it never emits, and `send_udp` may be NULL
— `dhac_ctx_create()` only requires `send_udp` for a `DHAC_NODE_MEMBER`.
Incoming `OBSERVER_STATE` is pre-filtered by `group_id` before the observer
table is updated.

## 7. Encrypted wire (v3)

Codec version 3 **is** the encrypted protocol: there is no plaintext pulse on
the wire. When the library is built with libsodium (`-DDHAC_HAVE_SODIUM`) the
engine wraps every encoded pulse in an XChaCha20-Poly1305 envelope
(`include/dhac_secure.h`):

```
TX:  codec_encode -> [LZ4] -> AEAD      (dhac_wire_seal -> dhac_sec_pack)
RX:  AEAD -> [LZ4] -> codec_decode      (dhac_wire_open -> dhac_sec_unpack)
```

The datagram starts with a transport **mux header** (6B, unencrypted):

```
[0..1] magic      = 0x44 0x48 ("DH")
[2]    proto_ver  = 0x30 | 0x31 | 0x40 | 0x50   (selects the codec)
[3]    msg_type   = message kind within the codec
[4..5] payload_len= bytes following the mux header
```

Then the AEAD section `key_id | channel | node_id` (3B), the 24-byte nonce
`self_id | boot(8 BE) | seq(8 BE) | reserved`, the ciphertext
`ts(8 BE) | flags(1) | orig_len(2 BE) | codec` and a 16-byte tag. The AAD is
the mux header + the aead header (9 bytes), so `proto_ver`, `msg_type`,
`key_id` and `channel` are all authenticated (a swapped mux header breaks
Poly1305). The cluster (channel 0) and observer (channel 1) sockets live in
separate crypto domains. Only the codec bytes are LZ4-compressed; the
`COMPRESSED` flag rides in the encrypted `flags` byte.

### Topology identity (TOPO TLV)

Every codec-0x30 pulse carries the sender's 16-bit TopoID
(`FS<Region:0-F><AZ:0-F><Slot:00-3F>`, `include/dhac_topo.h`) as the **TOPO
TLV** (`DHAC_TLV_TOPO`, 0x0D), present in PULSE, OBSERVER_STATE, PROBE_REQ and
PROBE_REP alike. The value is `topo_id(2, big-endian) | type(1)`: the 16-bit
TopoID followed by a node-kind byte. Set `cfg.topo` with
`DHAC_TOPO_PACK(region, az, slot)` and `cfg.topo_type` with one of
`DHAC_TOPO_TYPE_SLOT` (0, a FreeSWITCH slot), `DHAC_TOPO_TYPE_AZ_PROXY` (1) or
`DHAC_TOPO_TYPE_REGION_PROXY` (2); build the TLV with
`dhac_tlv_add_topo(b, topo_id, type)`. The decoder exposes `has_topo` /
`topo_id` / `topo_type`; a legacy two-byte value (no type byte) is accepted and
read as `DHAC_TOPO_TYPE_SLOT`, so mixed clusters stay compatible.
`DHAC_TOPO_INVALID` (0xFFFF) means "not configured". The value is a per-node
property, so it is not part of `CFG_HASH`.

### Node identity (NODE TLV)

Every codec-0x30 pulse also carries the sender's identity as the **NODE TLV**
(`DHAC_TLV_NODE`, 0x0E, non-critical): `node_id(4) | uuid(16, binary normalized
switchs_uuid) | af(1) | ip(4|16)`, where the address is the sender's `iface_ip`.
Build it with `dhac_tlv_add_node(b, node_id, uuid_norm, ip_str)`; the decoder
exposes `has_node` / `node_claimed_id` / `node_uuid` / `node_ip`. It exists so
an external observer (az-proxy) can name and address nodes without its own
member table; peers ignore it. An observer can verify the binding with
`node_id == first4(SHA-256(uuid))`.

### Multi-codec registry

`proto_ver` selects the codec through `dhac_codec_lookup()` (`include/
dhac_codec.h`). Today only `0x30` (`dhac_codec3.c/h`, the encrypted TLV pulse) is
registered; the geo-DR layers `0x31`/`0x4x`/`0x5x` plug in via
`dhac_codec_register()` with `DHAC_CODEC_F_HAS_OWN_AUTH` + `trailer_len = 32`
(their own HMAC-SHA256) instead of the shared AEAD envelope. `dhac_compat.h`
keeps deprecated `dhac_pulse_pack_v3/unpack_v3` facades for older callers.

### Cluster correctness invariants

- **Quorum first.** A node that loses quorum is demoted out of MASTER, and the
  engine never declares a recovery without quorum (`hs_tick`, `mk_declare_tick`),
  so a minority partition cannot split-brain or take over the majority's live
  sessions.
- **Recovery completion is explicit.** `takeover_ttl` only drops a stuck marker
  (safety fuse); a successful finish is signalled by the host through
  `dhac_ctx_recovery_done(ctx, uuid)` (called on takeover_done). The engine then
  arms `RECOVERY_FINISH`. The fuse never declares a successful finish.
- **Stable member order.** The 1-byte wire sender slot is the member's index in
  `cfg.members[]`; hosts MUST append new members (keep the file order) so a
  rolling reload does not shift existing slots -- a shift makes nodes reject
  each other's packets as "from self".
- **CFG_HASH is checked on receive** (a mismatch is logged once per peer), and
  `skew_safe_mode` parks the node in SAFE_MODE on a hard clock divergence
  instead of silently dropping every packet.

### Symbol visibility (version script)

The shared object is linked with `-Wl,--version-script,dhac.map`, so **only the
symbols listed in a `global:` block are exported**; the newest node ends with
`local: *;`, which hides everything else. Any function that is part of the
public API (declared in `include/*.h`) must therefore be named in `dhac.map` or
hosts will fail to resolve it at `dlopen` time. Version nodes are additive and
inherited (`DHAC_1.0` → `DHAC_1.1` → … → `DHAC_1.4`); new public symbols are
appended to the newest node. This is easy to miss because `make check` links the
static archive (every symbol visible) and a `--syntax-only` pass does not link
at all — neither observes the exported surface. After a release, confirm with
`nm -D libdhac.so.1.0.0 | grep <sym>`.

### Host requirements

- **Keys.** The cluster profile uses the derived `group_key`, the observer
  profile the `observer_key` (`dhac_config_derive_keys`). A build without
  libsodium leaves both profiles unused and the engine falls back to a
  plaintext pulse, so the library still links.
- **`boot_nonce`.** Supply a **strictly increasing** 64-bit `cfg.boot_nonce`
  across restarts of the same node (a persisted counter, or wall-clock ms with
  a persisted tie-breaker). It seeds the boot epoch that is part of the nonce;
  a receiver treats only a strictly greater sender boot as a real restart and
  rejects an older one as a previous incarnation. `dhac_ctx_reload()` bumps a
  generation internally so a re-key never reuses a `(boot, seq)` pair.
- **Wire id.** Each sender is identified on the wire by a 1-byte id (its
  member slot; a pure listener takes the top slot). It indexes the per-sender
  sliding replay window, whose state is committed only after Poly1305 passes
  (commit-after-auth).
- **Receive.** `dhac_engine_on_packet()` authenticates and unwraps any datagram
  whose first byte is the envelope magic; a datagram that is not an envelope is
  passed through as plaintext (in-process injection / sodium-less builds). The
  `send_udp` callback forwards the sealed bytes verbatim — no host-side crypto.

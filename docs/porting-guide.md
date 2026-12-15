# Porting guide

How to move a host (FreeSWITCH adapter, Kamailio module, test harness) onto
`libdhac`, keeping on-the-wire and on-disk compatibility with the reference
`mod_handoff_cluster`.

## 1. Configuration mapping

`dhac_config_t` is a plain C struct. The host parses its own format
(XML/`modparam`/YAML) and fills the struct. Call `dhac_config_init_defaults()`
first, then override.

Key fields:

- identity: `self_uuid`, `self_ip`, `group_name`, `security_key`
- transport: `port`, `ttl`, `unicast_only`, `multicast_address`
- consensus: `desired_masters`, `min_slaves`, `redistribute_threshold`
- timers: `heartbeat_interval`, `failure_threshold`, `probe_count`,
  `probe_interval`, `tick_interval`, `anti_flapping*`, `flapping_hold`,
  `rejoin_*`, `takeover_ttl`, `session_interval`, `metrics_interval`
- time/security: `skew_bound`, `skew_safe_mode`, `fd_params_in_key`
- observer: `observer.*` (enabled, port, interval_ms, setid, dead_misses,
  recover_pulses, security_key, targets[])
- members: `members[]`, `member_count`

`dhac_config_validate()` checks `abi_version`, `struct_size >=
DHAC_CONFIG_V1_0_SIZE`, identities, duplicate `node_id`s and range constraints.

## 2. Identity and node_id

`node_id` is the first 4 bytes (big-endian) of `SHA-256(normalized_uuid)`.
Normalization strips dashes and lowercases; a 32-hex UUID is canonical.
Non-UUID ids (e.g. `"node01"`) fall back to `SHA-256(lowercased_string)` — the
same rule as the reference module, so ids stay identical across the fleet.

## 3. CFG_HASH compatibility

`dhac_config_compute_hash()` reproduces the reference canonical string:

```
v=3;g=<group>;dm=..;ms=..;rt=..;hb=..;se=..;tc=..;ft=..;pc=..;pi=..;tg=..;af=..;
rw=..;rm=..;rf=..;sd=..;tt=..;sb=..;ss=..;si=..;proxy=<0|1>;m=<uuid_norm>,<ip>;...
```

Members are sorted by normalized uuid. The SHA-256 is truncated to 8 bytes.
Nodes on `libdhac` therefore compute the same `cfg_hash` as nodes on the
reference module.

## 4. Keys

- group key = `SHA-256(security_key + "|" + group)` — or, with
  `fd_params_in_key = 1`, `SHA-256(security_key + "|" + group + "|aft=<n>|fh=<n>|ti=<n>")`.
- observer key = `SHA-256(observer.security_key + "|" + group + "|observer")`.

The two domains are independent: an observer never learns the cluster key.

## 5. Wiring I/O

Implement `send_udp(ud, channel, ip, port, buf, len)`:

- channel 0 → cluster socket; channel 1 → observer socket.
- For multicast groups, ignore the per-destination `ip` and send to the group
  address (the library already calls `send_udp` once with the multicast
  address when `unicast_only == 0`).
- On receive, call `dhac_engine_on_packet(ctx, channel, ...)` with the channel
  matching the socket.

Resolve member addresses in the host; the library sends to
`member.node_ip:member.port` (or the group port).

## 6. FreeSWITCH adapter notes

- Replace the four worker threads (send/membership/handshake/proxy) with one
  `tick_thread` (50 ms) + one `recv_thread`, both under `hc_globals.mutex`.
- `hc_config.c` becomes a mapper `handoff_cluster.conf.xml → dhac_config_t`.
- `hc_state_action.c` (fsctl pause/resume, profile ops) stays host-side; hook
  it to `on_event` (`DHAC_EV_STATE_CHANGE`, `DHAC_EV_ROLE_CHANGED`).
- `hc_takeover.c` stays host-side; hook it to `on_failover_consider` and
  `on_recovery_batch`.
- On a config error or anchor conflict, call `dhac_ctx_set_safe_mode(ctx, ...)`.

## 7. Kamailio adapter notes

- Create the context in shared memory (`shm_malloc`) with
  `node_mode = DHAC_NODE_OBSERVER` and `observer.listen_only = 1`; set
  `observer.security_key` to the same `_handoff_proxy_key` FreeSWITCH uses.
  `send_udp` may be NULL (a listener never sends). Serialize access with a
  `gen_lock_t`.
- Join the proxy multicast group (`<proxy multicast-address>/port`) and pass
  every received datagram to `dhac_engine_on_packet(ctx, 1, ...)`.
- In `on_peer_telemetry`, update `dispatcher` gateways from `is_available`,
  `role` and `dhac_metrics_t`.

## 8. Versioning

- Wire version: `DHAC_PROTO_VERSION = 3` (frozen; DEST v2).
- ABI: `DHAC_ABI_VERSION = 1`, `libdhac.so.1`, exported symbols versioned
  `DHAC_1.0`. New `dhac_config_t` fields are appended after `member_count`;
  `DHAC_CONFIG_V1_0_SIZE` stays fixed and the library reads later fields only
  when `struct_size` covers them.

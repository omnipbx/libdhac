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

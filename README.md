# libdhac — Deterministic High Availability Cluster

`libdhac` is a self-contained, host-framework-agnostic cluster core extracted
from the FreeSWITCH `mod_handoff_cluster` module. It speaks the **binary
protocol v3** (with **DEST v2**), computes **deterministic** role maps, runs a
failure detector with anti-flapping, drives the recovery markers / rejoin gate,
performs integer weighted water-filling for quota redistribution and supports a
passive **observer** mode with hysteresis.

It is **Pure C99 + libc**: no FreeSWITCH, no APR, no OpenSSL, no pthread. The
library owns no sockets and no threads — the host drives it through two entry
points:

```c
dhac_engine_on_packet(ctx, channel, buf, len, src_ip, src_port, now_mono, now_wall);
dhac_engine_tick(ctx, now_mono, now_wall);
```

## Highlights

- **Wire freeze:** protocol v3, `DHAC_PROTO_VERSION = 3`, DEST payload `ver=2`.
  The codec is byte-compatible with the reference module (golden vector
  enforced in `tests/test_crypto_wire.c`).
- **Deterministic roles:** every node computes the same map from the same
  membership view (tenure queue, `desired-masters`, tie-break by `node_id`).
- **Failure detector:** `SUSPECT → probes → DEAD`, per-peer anti-flapping.
- **Markers / rejoin gate:** `recovery_from` / `recoverys_from` /
  `recovery_finish` and the returning-node wait logic.
- **Water-filling:** `dhac_waterfill()` (pure, unit-tested) plus
  `dhac_formula_quota()` (capacity-aware candidate filtering).
- **Observer mode:** `HAC_NODE_OBSERVER` with `dead_misses` / `recover_pulses`
  hysteresis, feeding `on_peer_telemetry()`. Set `observer.listen_only = 1`
  for a pure listener (Kamailio/balancer): it never emits and needs no
  `send_udp` callback.
- **ABI safety:** `DHAC_ABI_VERSION`, `struct_size` and
  `DHAC_CONFIG_V1_0_SIZE` (offsetof-based) validation; `libdhac.so.1` with a
  linker version script (`DHAC_1.0`).

## Layout

```
libdhac/
├── include/         public headers: dhac.h, dhac_wire.h, dhac_crypto.h, dhac_waterfill.h
├── src/             dhac_core.c, dhac_config.c, dhac_wire.c, dhac_crypto.c, dhac_waterfill.c
├── tests/           test_crypto_wire, test_waterfill, test_cluster_sim
├── docs/            integration.md, wire-format.md, porting-guide.md
├── debian/          libdhac1 / libdhac-dev / libdhac-doc
├── Makefile, dhac.pc.in, dhac.map
```

## Build & test

```sh
make            # libdhac.so.1.0.0 + libdhac.a + dhac.pc
make check      # golden wire vector + water-filling + 8-node cluster simulator
make install    # PREFIX=/usr/local by default; DESTDIR supported
```

## Build a Debian package

```sh
dpkg-buildpackage -us -uc -b
# produces libdhac1_*.deb, libdhac-dev_*.deb, libdhac-doc_*.deb
```

## Minimal host

```c
#include <dhac.h>

static int send_udp(void *ud, int ch, const char *ip, uint16_t port,
                    const uint8_t *buf, size_t len) { /* your socket */ return 0; }
static void on_event(void *ud, const dhac_event_t *ev) { /* ... */ }
static void get_metrics(void *ud, dhac_metrics_t *m) {
    m->cpu_idle_pct = 80; m->capacity_limit = 1000;
    m->load_units = 100; m->has_load_units = 1;
}

dhac_config_t cfg; dhac_config_init_defaults(&cfg);
strcpy(cfg.self_uuid, "01a06698-e948-7cae-a40c-7889ba000101");
strcpy(cfg.group_name, "prod"); strcpy(cfg.security_key, "s3cr3t");
cfg.member_count = /* ... */;

dhac_callbacks_t cbs = { .send_udp = send_udp, .on_event = on_event,
                         .get_local_metrics = get_metrics };
dhac_ctx_t *ctx = dhac_ctx_create(&cfg, &cbs, NULL, err, sizeof(err));

/* recv thread: */ dhac_engine_on_packet(ctx, 0, buf, len, src, port, mono(), wall());
/* tick thread: */ dhac_engine_tick(ctx, mono(), wall());
```

See `docs/integration.md`, `docs/wire-format.md` and `docs/porting-guide.md`.

## License

MPL-2.0.

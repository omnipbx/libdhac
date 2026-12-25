/*
 * libdhac -- Deterministic High Availability Cluster
 * Copyright (C) 2026, Filippov Anatoliy <error.email@mail.ru>
 *
 * dhac.h -- public API: configuration, context, callbacks, engine, diagnostics.
 *
 * libdhac is a self-contained, host-framework-agnostic cluster core:
 *   - binary protocol v3 (DEST v2) codec           (dhac_wire.h)
 *   - deterministic role assignment + fencing token
 *   - failure detector (SUSPECT -> probes -> DEAD) + anti-flapping
 *   - recovery markers / rejoin gate
 *   - integer weighted water-filling quota (formulaV2)
 *   - observer (subscriber) mode with hysteresis
 *
 * Design rules:
 *   1. Pure C99 + libc: no <switch.h>, APR, OpenSSL, pthread.
 *   2. Context-based: no global singleton; several groups may coexist.
 *   3. Inversion of control: the library owns no sockets and no threads.
 *      The host drives it via dhac_engine_on_packet() and dhac_engine_tick().
 *   4. The library is NOT thread-safe (single-threaded state machine). The
 *      host must serialize all calls for one dhac_ctx_t with its own lock.
 *
 * Contributor(s):
 * Filippov Anatoliy <error.email@mail.ru>
 *
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _DHAC_H_
#define _DHAC_H_

#include <stdint.h>
#include <stddef.h>

#include "dhac_topo.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------------- */
/* ABI version, wire version and limits                                      */
/* ------------------------------------------------------------------------- */

#define DHAC_ABI_VERSION        1
#define DHAC_PROTO_VERSION      3

#define DHAC_MAX_NODES          64
#define DHAC_MAX_ENDPOINTS      4    /* == DHAC_DEST_MAX_SUB (DEST v2)      */
#define DHAC_MAX_RECOVERY_FROM  8
#define DHAC_HASH_HEX_LEN       17   /* 8 bytes -> 16 hex chars + NUL       */
#define DHAC_UUID_NORM_LEN      33

#define DHAC_CPU_IDLE_UNKNOWN   0xFF
#define DHAC_METRICS_SATURATED  0xFFFF

typedef enum {
	DHAC_OK                  = 0,
	DHAC_ERR_INVALID_ARG     = -1,
	DHAC_ERR_NO_MEM          = -2,
	DHAC_ERR_CONFIG          = -3,
	DHAC_ERR_DUPLICATE       = -4,
	DHAC_ERR_ABI             = -5,
	DHAC_ERR_RELOAD_DEFERRED = -6
} dhac_err_t;

/* Result of processing an incoming UDP datagram (1:1 with dhac_stats_t). */
typedef enum {
	DHAC_PKT_ACCEPTED       = 0,
	DHAC_PKT_DROP_SHORT     = 1,
	DHAC_PKT_DROP_MAGIC     = 2,
	DHAC_PKT_DROP_LEGACY_V2 = 3,
	DHAC_PKT_DROP_VER       = 4,
	DHAC_PKT_DROP_LEN       = 5,
	DHAC_PKT_DROP_MAC       = 6,
	DHAC_PKT_DROP_TLV       = 7,
	DHAC_PKT_DROP_CRITICAL  = 8,
	DHAC_PKT_DROP_GROUP     = 9,
	DHAC_PKT_DROP_UNKNOWN   = 10,
	DHAC_PKT_DROP_SELF      = 11,
	DHAC_PKT_DROP_DUP       = 12,
	DHAC_PKT_DROP_SKEW      = 13,
	DHAC_PKT_DROP_TYPE      = 14
} dhac_pkt_status_t;

typedef enum {
	DHAC_NODE_MEMBER   = 0,  /* full cluster participant (FreeSWITCH / worker) */
	DHAC_NODE_OBSERVER = 1   /* passive telemetry receiver (Kamailio / balancer) */
} dhac_node_mode_t;

/* Node states (bytes on the wire v3) */
typedef enum {
	DHAC_STATE_BOOT            = 0,
	DHAC_STATE_STARTING        = 1,
	DHAC_STATE_PROPOSED_MASTER = 2,
	DHAC_STATE_PROPOSED_SLAVE  = 3,
	DHAC_STATE_MASTER          = 4,
	DHAC_STATE_SLAVE           = 5,
	DHAC_STATE_MAINTENANCE     = 6,
	DHAC_STATE_SAFE_MODE       = 7,
	DHAC_STATE_DECLARED_HUNG   = 8,   /* reserved for a later stage */
	DHAC_STATE_QUARANTINE      = 9,   /* reserved for a later stage */
	DHAC_STATE_UNKNOWN         = 99
} dhac_state_t;

typedef enum {
	DHAC_LOG_DEBUG   = 0,
	DHAC_LOG_INFO    = 1,
	DHAC_LOG_NOTICE  = 2,
	DHAC_LOG_WARNING = 3,
	DHAC_LOG_ERROR   = 4,
	DHAC_LOG_CRIT    = 5
} dhac_log_level_t;

/* Rejoin gate states (spec 11.2) */
typedef enum {
	DHAC_RJ_NONE = 0,
	DHAC_RJ_WAIT_SINGLE,
	DHAC_RJ_WAIT_MULTI,
	DHAC_RJ_SETTLE,
	DHAC_RJ_ACTIVE
} dhac_rejoin_state_t;

/* ------------------------------------------------------------------------- */
/* Telemetry, endpoints and redistribution results                           */
/* ------------------------------------------------------------------------- */

typedef struct dhac_metrics {
	uint8_t  cpu_idle_pct;    /* 0..100, DHAC_CPU_IDLE_UNKNOWN (0xFF) = not measured */
	uint16_t load_units;      /* current load (sessions/channels), 0xFFFF = >=65535   */
	uint16_t capacity_limit;  /* node capacity ceiling, 0xFFFF = >=65535              */
	int      has_load_units;  /* 1 = valid load_units sample                          */
} dhac_metrics_t;

typedef struct dhac_endpoint {
	char name[256];           /* profile/service name (255 + NUL, as on the wire) */
	char uri[256];            /* primary URI: "sip:10.0.0.1:5060"                 */
	char bind_uri[256];       /* optional bind-URI                                */
	char ws_uri[256];         /* optional WS-URI                                  */
	char wss_uri[256];        /* optional WSS-URI                                 */
} dhac_endpoint_t;

/* Full quota result for a MASTER failure (formulaV2). */
typedef struct dhac_redist_result {
	uint32_t quota_self;      /* this node's share in load units               */
	uint32_t total;           /* R: lost load of the failed MASTER             */
	uint32_t unallocated;     /* tail the fleet could not fit                  */
	int      candidates;      /* nodes (incl. self) that passed the filter     */
	int      single;          /* 1 = whole slot goes to one node               */
	char     single_uuid[64]; /* receiver uuid when single == 1                */
} dhac_redist_result_t;

/* Batch of nodes for recovery_from / recoverys_from */
typedef struct dhac_recovery_batch {
	char     uuids[DHAC_MAX_RECOVERY_FROM][64];
	uint32_t node_ids[DHAC_MAX_RECOVERY_FROM];
	int      count;
	int      is_single;       /* 1 = recovery_from (0x02), 0 = recoverys_from (0x03) */
} dhac_recovery_batch_t;

/* ------------------------------------------------------------------------- */
/* Unified core events                                                       */
/* ------------------------------------------------------------------------- */

typedef enum {
	DHAC_EV_STATE_CHANGE = 1,
	DHAC_EV_ROLE_CHANGED,
	DHAC_EV_NODE_DEAD,
	DHAC_EV_NODE_FLAPPING,
	DHAC_EV_NODE_FLAPPING_CLEARED,
	DHAC_EV_NODE_ALIVE,
	DHAC_EV_MAINTENANCE_ON,
	DHAC_EV_MAINTENANCE_OFF,
	DHAC_EV_SKEW,
	DHAC_EV_GARBAGE,
	DHAC_EV_SAFE_MODE,
	DHAC_EV_RECOVERY_FROM,
	DHAC_EV_RECOVERYS_FROM,
	DHAC_EV_RECOVERY_FINISH,
	DHAC_EV_REJOIN,
	DHAC_EV_REDISTRIBUTION,
	DHAC_EV_QUARANTINE_ON,
	DHAC_EV_QUARANTINE_OFF
} dhac_event_type_t;

typedef struct dhac_event {
	dhac_event_type_t   type;
	dhac_state_t        old_state;
	dhac_state_t        new_state;
	uint32_t            epoch;
	uint32_t            tenure;
	char                assignment_hash[DHAC_HASH_HEX_LEN];

	/* Peer data (for NODE_DEAD, FLAPPING, SKEW, RECOVERY_*) */
	char                peer_uuid[64];
	uint32_t            peer_node_id;
	int64_t             skew_delta_ms;
	uint64_t            skew_bound_ms;
	int                 skew_pct;        /* 50 = drift-start, 100 = exceeded */

	/* Reason / quota details */
	char                reason[64];
	dhac_redist_result_t redist;
} dhac_event_t;

/* ------------------------------------------------------------------------- */
/* Unified configuration (dhac_config_t)                                     */
/* ------------------------------------------------------------------------- */

typedef struct dhac_member_cfg {
	char     node_uuid[64];   /* unique node id (UUID or legacy string) */
	char     node_ip[64];     /* IPv4/IPv6 address for unicast/probes   */
	char     hostname[128];   /* optional host name                     */
	uint16_t port;            /* 0 = use group port                     */
} dhac_member_cfg_t;

typedef struct dhac_observer_target_cfg {
	char     node_ip[64];
	uint16_t port;            /* 0 = use observer.port */
} dhac_observer_target_cfg_t;

typedef struct dhac_config {
	uint32_t        abi_version; /* required: DHAC_ABI_VERSION */
	uint32_t        struct_size; /* required: sizeof(dhac_config_t) */
	dhac_node_mode_t node_mode;

	/* local identity */
	char self_uuid[64];
	char self_ip[64];
	char self_hostname[128];

	/* primary group transport */
	char     group_name[64];
	uint16_t port;
	int      unicast_only;
	char     multicast_address[64];
	int      ttl;

	/* consensus parameters */
	int desired_masters;
	int min_slaves;
	int redistribute_threshold;

	/* timers (ms) */
	int heartbeat_interval;
	int failure_threshold;
	int probe_count;
	int probe_interval;
	int tick_interval;
	int anti_flapping;
	int anti_flapping_threshold;
	int flapping_hold;
	int rejoin_cooldown_wait;
	int rejoin_master_cooldown;
	int rejoin_finish_timeout;
	int self_drain_timeout;
	int takeover_ttl;
	int metrics_interval;     /* cadence of load_units sampling (session-interval) */
	int start_election_timeout;
	int t_confirm;
	int t_grace;
	int session_interval;     /* SESSIONS cadence; -1 = never sample */

	/* time and security */
	int  skew_bound;
	int  skew_safe_mode;
	char security_key[128];
	int  fd_params_in_key;

	/* broadcast/receive profile for observer nodes */
	struct {
		int      enabled;
		/*
		 * listen_only: this node never emits OBSERVER_STATE; it only
		 * receives and processes it. A pure Kamailio/balancer listener sets
		 * listen_only = 1 (and needs no send_udp callback). Implied when
		 * node_mode == DHAC_NODE_OBSERVER.
		 */
		int      listen_only;
		uint16_t port;
		int      interval_ms;
		uint8_t  setid;
		int      dead_misses;     /* hysteresis: misses before unavailable (default 3) */
		int      recover_pulses;  /* hysteresis: pulses before available   (default 2) */
		char     security_key[128];
		dhac_observer_target_cfg_t targets[DHAC_MAX_NODES];
		int      target_count;
	} observer;

	/* group members (last field of the base ABI v1.0) */
	dhac_member_cfg_t members[DHAC_MAX_NODES];
	int               member_count;

	/*
	 * v1.1+ observer multicast (appended AFTER member_count so the base ABI
	 * v1.0 size, DHAC_CONFIG_V1_0_SIZE, is preserved). When
	 * observer_multicast_address is set and observer_unicast_only is 0,
	 * OBSERVER_STATE is also sent to that group address.
	 */
	int  observer_unicast_only;
	char observer_multicast_address[64];
	int  observer_ttl;

	/*
	 * v1.1+ caller-supplied nonce (e.g. a monotonic/wall timestamp or OS
	 * random) mixed into boot_id so a restarted node never collides with its
	 * own previous incarnation without any process-wide mutable state. When
	 * the host does not supply one (struct_size below this field, or 0), the
	 * allocated context address still differentiates concurrently created
	 * contexts, but the host SHOULD pass a fresh nonce per creation/reload.
	 */
	uint64_t boot_nonce;

	/*
	 * v1.2+ topology identity (spec 300): FS<Region:0-F><AZ:0-F><Slot:00-3F>
	 * packed into 16 bits (dhac_topo.h). Carried in every codec-0x30 pulse as
	 * the TOPO TLV (DHAC_TLV_TOPO). DHAC_TOPO_INVALID (0xFFFF) = not set.
	 */
	dhac_topo_t topo;

	/*
	 * v1.2+ node kind carried with the TopoID (dhac_topo.h): what the TopoID
	 * names. DHAC_TOPO_TYPE_SLOT for a FreeSWITCH slot; DHAC_TOPO_TYPE_AZ_PROXY
	 * / DHAC_TOPO_TYPE_REGION_PROXY for the geo-DR daemons. Emitted as the type
	 * byte of the TOPO TLV. Orthogonal to region/az/slot.
	 */
	uint8_t topo_type;
} dhac_config_t;

/*
 * Fixed minimum size of the base v1.0 structure (in bytes). When
 * dhac_config_t is extended in v1.1+ new fields are appended strictly AFTER
 * member_count, and this constant stays unchanged, providing the check
 * `cfg->struct_size >= DHAC_CONFIG_V1_0_SIZE`.
 */
#define DHAC_CONFIG_V1_0_SIZE \
	(offsetof(dhac_config_t, member_count) + sizeof(((dhac_config_t *)0)->member_count))

/* ------------------------------------------------------------------------- */
/* Host integration callbacks                                                */
/* ------------------------------------------------------------------------- */

typedef struct dhac_callbacks {
	/* Required: send a UDP datagram to dst_ip:dst_port (channel: 0=cluster, 1=observer) */
	int  (*send_udp)(void *ud, int channel, const char *dst_ip, uint16_t dst_port,
					 const uint8_t *buf, size_t len);

	/* Logging */
	void (*log)(void *ud, dhac_log_level_t level, const char *msg);

	/* Per-transition dispatcher for discrete cluster events */
	void (*on_event)(void *ud, const dhac_event_t *ev);

	/* Request to start a takeover procedure when a MASTER fails */
	void (*on_failover_consider)(void *ud, const char *dead_uuid,
								 const dhac_redist_result_t *redist);

	/* Aggregated snapshot of active recovery declarations (batch) */
	void (*on_recovery_batch)(void *ud, const dhac_recovery_batch_t *batch);

	/* Peer telemetry (called in DHAC_NODE_OBSERVER mode, hysteresis applied) */
	void (*on_peer_telemetry)(void *ud, const char *peer_uuid, uint32_t peer_id,
							  dhac_state_t role, int is_available,
							  uint64_t last_seen_age_ms, uint8_t flags,
							  uint8_t setid, uint32_t interval_ms,
							  const dhac_metrics_t *metrics,
							  const dhac_endpoint_t *endpoints, int endpoint_count);

	/* Collect local metrics and endpoints (called in DHAC_NODE_MEMBER mode) */
	void (*get_local_metrics)(void *ud, dhac_metrics_t *out_metrics);
	int  (*get_local_endpoints)(void *ud, dhac_endpoint_t *out_eps, int max_eps);

	/* Extension: custom TLV (tags 0x40..0x7F, written before the MAC) */
	size_t (*encode_app_tlv)(void *ud, uint8_t *buf, size_t max_len);
	void   (*on_app_tlv)(void *ud, uint32_t peer_id, const uint8_t *buf, size_t len);

	/*
	 * Optional override for the DEST TLV (tag 0x06) in OBSERVER_STATE:
	 *  - encode_dest: if set, writes the raw value of tag 0x06 (without the
	 *    3-byte TLV header) instead of building DEST v2 from
	 *    get_local_endpoints. default_flags carries precomputed DHAC_DEST_F_*
	 *    state flags.
	 *  - on_dest: if set, receives the raw value of tag 0x06 on arrival; the
	 *    buffer aliases the decode input and is valid only during the call.
	 * Both are appended at the end to preserve the callbacks ABI.
	 */
	size_t (*encode_dest)(void *ud, dhac_state_t state, uint8_t default_flags,
						  uint8_t *buf, size_t max_len);
	void   (*on_dest)(void *ud, const char *peer_uuid, uint32_t peer_id,
					  dhac_state_t role, const uint8_t *buf, size_t len);
} dhac_callbacks_t;

/* ------------------------------------------------------------------------- */
/* Statistics and diagnostics (1:1 with dhac_pkt_status_t)                   */
/* ------------------------------------------------------------------------- */

typedef struct dhac_stats {
	uint64_t packets_sent;
	uint64_t packets_recv;
	uint64_t packets_dup;
	uint64_t self_loopback;
	uint64_t garbage_count;
	uint64_t hmac_fail;
	uint64_t short_pkt;
	uint64_t bad_magic;
	uint64_t bad_ver;
	uint64_t bad_len;
	uint64_t bad_group;
	uint64_t unknown_node;
	uint64_t stale_ts;
	uint64_t malformed_tlv;
	uint64_t critical_tlv;
	uint64_t legacy_v2;
	uint64_t ip_mismatch;
	uint64_t bad_type;
	uint64_t observer_sent;
	uint64_t observer_recv;
} dhac_stats_t;

/* ------------------------------------------------------------------------- */
/* Peer view (read-only snapshot of the member table)                        */
/* ------------------------------------------------------------------------- */

/*
 * One peer as seen by the failure detector / role map. Self is NOT included:
 * the table holds the OTHER configured members, in configuration order
 * (deterministic). Pure read-only accessor for CLI / RPC / monitoring.
 */
typedef struct dhac_peer_view {
	char         node_uuid[64];
	char         hostname[128];
	char         node_ip[32];
	uint32_t     node_id;
	dhac_state_t role;            /* current role from the map           */
	uint8_t      alive;           /* 1 = not dead                        */
	uint8_t      dead_declared;   /* 1 = DEAD declared                   */
	uint8_t      flapping;        /* 1 = anti-flapping hold              */
	uint8_t      used;            /* 1 = slot populated                  */
	uint32_t     epoch;
	uint32_t     tenure;
	int          missed_pulses;
	int          probes_left;
	uint64_t     last_seen_age_ms;/* 0 = never seen                      */
	int64_t      skew_ms;         /* last observed clock skew vs self    */
	uint64_t     last_ts_ms;      /* remote wall clock of last pulse     */
	/* Handshake + load projection for `status` (additive, no wire change). */
	uint32_t     hs_state;        /* peer's advertised handshake state   */
	char         hs_ack[DHAC_HASH_HEX_LEN]; /* peer's ACK hash             */
	uint8_t      load_valid;      /* 1 = LOAD TLV seen                   */
	uint8_t      sessions_valid;  /* 1 = SESSIONS TLV seen               */
	uint32_t     cpu_idle_x100;   /* peer's cpu idle, x100               */
	uint16_t     sessions;        /* peer's last SESSIONS sample         */
	uint16_t     session_limit;   /* peer's session_limit                */
} dhac_peer_view_t;

/* Handshake snapshot (spec 6) for the rich `handshake:` status line. */
typedef struct dhac_handshake_view {
	uint32_t     state;           /* 0 idle, 2 proposing, 3 committed    */
	uint32_t     view_count;      /* members in the local view           */
	uint32_t     acks;            /* self + live peers ACKing the map    */
	uint32_t     majority;        /* member_count/2 + 1                  */
	int          maint;           /* maintenance intent                  */
	char         view_hash[DHAC_HASH_HEX_LEN];
	char         assignment_hash[DHAC_HASH_HEX_LEN];
	char         ack_hash[DHAC_HASH_HEX_LEN];
	char         committed_hash[DHAC_HASH_HEX_LEN];
	dhac_state_t committed_role;
} dhac_handshake_view_t;

/* Rejoin gate snapshot (spec 11). */
typedef struct dhac_rejoin_view {
	uint32_t     state;           /* 0 none, 1 wait-single, 2 wait-multi,
								   * 3 settle, 4 active                 */
	uint64_t     state_age_ms;    /* ms spent in the current gate state  */
} dhac_rejoin_view_t;

/* ------------------------------------------------------------------------- */
/* Lifecycle and engine control (driven by ticks & packets)                  */
/* ------------------------------------------------------------------------- */

typedef struct dhac_ctx dhac_ctx_t;

void      dhac_config_init_defaults(dhac_config_t *cfg);
dhac_err_t dhac_config_validate(const dhac_config_t *cfg, char *err_buf, size_t err_len);

dhac_ctx_t *dhac_ctx_create(const dhac_config_t *cfg, const dhac_callbacks_t *cbs,
							void *user_data, char *err_buf, size_t err_len);
void       dhac_ctx_destroy(dhac_ctx_t *ctx);

/* Hot configuration reload (see the contract in the architecture spec) */
dhac_err_t dhac_ctx_reload(dhac_ctx_t *ctx, const dhac_config_t *new_cfg,
						   char *err_buf, size_t err_len);

/* Ingest one incoming UDP datagram (channel: 0=cluster, 1=observer) */
dhac_pkt_status_t dhac_engine_on_packet(dhac_ctx_t *ctx, int channel,
										const uint8_t *buf, size_t len,
										const char *src_ip, uint16_t src_port,
										uint64_t now_mono_ms, uint64_t now_wall_ms);

/* Periodic engine tick (host calls every 50-100 ms in polling mode) */
void dhac_engine_tick(dhac_ctx_t *ctx, uint64_t now_mono_ms, uint64_t now_wall_ms);

/*
 * Tickless support: return the earliest monotonic timestamp (ms) at which the
 * engine needs dhac_engine_tick() to run, or UINT64_MAX when idle (the host may
 * sleep until the next incoming UDP packet or local state change).
 *
 * Fully tickless only for DHAC_NODE_OBSERVER. A MEMBER node still advances its
 * recovery markers per tick, so its deadline is capped at one tick_interval --
 * the host never sleeps past the configured tick cadence and the MEMBER
 * mechanics are identical to the polling model.
 */
uint64_t dhac_engine_next_deadline(const dhac_ctx_t *ctx);

/*
 * Convenience wrapper for tickless hosts (especially cgo): execute one engine
 * tick at (now_mono_ms, now_wall_ms) and return dhac_engine_next_deadline(ctx)
 * in a single call.
 */
uint64_t dhac_engine_tick_until(dhac_ctx_t *ctx, uint64_t now_mono_ms,
								uint64_t now_wall_ms);

/* Park the node (maintenance intent) and force SAFE_MODE */
void dhac_ctx_set_maintenance(dhac_ctx_t *ctx, int intent);
/* Manual quarantine: visible in the map, never votes. intent 0 releases. */
void dhac_ctx_set_quarantine(dhac_ctx_t *ctx, int intent, const char *reason);
void dhac_ctx_set_safe_mode(dhac_ctx_t *ctx, const char *reason);

/*
 * Signal that a recovery the engine announced (on_failover_consider /
 * on_recovery_batch) has actually COMPLETED. The host calls this when its
 * takeover finishes (e.g. mod_handoff_takeover's takeover_done). It removes the
 * engine's dead-master marker for `uuid` and, for a single (RECOVERY_FROM)
 * recovery, arms the RECOVERY_FINISH burst so the rejoin gate can settle.
 *
 * This is the ONLY completion signal: the takeover_ttl fuse is a pure safety
 * net (it drops a stuck marker) and never declares a successful finish.
 */
void dhac_ctx_recovery_done(dhac_ctx_t *ctx, const char *uuid);

/* Getters for CLI status / RPC / monitoring */
dhac_state_t dhac_ctx_get_state(const dhac_ctx_t *ctx);
uint32_t    dhac_ctx_get_epoch(const dhac_ctx_t *ctx);
uint32_t    dhac_ctx_get_tenure(const dhac_ctx_t *ctx);
int         dhac_ctx_get_alive_count(const dhac_ctx_t *ctx);
int         dhac_ctx_is_quorum_ok(const dhac_ctx_t *ctx);
void        dhac_ctx_get_cfg_hash(const dhac_ctx_t *ctx, char out[DHAC_HASH_HEX_LEN]);
void        dhac_ctx_get_assignment_hash(const dhac_ctx_t *ctx, char out[DHAC_HASH_HEX_LEN]);
void        dhac_ctx_get_stats(const dhac_ctx_t *ctx, dhac_stats_t *out_stats);
int         dhac_ctx_get_peers(const dhac_ctx_t *ctx, dhac_peer_view_t *out, int max);
void        dhac_ctx_get_handshake(const dhac_ctx_t *ctx, dhac_handshake_view_t *out);
void        dhac_ctx_get_rejoin(const dhac_ctx_t *ctx, dhac_rejoin_view_t *out);

#ifdef __cplusplus
}
#endif

#endif /* _DHAC_H_ */

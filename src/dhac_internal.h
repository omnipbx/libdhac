/*
 * libdhac -- Deterministic High Availability Cluster
 * Copyright (C) 2026, Filippov Anatoliy <error.email@mail.ru>
 *
 * dhac_internal.h -- private context and helpers (not installed).
 *
 * Contributor(s):
 * Filippov Anatoliy <error.email@mail.ru>
 *
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _DHAC_INTERNAL_H_
#define _DHAC_INTERNAL_H_

#include <string.h>
#include <stdlib.h>
#include <stdio.h>

#include "dhac.h"
#include "dhac_wire.h"
#include "dhac_crypto.h"
#include "dhac_waterfill.h"
#include "dhac_secure.h"
#include "dhac_codec.h"

/* ---- small helpers ----------------------------------------------------- */

#define DHAC_ZSTR(s) (!(s) || !*(s))

static inline void dhac_strlcpy(char *dst, const char *src, size_t cap)
{
	if (!dst || cap == 0) {
		return;
	}
	if (!src) {
		dst[0] = '\0';
		return;
	}
	{
		size_t i;

		for (i = 0; i + 1 < cap && src[i]; i++) {
			dst[i] = src[i];
		}
		dst[i] = '\0';
	}
}

static inline int dhac_strcmp(const char *a, const char *b)
{
	if (!a) a = "";
	if (!b) b = "";
	return strcmp(a, b);
}

/*
 * Age of a timestamp, safe against a concurrent update: `seen` is written
 * under the host lock while the reader may have sampled `now` just before,
 * so `seen` can be a few ms in the FUTURE relative to `now`. A plain unsigned
 * subtraction then wraps to ~2^64. A never-seen peer (seen == 0) yields 0.
 */
static inline uint64_t dhac_age_ms(uint64_t now, uint64_t seen)
{
	return (seen && seen <= now) ? (now - seen) : 0;
}

/* ---- defaults ---------------------------------------------------------- */

#define DHAC_DEF_DESIRED_MASTERS 6
#define DHAC_DEF_MIN_SLAVES 2
#define DHAC_DEF_REDISTRIBUTE_THRESHOLD 50
#define DHAC_DEF_HEARTBEAT_INTERVAL 1000
#define DHAC_DEF_START_ELECTION_TIMEOUT 30
#define DHAC_DEF_T_CONFIRM 10000
#define DHAC_DEF_FAILURE_THRESHOLD 3000
#define DHAC_DEF_PROBE_COUNT 3
#define DHAC_DEF_PROBE_INTERVAL 500
#define DHAC_DEF_T_GRACE 60000
#define DHAC_DEF_ANTI_FLAPPING 60000
#define DHAC_DEF_ANTI_FLAPPING_THRESHOLD 3
#define DHAC_DEF_FLAPPING_HOLD 15000
#define DHAC_DEF_TICK_INTERVAL 500
#define DHAC_TICK_MIN_MS 50
#define DHAC_TICK_MAX_MS 2000
#define DHAC_LOCAL_FLAP_GUARD_MS 5000
#define DHAC_DEF_REJOIN_COOLDOWN_WAIT 10000
#define DHAC_DEF_REJOIN_MASTER_COOLDOWN 300000
#define DHAC_DEF_REJOIN_FINISH_TIMEOUT 60000
#define DHAC_DEF_SELF_DRAIN_TIMEOUT 120000
#define DHAC_DEF_SKEW_BOUND 2000
#define DHAC_DEF_SKEW_SAFE_MODE 1000
#define DHAC_DEF_TAKEOVER_TTL 1000
#define DHAC_TAKEOVER_TTL_MIN_MS 100
#define DHAC_TAKEOVER_TTL_MAX_MS 10000
#define DHAC_DEF_SESSION_INTERVAL 5
#define DHAC_MAX_DEAD_MASTERS DHAC_MAX_NODES
#define DHAC_FINISH_PULSES 3
#define DHAC_DEF_OBSERVER_DEAD_MISSES 3
#define DHAC_DEF_OBSERVER_RECOVER_PULSES 2
#define DHAC_NEVER_SEEN_MS 30000

/* formulaV2 constants (x100) */
#define DHAC_FORMULA_CPU_ALPHA_X100      200
#define DHAC_FORMULA_MIN_CPU_IDLE_X100   1500
#define DHAC_FORMULA_MAX_SESS_RATIO_X100 95

/* ---- deterministic role assignment (former hc_roles) ------------------- */

typedef struct dhac_assignment {
	int count;
	char uuid[DHAC_MAX_NODES][64];
	dhac_state_t role[DHAC_MAX_NODES];
	uint32_t tenure[DHAC_MAX_NODES];
	char hash[DHAC_HASH_HEX_LEN];
} dhac_assignment_t;

void dhac_view_hash(const char uuids[][64], int count, char out[DHAC_HASH_HEX_LEN]);
void dhac_hash_hex_to_bin(const char *hex, uint8_t out[8]);
void dhac_hash_bin_to_hex(const uint8_t bin[8], char out[DHAC_HASH_HEX_LEN]);
void dhac_roles_compute(const char uuids[][64], const uint32_t tenure[],
						const uint8_t *parked, int desired_masters,
						int count, dhac_assignment_t *out);
uint32_t dhac_epoch_decide(uint32_t local, uint32_t max_peer, uint32_t adopted,
						   int found, int masters_changed);
dhac_state_t dhac_assignment_role(const dhac_assignment_t *a, const char *uuid);

/* ---- state helpers (former hc_config) ---------------------------------- */

const char *dhac_state2str(dhac_state_t state);
dhac_state_t dhac_state_from_str(const char *s);
uint8_t dhac_state_to_byte(dhac_state_t state);
dhac_state_t dhac_state_from_byte(uint8_t b);

/* v3 wire identity. Returns 0 canonical, 1 legacy, -1 unusable. */
int dhac_identity_derive(const char *uuid, char *norm, size_t normlen,
						 uint32_t *node_id);

/* CFG_HASH: 1 on success, 0 if the config is too large to hash. */
int dhac_config_compute_hash(const dhac_config_t *c, uint8_t out[8]);

/* Derive the group key and the observer key from the configured secrets. */
void dhac_config_derive_keys(const dhac_config_t *c,
							 uint8_t group_key[32], int *group_key_set,
							 uint8_t observer_key[32], int *observer_key_set);

/* ---- runtime peer ------------------------------------------------------ */

typedef struct dhac_peer {
	char node_uuid[64];
	char hostname[128];
	char node_ip[32];
	dhac_state_t role;
	dhac_state_t prev_role;
	uint32_t epoch;
	uint32_t boot;
	uint32_t last_seq;
	uint64_t last_seen_ms;
	uint64_t last_ts;
	int64_t  skew_ms;        /* local_wall - pulse_ts at last pulse (signed) */

	uint32_t cpu_idle_x100;
	uint32_t session_limit;
	int      load_valid;
	uint16_t sessions;
	int      sessions_valid;
	uint64_t sessions_ms;
	uint32_t node_id;
	uint32_t tenure;

	char mk_from[64];
	char mk_multi[DHAC_MAX_RECOVERY_FROM][64];
	int mk_multi_count;
	int mk_finish;
	uint64_t mk_finish_ms;
	int mk_handled;

	int alive;
	int dead_declared;
	uint64_t dead_since_ms;
	uint64_t last_probe_ms;
	int probes_left;
	int missed_pulses;

	uint64_t flap_window_start_ms;
	int flap_count;
	int flapping;
	uint64_t flapping_until_ms;
	int flap_recovery_needed;

	int maint_recovery_needed;

	/* set once when a peer's CFG_HASH differs from ours (log throttle) */
	int cfg_mismatch;

	uint32_t hs_state;
	char hs_assignment[DHAC_HASH_HEX_LEN];
	char hs_view[DHAC_HASH_HEX_LEN];
	uint32_t hs_view_count;
	char hs_view_list[DHAC_MAX_NODES][64];
	uint32_t hs_view_tenure[DHAC_MAX_NODES];
	int hs_view_len;
	uint64_t hs_view_ms;
	char hs_ack[DHAC_HASH_HEX_LEN];

	int used;
} dhac_peer_t;

typedef struct dhac_dead_master {
	char uuid[64];
	uint32_t node_id;
	uint8_t type;
	int started;
	uint32_t pulse_count;
	int finish_left;
	uint32_t quota;
	uint64_t created_ms;
} dhac_dead_master_t;

typedef struct dhac_obs_entry {
	char     uuid[64];
	uint32_t node_id;
	dhac_state_t role;
	uint64_t last_seen_ms;
	uint64_t last_seen_mono;
	int      misses;
	int      hits;
	int      available;
	uint8_t  dirty;      /* 1 = state/metrics changed since last on_peer_telemetry */
	uint8_t  flags;
	uint8_t  setid;
	uint32_t interval;
	dhac_metrics_t metrics;
	dhac_endpoint_t eps[DHAC_MAX_ENDPOINTS];
	int      ep_count;
	int      used;
	uint32_t boot;       /* boot id of the last accepted packet (replay guard) */
	uint32_t last_seq;   /* seq within that boot (replay guard)               */
} dhac_obs_entry_t;

/* ---- context ----------------------------------------------------------- */

struct dhac_ctx {
	dhac_config_t    cfg;
	dhac_callbacks_t cbs;
	void            *ud;

	/* identity */
	char uuid_norm[65];
	uint32_t node_id;
	char self_uuid[64];
	uint16_t group_id;
	int group_id_set;

	uint8_t group_key[32];
	int group_key_set;
	uint8_t observer_key[32];
	int observer_key_set;

	/* encrypted v3 envelope: one crypto profile per channel (0 cluster, 1 observer) */
	dhac_sec_ctx_t sec;
	unsigned sec_ready;     /* bitmask: 1 << channel has a usable profile */
	uint64_t sec_boot;      /* boot epoch fed to both profiles (nonce part) */
	uint32_t sec_gen;       /* bumped on reload so a re-key never reuses a nonce */

	uint8_t cfg_hash[8];
	int cfg_hash_set;
	char cfg_hash_hex[DHAC_HASH_HEX_LEN];

	/* state */
	dhac_state_t state;
	uint32_t epoch;
	uint32_t tenure;
	char assignment_hash[DHAC_HASH_HEX_LEN];
	char safe_reason[64];

	/* maintenance */
	int maint_intent;
	int maint_exit_reset;
	uint64_t maint_exit_ms;

	/* quarantine (manual, spec QUARANTINE): visible in the map, never votes */
	int quarantine_intent;
	char quarantine_reason[128];

	/* local metrics */
	uint8_t load_idle_pct;
	uint16_t load_session_limit;
	uint32_t local_sessions;
	int local_sessions_valid;
	uint64_t local_sessions_ms;
	uint32_t session_tick;
	int session_pending;

	/* peers (flat deterministic array) */
	dhac_peer_t peers[DHAC_MAX_NODES];
	int peer_count;

	/* markers */
	struct {
		int state;
		uint64_t state_ms;
		int finish_left;
		char wait_single[64];
		uint64_t absent_ms;
		uint64_t wait_started_ms;
	} mk;
	dhac_dead_master_t dead_masters[DHAC_MAX_DEAD_MASTERS];
	int dead_master_count;

	/* handshake */
	struct {
		uint32_t state;
		char assignment_hash[DHAC_HASH_HEX_LEN];
		char view_hash[DHAC_HASH_HEX_LEN];
		uint32_t view_count;
		char view[DHAC_MAX_NODES][64];
		uint32_t view_tenure[DHAC_MAX_NODES];
		int view_len;
		char ack_hash[DHAC_HASH_HEX_LEN];
		char committed_hash[DHAC_HASH_HEX_LEN];
		char committed_masters[DHAC_HASH_HEX_LEN];
		uint32_t committed_view_count;
		dhac_state_t committed_role;
		uint64_t last_commit_ms;
		uint64_t last_tick_ms;
	} hs;

	uint32_t hb_seq;
	uint32_t boot_id;
	uint64_t last_pulse_ms;
	uint64_t last_probe_sent_ms;
	uint64_t last_observer_ms;

	/* observer table */
	dhac_obs_entry_t obs[DHAC_MAX_NODES];
	int obs_count;

	/* diagnostics */
	uint64_t started_ms;
	uint64_t now_mono_ms;
	uint64_t now_wall_ms;
	uint64_t members_warned;
	dhac_stats_t stats;
};

/* ---- core engine (dhac_core.c) ----------------------------------------- */

dhac_peer_t *dhac_peer_find(dhac_ctx_t *ctx, const char *uuid);
dhac_peer_t *dhac_peer_find_id(dhac_ctx_t *ctx, uint32_t node_id);
dhac_peer_t *dhac_peer_get(dhac_ctx_t *ctx, const char *uuid);
int dhac_alive_count(dhac_ctx_t *ctx);
int dhac_quorum_ok(dhac_ctx_t *ctx);
void dhac_fire_event(dhac_ctx_t *ctx, dhac_event_type_t type,
					 dhac_state_t old_state, dhac_state_t new_state,
					 const char *peer_uuid, uint32_t peer_node_id,
					 const char *reason);

/*
 * Encrypted v3 envelope helpers (dhac_secure.c), wired into the TX/RX paths.
 *
 * dhac_wire_seal(): wrap an already-encoded inner pulse into the AEAD envelope
 * on the given channel. Returns 0 and sets *out_len on success; returns
 * DHAC_SEC_E_UNAVAILABLE when the channel has no profile (e.g. a build without
 * libsodium), signalling the caller to fall back to a plaintext pulse; any
 * other negative dhac_sec_err_t is a hard error and the datagram is dropped.
 *
 * dhac_wire_open(): unwrap an incoming datagram. When it carries the envelope
 * magic it is authenticated/decrypted into `inner` and *out points at `inner`;
 * otherwise (plaintext / in-process injection) *out points at the input buffer
 * and the bytes are passed through untouched. Returns 0 or a negative error.
 */
int dhac_wire_seal(dhac_ctx_t *ctx, int channel, uint8_t msg_type,
				   const uint8_t *inner, size_t inner_len,
				   uint8_t *out, size_t cap, size_t *out_len);
int dhac_wire_open(dhac_ctx_t *ctx, int channel, const uint8_t *in, size_t in_len,
				   uint8_t *inner, size_t inner_cap,
				   const uint8_t **out, size_t *out_len,
				   uint8_t *out_proto_ver, uint8_t *out_msg_type);

#endif /* _DHAC_INTERNAL_H_ */

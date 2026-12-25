/*
 * libdhac -- Deterministic High Availability Cluster
 * Copyright (C) 2026, Filippov Anatoliy <error.email@mail.ru>
 *
 * dhac_core.c -- the single-threaded state machine:
 *   - deterministic role assignment (tenure queue)
 *   - failure detector (SUSPECT -> probes -> DEAD) + anti-flapping
 *   - cluster formation handshake (view -> map -> majority ack -> commit)
 *   - recovery markers / rejoin gate
 *   - observer (subscriber) mode with hysteresis
 *   - quota redistribution (formulaV2) and takeover consideration
 *
 * All timestamps are supplied by the host: now_mono_ms (monotonic, for
 * liveness) and now_wall_ms (wall clock, for the wire `ts` field). No global
 * state, no threads, no host framework.
 *
 * Contributor(s):
 * Filippov Anatoliy <error.email@mail.ru>
 *
 * SPDX-License-Identifier: MPL-2.0
 */

#include "dhac_internal.h"

#include <stdlib.h>
#include <stdarg.h>

/* ========================================================================= */
/* Deterministic role assignment (former hc_roles)                           */
/* ========================================================================= */

void dhac_view_hash(const char uuids[][64], int count, char out[DHAC_HASH_HEX_LEN])
{
	uint8_t digest[DHAC_SHA256_LEN];
	char hex[DHAC_SHA256_HEX_LEN];
	char sorted[DHAC_MAX_NODES][64];
	char buf[DHAC_MAX_NODES * 65];
	size_t used = 0;
	int i;

	if (count < 0) {
		count = 0;
	}
	if (count > DHAC_MAX_NODES) {
		count = DHAC_MAX_NODES;
	}

	for (i = 0; i < count; i++) {
		dhac_strlcpy(sorted[i], uuids[i], sizeof(sorted[i]));
	}
	/* deterministic insertion sort by uuid (N <= DHAC_MAX_NODES) */
	for (i = 1; i < count; i++) {
		char key[64];
		int j = i - 1;

		memcpy(key, sorted[i], sizeof(key));
		while (j >= 0 && strcmp(sorted[j], key) > 0) {
			memcpy(sorted[j + 1], sorted[j], sizeof(sorted[0]));
			j--;
		}
		memcpy(sorted[j + 1], key, sizeof(key));
	}

	memset(buf, 0, sizeof(buf));
	for (i = 0; i < count && used + 65 < sizeof(buf); i++) {
		int n = snprintf(buf + used, sizeof(buf) - used, "%s\n", sorted[i]);
		if (n < 0) {
			break;
		}
		used += (size_t)n;
	}

	dhac_sha256((const uint8_t *)buf, used, digest);
	dhac_hex_encode(digest, 8, hex);
	dhac_strlcpy(out, hex, DHAC_HASH_HEX_LEN);
}

void dhac_hash_hex_to_bin(const char *hex, uint8_t out[8])
{
	int n;

	memset(out, 0, 8);
	if (DHAC_ZSTR(hex) || strlen(hex) < 16) {
		return;
	}
	n = dhac_hex_decode(hex, out, 8);
	if (n != 8) {
		memset(out, 0, 8);
	}
}

void dhac_hash_bin_to_hex(const uint8_t bin[8], char out[DHAC_HASH_HEX_LEN])
{
	if (!out) {
		return;
	}
	if (!bin) {
		dhac_strlcpy(out, "-", DHAC_HASH_HEX_LEN);
		return;
	}
	dhac_hex_encode(bin, 8, out);
}

typedef struct dhac_role_item {
	char uuid[64];
	uint32_t tenure;
	uint8_t parked;   /* 0 = active; else parked role (MAINTENANCE / QUARANTINE) */
} dhac_role_item_t;

void dhac_roles_compute(const char uuids[][64], const uint32_t tenure[],
						const uint8_t *parked, int desired_masters,
						int count, dhac_assignment_t *out)
{
	dhac_role_item_t items[DHAC_MAX_NODES];
	uint8_t digest[DHAC_SHA256_LEN];
	char hex[DHAC_SHA256_HEX_LEN];
	char buf[DHAC_MAX_NODES * 96];
	size_t used = 0;
	int masters;
	int parked_count = 0;
	int placed = 0;
	int i;

	memset(out, 0, sizeof(*out));
	if (count < 0) {
		count = 0;
	}
	if (count > DHAC_MAX_NODES) {
		count = DHAC_MAX_NODES;
	}

	for (i = 0; i < count; i++) {
		dhac_strlcpy(items[i].uuid, uuids[i], sizeof(items[i].uuid));
		items[i].tenure = tenure ? tenure[i] : 0;
		items[i].parked = (parked && parked[i]) ? parked[i] : 0;
		if (items[i].parked) {
			parked_count++;
		}
	}
	/* deterministic insertion sort by (tenure, uuid) (N <= DHAC_MAX_NODES) */
	for (i = 1; i < count; i++) {
		dhac_role_item_t key = items[i];
		int j = i - 1;

		while (j >= 0 &&
			   (items[j].tenure > key.tenure ||
				(items[j].tenure == key.tenure &&
				 strcmp(items[j].uuid, key.uuid) > 0))) {
			items[j + 1] = items[j];
			j--;
		}
		items[j + 1] = key;
	}

	masters = desired_masters;
	if (masters < 0) {
		masters = 0;
	}
	if (masters > count - parked_count) {
		masters = count - parked_count;
	}
	if (masters < 0) {
		masters = 0;
	}

	out->count = count;
	for (i = 0; i < count; i++) {
		dhac_strlcpy(out->uuid[i], items[i].uuid, sizeof(out->uuid[i]));
		out->tenure[i] = items[i].tenure;
		if (items[i].parked) {
			out->role[i] = (dhac_state_t)items[i].parked;
		} else {
			out->role[i] = (placed < masters) ? DHAC_STATE_MASTER : DHAC_STATE_SLAVE;
			placed++;
		}
	}

	memset(buf, 0, sizeof(buf));
	for (i = 0; i < count && used + 96 < sizeof(buf); i++) {
		uint32_t t = (out->role[i] == DHAC_STATE_MASTER ||
					  out->role[i] == DHAC_STATE_SLAVE) ? out->tenure[i] : 0u;
		int n = snprintf(buf + used, sizeof(buf) - used, "%s:%s:%u;",
						 out->uuid[i], dhac_state2str(out->role[i]), t);
		if (n < 0) {
			break;
		}
		used += (size_t)n;
	}
	dhac_sha256((const uint8_t *)buf, used, digest);
	dhac_hex_encode(digest, 8, hex);
	dhac_strlcpy(out->hash, hex, sizeof(out->hash));
}

uint32_t dhac_epoch_decide(uint32_t local, uint32_t max_peer, uint32_t adopted,
						   int found, int masters_changed)
{
	if (found) {
		return adopted > local ? adopted : local;
	}
	if (!masters_changed) {
		uint32_t result = max_peer > local ? max_peer : local;

		return result ? result : 1;
	}
	return (max_peer > local ? max_peer : local) + 1;
}

dhac_state_t dhac_assignment_role(const dhac_assignment_t *a, const char *uuid)
{
	int i;

	if (!a || DHAC_ZSTR(uuid)) {
		return DHAC_STATE_UNKNOWN;
	}
	for (i = 0; i < a->count; i++) {
		if (!strcmp(a->uuid[i], uuid)) {
			return a->role[i];
		}
	}
	return DHAC_STATE_UNKNOWN;
}

static uint32_t assignment_tenure(const dhac_assignment_t *a, const char *uuid)
{
	int i;

	for (i = 0; i < a->count; i++) {
		if (!strcmp(a->uuid[i], uuid)) {
			return a->tenure[i];
		}
	}
	return 0;
}

/* ========================================================================= */
/* Peers and quorum                                                          */
/* ========================================================================= */

dhac_peer_t *dhac_peer_find(dhac_ctx_t *ctx, const char *uuid)
{
	int i;

	if (DHAC_ZSTR(uuid)) {
		return NULL;
	}
	for (i = 0; i < ctx->peer_count; i++) {
		if (!strcmp(ctx->peers[i].node_uuid, uuid)) {
			return &ctx->peers[i];
		}
	}
	return NULL;
}

dhac_peer_t *dhac_peer_find_id(dhac_ctx_t *ctx, uint32_t node_id)
{
	int i;

	for (i = 0; i < ctx->peer_count; i++) {
		if (ctx->peers[i].node_id == node_id) {
			return &ctx->peers[i];
		}
	}
	return NULL;
}

/* find-or-create a peer by uuid */
dhac_peer_t *dhac_peer_get(dhac_ctx_t *ctx, const char *uuid)
{
	dhac_peer_t *p = dhac_peer_find(ctx, uuid);

	if (p) {
		return p;
	}
	if (ctx->peer_count >= DHAC_MAX_NODES) {
		return NULL;
	}
	p = &ctx->peers[ctx->peer_count++];
	memset(p, 0, sizeof(*p));
	dhac_strlcpy(p->node_uuid, uuid, sizeof(p->node_uuid));
	dhac_identity_derive(uuid, (char[65]){0}, 65, &p->node_id);
	p->used = 1;
	/*
	 * Seed the static identity (hostname / configured node-ip) from the
	 * member table so the CLI `status` can print them even before the first
	 * pulse overwrites node_ip with the observed source address.
	 */
	{
		int i;

		for (i = 0; i < ctx->cfg.member_count; i++) {
			if (!strcmp(ctx->cfg.members[i].node_uuid, uuid)) {
				dhac_strlcpy(p->hostname, ctx->cfg.members[i].hostname,
							 sizeof(p->hostname));
				dhac_strlcpy(p->node_ip, ctx->cfg.members[i].node_ip,
							 sizeof(p->node_ip));
				break;
			}
		}
	}
	return p;
}

int dhac_alive_count(dhac_ctx_t *ctx)
{
	int i, count = 1; /* self */

	for (i = 0; i < ctx->peer_count; i++) {
		if (ctx->peers[i].alive) {
			count++;
		}
	}
	return count;
}

int dhac_quorum_ok(dhac_ctx_t *ctx)
{
	int total = ctx->cfg.member_count > 0 ? ctx->cfg.member_count : 1;
	int alive = dhac_alive_count(ctx);

	return alive >= (total / 2 + 1) ? 1 : 0;
}

/* ========================================================================= */
/* Events                                                                    */
/* ========================================================================= */

void dhac_fire_event(dhac_ctx_t *ctx, dhac_event_type_t type,
					 dhac_state_t old_state, dhac_state_t new_state,
					 const char *peer_uuid, uint32_t peer_node_id,
					 const char *reason)
{
	dhac_event_t ev;

	if (!ctx->cbs.on_event) {
		return;
	}
	memset(&ev, 0, sizeof(ev));
	ev.type = type;
	ev.old_state = old_state;
	ev.new_state = new_state;
	ev.epoch = ctx->epoch;
	ev.tenure = ctx->tenure;
	dhac_strlcpy(ev.assignment_hash, ctx->assignment_hash, sizeof(ev.assignment_hash));
	if (peer_uuid) {
		dhac_strlcpy(ev.peer_uuid, peer_uuid, sizeof(ev.peer_uuid));
	}
	ev.peer_node_id = peer_node_id;
	if (reason) {
		dhac_strlcpy(ev.reason, reason, sizeof(ev.reason));
	}
	ctx->cbs.on_event(ctx->ud, &ev);
}

static void dhac_log(dhac_ctx_t *ctx, dhac_log_level_t level, const char *fmt, ...)
{
	char msg[512];
	va_list ap;

	if (!ctx->cbs.log) {
		return;
	}
	va_start(ap, fmt);
	vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);
	ctx->cbs.log(ctx->ud, level, msg);
}

/*
	* NODE TLV (0x0E): the sender's identity for external observers (az-proxy) —
	* node_id + the normalized uuid + the iface_ip it actually sends from. Skipped
	* when the identity or the address is unset, or the address is not valid IPv4.
	*/
static void emit_node_tlv(dhac_ctx_t *ctx, dhac_tlv_builder_t *b)
{
	if (DHAC_ZSTR(ctx->uuid_norm) || DHAC_ZSTR(ctx->cfg.self_ip)) {
		return;
	}
	dhac_tlv_add_node(b, ctx->node_id, ctx->uuid_norm, ctx->cfg.self_ip);
}

/* ========================================================================= */
/* Transport send helpers (host-owned sockets)                               */
/* ========================================================================= */

static void send_to_members(dhac_ctx_t *ctx, const uint8_t *buf, size_t len)
{
	int i;

	if (!ctx->cbs.send_udp) {
		return;
	}

	if (!ctx->cfg.unicast_only && !DHAC_ZSTR(ctx->cfg.multicast_address)) {
		ctx->cbs.send_udp(ctx->ud, 0, ctx->cfg.multicast_address,
						  ctx->cfg.port, buf, len);
		return;
	}

	for (i = 0; i < ctx->cfg.member_count; i++) {
		const dhac_member_cfg_t *m = &ctx->cfg.members[i];
		uint16_t port;
		char norm[65];
		uint32_t nid;

		if (DHAC_ZSTR(m->node_ip)) {
			continue;
		}
		if (dhac_identity_derive(m->node_uuid, norm, sizeof(norm), &nid) >= 0 &&
			nid == ctx->node_id) {
			continue;   /* self */
		}
		port = m->port ? m->port : ctx->cfg.port;
		ctx->cbs.send_udp(ctx->ud, 0, m->node_ip, port, buf, len);
	}
}

static void send_to_peer(dhac_ctx_t *ctx, const dhac_peer_t *p,
						 const uint8_t *buf, size_t len)
{
	int i;

	if (!ctx->cbs.send_udp || !p || DHAC_ZSTR(p->node_ip)) {
		return;
	}
	for (i = 0; i < ctx->cfg.member_count; i++) {
		char norm[65];
		uint32_t nid;

		if (dhac_identity_derive(ctx->cfg.members[i].node_uuid, norm,
								 sizeof(norm), &nid) >= 0 &&
			nid == p->node_id) {
			uint16_t port = ctx->cfg.members[i].port ?
				ctx->cfg.members[i].port : ctx->cfg.port;
			ctx->cbs.send_udp(ctx->ud, 0, p->node_ip, port, buf, len);
			return;
		}
	}
}

static void send_to_observers(dhac_ctx_t *ctx, const uint8_t *buf, size_t len)
{
	int i;

	if (!ctx->cbs.send_udp) {
		return;
	}
	/*
	 * Multicast observer profile: when a group address is configured and the
	 * profile is not unicast-only, publish to that address on the observer
	 * channel (the host callback owns the actual socket / TTL).
	 */
	if (!ctx->cfg.observer_unicast_only &&
		!DHAC_ZSTR(ctx->cfg.observer_multicast_address)) {
		ctx->cbs.send_udp(ctx->ud, 1, ctx->cfg.observer_multicast_address,
						  ctx->cfg.observer.port, buf, len);
	}
	for (i = 0; i < ctx->cfg.observer.target_count; i++) {
		const dhac_observer_target_cfg_t *t = &ctx->cfg.observer.targets[i];
		uint16_t port;

		if (DHAC_ZSTR(t->node_ip)) {
			continue;
		}
		port = t->port ? t->port : ctx->cfg.observer.port;
		ctx->cbs.send_udp(ctx->ud, 1, t->node_ip, port, buf, len);
	}
}

/* ========================================================================= */
/* Encrypted v3 envelope (dhac_secure.h)                                     */
/* ========================================================================= */

/*
 * A sender is addressed on the wire by a 1-byte id that indexes the per-sender
 * replay table. Members map to their slot in the configured member list (0..
 * member_count-1); a pure listener (no member list) takes the top slot, which a
 * real cluster of at most DHAC_MAX_NODES-1 members leaves free.
 */
static uint8_t sec_self_slot(dhac_ctx_t *ctx)
{
	int i;

	for (i = 0; i < ctx->cfg.member_count && i < DHAC_MAX_NODES; i++) {
		char norm[65];
		uint32_t nid;

		if (dhac_identity_derive(ctx->cfg.members[i].node_uuid, norm,
								 sizeof(norm), &nid) >= 0 &&
			nid == ctx->node_id) {
			return (uint8_t)i;
		}
	}
	return (uint8_t)(DHAC_SEC_MAX_PEERS - 1);
}

/*
 * (Re)build the per-channel crypto profiles. `bump` advances a generation so a
 * reload always yields a strictly greater boot epoch and never reuses a nonce
 * (boot, seq=1) with the previous key. Without libsodium the profiles are left
 * unused and sec_ready stays 0, so the engine falls back to a plaintext pulse.
 */
static void sec_setup(dhac_ctx_t *ctx, int bump)
{
	uint64_t base;
	uint8_t slot;

	dhac_sec_ctx_init(&ctx->sec);
	ctx->sec_ready = 0;

#ifdef DHAC_HAVE_SODIUM
	slot = sec_self_slot(ctx);
	base = (ctx->cfg.struct_size >= sizeof(dhac_config_t) && ctx->cfg.boot_nonce)
		? ctx->cfg.boot_nonce
		: (((uint64_t)ctx->boot_id << 16) ^ (uint64_t)ctx->node_id);
	if (bump) {
		ctx->sec_boot = base + (uint64_t)(++ctx->sec_gen);
	} else {
		ctx->sec_gen = 0;
		ctx->sec_boot = base;
	}

	if (ctx->group_key_set) {
		dhac_sec_profile_t *p = &ctx->sec.prof[DHAC_SEC_CHANNEL_CLUSTER];

		if (dhac_sec_profile_set_key(p, DHAC_SEC_CHANNEL_CLUSTER, 1,
									 ctx->group_key) == DHAC_SEC_OK &&
			dhac_sec_profile_set_proto(p, DHAC_PROTO_V3_0) == DHAC_SEC_OK &&
			dhac_sec_profile_set_boot(p, slot, ctx->sec_boot) == DHAC_SEC_OK) {
			ctx->sec_ready |= (1u << DHAC_SEC_CHANNEL_CLUSTER);
		}
	}
	if (ctx->observer_key_set) {
		dhac_sec_profile_t *p = &ctx->sec.prof[DHAC_SEC_CHANNEL_OBSERVER];

		if (dhac_sec_profile_set_key(p, DHAC_SEC_CHANNEL_OBSERVER, 1,
									 ctx->observer_key) == DHAC_SEC_OK &&
			dhac_sec_profile_set_proto(p, DHAC_PROTO_V3_0) == DHAC_SEC_OK &&
			dhac_sec_profile_set_boot(p, slot, ctx->sec_boot) == DHAC_SEC_OK) {
			ctx->sec_ready |= (1u << DHAC_SEC_CHANNEL_OBSERVER);
		}
	}
#else
	(void)bump;
	(void)base;
	(void)slot;
#endif
}

int dhac_wire_seal(dhac_ctx_t *ctx, int channel, uint8_t msg_type,
				   const uint8_t *inner, size_t inner_len,
				   uint8_t *out, size_t cap, size_t *out_len)
{
	if (!ctx || channel < 0 || channel >= DHAC_SEC_CHANNELS) {
		return DHAC_SEC_E_ARG;
	}
	if (!((ctx->sec_ready >> channel) & 1u)) {
		return DHAC_SEC_E_UNAVAILABLE;   /* no profile: caller sends plaintext */
	}
	return dhac_sec_pack(&ctx->sec.prof[channel], msg_type, inner, inner_len,
						 ctx->now_wall_ms, out, cap, out_len);
}

int dhac_wire_open(dhac_ctx_t *ctx, int channel, const uint8_t *in, size_t in_len,
				   uint8_t *inner, size_t inner_cap,
				   const uint8_t **out, size_t *out_len,
				   uint8_t *out_proto_ver, uint8_t *out_msg_type)
{
	if (!ctx || !in || !out || !out_len) {
		return DHAC_SEC_E_ARG;
	}
	if (in_len >= 2 && in[0] == DHAC_MUX_MAGIC0 && in[1] == DHAC_MUX_MAGIC1) {
		int r;

		if (channel < 0 || channel >= DHAC_SEC_CHANNELS) {
			return DHAC_SEC_E_ARG;
		}
		if (!((ctx->sec_ready >> channel) & 1u)) {
			return DHAC_SEC_E_UNAVAILABLE;
		}
		r = dhac_sec_unpack(&ctx->sec.prof[channel], in, in_len,
							ctx->now_wall_ms, inner, inner_cap, out_len,
							NULL, out_msg_type);
		if (r != DHAC_SEC_OK) {
			return r;
		}
		if (out_proto_ver) {
			*out_proto_ver = ctx->sec.prof[channel].proto_ver;
		}
		*out = inner;
		return 0;
	}
	/* not an envelope: plaintext (in-process injection / sodium-less build) */
	*out = in;
	*out_len = in_len;
	if (out_proto_ver) {
		*out_proto_ver = DHAC_PROTO_V3_0;
	}
	if (out_msg_type) {
		*out_msg_type = 0;
	}
	return 0;
}

/*
	* Wrap an encoded inner pulse for `channel`. Returns the wire pointer to send
	* (`sealed` on success, or `inner` when no profile is available, i.e. a
	* sodium-less build) and stores the wire length in *wlen. Returns NULL on a
	* hard envelope error (overflow / unavailable profile with the envelope magic
	* already expected), so the caller drops the datagram.
	*/
static const uint8_t *sec_wrap(dhac_ctx_t *ctx, int channel, uint8_t msg_type,
							   const uint8_t *inner, size_t inner_len,
							   uint8_t *sealed, size_t cap, size_t *wlen)
{
	int sr = dhac_wire_seal(ctx, channel, msg_type, inner, inner_len,
							sealed, cap, wlen);

	if (sr == 0) {
		return sealed;
	}
	if (sr == DHAC_SEC_E_UNAVAILABLE) {
		*wlen = inner_len;
		return inner;   /* plaintext fallback */
	}
	ctx->stats.garbage_count++;
	return NULL;
}

/* ========================================================================= */
/* State transition                                                          */
/* ========================================================================= */

static void dhac_set_state(dhac_ctx_t *ctx, dhac_state_t new_state,
						   const char *assignment)
{
	dhac_state_t old_state;

	if (ctx->state == new_state) {
		return;
	}
	old_state = ctx->state;
	ctx->state = new_state;

	if (new_state == DHAC_STATE_MAINTENANCE ||
		new_state == DHAC_STATE_QUARANTINE) {
		ctx->tenure = 0;
	}

	dhac_log(ctx, DHAC_LOG_NOTICE, "state %s -> %s (epoch=%u assignment=%s)",
			 dhac_state2str(old_state), dhac_state2str(new_state),
			 ctx->epoch, DHAC_ZSTR(assignment) ? "-" : assignment);

	dhac_fire_event(ctx, DHAC_EV_STATE_CHANGE, old_state, new_state,
					NULL, 0, assignment);
}

/* ========================================================================= */
/* Failure detector                                                          */
/* ========================================================================= */

static void declare_dead(dhac_ctx_t *ctx, dhac_peer_t *peer)
{
	dhac_log(ctx, DHAC_LOG_CRIT,
			 "node %s declared DEAD (pulse lost + probes unanswered)",
			 peer->node_uuid);
	dhac_fire_event(ctx, DHAC_EV_NODE_DEAD, DHAC_STATE_UNKNOWN, DHAC_STATE_UNKNOWN,
					peer->node_uuid, peer->node_id, "dead");
}

static void fd_tick(dhac_ctx_t *ctx)
{
	uint64_t now = ctx->now_mono_ms;
	uint64_t window = (uint64_t)(ctx->cfg.failure_threshold > 0 ?
								 ctx->cfg.failure_threshold : DHAC_DEF_FAILURE_THRESHOLD);
	int probe_count = ctx->cfg.probe_count > 0 ?
		ctx->cfg.probe_count : DHAC_DEF_PROBE_COUNT;
	uint64_t probe_interval = (uint64_t)(ctx->cfg.probe_interval > 0 ?
										 ctx->cfg.probe_interval : DHAC_DEF_PROBE_INTERVAL);
	uint64_t hb_ms = (uint64_t)(ctx->cfg.heartbeat_interval > 0 ?
								ctx->cfg.heartbeat_interval : DHAC_DEF_HEARTBEAT_INTERVAL);
	uint64_t af_window = (uint64_t)(ctx->cfg.anti_flapping > 0 ?
									ctx->cfg.anti_flapping : DHAC_DEF_ANTI_FLAPPING);
	int af_thresh = ctx->cfg.anti_flapping_threshold > 0 ?
		ctx->cfg.anti_flapping_threshold : DHAC_DEF_ANTI_FLAPPING_THRESHOLD;
	uint64_t flap_hold = (uint64_t)(ctx->cfg.flapping_hold > 0 ?
									ctx->cfg.flapping_hold : DHAC_DEF_FLAPPING_HOLD);
	int i;

	for (i = 0; i < ctx->peer_count; i++) {
		dhac_peer_t *peer = &ctx->peers[i];
		uint64_t age;

		age = dhac_age_ms(now, peer->last_seen_ms);

		if (age <= window) {
			int was_alive = peer->alive;

			peer->alive = 1;
			peer->dead_declared = 0;
			peer->probes_left = 0;
			peer->missed_pulses = 0;

			if (!peer->flapping && peer->flap_window_start_ms &&
				(now - peer->flap_window_start_ms) > af_window) {
				peer->flap_count = 0;
				peer->flap_window_start_ms = 0;
			}

			if (peer->flapping) {
				if (now < peer->flapping_until_ms) {
					continue;
				}
				peer->flapping = 0;
				peer->flap_count = 0;
				peer->flap_window_start_ms = 0;
				peer->flap_recovery_needed = 0;
				peer->mk_handled = 0;
				dhac_log(ctx, DHAC_LOG_NOTICE,
						 "node %s stabilized, anti-flapping cleared",
						 peer->node_uuid);
				dhac_fire_event(ctx, DHAC_EV_NODE_FLAPPING_CLEARED,
								DHAC_STATE_UNKNOWN, DHAC_STATE_UNKNOWN,
								peer->node_uuid, peer->node_id, "stable");
			} else if (!was_alive) {
				/*
				 * The node came back: clear the recovery latch so a LATER
				 * death of the same node triggers a fresh declaration. This
				 * used to happen only in the anti-flapping branches, which
				 * left a normally-recovered node permanently un-handled.
				 */
				peer->mk_handled = 0;
				peer->maint_recovery_needed = 0;
				dhac_log(ctx, DHAC_LOG_INFO, "node %s is alive again",
						 peer->node_uuid);
				dhac_fire_event(ctx, DHAC_EV_NODE_ALIVE,
								DHAC_STATE_UNKNOWN, DHAC_STATE_UNKNOWN,
								peer->node_uuid, peer->node_id, "alive");
			}
			continue;
		}

		{
			uint64_t missed = age / hb_ms;

			peer->missed_pulses = missed > 1000000u ? 1000000 : (int)missed;
		}
		if (peer->missed_pulses < 2) {
			continue;
		}

		if (peer->alive) {
			peer->alive = 0;
			peer->probes_left = probe_count;
			peer->last_probe_ms = 0;

			if (!peer->flap_window_start_ms ||
				(now - peer->flap_window_start_ms) > af_window) {
				peer->flap_window_start_ms = now;
				peer->flap_count = 1;
			} else {
				peer->flap_count++;
			}

			if (!peer->flapping && peer->flap_count >= af_thresh) {
				peer->flapping = 1;
				peer->flapping_until_ms = now + flap_hold;
				peer->tenure = 0;
				if (peer->role == DHAC_STATE_MASTER) {
					peer->flap_recovery_needed = 1;
					peer->mk_handled = 0;
				}
				dhac_log(ctx, DHAC_LOG_WARNING,
						 "node %s is FLAPPING (%d drops in %llums >= %d), "
						 "suppressed from cluster view for %llums",
						 peer->node_uuid, peer->flap_count,
						 (unsigned long long)af_window, af_thresh,
						 (unsigned long long)flap_hold);
				dhac_fire_event(ctx, DHAC_EV_NODE_FLAPPING,
								DHAC_STATE_UNKNOWN, DHAC_STATE_UNKNOWN,
								peer->node_uuid, peer->node_id, "flapping");
			} else {
				dhac_log(ctx, DHAC_LOG_WARNING,
						 "node %s is SUSPECT (no pulse for %llums, missed=%d, "
						 "flap %d/%d), probing",
						 peer->node_uuid, (unsigned long long)age,
						 peer->missed_pulses, peer->flap_count, af_thresh);
			}
		}

		if (peer->dead_declared) {
			continue;
		}

		if (peer->probes_left > 0) {
			if (now - peer->last_probe_ms >= probe_interval) {
				uint8_t buf[DHAC_PULSE_MAX_LEN];
				uint8_t sealed[DHAC_SEC_WIRE_MAX];
				uint8_t ptlv[64];
				dhac_tlv_builder_t pb;
				dhac_pulse_fields_t f;
				size_t len;

				peer->last_probe_ms = now;
				peer->probes_left--;

				/* topology identity: always present in every codec-0x30 pulse */
				dhac_tlv_builder_init(&pb, ptlv, sizeof(ptlv));
				dhac_tlv_add_topo(&pb, ctx->cfg.topo, ctx->cfg.topo_type);
				emit_node_tlv(ctx, &pb);

				memset(&f, 0, sizeof(f));
				f.msg_type = DHAC_MSG_PROBE_REQ;
				f.group_id = ctx->group_id;
				f.node_id = ctx->node_id;
				f.boot_id = ctx->boot_id;
				f.seq = ++ctx->hb_seq;
				f.ts = ctx->now_wall_ms;
				f.epoch = ctx->epoch;
				f.role = dhac_state_to_byte(ctx->state);
				if (dhac_pulse_encode(buf, sizeof(buf), &f, pb.buf, pb.used,
									  ctx->group_key_set ? ctx->group_key : NULL,
									  ctx->group_key_set ? sizeof(ctx->group_key) : 0,
									  &len) == 0) {
					size_t wlen;
					const uint8_t *wire = sec_wrap(ctx, DHAC_SEC_CHANNEL_CLUSTER,
												   f.msg_type, buf, len,
												   sealed, sizeof(sealed), &wlen);

					if (wire) {
						send_to_peer(ctx, peer, wire, wlen);
					}
				}
			}
			continue;
		}

		if (now - peer->last_probe_ms >= probe_interval) {
			peer->dead_declared = 1;
			peer->dead_since_ms = now;
			peer->tenure = 0;
			/*
			 * Do NOT reset peer->last_seq here: boot_id is unique per context
			 * incarnation, so a real restart already changes it and passes the
			 * duplicate check on its own. Keeping last_seq preserves strict
			 * (boot_id, seq) replay protection -- a reset would let a delayed
			 * or replayed packet with the same boot_id slip through.
			 */
			declare_dead(ctx, peer);
		}
	}

	/* warn about configured members that were never seen */
	if (ctx->started_ms && now - ctx->started_ms > DHAC_NEVER_SEEN_MS &&
		ctx->cfg.member_count > 1 &&
		dhac_alive_count(ctx) == ctx->cfg.member_count - 1) {
		int i;

		for (i = 0; i < ctx->cfg.member_count && i < DHAC_MAX_NODES; i++) {
			uint64_t bit = (uint64_t)1 << i;
			char norm[65];
			uint32_t nid;
			dhac_peer_t *peer;

			if (ctx->members_warned & bit) {
				continue;
			}
			if (dhac_identity_derive(ctx->cfg.members[i].node_uuid, norm,
									 sizeof(norm), &nid) < 0 ||
				nid == ctx->node_id) {
				continue;
			}
			peer = dhac_peer_find_id(ctx, nid);
			if (peer && peer->last_seen_ms) {
				continue;
			}
			ctx->members_warned |= bit;
			dhac_log(ctx, DHAC_LOG_WARNING,
					 "configured member %s (%s) has never been seen since load; "
					 "it still counts toward quorum (members=%d)",
					 ctx->cfg.members[i].node_uuid,
					 DHAC_ZSTR(ctx->cfg.members[i].node_ip) ? "?" :
					 ctx->cfg.members[i].node_ip, ctx->cfg.member_count);
		}
	}
}

/* ========================================================================= */
/* Handshake                                                                 */
/* ========================================================================= */

static int hs_total(dhac_ctx_t *ctx)
{
	return ctx->cfg.member_count;
}

static int hs_majority(dhac_ctx_t *ctx)
{
	int total = hs_total(ctx);

	return total > 0 ? (total / 2 + 1) : 1;
}

static void hs_collect_local(dhac_ctx_t *ctx, char view[][64],
							 uint32_t vten[], uint8_t vmaint[], int *len)
{
	uint32_t assigned;
	int n = 0, i;

	/*
	 * Tail tenure for a member without a committed place (tenure == 0) must be
	 * identical at every node. Otherwise the view -- and the assignment hash,
	 * which includes the tenure -- diverges between already-committed nodes
	 * (epoch > 0) and joining nodes (epoch == 0), and the cluster splits
	 * (observed on the stand: 5 MASTER committed, 3 nodes stuck in PROPOSED_*).
	 * Derive the tail from the MAXIMUM epoch across the live view instead of
	 * the local epoch, so every node fills the same value.
	 */
	assigned = ctx->epoch;
	for (i = 0; i < ctx->peer_count; i++) {
		dhac_peer_t *peer = &ctx->peers[i];

		if (peer->alive && !peer->flapping && peer->epoch > assigned) {
			assigned = peer->epoch;
		}
	}
	assigned += 1;

	dhac_strlcpy(view[n], ctx->self_uuid, 64);
	vten[n] = ctx->tenure ? ctx->tenure : assigned;
	vmaint[n] = ctx->quarantine_intent ? (uint8_t)DHAC_STATE_QUARANTINE :
		(ctx->maint_intent ? (uint8_t)DHAC_STATE_MAINTENANCE : 0);
	n++;

	for (i = 0; i < ctx->peer_count; i++) {
		dhac_peer_t *peer = &ctx->peers[i];

		if (!peer->alive || peer->flapping) {
			continue;
		}
		if (!strcmp(peer->node_uuid, ctx->self_uuid)) {
			continue;
		}
		if (n < DHAC_MAX_NODES) {
			dhac_strlcpy(view[n], peer->node_uuid, 64);
			vten[n] = peer->tenure ? peer->tenure : assigned;
			vmaint[n] = (peer->role == DHAC_STATE_MAINTENANCE ||
						 peer->role == DHAC_STATE_QUARANTINE) ?
				(uint8_t)peer->role : 0;
			n++;
		}
	}

	*len = n;
}

static void hs_apply_tenures(dhac_ctx_t *ctx, const dhac_assignment_t *a)
{
	int i, j;

	for (i = 0; i < ctx->peer_count; i++) {
		dhac_peer_t *peer = &ctx->peers[i];

		for (j = 0; j < a->count; j++) {
			if (!strcmp(a->uuid[j], peer->node_uuid)) {
				peer->tenure = a->tenure[j];
				break;
			}
		}
	}
}

static int hs_count_acks(dhac_ctx_t *ctx, const char *hash)
{
	int acks = 1; /* self */
	int i;

	for (i = 0; i < ctx->peer_count; i++) {
		dhac_peer_t *peer = &ctx->peers[i];

		/*
		 * A QUARANTINE node is VISIBLE in the map but MUST NOT vote: its ack
		 * does not count toward the majority. MAINTENANCE, by contrast, keeps
		 * pulsing and voting (spec 7.2).
		 */
		if (peer->role == DHAC_STATE_QUARANTINE) {
			continue;
		}
		if (peer->alive && !strcmp(peer->hs_ack, hash)) {
			acks++;
		}
	}
	return acks;
}

static void hs_masters_hash(const dhac_assignment_t *a, char out[DHAC_HASH_HEX_LEN])
{
	char buf[DHAC_MAX_NODES * 72];
	size_t used = 0;
	uint8_t digest[DHAC_SHA256_LEN];
	int i;

	memset(buf, 0, sizeof(buf));
	for (i = 0; i < a->count && used + 72 < sizeof(buf); i++) {
		int n;

		if (a->role[i] != DHAC_STATE_MASTER) {
			continue;
		}
		n = snprintf(buf + used, sizeof(buf) - used, "%s;", a->uuid[i]);
		if (n < 0) {
			break;
		}
		used += (size_t)n;
	}
	dhac_sha256((const uint8_t *)buf, used, digest);
	dhac_hex_encode(digest, 8, out);
}

static uint32_t hs_next_epoch(dhac_ctx_t *ctx, const char *hash, int masters_changed)
{
	uint32_t max_peer = 0;
	uint32_t adopted = 0;
	int found = 0;
	int i;

	for (i = 0; i < ctx->peer_count; i++) {
		dhac_peer_t *peer = &ctx->peers[i];

		if (!peer->alive || peer->flapping) {
			continue;
		}
		if (peer->epoch > max_peer) {
			max_peer = peer->epoch;
		}
		if (peer->hs_state == 3 && !strcmp(peer->hs_assignment, hash) &&
			(!found || peer->epoch > adopted)) {
			adopted = peer->epoch;
			found = 1;
		}
	}

	return dhac_epoch_decide(ctx->epoch, max_peer, adopted, found, masters_changed);
}

static void hs_tick(dhac_ctx_t *ctx)
{
	char view[DHAC_MAX_NODES][64];
	uint32_t vten[DHAC_MAX_NODES];
	uint8_t vmaint[DHAC_MAX_NODES];
	char view_hash[DHAC_HASH_HEX_LEN];
	dhac_assignment_t assignment;
	dhac_state_t my_role;
	uint64_t now = ctx->now_mono_ms;
	int len = 0, i, acks, majority;

	hs_collect_local(ctx, view, vten, vmaint, &len);
	dhac_view_hash((const char (*)[64])view, len, view_hash);
	dhac_roles_compute((const char (*)[64])view, vten, vmaint,
					   ctx->cfg.desired_masters, len, &assignment);

	ctx->hs.view_count = (uint32_t)len;
	ctx->hs.view_len = len;
	for (i = 0; i < len; i++) {
		dhac_strlcpy(ctx->hs.view[i], view[i], sizeof(ctx->hs.view[0]));
		ctx->hs.view_tenure[i] = vten[i];
	}
	dhac_strlcpy(ctx->hs.view_hash, view_hash, sizeof(ctx->hs.view_hash));
	dhac_strlcpy(ctx->hs.assignment_hash, assignment.hash,
				 sizeof(ctx->hs.assignment_hash));
	dhac_strlcpy(ctx->hs.ack_hash, assignment.hash, sizeof(ctx->hs.ack_hash));

	my_role = dhac_assignment_role(&assignment, ctx->self_uuid);
	if (my_role == DHAC_STATE_UNKNOWN) {
		ctx->hs.state = 2;
		return;
	}

	if (!dhac_quorum_ok(ctx)) {
		ctx->hs.state = 2;
		if (ctx->quarantine_intent) {
			dhac_set_state(ctx, DHAC_STATE_QUARANTINE, assignment.hash);
		} else if (ctx->maint_intent) {
			dhac_set_state(ctx, DHAC_STATE_MAINTENANCE, assignment.hash);
		} else if (ctx->state == DHAC_STATE_MASTER ||
				   ctx->state == DHAC_STATE_PROPOSED_MASTER) {
			/*
			 * Split-brain guard: a node that lost quorum MUST NOT keep acting
			 * as MASTER. Otherwise the minority partition keeps its MASTERs
			 * (and, via mk_declare_tick, declares the majority's live MASTERs
			 * dead and launches takeover of their sessions). Demote to SLAVE
			 * until quorum returns.
			 */
			dhac_set_state(ctx, DHAC_STATE_SLAVE, ctx->hs.committed_hash);
		}
		return;
	}

	acks = hs_count_acks(ctx, assignment.hash);
	majority = hs_majority(ctx);

	if (acks < majority) {
		ctx->hs.state = 2;
		/*
		 * A parked node (QUARANTINE / MAINTENANCE) must publish its parked
		 * role even before the map converges: it does not vote, so its own
		 * ack is not required for the majority, but its PULSE is what makes
		 * the other nodes include it as parked. Falling through to
		 * PROPOSED_SLAVE would publish an ACTIVE role instead and the cluster
		 * would never converge on the parked map.
		 */
		if (ctx->quarantine_intent) {
			dhac_set_state(ctx, DHAC_STATE_QUARANTINE, assignment.hash);
		} else if (ctx->maint_intent) {
			dhac_set_state(ctx, DHAC_STATE_MAINTENANCE, assignment.hash);
		} else if (ctx->hs.committed_role != DHAC_STATE_UNKNOWN &&
			my_role == ctx->hs.committed_role) {
			dhac_set_state(ctx, my_role, ctx->hs.committed_hash);
		} else {
			dhac_set_state(ctx, (my_role == DHAC_STATE_MASTER) ?
						   DHAC_STATE_PROPOSED_MASTER : DHAC_STATE_PROPOSED_SLAVE,
						   assignment.hash);
		}
		return;
	}

	/* majority accepted this assignment */
	if (!strcmp(ctx->hs.committed_hash, assignment.hash)) {
		dhac_state_t previous_role = ctx->hs.committed_role;

		/*
		 * Same map re-confirmed: converge the fencing epoch to the maximum
		 * adopted by live peers that committed this very hash (never go back).
		 * Without this a group that committed the map at a lower epoch (a late
		 * joiner that had no committed peer yet) keeps a stale epoch forever,
		 * and fencing would treat it as outdated although the map is identical
		 * (spec 6: "разные epoch при одинаковой карте недопустимы").
		 */
		ctx->epoch = hs_next_epoch(ctx, assignment.hash, 0);
		ctx->hs.state = 3;
		ctx->hs.committed_role = my_role;
		ctx->tenure = assignment_tenure(&assignment, ctx->self_uuid);
		hs_apply_tenures(ctx, &assignment);
		dhac_strlcpy(ctx->assignment_hash, assignment.hash,
					 sizeof(ctx->assignment_hash));
		dhac_set_state(ctx, my_role, assignment.hash);
		if (previous_role != my_role) {
			if (previous_role != DHAC_STATE_UNKNOWN) {
				ctx->hs.last_commit_ms = now;
			}
			dhac_fire_event(ctx, DHAC_EV_ROLE_CHANGED, previous_role, my_role,
							NULL, 0, assignment.hash);
		}
		return;
	}

	/* local flap-guard: only a promotion SLAVE -> MASTER is delayed */
	if (!ctx->maint_intent &&
		ctx->hs.committed_role != DHAC_STATE_MAINTENANCE &&
		ctx->hs.committed_role != DHAC_STATE_UNKNOWN &&
		my_role == DHAC_STATE_MASTER &&
		ctx->hs.committed_role != DHAC_STATE_MASTER &&
		ctx->hs.last_commit_ms > 0 &&
		(now - ctx->hs.last_commit_ms) < DHAC_LOCAL_FLAP_GUARD_MS) {
		ctx->hs.state = 2;
		dhac_log(ctx, DHAC_LOG_NOTICE,
				 "promotion %s -> %s suppressed by local flap-guard",
				 dhac_state2str(ctx->hs.committed_role), dhac_state2str(my_role));
		return;
	}

	{
		char masters_hash[DHAC_HASH_HEX_LEN];
		int masters_changed;

		hs_masters_hash(&assignment, masters_hash);
		masters_changed = ctx->hs.committed_view_count > 1 &&
			!DHAC_ZSTR(ctx->hs.committed_masters) &&
			strcmp(ctx->hs.committed_masters, masters_hash) != 0;

		ctx->epoch = hs_next_epoch(ctx, assignment.hash, masters_changed);
		dhac_strlcpy(ctx->hs.committed_masters, masters_hash,
					 sizeof(ctx->hs.committed_masters));
		ctx->hs.committed_view_count = (uint32_t)len;
	}
	dhac_strlcpy(ctx->hs.committed_hash, assignment.hash,
				 sizeof(ctx->hs.committed_hash));
	dhac_strlcpy(ctx->assignment_hash, assignment.hash,
				 sizeof(ctx->assignment_hash));
	{
		dhac_state_t prev_role = ctx->hs.committed_role;

		ctx->hs.committed_role = my_role;
		if (prev_role != DHAC_STATE_UNKNOWN && prev_role != my_role) {
			ctx->hs.last_commit_ms = now;
		}
	}
	ctx->tenure = assignment_tenure(&assignment, ctx->self_uuid);
	hs_apply_tenures(ctx, &assignment);
	ctx->hs.state = 3;
	ctx->maint_exit_reset = 0;

	dhac_log(ctx, DHAC_LOG_NOTICE,
			 "assignment %s accepted by majority (acks=%d majority=%d), "
			 "epoch=%u, role=%s",
			 assignment.hash, acks, majority, ctx->epoch, dhac_state2str(my_role));

	dhac_set_state(ctx, my_role, assignment.hash);
	dhac_fire_event(ctx, DHAC_EV_ROLE_CHANGED, DHAC_STATE_UNKNOWN, my_role,
					NULL, 0, assignment.hash);
}

/* ========================================================================= */
/* Recovery markers / rejoin gate                                            */
/* ========================================================================= */

static void mk_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}

static int dead_master_find(dhac_ctx_t *ctx, const char *uuid)
{
	int i;

	for (i = 0; i < ctx->dead_master_count; i++) {
		if (!strcmp(ctx->dead_masters[i].uuid, uuid)) {
			return i;
		}
	}
	return -1;
}

static int dead_master_add(dhac_ctx_t *ctx, const char *uuid, uint32_t node_id,
						   uint8_t type, uint32_t quota)
{
	dhac_dead_master_t *dm;

	if (dead_master_find(ctx, uuid) >= 0) {
		return -1;
	}
	if (ctx->dead_master_count >= DHAC_MAX_DEAD_MASTERS) {
		return -1;
	}
	dm = &ctx->dead_masters[ctx->dead_master_count++];
	memset(dm, 0, sizeof(*dm));
	dhac_strlcpy(dm->uuid, uuid, sizeof(dm->uuid));
	dm->node_id = node_id;
	dm->type = type;
	dm->quota = quota;
	dm->created_ms = ctx->now_mono_ms;
	return 0;
}

static void dead_master_tick(dhac_ctx_t *ctx)
{
	uint64_t hb = (uint64_t)(ctx->cfg.heartbeat_interval > 0 ?
							 ctx->cfg.heartbeat_interval : DHAC_DEF_HEARTBEAT_INTERVAL);
	uint64_t ttl = (uint64_t)(ctx->cfg.takeover_ttl > 0 ?
							  ctx->cfg.takeover_ttl : DHAC_DEF_TAKEOVER_TTL);
	int i;

	for (i = 0; i < ctx->dead_master_count; i++) {
		dhac_dead_master_t *dm = &ctx->dead_masters[i];

		dm->pulse_count++;
		if ((uint64_t)dm->pulse_count * hb > ttl) {
			/*
			 * Safety fuse: drop a stuck marker so it cannot block a later
			 * death of the same node. This is NOT a completion signal -- the
			 * recovery may still be in progress -- so do NOT arm
			 * RECOVERY_FINISH here. Completion is signalled explicitly by the
			 * host through dhac_ctx_recovery_done().
			 */
			dhac_log(ctx, DHAC_LOG_WARNING,
					 "recovery marker for %s expired (takeover-ttl=%llums); dropped",
					 dm->uuid, (unsigned long long)ttl);
			memmove(&ctx->dead_masters[i], &ctx->dead_masters[i + 1],
					(size_t)(ctx->dead_master_count - i - 1) *
					sizeof(dhac_dead_master_t));
			ctx->dead_master_count--;
			i--;
		}
	}
}

/*
	* Host-driven recovery completion: remove the marker for `uuid` and, for a
	* single (RECOVERY_FROM) recovery, arm the RECOVERY_FINISH burst. Called when
	* the host's takeover actually finishes (e.g. takeover_done). A no-op for an
	* unknown uuid.
	*/
void dhac_ctx_recovery_done(dhac_ctx_t *ctx, const char *uuid)
{
	int idx;

	if (!ctx || DHAC_ZSTR(uuid)) {
		return;
	}
	idx = dead_master_find(ctx, uuid);
	if (idx < 0) {
		return;
	}
	if (ctx->dead_masters[idx].type == DHAC_TLV_RECOVERY_FROM) {
		ctx->mk.finish_left = DHAC_FINISH_PULSES;
	}
	dhac_log(ctx, DHAC_LOG_NOTICE,
			 "recovery of %s completed; marker cleared and finish armed", uuid);
	memmove(&ctx->dead_masters[idx], &ctx->dead_masters[idx + 1],
			(size_t)(ctx->dead_master_count - idx - 1) *
			sizeof(dhac_dead_master_t));
	ctx->dead_master_count--;
}

/* formulaV2 quota for a dead MASTER over the local metrics + alive peers */
static uint32_t safe_capacity(uint32_t limit, uint32_t sess)
{
	uint32_t max_safe = (uint32_t)(((uint64_t)limit *
									DHAC_FORMULA_MAX_SESS_RATIO_X100) / 100);

	return max_safe > sess ? max_safe - sess : 0;
}

typedef struct dhac_cand {
	char uuid[64];
	uint32_t node_id;
	uint64_t weight;
	uint32_t safe_capacity;
} dhac_cand_t;

static int build_candidates(dhac_ctx_t *ctx, const char *dead_uuid,
							dhac_cand_t *c, int max)
{
	int n = 0, i;
	uint64_t now = ctx->now_mono_ms;
	uint64_t max_age = (uint64_t)(ctx->cfg.failure_threshold > 0 ?
								  ctx->cfg.failure_threshold : DHAC_DEF_FAILURE_THRESHOLD);

	if (ctx->state == DHAC_STATE_MASTER && ctx->load_idle_pct != 0xFF && n < max) {
		uint32_t idle = (uint32_t)ctx->load_idle_pct * 100;
		uint32_t cap = safe_capacity(ctx->load_session_limit, ctx->local_sessions);

		if (idle >= DHAC_FORMULA_MIN_CPU_IDLE_X100 &&
			ctx->load_session_limit > 0 && cap > 0) {
			memset(&c[n], 0, sizeof(c[n]));
			dhac_strlcpy(c[n].uuid, ctx->self_uuid, sizeof(c[n].uuid));
			c[n].node_id = ctx->node_id;
			c[n].safe_capacity = cap;
			c[n].weight = (uint64_t)idle * idle * cap;
			n++;
		}
	}

	for (i = 0; i < ctx->peer_count && n < max; i++) {
		dhac_peer_t *p = &ctx->peers[i];
		uint32_t cap;

		if (!p->alive || p->dead_declared || p->flapping) continue;
		if (p->role != DHAC_STATE_MASTER || !p->load_valid) continue;
		if (!strcmp(p->node_uuid, dead_uuid)) continue;
		if (p->cpu_idle_x100 < DHAC_FORMULA_MIN_CPU_IDLE_X100 ||
			p->session_limit == 0) continue;
		if (dhac_age_ms(now, p->last_seen_ms) > max_age) continue;
		cap = safe_capacity(p->session_limit, p->sessions_valid ? p->sessions : 0);
		if (cap == 0) continue;
		memset(&c[n], 0, sizeof(c[n]));
		dhac_strlcpy(c[n].uuid, p->node_uuid, sizeof(c[n].uuid));
		c[n].node_id = p->node_id;
		c[n].safe_capacity = cap;
		c[n].weight = (uint64_t)p->cpu_idle_x100 * p->cpu_idle_x100 * cap;
		n++;
	}
	return n;
}

uint32_t dhac_formula_quota(dhac_ctx_t *ctx, const char *dead_uuid,
							uint32_t lost_sessions, dhac_redist_result_t *out)
{
	dhac_cand_t cand[DHAC_MAX_NODES];
	dhac_wf_node_t wf[DHAC_MAX_NODES];
	uint32_t alloc[DHAC_MAX_NODES];
	uint32_t R = lost_sessions;
	int n, i;
	uint32_t unalloc;
	int live_masters = 0;
	uint32_t self_cap = 0;

	memset(out, 0, sizeof(*out));
	out->total = R;

	/* count live MASTERs (self + peers) for the Case A promotion test */
	if (ctx->state == DHAC_STATE_MASTER) {
		live_masters++;
		self_cap = safe_capacity(ctx->load_session_limit, ctx->local_sessions);
	}
	for (i = 0; i < ctx->peer_count; i++) {
		dhac_peer_t *p = &ctx->peers[i];

		if (p->alive && !p->dead_declared && !p->flapping &&
			p->role == DHAC_STATE_MASTER) {
			live_masters++;
		}
	}

	/*
	 * Case A -- the slot was refilled by a promoted SLAVE (the live MASTER
	 * count is back at desired_masters). The newest MASTER (max tenure, i.e.
	 * the promoted node) takes the WHOLE slot; every other MASTER skips. The
	 * choice is deterministic from the map (max tenure is a global fact), so
	 * there is NO race: only the promoted node issues the takeover. Owner
	 * selection deliberately ignores load (it may be unknown for the first
	 * few pulses), because a full transfer needs no capacity estimate.
	 */
	if (ctx->cfg.desired_masters > 0 &&
		live_masters >= ctx->cfg.desired_masters) {
		const char *owner = NULL;
		uint32_t best_ten = 0;
		int have = 0;

		if (ctx->state == DHAC_STATE_MASTER) {
			owner = ctx->self_uuid;
			best_ten = ctx->tenure;
			have = 1;
		}
		for (i = 0; i < ctx->peer_count; i++) {
			dhac_peer_t *p = &ctx->peers[i];

			if (!p->alive || p->dead_declared || p->flapping) continue;
			if (p->role != DHAC_STATE_MASTER) continue;
			if (!strcmp(p->node_uuid, dead_uuid)) continue;
			if (!have || p->tenure > best_ten) {
				owner = p->node_uuid;
				best_ten = p->tenure;
				have = 1;
			}
		}
		if (have) {
			out->single = 1;
			dhac_strlcpy(out->single_uuid, owner, sizeof(out->single_uuid));
			out->quota_self = !strcmp(owner, ctx->self_uuid) ? R : 0;
			out->unallocated = out->quota_self < R ? R - out->quota_self : 0;
		}
		return out->quota_self;
	}

	/*
	 * Case B -- no free SLAVE to promote. Each MASTER decides on its own view.
	 * redistribute-threshold has PRIORITY over formulaV2 and is evaluated
	 * relative to THIS node's free capacity: if the dead master's sessions fit
	 * under threshold% of self.safe_capacity, this node takes the whole slot.
	 * Several nodes may reach the same decision -> they race, and ht's
	 * self-guarding claim (switchs_uuid = source) arbitrates: first wins.
	 */
	if (ctx->state == DHAC_STATE_MASTER && self_cap > 0 &&
		ctx->cfg.redistribute_threshold > 0 &&
		(uint64_t)R * 100 <
		(uint64_t)ctx->cfg.redistribute_threshold * (uint64_t)self_cap) {
		out->quota_self = R;
		out->unallocated = R > self_cap ? R - self_cap : 0;
		return out->quota_self;
	}

	n = build_candidates(ctx, dead_uuid, cand, DHAC_MAX_NODES);
	out->candidates = n;
	/* deterministic insertion sort by node_id (N <= DHAC_MAX_NODES) */
	for (i = 1; i < n; i++) {
		dhac_cand_t key = cand[i];
		int j = i - 1;

		while (j >= 0 && cand[j].node_id > key.node_id) {
			cand[j + 1] = cand[j];
			j--;
		}
		cand[j + 1] = key;
	}

	for (i = 0; i < n; i++) {
		wf[i].node_id = cand[i].node_id;
		wf[i].weight = cand[i].weight;
		wf[i].safe_capacity = cand[i].safe_capacity;
	}

	if (n == 0) {
		out->unallocated = R;
		out->quota_self = 0;
		return out->quota_self;
	}

	/* single candidate -> it takes the whole slot */
	if (n == 1) {
		out->single = 1;
		dhac_strlcpy(out->single_uuid, cand[0].uuid, sizeof(out->single_uuid));
		{
			uint32_t take = R < cand[0].safe_capacity ? R : cand[0].safe_capacity;

			out->quota_self = !strcmp(cand[0].uuid, ctx->self_uuid) ? take : 0;
			out->unallocated = R - take;
			return out->quota_self;
		}
	}

	unalloc = dhac_waterfill(wf, n, R, alloc);
	out->unallocated = unalloc;
	for (i = 0; i < n; i++) {
		if (!strcmp(cand[i].uuid, ctx->self_uuid)) {
			out->quota_self = alloc[i];
			break;
		}
	}
	return out->quota_self;
}

static void mk_declare_tick(dhac_ctx_t *ctx)
{
	int i;

	if (ctx->state != DHAC_STATE_MASTER) {
		return;
	}
	/*
	 * Split-brain guard: never declare recoveries without quorum. A minority
	 * MASTER would otherwise see the majority's live MASTERs as unreachable,
	 * declare them dead and launch takeover of their sessions.
	 */
	if (!dhac_quorum_ok(ctx)) {
		return;
	}

	for (i = 0; i < ctx->peer_count; i++) {
		dhac_peer_t *peer = &ctx->peers[i];
		dhac_redist_result_t redist;
		uint32_t lost;
		uint8_t type;

		/*
		 * One trigger path for every source of a lost MASTER slot:
		 *   - DEAD / FLAPPING (peer->dead_declared / flap_recovery_needed);
		 *   - a self-parked MASTER (MAINTENANCE);
		 *   - a quarantined MASTER (QUARANTINE).
		 * mk_handled latches the episode; fd_tick clears it once the peer is
		 * active again, so a later park/restart triggers afresh.
		 */
		if (!peer->mk_handled &&
			(peer->dead_declared || peer->flap_recovery_needed ||
			 peer->maint_recovery_needed) &&
			(peer->role == DHAC_STATE_MASTER ||
			 peer->role == DHAC_STATE_MAINTENANCE ||
			 peer->role == DHAC_STATE_QUARANTINE)) {
			peer->mk_handled = 1;
			peer->maint_recovery_needed = 0;
		} else {
			continue;
		}

		lost = peer->sessions_valid ? peer->sessions : 0;
		dhac_formula_quota(ctx, peer->node_uuid, lost, &redist);
		type = redist.single ? DHAC_TLV_RECOVERY_FROM : DHAC_TLV_RECOVERYS_FROM;
		dead_master_add(ctx, peer->node_uuid, peer->node_id, type,
						redist.quota_self);

		dhac_log(ctx, DHAC_LOG_NOTICE,
				 "declaring recovery of MASTER %s (role=%s type=%s quota=%u total=%u)",
				 peer->node_uuid, dhac_state2str(peer->role),
				 type == DHAC_TLV_RECOVERY_FROM ? "single" : "multi",
				 redist.quota_self, redist.total);

		dhac_fire_event(ctx, type == DHAC_TLV_RECOVERY_FROM ?
						DHAC_EV_RECOVERY_FROM : DHAC_EV_RECOVERYS_FROM,
						DHAC_STATE_UNKNOWN, DHAC_STATE_UNKNOWN,
						peer->node_uuid, peer->node_id, "declare");
		if (ctx->cbs.on_failover_consider) {
			ctx->cbs.on_failover_consider(ctx->ud, peer->node_uuid, &redist);
		}
	}

	/*
	 * Publish the batch snapshot, SPLIT by marker type: a batch is either all
	 * single (0x02) or all multi (0x03). Mixing them in one batch would tag
	 * the multi entries with the type of dead_masters[0].
	 */
	if (ctx->cbs.on_recovery_batch && ctx->dead_master_count > 0) {
		dhac_recovery_batch_t batch;
		int k, want_single;

		for (want_single = 1; want_single >= 0; want_single--) {
			memset(&batch, 0, sizeof(batch));
			batch.is_single = want_single;
			for (k = 0; k < ctx->dead_master_count &&
					 batch.count < DHAC_MAX_RECOVERY_FROM; k++) {
				int is_single = (ctx->dead_masters[k].type ==
								 DHAC_TLV_RECOVERY_FROM) ? 1 : 0;

				if (is_single != want_single) {
					continue;
				}
				dhac_strlcpy(batch.uuids[batch.count],
							 ctx->dead_masters[k].uuid,
							 sizeof(batch.uuids[batch.count]));
				batch.node_ids[batch.count] = ctx->dead_masters[k].node_id;
				batch.count++;
			}
			if (batch.count > 0) {
				ctx->cbs.on_recovery_batch(ctx->ud, &batch);
			}
		}
	}
}

static void mk_wait_tick(dhac_ctx_t *ctx)
{
	const char *self = ctx->uuid_norm[0] ? ctx->uuid_norm : ctx->self_uuid;
	uint64_t now = ctx->now_mono_ms;
	uint64_t hb = (uint64_t)(ctx->cfg.heartbeat_interval > 0 ?
							 ctx->cfg.heartbeat_interval : DHAC_DEF_HEARTBEAT_INTERVAL);
	uint64_t finish_timeout = (uint64_t)(ctx->cfg.rejoin_finish_timeout > 0 ?
										 ctx->cfg.rejoin_finish_timeout :
										 DHAC_DEF_REJOIN_FINISH_TIMEOUT);
	uint64_t cooldown = (uint64_t)(ctx->cfg.rejoin_cooldown_wait > 0 ?
								   ctx->cfg.rejoin_cooldown_wait :
								   DHAC_DEF_REJOIN_COOLDOWN_WAIT);
	char single[64];
	int multi = 0, single_seen = 0, finished = 0, i, j;
	uint64_t started = ctx->mk.wait_started_ms;

	single[0] = '\0';

	if (DHAC_ZSTR(self)) {
		return;
	}

	for (i = 0; i < ctx->peer_count; i++) {
		dhac_peer_t *peer = &ctx->peers[i];

		if (!peer->alive) {
			continue;
		}
		/*
		 * A non-empty mk_from means THIS peer carries a recovery marker that
		 * addresses our node_id, i.e. it is recovering US. Comparing it with
		 * our own uuid (as before) never matched, so the gate never engaged.
		 */
		if (peer->mk_from[0] != '\0') {
			if (!single_seen) {
				dhac_strlcpy(single, peer->node_uuid, sizeof(single));
			}
			single_seen = 1;
			if (ctx->mk.state == DHAC_RJ_WAIT_SINGLE &&
				!strcmp(peer->node_uuid, ctx->mk.wait_single) &&
				peer->mk_finish && peer->mk_finish_ms >= started) {
				finished = 1;
			}
		}
		for (j = 0; j < peer->mk_multi_count; j++) {
			if (!strcmp(peer->mk_multi[j], self)) {
				multi++;
				break;
			}
		}
	}

	switch (ctx->mk.state) {
	case DHAC_RJ_NONE:
		if (single_seen) {
			dhac_strlcpy(ctx->mk.wait_single, single, sizeof(ctx->mk.wait_single));
			ctx->mk.wait_started_ms = now;
			ctx->mk.state = DHAC_RJ_WAIT_SINGLE;
			ctx->mk.state_ms = now;
			ctx->mk.absent_ms = 0;
			dhac_fire_event(ctx, DHAC_EV_REJOIN, DHAC_STATE_UNKNOWN,
							DHAC_STATE_UNKNOWN, single, 0, "wait-single");
		} else if (multi > 0) {
			ctx->mk.wait_started_ms = now;
			ctx->mk.state = DHAC_RJ_WAIT_MULTI;
			ctx->mk.state_ms = now;
			ctx->mk.absent_ms = 0;
			dhac_fire_event(ctx, DHAC_EV_REJOIN, DHAC_STATE_UNKNOWN,
							DHAC_STATE_UNKNOWN, NULL, 0, "wait-multi");
		}
		break;

	case DHAC_RJ_WAIT_SINGLE:
		if (finished) {
			ctx->mk.state = DHAC_RJ_SETTLE;
			ctx->mk.state_ms = now;
			ctx->mk.absent_ms = 0;
			dhac_fire_event(ctx, DHAC_EV_REJOIN, DHAC_STATE_UNKNOWN,
							DHAC_STATE_UNKNOWN, NULL, 0, "settle");
		} else if (!single_seen) {
			if (!ctx->mk.absent_ms) {
				ctx->mk.absent_ms = now;
			} else if (now - ctx->mk.absent_ms > hb * 3) {
				ctx->mk.state = DHAC_RJ_SETTLE;
				ctx->mk.state_ms = now;
				dhac_fire_event(ctx, DHAC_EV_REJOIN, DHAC_STATE_UNKNOWN,
								DHAC_STATE_UNKNOWN, NULL, 0, "withdrawn");
			}
		} else {
			ctx->mk.absent_ms = 0;
		}
		if (ctx->mk.state == DHAC_RJ_WAIT_SINGLE &&
			now - ctx->mk.wait_started_ms > finish_timeout) {
			ctx->mk.state = DHAC_RJ_SETTLE;
			ctx->mk.state_ms = now;
		}
		break;

	case DHAC_RJ_WAIT_MULTI:
		if (multi == 0) {
			if (!ctx->mk.absent_ms) {
				ctx->mk.absent_ms = now;
			} else if (now - ctx->mk.absent_ms >= hb * 3) {
				ctx->mk.state = DHAC_RJ_SETTLE;
				ctx->mk.state_ms = now;
				dhac_fire_event(ctx, DHAC_EV_REJOIN, DHAC_STATE_UNKNOWN,
								DHAC_STATE_UNKNOWN, NULL, 0, "settle");
			}
		} else {
			ctx->mk.absent_ms = 0;
		}
		if (ctx->mk.state == DHAC_RJ_WAIT_MULTI &&
			now - ctx->mk.wait_started_ms > finish_timeout) {
			ctx->mk.state = DHAC_RJ_SETTLE;
			ctx->mk.state_ms = now;
		}
		break;

	case DHAC_RJ_SETTLE:
		if (now - ctx->mk.state_ms >= cooldown) {
			ctx->mk.state = DHAC_RJ_ACTIVE;
			ctx->mk.state_ms = now;
			dhac_fire_event(ctx, DHAC_EV_REJOIN, DHAC_STATE_UNKNOWN,
							DHAC_STATE_UNKNOWN, NULL, 0, "active");
		}
		break;

	default:
		break;
	}
}

static void markers_tick(dhac_ctx_t *ctx)
{
	mk_declare_tick(ctx);
	mk_wait_tick(ctx);
}

static void markers_add_tlvs(dhac_ctx_t *ctx, dhac_tlv_builder_t *b)
{
	int i;

	dead_master_tick(ctx);

	for (i = 0; i < ctx->dead_master_count; i++) {
		dhac_dead_master_t *dm = &ctx->dead_masters[i];

		if (dm->type == DHAC_TLV_RECOVERY_FROM) {
			dhac_tlv_add_u32(b, DHAC_TLV_RECOVERY_FROM, dm->node_id);
		}
	}

	{
		uint8_t buf[1 + DHAC_MAX_RECOVERY_FROM * 4];
		int n = 0;

		for (i = 0; i < ctx->dead_master_count && n < DHAC_MAX_RECOVERY_FROM; i++) {
			dhac_dead_master_t *dm = &ctx->dead_masters[i];

			if (dm->type != DHAC_TLV_RECOVERYS_FROM) {
				continue;
			}
			mk_be32(buf + 1 + n * 4, dm->node_id);
			n++;
		}
		if (n > 0) {
			buf[0] = (uint8_t)n;
			dhac_tlv_add(b, DHAC_TLV_RECOVERYS_FROM, buf, (uint16_t)(1 + n * 4));
		}
	}

	if (ctx->mk.finish_left > 0) {
		uint8_t buf[12];

		mk_be32(buf, 0);
		mk_be32(buf + 4, ctx->node_id);
		mk_be32(buf + 8, ctx->hb_seq);
		dhac_tlv_add(b, DHAC_TLV_RECOVERY_FINISH, buf, sizeof(buf));
		ctx->mk.finish_left--;
	}
}

/* ========================================================================= */
/* Pulse publication                                                         */
/* ========================================================================= */

static void refresh_local_metrics(dhac_ctx_t *ctx)
{
	dhac_metrics_t m;

	memset(&m, 0, sizeof(m));
	if (ctx->cbs.get_local_metrics) {
		ctx->cbs.get_local_metrics(ctx->ud, &m);
	}
	ctx->load_idle_pct = m.cpu_idle_pct;
	ctx->load_session_limit = m.capacity_limit;
	if (m.has_load_units) {
		ctx->local_sessions = m.load_units;
		ctx->local_sessions_valid = 1;
		ctx->local_sessions_ms = ctx->now_mono_ms;
	}
}

static void send_pulse(dhac_ctx_t *ctx)
{
	uint8_t buf[DHAC_PULSE_MAX_LEN];
	uint8_t sealed[DHAC_SEC_WIRE_MAX];
	uint8_t tlv[DHAC_PULSE_MAX_LEN];
	dhac_tlv_builder_t b;
	dhac_pulse_fields_t f;
	dhac_load_t l;
	size_t len;

	refresh_local_metrics(ctx);

	dhac_tlv_builder_init(&b, tlv, sizeof(tlv));
	/* topology identity: always present in every codec-0x30 pulse */
	dhac_tlv_add_topo(&b, ctx->cfg.topo, ctx->cfg.topo_type);
	/* sender identity for observers (uuid + iface_ip) */
	emit_node_tlv(ctx, &b);

	memset(&l, 0, sizeof(l));
	l.cpu_idle_pct = ctx->load_idle_pct;
	l.session_limit = ctx->load_session_limit;
	dhac_tlv_add_load(&b, &l);

	if (ctx->cfg.session_interval >= 0 && ctx->local_sessions_valid) {
		uint16_t s = ctx->local_sessions > DHAC_LOAD_SESSIONS_SAT ?
			DHAC_LOAD_SESSIONS_SAT : (uint16_t)ctx->local_sessions;

		dhac_tlv_add_u16(&b, DHAC_TLV_SESSIONS, s);
	}
	if (ctx->cfg_hash_set) {
		dhac_tlv_add_cfg_hash(&b, ctx->cfg_hash);
	}
	dhac_tlv_add_caps(&b, DHAC_CAP_LOAD | DHAC_CAP_CFG_HASH |
					  DHAC_CAP_MAP_VIEW | DHAC_CAP_RECOVERY | DHAC_CAP_SESSIONS);
	{
		dhac_tenure_pair_t pair;

		pair.node_id = ctx->node_id;
		pair.tenure = ctx->tenure;
		dhac_tlv_add_tenure_vector(&b, &pair, 1);
	}
	markers_add_tlvs(ctx, &b);

	if (ctx->cbs.encode_app_tlv) {
		uint8_t app[256];
		size_t n = ctx->cbs.encode_app_tlv(ctx->ud, app, sizeof(app));

		if (n > 0 && n <= sizeof(app)) {
			/* custom TLV bytes are already [tag][len][value] sequences */
			dhac_tlv_add(&b, DHAC_TLV_EXPERIMENTAL, app, (uint16_t)n);
		}
	}

	memset(&f, 0, sizeof(f));
	f.msg_type = DHAC_MSG_PULSE;
	f.group_id = ctx->group_id;
	f.node_id = ctx->node_id;
	f.boot_id = ctx->boot_id;
	f.seq = ++ctx->hb_seq;
	f.ts = ctx->now_wall_ms;
	f.epoch = ctx->epoch;
	f.hs_state = (uint8_t)ctx->hs.state;
	f.role = dhac_state_to_byte(ctx->state);
	f.tenure = ctx->tenure;
	dhac_hash_hex_to_bin(ctx->assignment_hash, f.assignment_hash);
	dhac_hash_hex_to_bin(ctx->hs.ack_hash, f.ack);

	if (dhac_pulse_encode(buf, sizeof(buf), &f, b.buf, b.used,
						  ctx->group_key_set ? ctx->group_key : NULL,
						  ctx->group_key_set ? sizeof(ctx->group_key) : 0,
						  &len) == 0) {
		size_t wlen;
		const uint8_t *wire = sec_wrap(ctx, DHAC_SEC_CHANNEL_CLUSTER,
									   f.msg_type, buf, len,
									   sealed, sizeof(sealed), &wlen);

		if (wire) {
			send_to_members(ctx, wire, wlen);
			ctx->stats.packets_sent++;
			ctx->last_pulse_ms = ctx->now_mono_ms;
		}
	}
}

/* second send profile: OBSERVER_STATE to the proxy/balancer */
static void send_observer_state(dhac_ctx_t *ctx)
{
	uint8_t buf[DHAC_PULSE_MAX_LEN];
	uint8_t sealed[DHAC_SEC_WIRE_MAX];
	uint8_t tlv[DHAC_PULSE_MAX_LEN];
	dhac_tlv_builder_t b;
	dhac_pulse_fields_t f;
	dhac_load_t l;
	dhac_dest_t d;
	dhac_endpoint_t eps[DHAC_MAX_ENDPOINTS];
	int ep_count = 0, i;
	size_t len;

	if (!ctx->cfg.observer.enabled || ctx->cfg.observer.listen_only ||
		!ctx->observer_key_set) {
		return;
	}
	/* need at least one unicast target or a multicast group address */
	if (ctx->cfg.observer.target_count == 0 &&
		(ctx->cfg.observer_unicast_only ||
		 DHAC_ZSTR(ctx->cfg.observer_multicast_address))) {
		return;
	}

	dhac_tlv_builder_init(&b, tlv, sizeof(tlv));
	/* topology identity: always present in every codec-0x30 pulse */
	dhac_tlv_add_topo(&b, ctx->cfg.topo, ctx->cfg.topo_type);
	/* sender identity for observers (uuid + iface_ip) */
	emit_node_tlv(ctx, &b);

	memset(&l, 0, sizeof(l));
	l.cpu_idle_pct = ctx->load_idle_pct;
	l.session_limit = ctx->load_session_limit;
	dhac_tlv_add_load(&b, &l);

	if (ctx->local_sessions_valid) {
		uint16_t s = ctx->local_sessions > DHAC_LOAD_SESSIONS_SAT ?
			DHAC_LOAD_SESSIONS_SAT : (uint16_t)ctx->local_sessions;

		dhac_tlv_add_u16(&b, DHAC_TLV_SESSIONS, s);
	}

	/*
	 * Publish every non-active state to the PROXY so its dispatcher can be
	 * rebuilt: MAINTENANCE / QUARANTINE are excluded from the active pool,
	 * SAFE_MODE/DECLARED_HUNG are published as DRAIN. The intent flags are
	 * OR-ed in too, so a `maintenance on` / `quarantine on` is visible at once,
	 * even before the next handshake tick commits the new role.
	 */
	{
		uint8_t dest_flags = 0;

		if (ctx->state == DHAC_STATE_MAINTENANCE || ctx->maint_intent) {
			dest_flags |= DHAC_DEST_F_MAINTENANCE;
		}
		if (ctx->state == DHAC_STATE_QUARANTINE || ctx->quarantine_intent) {
			dest_flags |= DHAC_DEST_F_QUARANTINE;
		}
		if (ctx->state == DHAC_STATE_SAFE_MODE ||
			ctx->state == DHAC_STATE_DECLARED_HUNG) {
			dest_flags |= DHAC_DEST_F_DRAIN;
		}

		if (ctx->cbs.encode_dest) {
			/* host-owned DEST format: the callback writes the raw tag value */
			uint8_t raw_dest[DHAC_PULSE_MAX_LEN];
			size_t dl = ctx->cbs.encode_dest(ctx->ud, ctx->state, dest_flags,
											 raw_dest, sizeof(raw_dest));

			if (dl > 0 && dl <= sizeof(raw_dest)) {
				dhac_tlv_add(&b, DHAC_TLV_DEST, raw_dest, (uint16_t)dl);
			}
		} else {
			memset(&d, 0, sizeof(d));
			d.ver = 2;
			d.flags = dest_flags;
			d.setid = ctx->cfg.observer.setid;
			d.interval = (uint32_t)ctx->cfg.observer.interval_ms;
			if (ctx->cbs.get_local_endpoints) {
				ep_count = ctx->cbs.get_local_endpoints(ctx->ud, eps,
														DHAC_MAX_ENDPOINTS);
			}
			if (ep_count < 0) {
				ep_count = 0;
			}
			if (ep_count > DHAC_MAX_ENDPOINTS) {
				ep_count = DHAC_MAX_ENDPOINTS;
			}
			d.sub_count = (uint8_t)ep_count;
			for (i = 0; i < ep_count; i++) {
				dhac_strlcpy(d.sub[i].profile, eps[i].name, sizeof(d.sub[i].profile));
				dhac_strlcpy(d.sub[i].uri, eps[i].uri, sizeof(d.sub[i].uri));
				dhac_strlcpy(d.sub[i].bind_uri, eps[i].bind_uri, sizeof(d.sub[i].bind_uri));
				dhac_strlcpy(d.sub[i].ws_bind_uri, eps[i].ws_uri, sizeof(d.sub[i].ws_bind_uri));
				dhac_strlcpy(d.sub[i].wss_bind_uri, eps[i].wss_uri, sizeof(d.sub[i].wss_bind_uri));
			}
			dhac_tlv_add_dest(&b, &d);
		}
	}

	if (ctx->cfg_hash_set) {
		dhac_tlv_add_cfg_hash(&b, ctx->cfg_hash);
	}

	memset(&f, 0, sizeof(f));
	f.msg_type = DHAC_MSG_OBSERVER_STATE;
	f.group_id = ctx->group_id;
	f.node_id = ctx->node_id;
	f.boot_id = ctx->boot_id;
	f.seq = ++ctx->hb_seq;
	f.ts = ctx->now_wall_ms;
	f.epoch = ctx->epoch;
	f.role = dhac_state_to_byte(ctx->state);
	f.tenure = ctx->tenure;

	if (dhac_pulse_encode(buf, sizeof(buf), &f, b.buf, b.used,
						  ctx->observer_key, sizeof(ctx->observer_key),
						  &len) == 0) {
		size_t wlen;
		const uint8_t *wire = sec_wrap(ctx, DHAC_SEC_CHANNEL_OBSERVER,
									   f.msg_type, buf, len,
									   sealed, sizeof(sealed), &wlen);

		if (wire) {
			send_to_observers(ctx, wire, wlen);
			ctx->stats.observer_sent++;
		}
	}
}

/*
	* Map a decode error to the matching statistics counter and packet status.
	* Shared by the member and observer receive paths so both classify bad
	* datagrams identically.
	*/
static dhac_pkt_status_t record_decode_error(dhac_ctx_t *ctx, dhac_pulse_err_t err)
{
	switch (err) {
	case DHAC_PULSE_E_SHORT:    ctx->stats.short_pkt++;     return DHAC_PKT_DROP_SHORT;
	case DHAC_PULSE_E_MAGIC:    ctx->stats.bad_magic++;     return DHAC_PKT_DROP_MAGIC;
	case DHAC_PULSE_E_LEGACY:   ctx->stats.legacy_v2++;     return DHAC_PKT_DROP_LEGACY_V2;
	case DHAC_PULSE_E_VER:      ctx->stats.bad_ver++;       return DHAC_PKT_DROP_VER;
	case DHAC_PULSE_E_LEN:      ctx->stats.bad_len++;       return DHAC_PKT_DROP_LEN;
	case DHAC_PULSE_E_MAC:      ctx->stats.hmac_fail++;     return DHAC_PKT_DROP_MAC;
	case DHAC_PULSE_E_TLV:      ctx->stats.malformed_tlv++; return DHAC_PKT_DROP_TLV;
	case DHAC_PULSE_E_CRITICAL: ctx->stats.critical_tlv++;  return DHAC_PKT_DROP_CRITICAL;
	default:                    ctx->stats.garbage_count++; return DHAC_PKT_DROP_UNKNOWN;
	}
}

/*
	* Map an envelope (dhac_sec_err_t) error to the same statistics counters and
	* packet statuses as the inner codec, so a forged/expired envelope is reported
	* like its plaintext equivalent.
	*/
static dhac_pkt_status_t record_sec_error(dhac_ctx_t *ctx, int err)
{
	switch (err) {
	case DHAC_SEC_E_SHORT:   ctx->stats.short_pkt++;     return DHAC_PKT_DROP_SHORT;
	case DHAC_SEC_E_MAGIC:   ctx->stats.bad_magic++;     return DHAC_PKT_DROP_MAGIC;
	case DHAC_SEC_E_VER:     ctx->stats.bad_ver++;       return DHAC_PKT_DROP_VER;
	case DHAC_SEC_E_LEN:     ctx->stats.bad_len++;       return DHAC_PKT_DROP_LEN;
	case DHAC_SEC_E_AUTH:
	case DHAC_SEC_E_KEYID:   ctx->stats.hmac_fail++;     return DHAC_PKT_DROP_MAC;
	case DHAC_SEC_E_REPLAY:  ctx->stats.packets_dup++;   return DHAC_PKT_DROP_DUP;
	case DHAC_SEC_E_STALE:   ctx->stats.stale_ts++;      return DHAC_PKT_DROP_SKEW;
	case DHAC_SEC_E_CHANNEL:
	case DHAC_SEC_E_NODE:    ctx->stats.bad_type++;      return DHAC_PKT_DROP_TYPE;
	default:                 ctx->stats.garbage_count++; return DHAC_PKT_DROP_UNKNOWN;
	}
}

/* ========================================================================= */
/* Observer mode                                                             */
/* ========================================================================= */

static dhac_obs_entry_t *obs_get(dhac_ctx_t *ctx, uint32_t node_id)
{
	int i;

	for (i = 0; i < ctx->obs_count; i++) {
		if (ctx->obs[i].used && ctx->obs[i].node_id == node_id) {
			return &ctx->obs[i];
		}
	}
	if (ctx->obs_count >= DHAC_MAX_NODES) {
		return NULL;
	}
	i = ctx->obs_count++;
	memset(&ctx->obs[i], 0, sizeof(ctx->obs[i]));
	ctx->obs[i].node_id = node_id;
	ctx->obs[i].used = 1;
	return &ctx->obs[i];
}

static dhac_pkt_status_t observer_on_packet(dhac_ctx_t *ctx,
											const uint8_t *buf, size_t len,
											uint64_t now_mono, uint64_t now_wall)
{
	dhac_pulse_t p;
	dhac_pulse_err_t err;
	dhac_obs_entry_t *e;
	int i, ep_n = 0;

	{
		uint8_t inner[DHAC_SEC_MAX_PLAIN];
		const uint8_t *pay;
		size_t pay_len;
		uint8_t proto_ver = 0, mtype = 0;
		const dhac_codec_ops_t *ops;
		int sr = dhac_wire_open(ctx, DHAC_SEC_CHANNEL_OBSERVER, buf, len,
								inner, sizeof(inner), &pay, &pay_len,
								&proto_ver, &mtype);

		if (sr != 0) {
			return record_sec_error(ctx, sr);
		}
		ops = dhac_codec_lookup(proto_ver);
		if (!ops) {
			ctx->stats.bad_ver++;
			return DHAC_PKT_DROP_VER;
		}
		err = (dhac_pulse_err_t)ops->decode(pay, pay_len, &p,
											ctx->observer_key,
											sizeof(ctx->observer_key));
	}
	if (err != DHAC_PULSE_OK) {
		return record_decode_error(ctx, err);
	}
	if (p.f.msg_type != DHAC_MSG_OBSERVER_STATE) {
		return DHAC_PKT_DROP_TYPE;
	}
	if (p.f.group_id != ctx->group_id) {
		ctx->stats.bad_group++;
		return DHAC_PKT_DROP_GROUP;
	}

	/* wall-clock skew guard: same rule as the member path (stale/replay) */
	if (ctx->cfg.skew_bound > 0 && now_wall) {
		int64_t delta = (int64_t)now_wall - (int64_t)p.f.ts;

		if (delta < 0) {
			delta = -delta;
		}
		if (delta > ctx->cfg.skew_bound) {
			ctx->stats.stale_ts++;
			return DHAC_PKT_DROP_SKEW;
		}
	}

	e = obs_get(ctx, p.f.node_id);
	if (!e) {
		return DHAC_PKT_DROP_UNKNOWN;
	}
	/* replay guard: same boot id and a seq that is not newer */
	if (e->last_seen_mono && e->boot == p.f.boot_id && p.f.seq <= e->last_seq) {
		ctx->stats.packets_dup++;
		return DHAC_PKT_DROP_DUP;
	}
	e->boot = p.f.boot_id;
	e->last_seq = p.f.seq;

	/*
	 * Resolve the peer uuid from the configured member table (by node_id) the
	 * first time we hear from it; an OBSERVER_STATE packet carries no uuid, so
	 * without this the telemetry would report an empty identity.
	 */
	if (e->uuid[0] == '\0') {
		int mi;
		char norm[65];
		uint32_t nid;

		for (mi = 0; mi < ctx->cfg.member_count; mi++) {
			if (dhac_identity_derive(ctx->cfg.members[mi].node_uuid, norm,
									 sizeof(norm), &nid) >= 0 &&
				nid == p.f.node_id) {
				dhac_strlcpy(e->uuid, ctx->cfg.members[mi].node_uuid,
							 sizeof(e->uuid));
				break;
			}
		}
	}

	/*
	 * Custom DEST payload: hand the raw TLV value to the host callback so a
	 * host that owns the DEST format (e.g. mod_handoff_cluster) can decode it
	 * itself. When no callback is registered a DEST that did not decode as the
	 * canonical v2 layout is a malformed TLV and is dropped (strictness: ver!=2
	 * without an override is a decode error, never silently ignored).
	 */
	if (ctx->cbs.on_dest && p.dest_raw) {
		ctx->cbs.on_dest(ctx->ud, e->uuid, p.f.node_id,
						 dhac_state_from_byte(p.f.role),
						 p.dest_raw, p.dest_raw_len);
	}
	if (!p.has_dest && p.dest_raw && !ctx->cbs.on_dest) {
		ctx->stats.malformed_tlv++;
		return DHAC_PKT_DROP_TLV;
	}

	e->role = dhac_state_from_byte(p.f.role);
	e->last_seen_mono = now_mono;
	e->last_seen_ms = p.f.ts;
	e->misses = 0;
	e->hits++;
	e->flags = p.has_dest ? p.dest.flags : 0;
	e->setid = p.has_dest ? p.dest.setid : 0;
	e->interval = p.has_dest ? p.dest.interval : 0;

	if (p.has_load) {
		e->metrics.cpu_idle_pct = p.load.cpu_idle_pct;
		e->metrics.capacity_limit = p.load.session_limit;
	}
	if (p.has_sessions) {
		e->metrics.load_units = p.sessions;
		e->metrics.has_load_units = 1;
	}

	ep_n = 0;
	if (p.has_dest) {
		for (i = 0; i < p.dest.sub_count && i < DHAC_MAX_ENDPOINTS; i++) {
			dhac_strlcpy(e->eps[i].name, p.dest.sub[i].profile,
						 sizeof(e->eps[i].name));
			dhac_strlcpy(e->eps[i].uri, p.dest.sub[i].uri, sizeof(e->eps[i].uri));
			dhac_strlcpy(e->eps[i].bind_uri, p.dest.sub[i].bind_uri,
						 sizeof(e->eps[i].bind_uri));
			dhac_strlcpy(e->eps[i].ws_uri, p.dest.sub[i].ws_bind_uri,
						 sizeof(e->eps[i].ws_uri));
			dhac_strlcpy(e->eps[i].wss_uri, p.dest.sub[i].wss_bind_uri,
						 sizeof(e->eps[i].wss_uri));
			ep_n++;
		}
	}
	e->ep_count = ep_n;

	if (!e->available && e->hits >= ctx->cfg.observer.recover_pulses) {
		e->available = 1;
	}

	/*
	 * Edge-triggered telemetry: report the freshly updated peer immediately so
	 * a tickless observer host (e.g. the Go AZ-Proxy) gets the event right
	 * after dhac_engine_on_packet() without waiting for a tick. In polling mode
	 * this replaces the former per-tick callback of observer_tick().
	 */
	e->dirty = 1;
	if (ctx->cbs.on_peer_telemetry) {
		ctx->cbs.on_peer_telemetry(ctx->ud, e->uuid, e->node_id, e->role,
								   e->available,
								   dhac_age_ms(now_mono, e->last_seen_mono),
								   e->flags, e->setid, e->interval,
								   &e->metrics, e->eps, e->ep_count);
	}
	e->dirty = 0;

	ctx->stats.observer_recv++;

	return DHAC_PKT_ACCEPTED;
}

static void observer_tick(dhac_ctx_t *ctx)
{
	int i;

	for (i = 0; i < ctx->obs_count; i++) {
		dhac_obs_entry_t *e = &ctx->obs[i];
		uint64_t age;

		if (!e->used) {
			continue;
		}
		age = dhac_age_ms(ctx->now_mono_ms, e->last_seen_mono);
		{
			uint32_t interval = e->interval ? e->interval :
				(uint32_t)ctx->cfg.observer.interval_ms;

			if (interval == 0) {
				interval = 1000;
			}
			/*
			 * Derive the number of missed intervals from the elapsed age
			 * instead of counting ticks: observer_tick runs every engine tick
			 * (50 ms), so a per-tick increment reaches dead_misses far too
			 * early. This also keeps the value consistent when the tick rate
			 * changes.
			 */
			if (e->last_seen_mono && age > interval) {
				e->misses = (int)(age / interval);
			} else {
				e->misses = 0;
			}
			/*
			 * Hysteresis: mark the subscriber unavailable once dead_misses
			 * intervals were missed and arm the recovery counter (hits) so a
			 * single stray packet does not immediately flip it back to
			 * available -- recover_pulses are required again.
			 */
			if (e->available && e->misses >= ctx->cfg.observer.dead_misses) {
				e->available = 0;
				e->hits = 0;
				/* edge: the only tick-driven telemetry event is 1 -> 0 */
				e->dirty = 1;
			}
		}
		/*
			* Edge-triggered: emit only when the entry actually changed (here the
			* availability 1 -> 0 transition; a fresh packet already emitted from
			* observer_on_packet()). A steady tick emits nothing, so a tickless
			* host sees exactly one callback per real change.
			*/
		if (e->dirty) {
			e->dirty = 0;
			if (ctx->cbs.on_peer_telemetry) {
				ctx->cbs.on_peer_telemetry(ctx->ud, e->uuid, e->node_id,
										   e->role, e->available, age,
										   e->flags, e->setid, e->interval,
										   &e->metrics, e->eps, e->ep_count);
			}
		}
	}
}

/* ========================================================================= */
/* Incoming pulse (member)                                                   */
/* ========================================================================= */

static void on_pulse(dhac_ctx_t *ctx, const dhac_pulse_t *p, const char *src_ip,
					 uint64_t now_mono)
{
	dhac_peer_t *peer;
	char uuid[64];
	char norm[65];
	uint32_t nid;
	int i;

	/* map node_id -> uuid via configured members */
	dhac_strlcpy(uuid, "", sizeof(uuid));
	for (i = 0; i < ctx->cfg.member_count; i++) {
		if (dhac_identity_derive(ctx->cfg.members[i].node_uuid, norm,
								 sizeof(norm), &nid) >= 0 &&
			nid == p->f.node_id) {
			dhac_strlcpy(uuid, ctx->cfg.members[i].node_uuid, sizeof(uuid));
			break;
		}
	}
	if (!uuid[0]) {
		return;
	}

	peer = dhac_peer_get(ctx, uuid);
	if (!peer) {
		return;
	}

	peer->node_id = p->f.node_id;
	peer->prev_role = peer->role;
	peer->role = dhac_state_from_byte(p->f.role);
	/*
	 * A live MASTER that parks itself (MAINTENANCE) or is quarantined must
	 * trigger a session transfer exactly like a DEAD master (spec 7.2 rule 6,
	 * QUARANTINE). The latch is cleared as soon as the peer is active again.
	 */
	if (peer->prev_role == DHAC_STATE_MASTER &&
		(peer->role == DHAC_STATE_MAINTENANCE ||
		 peer->role == DHAC_STATE_QUARANTINE)) {
		peer->maint_recovery_needed = 1;
	} else if (peer->role != DHAC_STATE_MAINTENANCE &&
			   peer->role != DHAC_STATE_QUARANTINE) {
		peer->maint_recovery_needed = 0;
	}
	peer->epoch = p->f.epoch;
	peer->boot = p->f.boot_id;
	peer->last_seq = p->f.seq;
	peer->last_seen_ms = now_mono;
	peer->last_ts = p->f.ts;
	peer->skew_ms = (int64_t)ctx->now_wall_ms - (int64_t)p->f.ts;
	peer->tenure = p->f.tenure;
	peer->hs_state = p->f.hs_state;
	dhac_hash_bin_to_hex(p->f.assignment_hash, peer->hs_assignment);
	dhac_hash_bin_to_hex(p->f.ack, peer->hs_ack);
	/*
	 * Never adopt the packet source address as the peer's node_ip: unicast
	 * probes/replies must go to the configured <member node-ip> (spec 21.7),
	 * and `status` must show the configured address. node_ip is seeded from
	 * the member table in dhac_peer_get() and refreshed on reload. A source
	 * mismatch is only counted for diagnostics (one-way connectivity / NAT).
	 */
	if (src_ip && !DHAC_ZSTR(peer->node_ip) &&
		strcmp(peer->node_ip, src_ip) != 0) {
		ctx->stats.ip_mismatch++;
	}

	if (p->has_load) {
		peer->cpu_idle_x100 = (uint32_t)p->load.cpu_idle_pct * 100;
		peer->session_limit = p->load.session_limit;
		peer->load_valid = (p->load.cpu_idle_pct != DHAC_LOAD_IDLE_UNKNOWN);
	}
	if (p->has_sessions) {
		peer->sessions = p->sessions;
		peer->sessions_valid = 1;
		peer->sessions_ms = now_mono;
	}

	/*
	 * Recovery markers projection: a marker that addresses US (by node_id)
	 * is recorded as declared by THIS peer (its uuid). The rejoin gate then
	 * scans mk_from / mk_multi to decide whether to wait.
	 */
	peer->mk_from[0] = '\0';
	peer->mk_multi_count = 0;
	peer->mk_finish = 0;
	if (p->has_recovery_from && p->recovery_from == ctx->node_id) {
		dhac_strlcpy(peer->mk_from, uuid, sizeof(peer->mk_from));
	}
	if (p->has_recoverys_from) {
		for (i = 0; i < p->recoverys_count &&
			 peer->mk_multi_count < DHAC_MAX_RECOVERY_FROM; i++) {
			if (p->recoverys_from[i] == ctx->node_id) {
				dhac_strlcpy(peer->mk_multi[peer->mk_multi_count++], uuid,
							 sizeof(peer->mk_multi[0]));
			}
		}
	}
	if (p->has_recovery_finish) {
		peer->mk_finish = 1;
		peer->mk_finish_ms = now_mono;
	}

	/* hand the opaque app TLV to the host (first occurrence, see dhac_wire.h) */
	if (p->has_app_tlv && ctx->cbs.on_app_tlv) {
		ctx->cbs.on_app_tlv(ctx->ud, p->f.node_id, p->app_tlv, p->app_tlv_len);
	}
}

/* ========================================================================= */
/* Packet ingress                                                            */
/* ========================================================================= */

dhac_pkt_status_t dhac_engine_on_packet(dhac_ctx_t *ctx, int channel,
										const uint8_t *buf, size_t len,
										const char *src_ip, uint16_t src_port,
										uint64_t now_mono_ms, uint64_t now_wall_ms)
{
	dhac_pulse_t p;
	dhac_pulse_err_t err;
	dhac_peer_t *peer;
	int i;

	(void)src_port;

	if (!ctx || !buf) {
		return DHAC_PKT_DROP_SHORT;
	}
	ctx->now_mono_ms = now_mono_ms;
	ctx->now_wall_ms = now_wall_ms;

	if (ctx->cfg.node_mode == DHAC_NODE_OBSERVER) {
		if (channel != 1) {
			return DHAC_PKT_DROP_TYPE;
		}
		return observer_on_packet(ctx, buf, len, now_mono_ms, now_wall_ms);
	}

	if (channel != 0) {
		return DHAC_PKT_DROP_TYPE;
	}

	{
		uint8_t inner[DHAC_SEC_MAX_PLAIN];
		const uint8_t *pay;
		size_t pay_len;
		uint8_t proto_ver = 0, mtype = 0;
		const dhac_codec_ops_t *ops;
		int sr = dhac_wire_open(ctx, DHAC_SEC_CHANNEL_CLUSTER, buf, len,
								inner, sizeof(inner), &pay, &pay_len,
								&proto_ver, &mtype);

		if (sr != 0) {
			return record_sec_error(ctx, sr);
		}
		ops = dhac_codec_lookup(proto_ver);
		if (!ops) {
			ctx->stats.bad_ver++;
			return DHAC_PKT_DROP_VER;
		}
		err = (dhac_pulse_err_t)ops->decode(pay, pay_len, &p,
											ctx->group_key_set ? ctx->group_key : NULL,
											ctx->group_key_set ? sizeof(ctx->group_key) : 0);
	}
	if (err != DHAC_PULSE_OK) {
		return record_decode_error(ctx, err);
	}

	ctx->stats.packets_recv++;

	if (p.f.group_id != ctx->group_id) {
		ctx->stats.bad_group++;
		return DHAC_PKT_DROP_GROUP;
	}
	if (!dhac_msg_type_known(p.f.msg_type)) {
		ctx->stats.bad_type++;
		return DHAC_PKT_DROP_TYPE;
	}
	if (p.f.node_id == ctx->node_id) {
		ctx->stats.self_loopback++;
		return DHAC_PKT_DROP_SELF;
	}

	/* configured member? */
	peer = dhac_peer_find_id(ctx, p.f.node_id);
	if (!peer) {
		char norm[65];
		uint32_t nid;
		int known = 0;

		for (i = 0; i < ctx->cfg.member_count; i++) {
			if (dhac_identity_derive(ctx->cfg.members[i].node_uuid, norm,
									 sizeof(norm), &nid) >= 0 &&
				nid == p.f.node_id) {
				known = 1;
				break;
			}
		}
		if (!known) {
			ctx->stats.unknown_node++;
			return DHAC_PKT_DROP_UNKNOWN;
		}
	}

	/*
	 * CFG_HASH check: a peer advertising a different configuration is running
	 * a different cluster profile. Log it once per peer (a rolling reload is a
	 * transient, so it is not fatal, but the operator must see the divergence).
	 */
	if (p.has_cfg_hash && ctx->cfg_hash_set &&
		memcmp(p.cfg_hash, ctx->cfg_hash, 8) != 0) {
		dhac_peer_t *cp = dhac_peer_find_id(ctx, p.f.node_id);

		if (cp && !cp->cfg_mismatch) {
			cp->cfg_mismatch = 1;
			dhac_log(ctx, DHAC_LOG_WARNING,
					 "node %08x advertises a different CFG_HASH (local=%s); "
					 "possible configuration divergence",
					 p.f.node_id, ctx->cfg_hash_hex);
		}
	}

	/* skew check (wall-clock domain) */
	if (ctx->cfg.skew_bound > 0 && now_wall_ms) {
		int64_t delta = (int64_t)now_wall_ms - (int64_t)p.f.ts;

		if (delta < 0) {
			delta = -delta;
		}
		if (delta > ctx->cfg.skew_bound) {
			ctx->stats.stale_ts++;
			dhac_fire_event(ctx, DHAC_EV_SKEW, DHAC_STATE_UNKNOWN,
							DHAC_STATE_UNKNOWN, NULL, p.f.node_id, "skew");
			/*
			 * Hard clock divergence: beyond skew_safe_mode the node parks in
			 * SAFE_MODE instead of silently dropping every packet, so the
			 * operator sees a definite failure rather than a mute node.
			 */
			if (ctx->cfg.skew_safe_mode > 0 &&
				delta > ctx->cfg.skew_safe_mode) {
				dhac_ctx_set_safe_mode(ctx, "clock-skew");
			}
			return DHAC_PKT_DROP_SKEW;
		}
	}

	/* duplicate (same boot id, seq not newer) */
	{
		dhac_peer_t *ep = dhac_peer_find_id(ctx, p.f.node_id);

		if (ep && ep->boot == p.f.boot_id && ep->last_seen_ms &&
			p.f.seq <= ep->last_seq) {
			ctx->stats.packets_dup++;
			return DHAC_PKT_DROP_DUP;
		}
	}

	switch (p.f.msg_type) {
	case DHAC_MSG_PULSE:
		on_pulse(ctx, &p, src_ip, now_mono_ms);
		break;
	case DHAC_MSG_PROBE_REQ:
		/* answer with a PROBE_REP */
		{
			uint8_t rbuf[DHAC_PULSE_MAX_LEN];
			uint8_t sealed[DHAC_SEC_WIRE_MAX];
			uint8_t ptlv[64];
			dhac_tlv_builder_t pb;
			dhac_pulse_fields_t f;
			size_t rlen;
			dhac_peer_t *pr = dhac_peer_find_id(ctx, p.f.node_id);

			/* topology identity: always present in every codec-0x30 pulse */
			dhac_tlv_builder_init(&pb, ptlv, sizeof(ptlv));
			dhac_tlv_add_topo(&pb, ctx->cfg.topo, ctx->cfg.topo_type);
			emit_node_tlv(ctx, &pb);

			memset(&f, 0, sizeof(f));
			f.msg_type = DHAC_MSG_PROBE_REP;
			f.group_id = ctx->group_id;
			f.node_id = ctx->node_id;
			f.boot_id = ctx->boot_id;
			f.seq = ++ctx->hb_seq;
			f.ts = now_wall_ms;
			f.epoch = ctx->epoch;
			f.role = dhac_state_to_byte(ctx->state);
			if (pr && dhac_pulse_encode(rbuf, sizeof(rbuf), &f, pb.buf, pb.used,
										ctx->group_key_set ? ctx->group_key : NULL,
										ctx->group_key_set ? sizeof(ctx->group_key) : 0,
										&rlen) == 0) {
				size_t wlen;
				const uint8_t *wire = sec_wrap(ctx, DHAC_SEC_CHANNEL_CLUSTER,
											   f.msg_type, rbuf, rlen,
											   sealed, sizeof(sealed), &wlen);

				if (wire) {
					send_to_peer(ctx, pr, wire, wlen);
				}
			}
		}
		break;
	case DHAC_MSG_PROBE_REP:
		/* any reply revives the peer on the next FD tick via last_seen */
		{
			dhac_peer_t *pr = dhac_peer_find_id(ctx, p.f.node_id);

			if (pr) {
				pr->last_seen_ms = now_mono_ms;
				pr->probes_left = 0;
			}
		}
		break;
	default:
		/* STATE_REQ/REP and observer msgs are accepted but not acted on
		 * in this build; they are still counted as received. */
		break;
	}

	return DHAC_PKT_ACCEPTED;
}

/* ========================================================================= */
/* Engine tick                                                               */
/* ========================================================================= */

void dhac_engine_tick(dhac_ctx_t *ctx, uint64_t now_mono_ms, uint64_t now_wall_ms)
{
	int tick;

	if (!ctx) {
		return;
	}
	ctx->now_mono_ms = now_mono_ms;
	ctx->now_wall_ms = now_wall_ms;

	if (!ctx->started_ms) {
		ctx->started_ms = now_mono_ms;
	}

	if (ctx->state == DHAC_STATE_SAFE_MODE) {
		/*
		 * A SAFE_MODE node stops participating (no FD/handshake/markers/pulse),
		 * but it must still publish OBSERVER_STATE with DHAC_DEST_F_DRAIN so the
		 * balancer learns about the failure at once instead of by timeout.
		 */
		if (ctx->cfg.observer.enabled && !ctx->cfg.observer.listen_only &&
			ctx->cfg.observer.interval_ms > 0 &&
			now_mono_ms - ctx->last_observer_ms >=
			(uint64_t)ctx->cfg.observer.interval_ms) {
			ctx->last_observer_ms = now_mono_ms;
			send_observer_state(ctx);
		}
		return;
	}

	if (ctx->cfg.node_mode == DHAC_NODE_OBSERVER) {
		observer_tick(ctx);
		return;
	}

	fd_tick(ctx);

	tick = ctx->cfg.tick_interval;
	if (tick < DHAC_TICK_MIN_MS || tick > DHAC_TICK_MAX_MS) {
		tick = DHAC_DEF_TICK_INTERVAL;
	}
	if (now_mono_ms - ctx->hs.last_tick_ms >= (uint64_t)tick) {
		ctx->hs.last_tick_ms = now_mono_ms;
		hs_tick(ctx);
		markers_tick(ctx);
	}

	if (now_mono_ms - ctx->last_pulse_ms >=
		(uint64_t)(ctx->cfg.heartbeat_interval > 0 ?
				   ctx->cfg.heartbeat_interval : DHAC_DEF_HEARTBEAT_INTERVAL)) {
		send_pulse(ctx);
	}

	if (ctx->cfg.observer.enabled && !ctx->cfg.observer.listen_only &&
		ctx->cfg.observer.interval_ms > 0 &&
		now_mono_ms - ctx->last_observer_ms >=
		(uint64_t)ctx->cfg.observer.interval_ms) {
		ctx->last_observer_ms = now_mono_ms;
		send_observer_state(ctx);
	}
}

/* ========================================================================= */
/* Tickless scheduling                                                       */
/* ========================================================================= */

static void deadline_min(uint64_t *best, uint64_t cand)
{
	if (cand < *best) {
		*best = cand;
	}
}

uint64_t dhac_engine_next_deadline(const dhac_ctx_t *ctx)
{
	uint64_t best = UINT64_MAX;
	int i;

	if (!ctx) {
		return UINT64_MAX;
	}

	/*
		* SAFE_MODE: the node is latched out of the cluster; the only active timer
		* is the periodic OBSERVER_STATE publication (DRAIN). A listen-only
		* observer has no timers at all.
		*/
	if (ctx->state == DHAC_STATE_SAFE_MODE) {
		if (ctx->cfg.observer.enabled && !ctx->cfg.observer.listen_only &&
			ctx->cfg.observer.interval_ms > 0) {
			return ctx->last_observer_ms + (uint64_t)ctx->cfg.observer.interval_ms;
		}
		return UINT64_MAX;
	}

	/*
		* OBSERVER mode: the only time-driven transition is availability 1 -> 0
		* when dead_misses intervals elapse since the last packet. This is the
		* fully tickless path (used by the Go AZ-Proxy / Region-Proxy).
		*/
	if (ctx->cfg.node_mode == DHAC_NODE_OBSERVER) {
		for (i = 0; i < ctx->obs_count; i++) {
			const dhac_obs_entry_t *e = &ctx->obs[i];
			uint32_t interval;
			uint64_t timeout_ms;
			int dead_misses;

			if (!e->used || !e->available || !e->last_seen_mono) {
				continue;
			}
			interval = e->interval ? e->interval :
				(uint32_t)ctx->cfg.observer.interval_ms;
			if (interval == 0) {
				interval = 1000;
			}
			dead_misses = ctx->cfg.observer.dead_misses > 0 ?
				ctx->cfg.observer.dead_misses : DHAC_DEF_OBSERVER_DEAD_MISSES;
			timeout_ms = (uint64_t)interval * (uint64_t)dead_misses;
			deadline_min(&best, e->last_seen_mono + timeout_ms);
		}
		return best;
	}

	/*
		* MEMBER mode. Compute the real deadlines, then CAP the result at one tick
		* interval: the failure detector and rejoin gates are time based, but the
		* recovery markers (dead_master_tick) advance per tick, so the host must
		* still tick at the configured cadence. This keeps the MEMBER mechanics
		* identical to the polling model.
		*/
	{
		uint64_t window = (uint64_t)(ctx->cfg.failure_threshold > 0 ?
									 ctx->cfg.failure_threshold :
									 DHAC_DEF_FAILURE_THRESHOLD);
		uint64_t hb_ms = (uint64_t)(ctx->cfg.heartbeat_interval > 0 ?
									ctx->cfg.heartbeat_interval :
									DHAC_DEF_HEARTBEAT_INTERVAL);
		uint64_t probe_interval = (uint64_t)(ctx->cfg.probe_interval > 0 ?
											 ctx->cfg.probe_interval :
											 DHAC_DEF_PROBE_INTERVAL);
		uint64_t suspect_age = (window + 1) > (hb_ms * 2) ?
			(window + 1) : (hb_ms * 2);
		int tick = ctx->cfg.tick_interval;

		for (i = 0; i < ctx->peer_count; i++) {
			const dhac_peer_t *peer = &ctx->peers[i];

			if (!peer->used) {
				continue;
			}
			if (peer->flapping && peer->flapping_until_ms > 0) {
				deadline_min(&best, peer->flapping_until_ms);
			}
			if (peer->alive && peer->last_seen_ms > 0) {
				deadline_min(&best, peer->last_seen_ms + suspect_age);
			} else if (!peer->alive && !peer->dead_declared) {
				deadline_min(&best, peer->last_probe_ms + probe_interval);
			}
		}

		/* never-seen configured members warning timer */
		if (ctx->started_ms && ctx->cfg.member_count > 1 &&
			dhac_alive_count((dhac_ctx_t *)ctx) == ctx->cfg.member_count - 1) {
			uint64_t warn_at = ctx->started_ms + DHAC_NEVER_SEEN_MS;

			if (ctx->now_mono_ms < warn_at) {
				deadline_min(&best, warn_at);
			}
		}

		if (tick < DHAC_TICK_MIN_MS || tick > DHAC_TICK_MAX_MS) {
			tick = DHAC_DEF_TICK_INTERVAL;
		}
		/* handshake/markers tick */
		deadline_min(&best, ctx->hs.last_tick_ms + (uint64_t)tick);
		/* heartbeat publication */
		deadline_min(&best, ctx->last_pulse_ms + hb_ms);
		/* observer state publication */
		if (ctx->cfg.observer.enabled && !ctx->cfg.observer.listen_only &&
			ctx->cfg.observer.interval_ms > 0) {
			deadline_min(&best, ctx->last_observer_ms +
						 (uint64_t)ctx->cfg.observer.interval_ms);
		}
		/* cap: never sleep past one tick interval (markers need it) */
		deadline_min(&best, ctx->now_mono_ms + (uint64_t)tick);
	}

	return best;
}

uint64_t dhac_engine_tick_until(dhac_ctx_t *ctx, uint64_t now_mono_ms,
								uint64_t now_wall_ms)
{
	dhac_engine_tick(ctx, now_mono_ms, now_wall_ms);
	return dhac_engine_next_deadline(ctx);
}

/* ========================================================================= */
/* Lifecycle                                                                 */
/* ========================================================================= */

dhac_ctx_t *dhac_ctx_create(const dhac_config_t *cfg, const dhac_callbacks_t *cbs,
							void *user_data, char *err_buf, size_t err_len)
{
	dhac_ctx_t *ctx;
	dhac_err_t rc;

	if (!cfg || !cbs) {
		if (err_buf && err_len) {
			snprintf(err_buf, err_len, "cfg and callbacks are required");
		}
		return NULL;
	}
	/* send_udp is mandatory for a MEMBER (it emits pulses); a pure OBSERVER
	 * listener may pass NULL. */
	if (cfg->node_mode == DHAC_NODE_MEMBER && !cbs->send_udp) {
		if (err_buf && err_len) {
			snprintf(err_buf, err_len, "send_udp is required for a MEMBER node");
		}
		return NULL;
	}
	rc = dhac_config_validate(cfg, err_buf, err_len);
	if (rc != DHAC_OK) {
		return NULL;
	}

	ctx = calloc(1, sizeof(*ctx));
	if (!ctx) {
		if (err_buf && err_len) {
			snprintf(err_buf, err_len, "out of memory");
		}
		return NULL;
	}

	memcpy(&ctx->cfg, cfg, sizeof(*cfg));
	ctx->cbs = *cbs;
	ctx->ud = user_data;

	dhac_strlcpy(ctx->self_uuid, cfg->self_uuid, sizeof(ctx->self_uuid));
	dhac_identity_derive(cfg->self_uuid, ctx->uuid_norm, sizeof(ctx->uuid_norm),
						 &ctx->node_id);
	ctx->group_id = dhac_crc16_ccitt(cfg->group_name);
	ctx->group_id_set = 1;
	/*
	 * boot_id must be unique for every context creation: the duplicate-pulse
	 * check compares (boot_id, seq), and a restarted node reuses its
	 * switchs_uuid/node_id with seq restarting at 1. Derive it from
	 * SHA-256(boot_nonce, ctx address, self_uuid): concurrent creates get
	 * different ids and a reloaded node gets a new one, without any global
	 * mutable state. A host that supplies boot_nonce (monotonic/random)
	 * guarantees uniqueness even across address reuse.
	 */
	{
		uint8_t material[128];
		uint8_t digest[DHAC_SHA256_LEN];
		uint64_t nonce = 0;
		uintptr_t addr = (uintptr_t)ctx;
		size_t pos = 0;

		if (cfg->struct_size >=
			offsetof(dhac_config_t, boot_nonce) + sizeof(cfg->boot_nonce)) {
			nonce = cfg->boot_nonce;
		}
		memcpy(material + pos, &nonce, sizeof(nonce));
		pos += sizeof(nonce);
		memcpy(material + pos, &addr, sizeof(addr));
		pos += sizeof(addr);
		{
			size_t ulen = strlen(cfg->self_uuid);

			if (ulen > sizeof(material) - pos) {
				ulen = sizeof(material) - pos;
			}
			memcpy(material + pos, cfg->self_uuid, ulen);
			pos += ulen;
		}
		dhac_sha256(material, pos, digest);
		ctx->boot_id = ((uint32_t)digest[0] << 24) |
					   ((uint32_t)digest[1] << 16) |
					   ((uint32_t)digest[2] << 8)  |
					    (uint32_t)digest[3];
		if (ctx->boot_id == 0) {
			ctx->boot_id = 1;
		}
	}

	dhac_config_derive_keys(cfg, ctx->group_key, &ctx->group_key_set,
							ctx->observer_key, &ctx->observer_key_set);
	sec_setup(ctx, 0);

	if (dhac_config_compute_hash(cfg, ctx->cfg_hash)) {
		ctx->cfg_hash_set = 1;
		dhac_hex_encode(ctx->cfg_hash, 8, ctx->cfg_hash_hex);
	}

	ctx->state = DHAC_STATE_STARTING;
	ctx->hs.committed_role = DHAC_STATE_UNKNOWN;
	ctx->hs.state = 0;
	ctx->mk.state = DHAC_RJ_NONE;

	return ctx;
}

void dhac_ctx_destroy(dhac_ctx_t *ctx)
{
	if (!ctx) {
		return;
	}
	free(ctx);
}

dhac_err_t dhac_ctx_reload(dhac_ctx_t *ctx, const dhac_config_t *new_cfg,
						   char *err_buf, size_t err_len)
{
	dhac_err_t rc;
	int i, deferred = 0;

	if (!ctx || !new_cfg) {
		return DHAC_ERR_INVALID_ARG;
	}
	rc = dhac_config_validate(new_cfg, err_buf, err_len);
	if (rc != DHAC_OK) {
		return rc;
	}

	/* fields that require re-creating sockets / the context */
	if (new_cfg->node_mode != ctx->cfg.node_mode ||
		dhac_strcmp(new_cfg->group_name, ctx->cfg.group_name) != 0 ||
		dhac_strcmp(new_cfg->self_uuid, ctx->cfg.self_uuid) != 0 ||
		dhac_strcmp(new_cfg->self_ip, ctx->cfg.self_ip) != 0 ||
		new_cfg->unicast_only != ctx->cfg.unicast_only ||
		dhac_strcmp(new_cfg->multicast_address, ctx->cfg.multicast_address) != 0 ||
		new_cfg->port != ctx->cfg.port ||
		new_cfg->ttl != ctx->cfg.ttl ||
		new_cfg->observer.enabled != ctx->cfg.observer.enabled ||
		new_cfg->observer.port != ctx->cfg.observer.port ||
		new_cfg->observer_unicast_only != ctx->cfg.observer_unicast_only ||
		dhac_strcmp(new_cfg->observer_multicast_address,
					ctx->cfg.observer_multicast_address) != 0 ||
		new_cfg->observer_ttl != ctx->cfg.observer_ttl ||
		new_cfg->fd_params_in_key != ctx->cfg.fd_params_in_key) {
		deferred = 1;
	}

	/* live-applied fields */
	ctx->cfg.desired_masters = new_cfg->desired_masters;
	ctx->cfg.min_slaves = new_cfg->min_slaves;
	ctx->cfg.redistribute_threshold = new_cfg->redistribute_threshold;
	ctx->cfg.heartbeat_interval = new_cfg->heartbeat_interval;
	ctx->cfg.failure_threshold = new_cfg->failure_threshold;
	ctx->cfg.probe_count = new_cfg->probe_count;
	ctx->cfg.probe_interval = new_cfg->probe_interval;
	ctx->cfg.tick_interval = new_cfg->tick_interval;
	ctx->cfg.anti_flapping = new_cfg->anti_flapping;
	ctx->cfg.anti_flapping_threshold = new_cfg->anti_flapping_threshold;
	ctx->cfg.flapping_hold = new_cfg->flapping_hold;
	ctx->cfg.rejoin_cooldown_wait = new_cfg->rejoin_cooldown_wait;
	ctx->cfg.rejoin_master_cooldown = new_cfg->rejoin_master_cooldown;
	ctx->cfg.rejoin_finish_timeout = new_cfg->rejoin_finish_timeout;
	ctx->cfg.self_drain_timeout = new_cfg->self_drain_timeout;
	ctx->cfg.takeover_ttl = new_cfg->takeover_ttl;
	ctx->cfg.metrics_interval = new_cfg->metrics_interval;
	ctx->cfg.session_interval = new_cfg->session_interval;
	ctx->cfg.skew_bound = new_cfg->skew_bound;
	ctx->cfg.skew_safe_mode = new_cfg->skew_safe_mode;
	ctx->cfg.observer.dead_misses = new_cfg->observer.dead_misses;
	ctx->cfg.observer.recover_pulses = new_cfg->observer.recover_pulses;
	ctx->cfg.observer.listen_only = new_cfg->observer.listen_only;
	ctx->cfg.observer.interval_ms = new_cfg->observer.interval_ms;
	ctx->cfg.observer.setid = new_cfg->observer.setid;
	ctx->cfg.observer.target_count = new_cfg->observer.target_count;
	for (i = 0; i < new_cfg->observer.target_count && i < DHAC_MAX_NODES; i++) {
		ctx->cfg.observer.targets[i] = new_cfg->observer.targets[i];
	}

	/* members + keys */
	ctx->cfg.member_count = new_cfg->member_count;
	for (i = 0; i < new_cfg->member_count && i < DHAC_MAX_NODES; i++) {
		ctx->cfg.members[i] = new_cfg->members[i];
	}
	/* the member set may have changed: re-arm the never-seen warnings */
	ctx->members_warned = 0;
	/*
	 * Keep already-created peer entries in sync with the new member table:
	 * node_ip/hostname are seeded from the config at peer creation, so a
	 * reload that changes a member's address must refresh the existing entry
	 * (otherwise status/probes would keep the stale address).
	 */
	for (i = 0; i < ctx->peer_count; i++) {
		dhac_peer_t *peer = &ctx->peers[i];
		int j;

		for (j = 0; j < ctx->cfg.member_count; j++) {
			if (!strcmp(peer->node_uuid, ctx->cfg.members[j].node_uuid)) {
				dhac_strlcpy(peer->node_ip, ctx->cfg.members[j].node_ip,
							 sizeof(peer->node_ip));
				dhac_strlcpy(peer->hostname, ctx->cfg.members[j].hostname,
							 sizeof(peer->hostname));
				break;
			}
		}
	}
	/*
	 * Drop peers that are no longer configured members. Otherwise a member
	 * removed by the reload keeps showing in the view / status forever.
	 */
	{
		int w = 0;

		for (i = 0; i < ctx->peer_count; i++) {
			dhac_peer_t *peer = &ctx->peers[i];
			int in_new = 0, j;

			for (j = 0; j < ctx->cfg.member_count; j++) {
				if (!strcmp(peer->node_uuid, ctx->cfg.members[j].node_uuid)) {
					in_new = 1;
					break;
				}
			}
			if (in_new) {
				if (w != i) {
					ctx->peers[w] = ctx->peers[i];
				}
				w++;
			}
		}
		ctx->peer_count = w;
	}
	dhac_strlcpy(ctx->cfg.security_key, new_cfg->security_key,
				 sizeof(ctx->cfg.security_key));
	dhac_strlcpy(ctx->cfg.observer.security_key, new_cfg->observer.security_key,
				 sizeof(ctx->cfg.observer.security_key));
	dhac_config_derive_keys(&ctx->cfg, ctx->group_key, &ctx->group_key_set,
							ctx->observer_key, &ctx->observer_key_set);
	/* new keys: bump the boot generation so a nonce is never reused */
	sec_setup(ctx, 1);
	if (dhac_config_compute_hash(&ctx->cfg, ctx->cfg_hash)) {
		ctx->cfg_hash_set = 1;
		dhac_hex_encode(ctx->cfg_hash, 8, ctx->cfg_hash_hex);
	}

	if (deferred) {
		if (err_buf && err_len) {
			snprintf(err_buf, err_len,
					 "one or more fields (node_mode/group/self/transport/observer) "
					 "require re-creating the context");
		}
		return DHAC_ERR_RELOAD_DEFERRED;
	}
	return DHAC_OK;
}

void dhac_ctx_set_maintenance(dhac_ctx_t *ctx, int intent)
{
	if (!ctx) {
		return;
	}
	if (!intent && ctx->maint_intent) {
		/*
		 * Returning from MAINTENANCE means the node lost its place in the
		 * seniority queue (spec 7.1 rule 3). Drop the stale tenure so the
		 * engine re-admits it at the tail (epoch + 1) instead of keeping the
		 * old, low value: otherwise it sorts ahead of the Master that was
		 * promoted while it was parked and displaces a working Master
		 * (observed on the stand: node01 after `maintenance off` displaced
		 * node07). With the tail tenure the returning node lands as SLAVE and
		 * no working Master changes role.
		 */
		ctx->tenure = 0;
		ctx->maint_exit_reset = 1;
		ctx->maint_exit_ms = ctx->now_mono_ms;
	}
	ctx->maint_intent = intent ? 1 : 0;
	/*
	 * Push the new intent to the observers at once so the PROXY rebuilds its
	 * dispatcher without waiting for the next observer.interval_ms tick.
	 */
	send_observer_state(ctx);
	dhac_fire_event(ctx, intent ? DHAC_EV_MAINTENANCE_ON : DHAC_EV_MAINTENANCE_OFF,
					DHAC_STATE_UNKNOWN, DHAC_STATE_UNKNOWN, NULL, 0, "maintenance");
}

/*
	* Manual quarantine (spec QUARANTINE): the node stays VISIBLE in the map (its
	* uuid is part of the view with tenure=0, so it occupies no MASTER slot) but it
	* MUST NOT vote -- see hs_count_acks(). Intent 1 parks the node; intent 0
	* releases it back into STARTING (the engine re-admits it at the tail).
	*/
void dhac_ctx_set_quarantine(dhac_ctx_t *ctx, int intent, const char *reason)
{
	if (!ctx) {
		return;
	}
	if (intent) {
		ctx->quarantine_intent = 1;
		dhac_strlcpy(ctx->quarantine_reason, reason ? reason : "-",
					 sizeof(ctx->quarantine_reason));
		ctx->tenure = 0;
		dhac_set_state(ctx, DHAC_STATE_QUARANTINE, ctx->quarantine_reason);
		send_observer_state(ctx);
		dhac_fire_event(ctx, DHAC_EV_QUARANTINE_ON, DHAC_STATE_UNKNOWN,
						DHAC_STATE_QUARANTINE, NULL, 0, ctx->quarantine_reason);
	} else if (ctx->quarantine_intent) {
		ctx->quarantine_intent = 0;
		ctx->tenure = 0;
		dhac_set_state(ctx, DHAC_STATE_STARTING, "quarantine-off");
		send_observer_state(ctx);
		dhac_fire_event(ctx, DHAC_EV_QUARANTINE_OFF, DHAC_STATE_UNKNOWN,
						DHAC_STATE_STARTING, NULL, 0, "quarantine-off");
	}
}

void dhac_ctx_set_safe_mode(dhac_ctx_t *ctx, const char *reason)
{
	if (!ctx || ctx->state == DHAC_STATE_SAFE_MODE) {
		return;
	}
	dhac_strlcpy(ctx->safe_reason, reason ? reason : "-", sizeof(ctx->safe_reason));
	dhac_set_state(ctx, DHAC_STATE_SAFE_MODE, reason);
	/* publish DRAIN at once: a SAFE_MODE node may not run another tick */
	send_observer_state(ctx);
	dhac_fire_event(ctx, DHAC_EV_SAFE_MODE, DHAC_STATE_UNKNOWN,
					DHAC_STATE_SAFE_MODE, NULL, 0, reason);
}

/* ========================================================================= */
/* Getters                                                                   */
/* ========================================================================= */

dhac_state_t dhac_ctx_get_state(const dhac_ctx_t *ctx)
{
	return ctx ? ctx->state : DHAC_STATE_UNKNOWN;
}

uint32_t dhac_ctx_get_epoch(const dhac_ctx_t *ctx)
{
	return ctx ? ctx->epoch : 0;
}

uint32_t dhac_ctx_get_tenure(const dhac_ctx_t *ctx)
{
	return ctx ? ctx->tenure : 0;
}

int dhac_ctx_get_alive_count(const dhac_ctx_t *ctx)
{
	return ctx ? dhac_alive_count((dhac_ctx_t *)ctx) : 0;
}

int dhac_ctx_is_quorum_ok(const dhac_ctx_t *ctx)
{
	return ctx ? dhac_quorum_ok((dhac_ctx_t *)ctx) : 0;
}

void dhac_ctx_get_cfg_hash(const dhac_ctx_t *ctx, char out[DHAC_HASH_HEX_LEN])
{
	if (!out) {
		return;
	}
	if (!ctx || !ctx->cfg_hash_set) {
		dhac_strlcpy(out, "-", DHAC_HASH_HEX_LEN);
		return;
	}
	dhac_strlcpy(out, ctx->cfg_hash_hex, DHAC_HASH_HEX_LEN);
}

void dhac_ctx_get_assignment_hash(const dhac_ctx_t *ctx, char out[DHAC_HASH_HEX_LEN])
{
	if (!out) {
		return;
	}
	if (!ctx || DHAC_ZSTR(ctx->assignment_hash)) {
		dhac_strlcpy(out, "-", DHAC_HASH_HEX_LEN);
		return;
	}
	dhac_strlcpy(out, ctx->assignment_hash, DHAC_HASH_HEX_LEN);
}

void dhac_ctx_get_stats(const dhac_ctx_t *ctx, dhac_stats_t *out_stats)
{
	if (!out_stats) {
		return;
	}
	if (!ctx) {
		memset(out_stats, 0, sizeof(*out_stats));
		return;
	}
	*out_stats = ctx->stats;
}

int dhac_ctx_get_peers(const dhac_ctx_t *ctx, dhac_peer_view_t *out, int max)
{
	int i;
	int n = 0;

	if (!ctx || !out || max <= 0) {
		return 0;
	}
	for (i = 0; i < ctx->peer_count && n < max; i++) {
		const dhac_peer_t *p = &ctx->peers[i];
		dhac_peer_view_t *v = &out[n];

		if (!p->used) {
			continue;
		}
		memset(v, 0, sizeof(*v));
		dhac_strlcpy(v->node_uuid, p->node_uuid, sizeof(v->node_uuid));
		dhac_strlcpy(v->hostname, p->hostname, sizeof(v->hostname));
		dhac_strlcpy(v->node_ip, p->node_ip, sizeof(v->node_ip));
		v->node_id = p->node_id;
		v->role = p->role;
		v->alive = (uint8_t)(p->alive ? 1 : 0);
		v->dead_declared = (uint8_t)(p->dead_declared ? 1 : 0);
		v->flapping = (uint8_t)(p->flapping ? 1 : 0);
		v->used = 1;
		v->epoch = p->epoch;
		v->tenure = p->tenure;
		v->missed_pulses = p->missed_pulses;
		v->probes_left = p->probes_left;
		v->last_seen_age_ms = dhac_age_ms(ctx->now_mono_ms, p->last_seen_ms);
		v->skew_ms = p->skew_ms;
		v->last_ts_ms = p->last_ts;
		v->hs_state = p->hs_state;
		dhac_strlcpy(v->hs_ack, p->hs_ack, sizeof(v->hs_ack));
		v->load_valid = (uint8_t)(p->load_valid ? 1 : 0);
		v->sessions_valid = (uint8_t)(p->sessions_valid ? 1 : 0);
		v->cpu_idle_x100 = p->cpu_idle_x100;
		v->sessions = p->sessions;
		v->session_limit = (uint16_t)(p->session_limit > 0xFFFFu ?
									  0xFFFFu : p->session_limit);
		n++;
	}
	return n;
}

void dhac_ctx_get_handshake(const dhac_ctx_t *ctx, dhac_handshake_view_t *out)
{
	int i;
	int acks;

	if (!out) {
		return;
	}
	memset(out, 0, sizeof(*out));
	if (!ctx) {
		return;
	}

	out->state = ctx->hs.state;
	out->view_count = ctx->hs.view_count;
	out->maint = ctx->maint_intent ? 1 : 0;
	out->committed_role = ctx->hs.committed_role;
	dhac_strlcpy(out->view_hash,
				 DHAC_ZSTR(ctx->hs.view_hash) ? "-" : ctx->hs.view_hash,
				 sizeof(out->view_hash));
	dhac_strlcpy(out->assignment_hash,
				 DHAC_ZSTR(ctx->hs.assignment_hash) ? "-" :
				 ctx->hs.assignment_hash, sizeof(out->assignment_hash));
	dhac_strlcpy(out->ack_hash,
				 DHAC_ZSTR(ctx->hs.ack_hash) ? "-" : ctx->hs.ack_hash,
				 sizeof(out->ack_hash));
	dhac_strlcpy(out->committed_hash,
				 DHAC_ZSTR(ctx->hs.committed_hash) ? "-" :
				 ctx->hs.committed_hash, sizeof(out->committed_hash));

	{
		int total = ctx->cfg.member_count;

		out->majority = total > 0 ? (uint32_t)(total / 2 + 1) : 1;
	}

	/* self + every live peer that ACKs the map we are voting for */
	acks = 1;
	for (i = 0; i < ctx->peer_count; i++) {
		const dhac_peer_t *peer = &ctx->peers[i];

		if (peer->role == DHAC_STATE_QUARANTINE) {
			continue;   /* visible, but never counts as a vote */
		}
		if (peer->alive && !DHAC_ZSTR(peer->hs_ack) &&
			!strcmp(peer->hs_ack, ctx->hs.assignment_hash)) {
			acks++;
		}
	}
	out->acks = (uint32_t)acks;
}

void dhac_ctx_get_rejoin(const dhac_ctx_t *ctx, dhac_rejoin_view_t *out)
{
	if (!out) {
		return;
	}
	memset(out, 0, sizeof(*out));
	if (!ctx) {
		return;
	}
	out->state = (uint32_t)ctx->mk.state;
	out->state_age_ms = ctx->mk.state_ms ?
		dhac_age_ms(ctx->now_mono_ms, ctx->mk.state_ms) : 0;
}

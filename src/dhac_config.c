/*
 * libdhac -- Deterministic High Availability Cluster
 * Copyright (C) 2026, Filippov Anatoliy <error.email@mail.ru>
 *
 * dhac_config.c -- configuration defaults/validation, identity derivation,
 * CFG_HASH and HMAC key derivation.
 *
 * The canonical CFG_HASH string and the key derivation reproduce the
 * reference cluster module byte-for-byte so nodes running libdhac compute the
 * same cfg_hash and HMAC keys as nodes running the legacy module.
 *
 * Contributor(s):
 * Filippov Anatoliy <error.email@mail.ru>
 *
 * SPDX-License-Identifier: MPL-2.0
 */

#include "dhac_internal.h"

#include <stdarg.h>
#include <ctype.h>
#include <strings.h>

/* ------------------------------------------------------------------------- */
/* State names                                                               */
/* ------------------------------------------------------------------------- */

const char *dhac_state2str(dhac_state_t state)
{
	switch (state) {
	case DHAC_STATE_BOOT:            return "BOOT";
	case DHAC_STATE_STARTING:        return "STARTING";
	case DHAC_STATE_PROPOSED_MASTER: return "PROPOSED_MASTER";
	case DHAC_STATE_PROPOSED_SLAVE:  return "PROPOSED_SLAVE";
	case DHAC_STATE_MASTER:          return "MASTER";
	case DHAC_STATE_SLAVE:           return "SLAVE";
	case DHAC_STATE_MAINTENANCE:     return "MAINTENANCE";
	case DHAC_STATE_SAFE_MODE:       return "SAFE_MODE";
	case DHAC_STATE_DECLARED_HUNG:   return "DECLARED_HUNG";
	case DHAC_STATE_QUARANTINE:      return "QUARANTINE";
	default:                         return "UNKNOWN";
	}
}

dhac_state_t dhac_state_from_str(const char *s)
{
	if (DHAC_ZSTR(s)) {
		return DHAC_STATE_UNKNOWN;
	}
	if (!strcasecmp(s, "BOOT"))            return DHAC_STATE_BOOT;
	if (!strcasecmp(s, "STARTING"))        return DHAC_STATE_STARTING;
	if (!strcasecmp(s, "PROPOSED_MASTER")) return DHAC_STATE_PROPOSED_MASTER;
	if (!strcasecmp(s, "PROPOSED_SLAVE"))  return DHAC_STATE_PROPOSED_SLAVE;
	if (!strcasecmp(s, "MASTER"))          return DHAC_STATE_MASTER;
	if (!strcasecmp(s, "SLAVE"))           return DHAC_STATE_SLAVE;
	if (!strcasecmp(s, "MAINTENANCE"))     return DHAC_STATE_MAINTENANCE;
	if (!strcasecmp(s, "SAFE_MODE"))       return DHAC_STATE_SAFE_MODE;
	if (!strcasecmp(s, "DECLARED_HUNG"))   return DHAC_STATE_DECLARED_HUNG;
	if (!strcasecmp(s, "QUARANTINE"))      return DHAC_STATE_QUARANTINE;
	return DHAC_STATE_UNKNOWN;
}

uint8_t dhac_state_to_byte(dhac_state_t state)
{
	switch (state) {
	case DHAC_STATE_BOOT:
	case DHAC_STATE_STARTING:
	case DHAC_STATE_PROPOSED_MASTER:
	case DHAC_STATE_PROPOSED_SLAVE:
	case DHAC_STATE_MASTER:
	case DHAC_STATE_SLAVE:
	case DHAC_STATE_MAINTENANCE:
	case DHAC_STATE_SAFE_MODE:
	case DHAC_STATE_DECLARED_HUNG:
	case DHAC_STATE_QUARANTINE:
		return (uint8_t)state;
	default:
		return 0;
	}
}

dhac_state_t dhac_state_from_byte(uint8_t b)
{
	if (b <= (uint8_t)DHAC_STATE_QUARANTINE) {
		return (dhac_state_t)b;
	}
	return DHAC_STATE_UNKNOWN;
}

/* ------------------------------------------------------------------------- */
/* Identity (v3 wire id)                                                     */
/* ------------------------------------------------------------------------- */

int dhac_identity_derive(const char *uuid, char *norm, size_t normlen,
						 uint32_t *node_id)
{
	char lowered[64];
	uint8_t digest[DHAC_SHA256_LEN];
	size_t i, n;

	if (DHAC_ZSTR(uuid) || !norm || normlen < 33 || !node_id) {
		return -1;
	}

	if (dhac_uuid_normalize(uuid, norm) == 1 &&
		dhac_uuid_node_id(uuid, node_id) == 1) {
		return 0;
	}

	n = strlen(uuid);
	if (n >= sizeof(lowered) || n >= normlen) {
		return -1;
	}
	for (i = 0; i < n; i++) {
		lowered[i] = (char)tolower((unsigned char)uuid[i]);
	}
	lowered[n] = '\0';

	dhac_sha256((const uint8_t *)lowered, n, digest);
	*node_id = ((uint32_t)digest[0] << 24) | ((uint32_t)digest[1] << 16) |
		((uint32_t)digest[2] << 8) | (uint32_t)digest[3];
	dhac_strlcpy(norm, lowered, normlen);
	return 1;
}

/* ------------------------------------------------------------------------- */
/* Defaults                                                                  */
/* ------------------------------------------------------------------------- */

void dhac_config_init_defaults(dhac_config_t *c)
{
	if (!c) {
		return;
	}
	memset(c, 0, sizeof(*c));
	c->abi_version = DHAC_ABI_VERSION;
	c->struct_size = (uint32_t)sizeof(dhac_config_t);
	c->node_mode = DHAC_NODE_MEMBER;
	c->topo = DHAC_TOPO_INVALID;   /* topology id not configured */
	c->topo_type = DHAC_TOPO_TYPE_SLOT;   /* default node kind */

	dhac_strlcpy(c->group_name, "default", sizeof(c->group_name));
	c->port = 4096;
	c->ttl = 1;
	c->unicast_only = 0;

	c->desired_masters = DHAC_DEF_DESIRED_MASTERS;
	c->min_slaves = DHAC_DEF_MIN_SLAVES;
	c->redistribute_threshold = DHAC_DEF_REDISTRIBUTE_THRESHOLD;

	c->heartbeat_interval = DHAC_DEF_HEARTBEAT_INTERVAL;
	c->failure_threshold = DHAC_DEF_FAILURE_THRESHOLD;
	c->probe_count = DHAC_DEF_PROBE_COUNT;
	c->probe_interval = DHAC_DEF_PROBE_INTERVAL;
	c->tick_interval = DHAC_DEF_TICK_INTERVAL;
	c->anti_flapping = DHAC_DEF_ANTI_FLAPPING;
	c->anti_flapping_threshold = DHAC_DEF_ANTI_FLAPPING_THRESHOLD;
	c->flapping_hold = DHAC_DEF_FLAPPING_HOLD;
	c->rejoin_cooldown_wait = DHAC_DEF_REJOIN_COOLDOWN_WAIT;
	c->rejoin_master_cooldown = DHAC_DEF_REJOIN_MASTER_COOLDOWN;
	c->rejoin_finish_timeout = DHAC_DEF_REJOIN_FINISH_TIMEOUT;
	c->self_drain_timeout = DHAC_DEF_SELF_DRAIN_TIMEOUT;
	c->takeover_ttl = DHAC_DEF_TAKEOVER_TTL;
	c->metrics_interval = DHAC_DEF_SESSION_INTERVAL;
	c->start_election_timeout = DHAC_DEF_START_ELECTION_TIMEOUT;
	c->t_confirm = DHAC_DEF_T_CONFIRM;
	c->t_grace = DHAC_DEF_T_GRACE;
	c->session_interval = DHAC_DEF_SESSION_INTERVAL;

	c->skew_bound = DHAC_DEF_SKEW_BOUND;
	c->skew_safe_mode = DHAC_DEF_SKEW_SAFE_MODE;
	c->fd_params_in_key = 0;

	c->observer.enabled = 0;
	c->observer.listen_only = 0;
	c->observer.port = 4097;
	c->observer.interval_ms = 1000;
	c->observer.setid = 1;
	c->observer.dead_misses = DHAC_DEF_OBSERVER_DEAD_MISSES;
	c->observer.recover_pulses = DHAC_DEF_OBSERVER_RECOVER_PULSES;
	c->observer.target_count = 0;

	c->observer_unicast_only = 1;
	c->observer_multicast_address[0] = '\0';
	c->observer_ttl = 1;
}

/* ------------------------------------------------------------------------- */
/* Validation                                                                */
/* ------------------------------------------------------------------------- */

static dhac_err_t cfg_fail(char *err_buf, size_t err_len, const char *fmt, ...)
{
	if (err_buf && err_len) {
		va_list ap;
		va_start(ap, fmt);
		vsnprintf(err_buf, err_len, fmt, ap);
		va_end(ap);
	}
	return DHAC_ERR_CONFIG;
}

dhac_err_t dhac_config_validate(const dhac_config_t *c, char *err_buf, size_t err_len)
{
	int i, seen = 0;
	char norm[65];

	if (!c) {
		return cfg_fail(err_buf, err_len, "null config");
	}
	if (c->abi_version != DHAC_ABI_VERSION) {
		if (err_buf && err_len) {
			snprintf(err_buf, err_len, "ABI mismatch: got %u expected %u",
					 c->abi_version, DHAC_ABI_VERSION);
		}
		return DHAC_ERR_ABI;
	}
	if (c->struct_size < DHAC_CONFIG_V1_0_SIZE) {
		if (err_buf && err_len) {
			snprintf(err_buf, err_len,
					 "struct_size %u < minimum %zu",
					 c->struct_size, (size_t)DHAC_CONFIG_V1_0_SIZE);
		}
		return DHAC_ERR_ABI;
	}
	if (DHAC_ZSTR(c->self_uuid)) {
		return cfg_fail(err_buf, err_len, "self_uuid is empty");
	}
	if (DHAC_ZSTR(c->group_name)) {
		return cfg_fail(err_buf, err_len, "group_name is empty");
	}
	if (c->member_count < 0 || c->member_count > DHAC_MAX_NODES) {
		return cfg_fail(err_buf, err_len, "member_count %d out of range",
						c->member_count);
	}
	if (c->desired_masters < 0) {
		return cfg_fail(err_buf, err_len, "desired_masters < 0");
	}
	if (c->heartbeat_interval <= 0) {
		return cfg_fail(err_buf, err_len, "heartbeat_interval must be > 0");
	}
	if (c->failure_threshold < 0) {
		return cfg_fail(err_buf, err_len, "failure_threshold < 0");
	}
	if (c->probe_count < 0) {
		return cfg_fail(err_buf, err_len, "probe_count < 0");
	}
	if (c->probe_interval < 0) {
		return cfg_fail(err_buf, err_len, "probe_interval < 0");
	}
	if (c->tick_interval < 0) {
		return cfg_fail(err_buf, err_len, "tick_interval < 0");
	}
	if (c->anti_flapping < 0) {
		return cfg_fail(err_buf, err_len, "anti_flapping < 0");
	}
	if (c->anti_flapping_threshold < 0) {
		return cfg_fail(err_buf, err_len, "anti_flapping_threshold < 0");
	}
	if (c->flapping_hold < 0) {
		return cfg_fail(err_buf, err_len, "flapping_hold < 0");
	}
	if (c->takeover_ttl < 0) {
		return cfg_fail(err_buf, err_len, "takeover_ttl < 0");
	}
	if (c->skew_bound < 0) {
		return cfg_fail(err_buf, err_len, "skew_bound < 0");
	}
	if (c->observer.dead_misses <= 0) {
		return cfg_fail(err_buf, err_len, "observer.dead_misses must be > 0");
	}
	if (c->observer.recover_pulses <= 0) {
		return cfg_fail(err_buf, err_len, "observer.recover_pulses must be > 0");
	}
	if (c->node_mode == DHAC_NODE_OBSERVER &&
		DHAC_ZSTR(c->observer.security_key)) {
		return cfg_fail(err_buf, err_len,
						"an OBSERVER node needs observer.security_key");
	}

	/*
	 * Members: each must have a usable identity and a unique node_id. Derive
	 * every node_id once (O(N)) and check duplicates via a deterministic
	 * insertion sort (O(N^2) but N <= DHAC_MAX_NODES = 64, no libc qsort and
	 * no repeated SHA-256).
	 */
	{
		struct {
			uint32_t nid;
			int idx;
		} ids[DHAC_MAX_NODES];

		for (i = 0; i < c->member_count; i++) {
			if (DHAC_ZSTR(c->members[i].node_uuid)) {
				return cfg_fail(err_buf, err_len,
								"member[%d] has an empty uuid", i);
			}
			if (dhac_identity_derive(c->members[i].node_uuid, norm,
									 sizeof(norm), &ids[i].nid) < 0) {
				return cfg_fail(err_buf, err_len,
								"member[%d] uuid '%s' is unusable", i,
								c->members[i].node_uuid);
			}
			ids[i].idx = i;
			seen++;
		}
		for (i = 1; i < c->member_count; i++) {
			uint32_t key_nid = ids[i].nid;
			int key_idx = ids[i].idx;
			int j = i - 1;

			while (j >= 0 && ids[j].nid > key_nid) {
				ids[j + 1] = ids[j];
				j--;
			}
			ids[j + 1].nid = key_nid;
			ids[j + 1].idx = key_idx;
		}
		for (i = 1; i < c->member_count; i++) {
			if (ids[i - 1].nid == ids[i].nid) {
				return cfg_fail(err_buf, err_len,
								"member[%d] and member[%d] share node_id %08x",
								ids[i - 1].idx, ids[i].idx, ids[i].nid);
			}
		}
	}

	if (c->node_mode == DHAC_NODE_MEMBER && seen == 0) {
		return cfg_fail(err_buf, err_len,
						"a MEMBER node needs at least one member entry");
	}
	return DHAC_OK;
}

/* ------------------------------------------------------------------------- */
/* CFG_HASH                                                                  */
/* ------------------------------------------------------------------------- */

#define DHAC_CANON_CAP 4096

static void canon_append(char *buf, size_t cap, size_t *off, const char *fmt, ...)
{
	va_list ap;
	int n;

	if (*off >= cap) {
		return;
	}
	va_start(ap, fmt);
	n = vsnprintf(buf + *off, cap - *off, fmt, ap);
	va_end(ap);

	if (n < 0 || (size_t)n >= cap - *off) {
		*off = cap;
	} else {
		*off += (size_t)n;
	}
}

int dhac_config_compute_hash(const dhac_config_t *c, uint8_t out[8])
{
	char canon[DHAC_CANON_CAP];
	size_t off = 0;
	char norms[DHAC_MAX_NODES][65];
	int order[DHAC_MAX_NODES];
	int n = 0, i, j;
	uint8_t digest[DHAC_SHA256_LEN];

	memset(out, 0, 8);
	if (!c) {
		return 0;
	}

	for (i = 0; i < c->member_count && i < DHAC_MAX_NODES; i++) {
		if (dhac_identity_derive(c->members[i].node_uuid, norms[n],
								 sizeof(norms[n]), &(uint32_t){0}) < 0) {
			continue;
		}
		order[n] = i;
		n++;
	}

	/* insertion sort by normalized uuid: deterministic, member lists are tiny */
	for (i = 1; i < n; i++) {
		int key = order[i];
		char keynorm[65];

		memcpy(keynorm, norms[key], sizeof(keynorm));
		for (j = i - 1; j >= 0 &&
			 strcmp(norms[order[j]], keynorm) > 0; j--) {
			order[j + 1] = order[j];
		}
		order[j + 1] = key;
	}

	canon_append(canon, sizeof(canon), &off, "v=3;g=%s;", c->group_name);
	canon_append(canon, sizeof(canon), &off, "dm=%d;ms=%d;rt=%d;",
				 c->desired_masters, c->min_slaves, c->redistribute_threshold);
	canon_append(canon, sizeof(canon), &off,
				 "hb=%d;se=%d;tc=%d;ft=%d;pc=%d;pi=%d;tg=%d;af=%d;"
				 "rw=%d;rm=%d;rf=%d;sd=%d;tt=%d;",
				 c->heartbeat_interval, c->start_election_timeout, c->t_confirm,
				 c->failure_threshold, c->probe_count, c->probe_interval,
				 c->t_grace, c->anti_flapping, c->rejoin_cooldown_wait,
				 c->rejoin_master_cooldown, c->rejoin_finish_timeout,
				 c->self_drain_timeout, c->takeover_ttl);
	canon_append(canon, sizeof(canon), &off, "sb=%d;ss=%d;si=%d;",
				 c->skew_bound, c->skew_safe_mode, c->session_interval);
	canon_append(canon, sizeof(canon), &off, "proxy=%d;",
				 c->observer.enabled ? 1 : 0);

	for (i = 0; i < n; i++) {
		int m = order[i];

		canon_append(canon, sizeof(canon), &off, "m=%s,%s;",
					 norms[m],
					 DHAC_ZSTR(c->members[m].node_ip) ? "-" : c->members[m].node_ip);
	}

	if (off >= sizeof(canon)) {
		return 0;
	}

	dhac_sha256((const uint8_t *)canon, off, digest);
	memcpy(out, digest, 8);
	return 1;
}

/* ------------------------------------------------------------------------- */
/* Key derivation                                                            */
/* ------------------------------------------------------------------------- */

/*
 * Wipe a stack buffer that held key material. The volatile pointer prevents
 * the compiler from eliminating the stores (Dead Store Elimination), which a
 * plain memset before a free/return would be subject to.
 */
static void secure_zero(void *ptr, size_t len)
{
	volatile uint8_t *p = (volatile uint8_t *)ptr;

	while (len--) {
		*p++ = 0;
	}
}

void dhac_config_derive_keys(const dhac_config_t *c,
							 uint8_t group_key[32], int *group_key_set,
							 uint8_t observer_key[32], int *observer_key_set)
{
	const char *group = DHAC_ZSTR(c->group_name) ? "" : c->group_name;
	/*
	 * Fixed maximum: security_key[128] + '|' + group_name[64] + the fd-params
	 * suffix (~40) is < 320, so no heap allocation is needed (and the buffer
	 * is wiped on the stack instead of via free()).
	 */
	char material[320];

	if (group_key_set) {
		*group_key_set = 0;
	}
	if (observer_key_set) {
		*observer_key_set = 0;
	}

	if (!DHAC_ZSTR(c->security_key) && group_key && group_key_set) {
		if (c->fd_params_in_key) {
			snprintf(material, sizeof(material), "%s|%s|aft=%d|fh=%d|ti=%d",
					 c->security_key, group, c->anti_flapping_threshold,
					 c->flapping_hold, c->tick_interval);
		} else {
			snprintf(material, sizeof(material), "%s|%s", c->security_key, group);
		}
		dhac_sha256((const uint8_t *)material, strlen(material), group_key);
		secure_zero(material, sizeof(material));
		*group_key_set = 1;
	}

	/* the observer key is needed by emitters AND pure listeners: derive it
	 * whenever a key is configured, independent of observer.enabled. */
	if (!DHAC_ZSTR(c->observer.security_key) &&
		observer_key && observer_key_set) {
		snprintf(material, sizeof(material), "%s|%s|observer",
				 c->observer.security_key, group);
		dhac_sha256((const uint8_t *)material, strlen(material), observer_key);
		secure_zero(material, sizeof(material));
		*observer_key_set = 1;
	}
}

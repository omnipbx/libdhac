/*
 * libdhac -- Deterministic High Availability Cluster
 * Copyright (C) 2026, Filippov Anatoliy <error.email@mail.ru>
 *
 * dhac_wire.h -- binary protocol v3 (spec 21) for the cluster
 *
 * One envelope for every message: fixed header (F) + mandatory fields (V) +
 * optional TLV block (O) + 16-byte MAC. The message kind is selected by
 * msg_type; the payload set by TLV tags. The codec is deliberately free of
 * any host framework (only dhac_crypto.h + libc) so it can be unit-tested
 * standalone and reused by external proxies (Kamailio, balancers).
 *
 * Contributor(s):
 * Filippov Anatoliy <error.email@mail.ru>
 *
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _DHAC_WIRE_H_
#define _DHAC_WIRE_H_

#include <stdint.h>
#include <stddef.h>

#include "dhac_topo.h"

/* ---- envelope ---------------------------------------------------------- */

#define DHAC_PULSE_MAGIC0 'H'
#define DHAC_PULSE_MAGIC1 'C'
#define DHAC_PULSE_VER    3

#define DHAC_PULSE_HDR_LEN 56                          /* F + V + ext_len       */
#define DHAC_PULSE_MAC_LEN 16                          /* truncated HMAC-SHA256 */
#define DHAC_PULSE_MIN_LEN (DHAC_PULSE_HDR_LEN + DHAC_PULSE_MAC_LEN)   /* 72 */
/*
 * 1400 keeps every datagram under the smallest common MTU-safe budget
 * (1500 - IP/UDP headers - margin). A PROXY_STATE with the full DEST (four
 * connection descriptors of five strings each) fits here (spec 21.13).
 */
#define DHAC_PULSE_MAX_LEN 1400

#define DHAC_PULSE_MAX_NODES 64

/* ---- msg_type (byte 3) ------------------------------------------------- */

#define DHAC_MSG_PULSE       0x01
#define DHAC_MSG_PROBE_REQ   0x02
#define DHAC_MSG_PROBE_REP   0x03
#define DHAC_MSG_STATE_REQ   0x04
#define DHAC_MSG_STATE_REP   0x05
#define DHAC_MSG_OBSERVER_STATE 0x10   /* former PROXY_STATE */
#define DHAC_MSG_OBSERVER_ACK   0x11   /* former PROXY_ACK   */
#define DHAC_MSG_OBSERVER_CMD   0x12   /* former PROXY_CMD   */

/* ---- TLV tags ---------------------------------------------------------- */

#define DHAC_TLV_TENURE_VECTOR   0x01
#define DHAC_TLV_RECOVERY_FROM   0x02
#define DHAC_TLV_RECOVERYS_FROM  0x03
#define DHAC_TLV_RECOVERY_FINISH 0x04
#define DHAC_TLV_LOAD            0x05
#define DHAC_TLV_DEST            0x06
#define DHAC_TLV_CFG_HASH        0x07
#define DHAC_TLV_CAPS            0x08
#define DHAC_TLV_MAP_VIEW        0x09
#define DHAC_TLV_CMD             0x0A
#define DHAC_TLV_CMD_ACK         0x0B
/*
 * 0x0C SESSIONS (spec 21.8): the CURRENT channel count of the sender.
 * Present only in the pulses that carry a fresh sample (`session-interval`),
 * so absence means "no new sample", never "zero calls". Value 0xFFFF means
 * ">= 65535" (same saturation as LOAD.session_limit). Unit is CHANNELS.
 */
#define DHAC_TLV_SESSIONS        0x0C

/*
 * 0x0D TOPO: the sender's 16-bit TopoID (dhac_topo.h). Present in EVERY
 * codec-0x30 pulse (PULSE / OBSERVER_STATE / PROBE_REQ / PROBE_REP), value
 * big-endian. DHAC_TOPO_INVALID when the node has no configured topology.
 */
#define DHAC_TLV_TOPO            0x0D

/*
 * 0x0E NODE: the sender's identity for observers (az-proxy). Carries
 *   node_id(4) | uuid(16, binary normalized switchs_uuid) | af(1) | ip(4|16)
 * with the address the node actually sends from (iface_ip). Non-critical:
 * peers ignore it; it exists so an external observer can name/address nodes
 * without its own member table. Used by the codec-0x31 uplink.
 */
#define DHAC_TLV_NODE            0x0E

/*
 * DEST sub-items (spec 21.5). A DEST payload carries up to DHAC_DEST_MAX_SUB
 * connection descriptors. Each is wrapped in a nested container
 * (DHAC_TLV_DEST_SUB_ITEM, u16 length) whose body is a sequence of string
 * sub-TLVs with a 1-byte length. The nested 1-byte length is safe because a
 * single string is capped at DHAC_MAX_STR_LEN (255); the outer container and
 * the DEST TLV itself keep the 2-byte length (spec 21.4).
 */
#define DHAC_TLV_DEST_SUB_ITEM 0x10

#define DHAC_SUB_TAG_PROFILE   0x01   /* profile name (e.g. internal)          */
#define DHAC_SUB_TAG_URI       0x02   /* profile URL: sip:...:5060             */
#define DHAC_SUB_TAG_BIND_URI  0x03   /* profile BIND-URL                      */
#define DHAC_SUB_TAG_WS_BIND   0x04   /* profile WS-BIND-URL                   */
#define DHAC_SUB_TAG_WSS_BIND  0x05   /* profile WSS-BIND-URL                  */

/* DEST fixed header: ver1+flags1+prio1+weight2+maxload2+setid1+interval4+sub_count1 */
#define DHAC_DEST_HDR_LEN 13
#define DHAC_DEST_MAX_SUB 4           /* connection descriptors per DEST       */
#define DHAC_MAX_STR_LEN  255         /* one sub-TLV string, no NUL on the wire */

#define DHAC_TLV_CRITICAL     0x80   /* tag bit: unknown -> drop packet */
#define DHAC_TLV_EXPERIMENTAL 0x40   /* 0x40..0x7F: ignore by all       */

/* ---- DEST flags -------------------------------------------------------- */

#define DHAC_DEST_F_DRAIN       0x01
#define DHAC_DEST_F_MAINTENANCE 0x02
#define DHAC_DEST_F_QUARANTINE  0x04
#define DHAC_DEST_F_BACKUP      0x08
#define DHAC_DEST_F_FAILOVER    0x10   /* node promoted SLAVE->MASTER to refill a dead/parked MASTER slot */

/* ---- CAPS bits --------------------------------------------------------- */

#define DHAC_CAP_LOAD        0x00000001u
#define DHAC_CAP_CFG_HASH    0x00000002u
#define DHAC_CAP_DEST        0x00000004u
#define DHAC_CAP_MAP_VIEW    0x00000008u
#define DHAC_CAP_RECOVERY    0x00000010u
#define DHAC_CAP_CMD         0x00000020u
#define DHAC_CAP_SESSIONS    0x00000040u   /* may send SESSIONS (0x0C) */

/* ---- LOAD sentinels ---------------------------------------------------- */

/*
 * LOAD carries raw core metrics (spec 21.5):
 *   cpu_idle_pct  = idle percentage          (0..100, 0xFF unknown)
 *   session_limit = session ceiling          (0xFFFF saturated)
 * No derived values are put on the wire: the consumer converts to its own
 * units. A consumer that needs the busy percentage computes 100 - idle.
 */
#define DHAC_LOAD_IDLE_UNKNOWN  0xFF
#define DHAC_LOAD_SESSIONS_SAT  0xFFFF

/* ---- decoded structures ------------------------------------------------ */

typedef struct dhac_pulse_fields {
	uint8_t  msg_type;
	uint8_t  hs_state;
	uint8_t  role;
	uint16_t group_id;
	uint32_t node_id;
	uint32_t boot_id;
	uint32_t epoch;
	uint32_t seq;
	uint64_t ts;
	uint32_t tenure;
	uint8_t  assignment_hash[8];
	uint8_t  ack[8];
} dhac_pulse_fields_t;

typedef struct dhac_tenure_pair {
	uint32_t node_id;
	uint32_t tenure;
} dhac_tenure_pair_t;

typedef struct dhac_load {
	uint8_t  cpu_idle_pct;      /* idle percentage: 0..100, 0xFF unknown */
	uint16_t session_limit;     /* session ceiling, 0xFFFF sat.          */
	uint16_t calls;             /* reserved, not sent (spec 21.5)        */
	uint16_t loadavg_x100;      /* reserved, not sent (spec 21.5)        */
	int      has_calls;
	int      has_loadavg;
} dhac_load_t;

/*
 * One connection descriptor of a DEST (spec 21.5): the addresses a proxy may
 * forward to. Strings are NUL-terminated in the C structure and length-prefixed
 * (no NUL) on the wire; an empty string is not written at all (prefix-read on
 * decode). Fixed size -- no heap on the hot path (the count is bounded by
 * DHAC_DEST_MAX_SUB).
 */
typedef struct dhac_dest_sub {
	char profile[DHAC_MAX_STR_LEN + 1];       /* profile name          */
	char uri[DHAC_MAX_STR_LEN + 1];           /* profile URL           */
	char bind_uri[DHAC_MAX_STR_LEN + 1];      /* profile BIND-URL      */
	char ws_bind_uri[DHAC_MAX_STR_LEN + 1];   /* profile WS-BIND-URL   */
	char wss_bind_uri[DHAC_MAX_STR_LEN + 1];  /* profile WSS-BIND-URL  */
} dhac_dest_sub_t;

typedef struct dhac_dest {
	uint8_t  ver;              /* 2 (spec 21.5)                           */
	uint8_t  flags;            /* DHAC_DEST_F_*                           */
	uint8_t  priority;
	uint16_t weight;           /* 0 = not set                             */
	uint16_t maxload;          /* 0 = not set                             */
	uint8_t  setid;            /* dispatcher set on the proxy (u8)        */
	uint32_t interval;         /* observer pulse period, ms (u32)         */
	uint8_t  sub_count;        /* 0..DHAC_DEST_MAX_SUB                    */
	dhac_dest_sub_t sub[DHAC_DEST_MAX_SUB];   /* fixed array, never heap  */
} dhac_dest_t;

typedef struct dhac_map_entry {
	uint32_t node_id;
	uint8_t  role;
} dhac_map_entry_t;

typedef struct dhac_cmd {
	uint32_t cmd_id;
	uint8_t  op;
	uint32_t initiator;
	uint32_t target;
	uint64_t ts;
} dhac_cmd_t;

typedef struct dhac_cmd_ack {
	uint32_t cmd_id;
	uint64_t ts;
} dhac_cmd_ack_t;

typedef struct dhac_recovery_finish {
	uint32_t recovered;
	uint32_t initiator;
	uint32_t cmd_id;
} dhac_recovery_finish_t;

typedef struct dhac_pulse {
	dhac_pulse_fields_t f;
	uint16_t ext_len;
	uint8_t  mac[DHAC_PULSE_MAC_LEN];

	/* O-part, decoded */
	int has_tenure_vector;
	int tenure_count;
	dhac_tenure_pair_t tenure[DHAC_PULSE_MAX_NODES];

	int has_load;
	dhac_load_t load;

	int has_sessions;      /* SESSIONS TLV present in THIS pulse */
	uint16_t sessions;     /* session count, 0xFFFF saturated    */

	int has_topo;          /* TOPO TLV present in THIS pulse     */
	uint16_t topo_id;      /* 16-bit TopoID (dhac_topo.h)        */
	uint8_t  topo_type;    /* node kind (dhac_topo.h); len==2 => SLOT */

	int has_node;          /* NODE TLV present in THIS pulse     */
	uint32_t node_claimed_id;      /* node_id echoed in the TLV  */
	char node_uuid[33];            /* normalized uuid, 32 hex, no dashes */
	char node_ip[46];              /* sender address as text (af 4/6) */

	int has_dest;
	dhac_dest_t dest;
	/*
	 * Raw value of the DEST TLV (tag 0x06), first occurrence. Aliases the
	 * decode input buffer; valid only for the duration of the callback that
	 * receives it. Set even when has_dest == 0 (custom ver != 2).
	 */
	const uint8_t *dest_raw;
	uint16_t dest_raw_len;

	int has_cfg_hash;
	uint8_t cfg_hash[8];

	int has_caps;
	uint32_t caps;

	int has_map;
	int map_count;
	dhac_map_entry_t map[DHAC_PULSE_MAX_NODES];

	int has_cmd;
	dhac_cmd_t cmd;

	int has_cmd_ack;
	dhac_cmd_ack_t cmd_ack;

	int has_recovery_from;
	uint32_t recovery_from;

	int has_recoverys_from;
	int recoverys_count;
	uint32_t recoverys_from[DHAC_PULSE_MAX_NODES];

	int has_recovery_finish;
	dhac_recovery_finish_t recovery_finish;

	/*
	 * Experimental (app) TLV (tag 0x40). The payload is opaque host bytes; the
	 * pointer aliases the decoded buffer and is valid only for the duration of
	 * the on_app_tlv callback. First occurrence wins (duplicates are ignored).
	 */
	int has_app_tlv;
	const uint8_t *app_tlv;
	uint16_t app_tlv_len;
} dhac_pulse_t;

typedef enum dhac_pulse_err {
	DHAC_PULSE_OK = 0,
	DHAC_PULSE_E_SHORT,     /* length outside [72, 1400]                   */
	DHAC_PULSE_E_MAGIC,     /* not 'HC'                                    */
	DHAC_PULSE_E_LEGACY,    /* textual v2 ('HAC')                          */
	DHAC_PULSE_E_VER,       /* ver != 3                                    */
	DHAC_PULSE_E_LEN,       /* total_len/ext_len inconsistent              */
	DHAC_PULSE_E_MAC,       /* HMAC mismatch                               */
	DHAC_PULSE_E_TLV,       /* malformed TLV                               */
	DHAC_PULSE_E_CRITICAL   /* unknown critical TLV                        */
} dhac_pulse_err_t;

/* ---- helpers ----------------------------------------------------------- */

/* Normalize a UUID: strip '-', lowercase, require exactly 32 hex chars.
 * out must have room for 33 bytes. Returns 1 on success, 0 on bad input. */
int dhac_uuid_normalize(const char *uuid, char out[33]);

/* node_id = first 4 bytes (big-endian) of SHA-256(normalized uuid).
 * Returns 1 on success, 0 on bad input. */
int dhac_uuid_node_id(const char *uuid, uint32_t *out);

/* CRC-16/CCITT-FALSE: poly 0x1021, init 0xFFFF, no reflection. */
uint16_t dhac_crc16_ccitt(const char *s);

int dhac_msg_type_known(uint8_t msg_type);

const char *dhac_pulse_err2str(dhac_pulse_err_t err);
const char *dhac_msg_type2str(uint8_t msg_type);

/* ---- TLV builder ------------------------------------------------------- */

typedef struct dhac_tlv_builder {
	uint8_t *buf;
	size_t   cap;
	size_t   used;
	int      err;   /* set on overflow; further adds are no-ops */
} dhac_tlv_builder_t;

void dhac_tlv_builder_init(dhac_tlv_builder_t *b, uint8_t *buf, size_t cap);
int  dhac_tlv_add(dhac_tlv_builder_t *b, uint8_t tag, const void *val, uint16_t len);
int  dhac_tlv_add_u8(dhac_tlv_builder_t *b, uint8_t tag, uint8_t v);
int  dhac_tlv_add_u16(dhac_tlv_builder_t *b, uint8_t tag, uint16_t v);
int  dhac_tlv_add_u32(dhac_tlv_builder_t *b, uint8_t tag, uint32_t v);

/*
 * TOPO TLV (0x0D): 16-bit TopoID + node kind (dhac_topo.h). The value is
 * topo_id(2, big-endian) | type(1). Returns 0 on success, -1 on bad input
 * (the builder is left untouched so the caller may skip the TLV).
 */
int  dhac_tlv_add_topo(dhac_tlv_builder_t *b, dhac_topo_t topo_id, uint8_t type);

/*
 * NODE TLV (0x0E): node_id + normalized uuid (32 hex chars, no dashes) + the
 * textual IPv4 sender address. Returns 0 on success, -1 on bad input (the
 * builder is left untouched so the caller may skip the TLV).
 */
int  dhac_tlv_add_node(dhac_tlv_builder_t *b, uint32_t node_id,
					   const char *uuid_norm, const char *ip_str);

int dhac_tlv_add_load(dhac_tlv_builder_t *b, const dhac_load_t *l);
int dhac_tlv_add_dest(dhac_tlv_builder_t *b, const dhac_dest_t *d);
int dhac_tlv_add_cfg_hash(dhac_tlv_builder_t *b, const uint8_t hash[8]);
int dhac_tlv_add_caps(dhac_tlv_builder_t *b, uint32_t caps);
int dhac_tlv_add_tenure_vector(dhac_tlv_builder_t *b,
							   const dhac_tenure_pair_t *pairs, int count);

/* ---- codec ------------------------------------------------------------- */

/*
 * Encode a packet into buf. tlv/tlv_len is the already built O-part (may be
 * NULL/0). If key is non-NULL and key_len > 0, the 16-byte MAC is appended;
 * otherwise the MAC is left zero (HMAC disabled, debug only).
 * Returns 0 on success, -1 on bad arguments or insufficient buffer.
 */
int dhac_pulse_encode(uint8_t *buf, size_t cap, const dhac_pulse_fields_t *f,
					  const uint8_t *tlv, size_t tlv_len,
					  const uint8_t *key, size_t key_len,
					  size_t *out_len);

/*
 * Verify envelope and MAC before any field is parsed ("verify before parse").
 * key may be NULL/0 to skip the MAC check (HMAC disabled).
 */
dhac_pulse_err_t dhac_pulse_verify(const uint8_t *buf, size_t len,
								   const uint8_t *key, size_t key_len);

/*
 * Verify + decode. Does NOT check group_id or membership: the caller does
 * that against its own configuration.
 */
dhac_pulse_err_t dhac_pulse_decode(const uint8_t *buf, size_t len,
								   const uint8_t *key, size_t key_len,
								   dhac_pulse_t *out);

#endif /* _DHAC_WIRE_H_ */

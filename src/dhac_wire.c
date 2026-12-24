/*
 * libdhac -- Deterministic High Availability Cluster
 * Copyright (C) 2026, Filippov Anatoliy <error.email@mail.ru>
 *
 * dhac_wire.c -- binary protocol v3 codec (spec 21)
 *
 * Deliberately free of any host framework: only dhac_crypto.h and libc.
 * This keeps the codec unit-testable standalone and reusable by external
 * proxies. No C structures on the wire, big-endian, bounds-checked cursor,
 * verify-before-parse.
 *
 * Contributor(s):
 * Filippov Anatoliy <error.email@mail.ru>
 *
 * SPDX-License-Identifier: MPL-2.0
 */

#include "dhac_wire.h"
#include "dhac_crypto.h"

#include <string.h>
#include <ctype.h>
#include <stdio.h>

/* ------------------------------------------------------------------------- */
/* Big-endian helpers                                                        */
/* ------------------------------------------------------------------------- */

static void put_u16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)v;
}

static void put_u32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}

static void put_u64(uint8_t *p, uint64_t v)
{
	p[0] = (uint8_t)(v >> 56);
	p[1] = (uint8_t)(v >> 48);
	p[2] = (uint8_t)(v >> 40);
	p[3] = (uint8_t)(v >> 32);
	p[4] = (uint8_t)(v >> 24);
	p[5] = (uint8_t)(v >> 16);
	p[6] = (uint8_t)(v >> 8);
	p[7] = (uint8_t)v;
}

static uint16_t get_u16(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t get_u32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
		((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t get_u64(const uint8_t *p)
{
	return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
		((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
		((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
		((uint64_t)p[6] << 8) | (uint64_t)p[7];
}

/* ------------------------------------------------------------------------- */
/* Identity helpers                                                          */
/* ------------------------------------------------------------------------- */

int dhac_uuid_normalize(const char *uuid, char out[33])
{
	const unsigned char *s = (const unsigned char *)uuid;
	int n = 0;

	if (!uuid || !out) {
		return 0;
	}

	while (*s) {
		if (*s == '-') {
			s++;
			continue;
		}
		if (!isxdigit(*s) || n >= 32) {
			return 0;
		}
		out[n++] = (char)tolower(*s);
		s++;
	}

	if (n != 32) {
		return 0;
	}
	out[32] = '\0';
	return 1;
}

int dhac_uuid_node_id(const char *uuid, uint32_t *out)
{
	char norm[33];
	uint8_t digest[DHAC_SHA256_LEN];

	if (!out || !dhac_uuid_normalize(uuid, norm)) {
		return 0;
	}

	dhac_sha256((const uint8_t *)norm, 32, digest);
	*out = get_u32(digest);
	return 1;
}

uint16_t dhac_crc16_ccitt(const char *s)
{
	uint16_t crc = 0xFFFF;
	const uint8_t *p = (const uint8_t *)s;
	int i;

	if (!s) {
		return crc;
	}

	while (*p) {
		crc ^= (uint16_t)((uint16_t)(*p++) << 8);
		for (i = 0; i < 8; i++) {
			crc = (crc & 0x8000) ? (uint16_t)((crc << 1) ^ 0x1021)
				: (uint16_t)(crc << 1);
		}
	}
	return crc;
}

/* ------------------------------------------------------------------------- */
/* Names                                                                     */
/* ------------------------------------------------------------------------- */

int dhac_msg_type_known(uint8_t msg_type)
{
	switch (msg_type) {
	case DHAC_MSG_PULSE:
	case DHAC_MSG_PROBE_REQ:
	case DHAC_MSG_PROBE_REP:
	case DHAC_MSG_STATE_REQ:
	case DHAC_MSG_STATE_REP:
	case DHAC_MSG_OBSERVER_STATE:
	case DHAC_MSG_OBSERVER_ACK:
	case DHAC_MSG_OBSERVER_CMD:
		return 1;
	default:
		return 0;
	}
}

const char *dhac_msg_type2str(uint8_t msg_type)
{
	switch (msg_type) {
	case DHAC_MSG_PULSE:          return "PULSE";
	case DHAC_MSG_PROBE_REQ:      return "PROBE_REQ";
	case DHAC_MSG_PROBE_REP:      return "PROBE_REP";
	case DHAC_MSG_STATE_REQ:      return "STATE_REQ";
	case DHAC_MSG_STATE_REP:      return "STATE_REP";
	case DHAC_MSG_OBSERVER_STATE: return "OBSERVER_STATE";
	case DHAC_MSG_OBSERVER_ACK:   return "OBSERVER_ACK";
	case DHAC_MSG_OBSERVER_CMD:   return "OBSERVER_CMD";
	default:                      return "UNKNOWN";
	}
}

const char *dhac_pulse_err2str(dhac_pulse_err_t err)
{
	switch (err) {
	case DHAC_PULSE_OK:         return "ok";
	case DHAC_PULSE_E_SHORT:    return "short_pkt";
	case DHAC_PULSE_E_MAGIC:    return "bad_magic";
	case DHAC_PULSE_E_LEGACY:   return "legacy_v2";
	case DHAC_PULSE_E_VER:      return "bad_ver";
	case DHAC_PULSE_E_LEN:      return "bad_len";
	case DHAC_PULSE_E_MAC:      return "bad_mac";
	case DHAC_PULSE_E_TLV:      return "malformed_tlv";
	case DHAC_PULSE_E_CRITICAL: return "bad_critical_tlv";
	default:                    return "unknown";
	}
}

/* ------------------------------------------------------------------------- */
/* TLV builder                                                               */
/* ------------------------------------------------------------------------- */

void dhac_tlv_builder_init(dhac_tlv_builder_t *b, uint8_t *buf, size_t cap)
{
	if (!b) {
		return;
	}
	b->buf = buf;
	b->cap = buf ? cap : 0;
	b->used = 0;
	b->err = 0;
}

int dhac_tlv_add(dhac_tlv_builder_t *b, uint8_t tag, const void *val, uint16_t len)
{
	if (!b || b->err || !b->buf) {
		return -1;
	}
	if (len > 0 && !val) {
		b->err = 1;
		return -1;
	}
	if (b->used + 3 + (size_t)len > b->cap) {
		b->err = 1;
		return -1;
	}

	b->buf[b->used++] = tag;
	put_u16(b->buf + b->used, len);
	b->used += 2;
	if (len) {
		memcpy(b->buf + b->used, val, len);
		b->used += len;
	}
	return 0;
}

int dhac_tlv_add_u8(dhac_tlv_builder_t *b, uint8_t tag, uint8_t v)
{
	return dhac_tlv_add(b, tag, &v, 1);
}

int dhac_tlv_add_u16(dhac_tlv_builder_t *b, uint8_t tag, uint16_t v)
{
	uint8_t tmp[2];

	put_u16(tmp, v);
	return dhac_tlv_add(b, tag, tmp, sizeof(tmp));
}

int dhac_tlv_add_u32(dhac_tlv_builder_t *b, uint8_t tag, uint32_t v)
{
	uint8_t tmp[4];

	put_u32(tmp, v);
	return dhac_tlv_add(b, tag, tmp, sizeof(tmp));
}

/*
 * TOPO TLV (0x0D): topo_id(2, big-endian) | type(1). Three-byte value; a
 * receiver tolerant of the legacy two-byte value treats the missing type
 * byte as DHAC_TOPO_TYPE_SLOT.
 */
int dhac_tlv_add_topo(dhac_tlv_builder_t *b, dhac_topo_t topo_id, uint8_t type)
{
	uint8_t tmp[3];

	if (!b) {
		return -1;
	}
	put_u16(tmp, (uint16_t)topo_id);
	tmp[2] = type;
	return dhac_tlv_add(b, DHAC_TLV_TOPO, tmp, sizeof(tmp));
}

/* ---- NODE TLV (0x0E) helpers ------------------------------------------- */

static int node_hexval(int c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

/* 32 normalized hex chars -> 16 raw bytes. Returns 0 on success. */
static int node_uuid_to_bin(const char *hex, uint8_t out[16])
{
	int i;

	if (!hex || strlen(hex) != 32) {
		return -1;
	}
	for (i = 0; i < 16; i++) {
		int hi = node_hexval((unsigned char)hex[i * 2]);
		int lo = node_hexval((unsigned char)hex[i * 2 + 1]);

		if (hi < 0 || lo < 0) {
			return -1;
		}
		out[i] = (uint8_t)((hi << 4) | lo);
	}
	return 0;
}

/* Dotted-quad IPv4 -> 4 bytes. Returns 0 on success. */
static int node_parse_ipv4(const char *s, uint8_t out[4])
{
	int octet = 0, val = 0, seen = 0;

	if (!s) {
		return -1;
	}
	for (; *s; s++) {
		if (*s >= '0' && *s <= '9') {
			val = val * 10 + (*s - '0');
			if (val > 255) {
				return -1;
			}
			seen = 1;
		} else if (*s == '.') {
			if (!seen || octet >= 3) {
				return -1;
			}
			out[octet++] = (uint8_t)val;
			val = 0;
			seen = 0;
		} else {
			return -1;
		}
	}
	if (!seen || octet != 3) {
		return -1;
	}
	out[octet] = (uint8_t)val;
	return 0;
}

int dhac_tlv_add_node(dhac_tlv_builder_t *b, uint32_t node_id,
					  const char *uuid_norm, const char *ip_str)
{
	uint8_t tmp[25];
	uint8_t ip4[4];

	if (!b || !uuid_norm || !ip_str) {
		return -1;
	}
	if (node_uuid_to_bin(uuid_norm, tmp + 4) != 0) {
		return -1;
	}
	if (node_parse_ipv4(ip_str, ip4) != 0) {
		return -1;
	}
	put_u32(tmp, node_id);
	tmp[20] = 4;                     /* addr family: IPv4 */
	memcpy(tmp + 21, ip4, 4);
	return dhac_tlv_add(b, DHAC_TLV_NODE, tmp, sizeof(tmp));
}

int dhac_tlv_add_load(dhac_tlv_builder_t *b, const dhac_load_t *l)
{
	uint8_t tmp[7];
	size_t n = 3;

	if (!b || !l) {
		return -1;
	}
	/* loadavg sits after calls: sending it without calls would be misread */
	if (l->has_loadavg && !l->has_calls) {
		return -1;
	}

	tmp[0] = l->cpu_idle_pct;
	put_u16(tmp + 1, l->session_limit);
	if (l->has_calls) {
		put_u16(tmp + 3, l->calls);
		n = 5;
	}
	if (l->has_loadavg) {
		put_u16(tmp + 5, l->loadavg_x100);
		n = 7;
	}
	return dhac_tlv_add(b, DHAC_TLV_LOAD, tmp, (uint16_t)n);
}

/* ------------------------------------------------------------------------- */
/* DEST (spec 21.5): fixed header + up to DHAC_DEST_MAX_SUB connection blocks */
/* ------------------------------------------------------------------------- */

/*
 * One string sub-TLV: [tag][len][bytes], no NUL on the wire. An empty string
 * is not written at all (the decoder leaves the field empty by default). A
 * string longer than DHAC_MAX_STR_LEN is truncated: the sub-TLV length is one
 * byte, so it can never carry more.
 */
static int dhac_dest_put_str(uint8_t *buf, size_t cap, size_t *off,
							 uint8_t tag, const char *s)
{
	size_t len;

	if (!s || s[0] == '\0') {
		return 0;
	}
	len = strlen(s);
	if (len > DHAC_MAX_STR_LEN) {
		len = DHAC_MAX_STR_LEN;
	}
	if (*off + 2 + len > cap) {
		return -1;
	}
	buf[*off] = tag;
	buf[*off + 1] = (uint8_t)len;
	memcpy(buf + *off + 2, s, len);
	*off += 2 + len;
	return 0;
}

static int dhac_dest_put_sub(uint8_t *buf, size_t cap, size_t *off,
							 const dhac_dest_sub_t *s)
{
	if (dhac_dest_put_str(buf, cap, off, DHAC_SUB_TAG_PROFILE, s->profile) != 0) {
		return -1;
	}
	if (dhac_dest_put_str(buf, cap, off, DHAC_SUB_TAG_URI, s->uri) != 0) {
		return -1;
	}
	if (dhac_dest_put_str(buf, cap, off, DHAC_SUB_TAG_BIND_URI, s->bind_uri) != 0) {
		return -1;
	}
	if (dhac_dest_put_str(buf, cap, off, DHAC_SUB_TAG_WS_BIND, s->ws_bind_uri) != 0) {
		return -1;
	}
	if (dhac_dest_put_str(buf, cap, off, DHAC_SUB_TAG_WSS_BIND, s->wss_bind_uri) != 0) {
		return -1;
	}
	return 0;
}

/*
 * DEST payload = fixed header (DHAC_DEST_HDR_LEN) + sub_count nested
 * containers. The payload is assembled in a scratch buffer bounded by
 * DHAC_PULSE_MAX_LEN: a descriptor that would overflow the packet is dropped
 * and sub_count is patched to the number actually written, so an over-long
 * profile list degrades to a shorter valid DEST instead of failing the whole
 * packet.
 */
int dhac_tlv_add_dest(dhac_tlv_builder_t *b, const dhac_dest_t *d)
{
	uint8_t tmp[DHAC_PULSE_MAX_LEN];
	size_t off = 0;
	uint8_t n = 0, i;

	if (!b || !d || d->sub_count > DHAC_DEST_MAX_SUB) {
		return -1;
	}

	tmp[off++] = d->ver;
	tmp[off++] = d->flags;
	tmp[off++] = d->priority;
	put_u16(tmp + off, d->weight);  off += 2;
	put_u16(tmp + off, d->maxload); off += 2;
	tmp[off++] = d->setid;
	put_u32(tmp + off, d->interval); off += 4;
	tmp[off++] = 0;   /* sub_count, patched below */

	for (i = 0; i < d->sub_count; i++) {
		size_t sub_start = off;
		size_t sub_len;

		if (off + 3 > sizeof(tmp)) {
			break;
		}
		off += 3;   /* reserve DHAC_TLV_DEST_SUB_ITEM + u16 length */
		if (dhac_dest_put_sub(tmp, sizeof(tmp), &off, &d->sub[i]) != 0) {
			off = sub_start;   /* roll back the partial descriptor */
			break;
		}
		sub_len = off - sub_start - 3;
		tmp[sub_start] = DHAC_TLV_DEST_SUB_ITEM;
		put_u16(tmp + sub_start + 1, (uint16_t)sub_len);
		n++;
	}
	tmp[DHAC_DEST_HDR_LEN - 1] = n;

	return dhac_tlv_add(b, DHAC_TLV_DEST, tmp, (uint16_t)off);
}

int dhac_tlv_add_cfg_hash(dhac_tlv_builder_t *b, const uint8_t hash[8])
{
	return dhac_tlv_add(b, DHAC_TLV_CFG_HASH, hash, 8);
}

int dhac_tlv_add_caps(dhac_tlv_builder_t *b, uint32_t caps)
{
	return dhac_tlv_add_u32(b, DHAC_TLV_CAPS, caps);
}

int dhac_tlv_add_tenure_vector(dhac_tlv_builder_t *b,
							   const dhac_tenure_pair_t *pairs, int count)
{
	uint8_t tmp[1 + DHAC_PULSE_MAX_NODES * 8];
	int i;

	if (!b || count < 0 || count > DHAC_PULSE_MAX_NODES) {
		return -1;
	}
	if (count > 0 && !pairs) {
		return -1;
	}

	tmp[0] = (uint8_t)count;
	for (i = 0; i < count; i++) {
		put_u32(tmp + 1 + i * 8, pairs[i].node_id);
		put_u32(tmp + 1 + i * 8 + 4, pairs[i].tenure);
	}
	return dhac_tlv_add(b, DHAC_TLV_TENURE_VECTOR, tmp, (uint16_t)(1 + count * 8));
}

/* ------------------------------------------------------------------------- */
/* Encoding                                                                  */
/* ------------------------------------------------------------------------- */

int dhac_pulse_encode(uint8_t *buf, size_t cap, const dhac_pulse_fields_t *f,
					  const uint8_t *tlv, size_t tlv_len,
					  const uint8_t *key, size_t key_len,
					  size_t *out_len)
{
	size_t total;

	if (!buf || !f || !out_len) {
		return -1;
	}
	if (tlv_len > 0 && !tlv) {
		return -1;
	}
	if (tlv_len > 0xFFFFu) {
		return -1;
	}

	total = (size_t)DHAC_PULSE_HDR_LEN + tlv_len + DHAC_PULSE_MAC_LEN;
	if (total > DHAC_PULSE_MAX_LEN || total > cap) {
		return -1;
	}

	memset(buf, 0, total);
	buf[0] = DHAC_PULSE_MAGIC0;
	buf[1] = DHAC_PULSE_MAGIC1;
	buf[2] = DHAC_PULSE_VER;
	buf[3] = f->msg_type;
	put_u16(buf + 4, (uint16_t)total);
	put_u16(buf + 6, f->group_id);
	put_u32(buf + 8, f->node_id);
	put_u32(buf + 12, f->boot_id);
	put_u32(buf + 16, f->seq);
	put_u64(buf + 20, f->ts);
	put_u32(buf + 28, f->epoch);
	buf[32] = f->hs_state;
	buf[33] = f->role;
	put_u32(buf + 34, f->tenure);
	memcpy(buf + 38, f->assignment_hash, 8);
	memcpy(buf + 46, f->ack, 8);
	put_u16(buf + 54, (uint16_t)tlv_len);
	if (tlv_len) {
		memcpy(buf + DHAC_PULSE_HDR_LEN, tlv, tlv_len);
	}

	if (key && key_len) {
		uint8_t mac[DHAC_SHA256_LEN];

		dhac_hmac_sha256(key, key_len, buf, total - DHAC_PULSE_MAC_LEN, mac);
		memcpy(buf + total - DHAC_PULSE_MAC_LEN, mac, DHAC_PULSE_MAC_LEN);
	}

	*out_len = total;
	return 0;
}

/* ------------------------------------------------------------------------- */
/* Verification (before any field is parsed)                                 */
/* ------------------------------------------------------------------------- */

dhac_pulse_err_t dhac_pulse_verify(const uint8_t *buf, size_t len,
								   const uint8_t *key, size_t key_len)
{
	uint16_t total, ext;

	if (!buf) {
		return DHAC_PULSE_E_SHORT;
	}
	/*
	 * Textual v2 starts with "HAC<ver>\n" and is usually shorter than the
	 * binary minimum. Detect it BEFORE the length check so a mixed cluster
	 * is reported as a protocol mismatch, not as a generic short packet.
	 */
	if (len >= 3 && buf[0] == 'H' && buf[1] == 'A' && buf[2] == 'C') {
		return DHAC_PULSE_E_LEGACY;
	}
	if (len < DHAC_PULSE_MIN_LEN || len > DHAC_PULSE_MAX_LEN) {
		return DHAC_PULSE_E_SHORT;
	}
	if (buf[0] != DHAC_PULSE_MAGIC0 || buf[1] != DHAC_PULSE_MAGIC1) {
		return DHAC_PULSE_E_MAGIC;
	}
	if (buf[2] != DHAC_PULSE_VER) {
		return DHAC_PULSE_E_VER;
	}

	total = get_u16(buf + 4);
	if ((size_t)total != len) {
		return DHAC_PULSE_E_LEN;
	}

	ext = get_u16(buf + 54);
	/* total_len == 56 + ext_len + 16, so this is a strict equality (matches decode) */
	if ((size_t)ext + DHAC_PULSE_MIN_LEN != len) {
		return DHAC_PULSE_E_LEN;
	}

	if (key && key_len) {
		uint8_t mac[DHAC_SHA256_LEN];

		dhac_hmac_sha256(key, key_len, buf, len - DHAC_PULSE_MAC_LEN, mac);
		if (dhac_ct_memcmp(mac, buf + len - DHAC_PULSE_MAC_LEN,
						   DHAC_PULSE_MAC_LEN) != 0) {
			return DHAC_PULSE_E_MAC;
		}
	}

	return DHAC_PULSE_OK;
}

/* ------------------------------------------------------------------------- */
/* TLV parsing                                                               */
/* ------------------------------------------------------------------------- */

static int tlv_known(uint8_t base)
{
	switch (base) {
	case DHAC_TLV_TENURE_VECTOR:
	case DHAC_TLV_RECOVERY_FROM:
	case DHAC_TLV_RECOVERYS_FROM:
	case DHAC_TLV_RECOVERY_FINISH:
	case DHAC_TLV_LOAD:
	case DHAC_TLV_DEST:
	case DHAC_TLV_CFG_HASH:
	case DHAC_TLV_CAPS:
	case DHAC_TLV_MAP_VIEW:
	case DHAC_TLV_CMD:
	case DHAC_TLV_CMD_ACK:
	case DHAC_TLV_SESSIONS:
	case DHAC_TLV_TOPO:
	case DHAC_TLV_NODE:
		return 1;
	default:
		return 0;
	}
}

static dhac_pulse_err_t parse_tenure_vector(dhac_pulse_t *p,
											const uint8_t *v, uint16_t l)
{
	int count, i;

	if (l < 1) {
		return DHAC_PULSE_E_TLV;
	}
	count = v[0];
	if (count > DHAC_PULSE_MAX_NODES ||
		(size_t)1 + (size_t)count * 8 > l) {
		return DHAC_PULSE_E_TLV;
	}

	p->tenure_count = count;
	for (i = 0; i < count; i++) {
		p->tenure[i].node_id = get_u32(v + 1 + i * 8);
		p->tenure[i].tenure = get_u32(v + 1 + i * 8 + 4);
	}
	p->has_tenure_vector = 1;
	return DHAC_PULSE_OK;
}

static dhac_pulse_err_t parse_load(dhac_pulse_t *p, const uint8_t *v, uint16_t l)
{
	if (l < 3) {
		return DHAC_PULSE_E_TLV;
	}

	/*
	 * Raw values only: cpu_idle_pct is the core's idle percentage, not the
	 * busy one, and session_limit is the session ceiling, not the count.
	 * Interpretation (busy = 100 - idle, utilization, calls vs legs) belongs
	 * to the consumer.
	 */
	p->load.cpu_idle_pct = v[0];
	p->load.session_limit = get_u16(v + 1);
	if (l >= 5) {
		p->load.calls = get_u16(v + 3);
		p->load.has_calls = 1;
	}
	if (l >= 7) {
		p->load.loadavg_x100 = get_u16(v + 5);
		p->load.has_loadavg = 1;
	}
	p->has_load = 1;
	return DHAC_PULSE_OK;
}

/* body of one DHAC_TLV_DEST_SUB_ITEM: [tag][len][bytes] string sub-TLVs */
static dhac_pulse_err_t parse_dest_sub(dhac_dest_sub_t *s, const uint8_t *v, uint16_t len)
{
	size_t pos = 0;

	memset(s, 0, sizeof(*s));
	while (pos < len) {
		uint8_t tag, slen;
		char *target = NULL;

		if (len - pos < 2) {
			return DHAC_PULSE_E_TLV;
		}
		tag = v[pos++];
		slen = v[pos++];
		if ((size_t)slen > len - pos) {
			return DHAC_PULSE_E_TLV;
		}

		switch (tag) {
		case DHAC_SUB_TAG_PROFILE:  target = s->profile;      break;
		case DHAC_SUB_TAG_URI:      target = s->uri;          break;
		case DHAC_SUB_TAG_BIND_URI: target = s->bind_uri;     break;
		case DHAC_SUB_TAG_WS_BIND:  target = s->ws_bind_uri;  break;
		case DHAC_SUB_TAG_WSS_BIND: target = s->wss_bind_uri; break;
		default: break;   /* unknown sub-tag: skip by len */
		}
		if (target) {
			/* a NUL inside the wire bytes would silently truncate the C
			 * string; reject it as malformed instead */
			if (memchr(v + pos, '\0', slen) != NULL) {
				return DHAC_PULSE_E_TLV;
			}
			memcpy(target, v + pos, slen);
			target[slen] = '\0';
		}
		pos += slen;
	}
	return DHAC_PULSE_OK;
}

static dhac_pulse_err_t parse_dest(dhac_pulse_t *p, const uint8_t *v, uint16_t l)
{
	size_t pos;
	uint8_t sub_count, i;

	if (l < DHAC_DEST_HDR_LEN) {
		return DHAC_PULSE_E_TLV;
	}
	sub_count = v[DHAC_DEST_HDR_LEN - 1];
	if (sub_count > DHAC_DEST_MAX_SUB) {
		return DHAC_PULSE_E_TLV;
	}

	p->dest.ver = v[0];
	p->dest.flags = v[1];
	p->dest.priority = v[2];
	p->dest.weight = get_u16(v + 3);
	p->dest.maxload = get_u16(v + 5);
	p->dest.setid = v[7];
	p->dest.interval = get_u32(v + 8);
	p->dest.sub_count = sub_count;

	pos = DHAC_DEST_HDR_LEN;
	for (i = 0; i < sub_count; i++) {
		uint8_t item_tag;
		uint16_t item_len;

		if (l - pos < 3) {
			return DHAC_PULSE_E_TLV;
		}
		item_tag = v[pos];
		item_len = get_u16(v + pos + 1);
		pos += 3;
		if ((size_t)item_len > l - pos) {
			return DHAC_PULSE_E_TLV;
		}
		if (item_tag != DHAC_TLV_DEST_SUB_ITEM) {
			return DHAC_PULSE_E_TLV;
		}
		if (parse_dest_sub(&p->dest.sub[i], v + pos, item_len) != DHAC_PULSE_OK) {
			return DHAC_PULSE_E_TLV;
		}
		pos += item_len;
	}

	p->has_dest = 1;
	return DHAC_PULSE_OK;
}

static dhac_pulse_err_t parse_map_view(dhac_pulse_t *p, const uint8_t *v, uint16_t l)
{
	int count, i;

	if (l < 1) {
		return DHAC_PULSE_E_TLV;
	}
	count = v[0];
	if (count > DHAC_PULSE_MAX_NODES ||
		(size_t)1 + (size_t)count * 5 > l) {
		return DHAC_PULSE_E_TLV;
	}

	p->map_count = count;
	for (i = 0; i < count; i++) {
		p->map[i].node_id = get_u32(v + 1 + i * 5);
		p->map[i].role = v[1 + i * 5 + 4];
	}
	p->has_map = 1;
	return DHAC_PULSE_OK;
}

static dhac_pulse_err_t parse_node(dhac_pulse_t *p, const uint8_t *v, uint16_t l)
{
	static const char hx[] = "0123456789abcdef";
	uint8_t af;
	size_t alen;
	int i;

	if (l < 21) {
		return DHAC_PULSE_E_TLV;
	}
	af = v[20];
	alen = (af == 4) ? 4 : (af == 6) ? 16 : 0;
	if (alen == 0 || (size_t)l < 21 + alen) {
		return DHAC_PULSE_E_TLV;
	}

	p->node_claimed_id = get_u32(v);
	for (i = 0; i < 16; i++) {
		p->node_uuid[i * 2] = hx[v[4 + i] >> 4];
		p->node_uuid[i * 2 + 1] = hx[v[4 + i] & 0x0f];
	}
	p->node_uuid[32] = '\0';

	if (af == 4) {
		snprintf(p->node_ip, sizeof(p->node_ip), "%u.%u.%u.%u",
				 v[21], v[22], v[23], v[24]);
	} else {
		int pos = 0;

		p->node_ip[0] = '\0';
		for (i = 0; i < 16 && pos < (int)sizeof(p->node_ip) - 6; i += 2) {
			pos += snprintf(p->node_ip + pos, sizeof(p->node_ip) - (size_t)pos,
							"%s%02x%02x", i ? ":" : "", v[21 + i], v[21 + i + 1]);
		}
	}
	p->has_node = 1;
	return DHAC_PULSE_OK;
}

static dhac_pulse_err_t parse_recoverys_from(dhac_pulse_t *p,
											 const uint8_t *v, uint16_t l)
{
	int count, i;

	if (l < 1) {
		return DHAC_PULSE_E_TLV;
	}
	count = v[0];
	if (count > DHAC_PULSE_MAX_NODES ||
		(size_t)1 + (size_t)count * 4 > l) {
		return DHAC_PULSE_E_TLV;
	}

	p->recoverys_count = count;
	for (i = 0; i < count; i++) {
		p->recoverys_from[i] = get_u32(v + 1 + i * 4);
	}
	p->has_recoverys_from = 1;
	return DHAC_PULSE_OK;
}

static dhac_pulse_err_t parse_tlv(dhac_pulse_t *p, const uint8_t *v, size_t len)
{
	size_t pos = 0;

	while (pos < len) {
		uint8_t tag, base;
		uint16_t l;
		const uint8_t *val;

		if (len - pos < 3) {
			return DHAC_PULSE_E_TLV;
		}
		tag = v[pos];
		l = get_u16(v + pos + 1);
		pos += 3;

		if ((size_t)l > len - pos) {
			return DHAC_PULSE_E_TLV;
		}
		val = v + pos;

		base = (uint8_t)(tag & (uint8_t)~DHAC_TLV_CRITICAL);
		if ((tag & DHAC_TLV_CRITICAL) && !tlv_known(base)) {
			return DHAC_PULSE_E_CRITICAL;
		}

		/* duplicate tag: first wins (deterministic) */
		switch (base) {
		case DHAC_TLV_TENURE_VECTOR:
			if (!p->has_tenure_vector) {
				dhac_pulse_err_t e = parse_tenure_vector(p, val, l);
				if (e != DHAC_PULSE_OK) {
					return e;
				}
			}
			break;
		case DHAC_TLV_RECOVERY_FROM:
			if (!p->has_recovery_from) {
				if (l < 4) {
					return DHAC_PULSE_E_TLV;
				}
				p->recovery_from = get_u32(val);
				p->has_recovery_from = 1;
			}
			break;
		case DHAC_TLV_RECOVERYS_FROM:
			if (!p->has_recoverys_from) {
				dhac_pulse_err_t e = parse_recoverys_from(p, val, l);
				if (e != DHAC_PULSE_OK) {
					return e;
				}
			}
			break;
		case DHAC_TLV_RECOVERY_FINISH:
			if (!p->has_recovery_finish) {
				if (l < 12) {
					return DHAC_PULSE_E_TLV;
				}
				p->recovery_finish.recovered = get_u32(val);
				p->recovery_finish.initiator = get_u32(val + 4);
				p->recovery_finish.cmd_id = get_u32(val + 8);
				p->has_recovery_finish = 1;
			}
			break;
		case DHAC_TLV_LOAD:
			if (!p->has_load) {
				dhac_pulse_err_t e = parse_load(p, val, l);
				if (e != DHAC_PULSE_OK) {
					return e;
				}
			}
			break;
		case DHAC_TLV_SESSIONS:
			if (!p->has_sessions) {
				if (l < 2) {
					return DHAC_PULSE_E_TLV;
				}
				p->sessions = get_u16(val);
				p->has_sessions = 1;
			}
			break;
		case DHAC_TLV_TOPO:
			if (!p->has_topo) {
				if (l < 2) {
					return DHAC_PULSE_E_TLV;
				}
				p->topo_id = get_u16(val);
				/* legacy two-byte TOPO (no type): treat as a slot node */
				p->topo_type = (l >= 3) ? val[2] : DHAC_TOPO_TYPE_SLOT;
				p->has_topo = 1;
			}
			break;
		case DHAC_TLV_NODE:
			if (!p->has_node) {
				dhac_pulse_err_t e = parse_node(p, val, l);
				if (e != DHAC_PULSE_OK) {
					return e;
				}
			}
			break;
		case DHAC_TLV_DEST:
			/*
			 * DEST (0x06) has no CRITICAL bit. Always keep the raw value (first
			 * occurrence) so a host with a custom format can decode it; only
			 * the standard DEST v2 (ver byte == 2) is parsed here. An unknown
			 * version is left to the core, which either hands it to on_dest or
			 * rejects the packet (see observer_on_packet).
			 */
			if (!p->dest_raw) {
				if (l < 1) {
					return DHAC_PULSE_E_TLV;
				}
				p->dest_raw = val;
				p->dest_raw_len = l;
				if (val[0] == 2) {
					dhac_pulse_err_t e = parse_dest(p, val, l);
					if (e != DHAC_PULSE_OK) {
						return e;
					}
				}
			}
			break;
		case DHAC_TLV_CFG_HASH:
			if (!p->has_cfg_hash) {
				if (l < 8) {
					return DHAC_PULSE_E_TLV;
				}
				memcpy(p->cfg_hash, val, 8);
				p->has_cfg_hash = 1;
			}
			break;
		case DHAC_TLV_CAPS:
			if (!p->has_caps) {
				if (l < 4) {
					return DHAC_PULSE_E_TLV;
				}
				p->caps = get_u32(val);
				p->has_caps = 1;
			}
			break;
		case DHAC_TLV_MAP_VIEW:
			if (!p->has_map) {
				dhac_pulse_err_t e = parse_map_view(p, val, l);
				if (e != DHAC_PULSE_OK) {
					return e;
				}
			}
			break;
		case DHAC_TLV_CMD:
			if (!p->has_cmd) {
				if (l < 21) {
					return DHAC_PULSE_E_TLV;
				}
				p->cmd.cmd_id = get_u32(val);
				p->cmd.op = val[4];
				p->cmd.initiator = get_u32(val + 5);
				p->cmd.target = get_u32(val + 9);
				p->cmd.ts = get_u64(val + 13);
				p->has_cmd = 1;
			}
			break;
		case DHAC_TLV_CMD_ACK:
			if (!p->has_cmd_ack) {
				if (l < 12) {
					return DHAC_PULSE_E_TLV;
				}
				p->cmd_ack.cmd_id = get_u32(val);
				p->cmd_ack.ts = get_u64(val + 4);
				p->has_cmd_ack = 1;
			}
			break;
		case DHAC_TLV_EXPERIMENTAL:
			/* opaque host payload; keep the first occurrence only */
			if (!p->has_app_tlv) {
				p->app_tlv = val;
				p->app_tlv_len = l;
				p->has_app_tlv = 1;
			}
			break;
		default:
			/* unknown standard or experimental: skip by Len */
			break;
		}

		pos += l;
	}

	return DHAC_PULSE_OK;
}

/* ------------------------------------------------------------------------- */
/* Decoding                                                                  */
/* ------------------------------------------------------------------------- */

dhac_pulse_err_t dhac_pulse_decode(const uint8_t *buf, size_t len,
								   const uint8_t *key, size_t key_len,
								   dhac_pulse_t *out)
{
	dhac_pulse_err_t err;
	uint16_t ext;

	err = dhac_pulse_verify(buf, len, key, key_len);
	if (err != DHAC_PULSE_OK) {
		return err;
	}
	if (!out) {
		return DHAC_PULSE_E_LEN;
	}

	memset(out, 0, sizeof(*out));

	out->f.msg_type = buf[3];
	out->f.group_id = get_u16(buf + 6);
	out->f.node_id = get_u32(buf + 8);
	out->f.boot_id = get_u32(buf + 12);
	out->f.seq = get_u32(buf + 16);
	out->f.ts = get_u64(buf + 20);
	out->f.epoch = get_u32(buf + 28);
	out->f.hs_state = buf[32];
	out->f.role = buf[33];
	out->f.tenure = get_u32(buf + 34);
	memcpy(out->f.assignment_hash, buf + 38, 8);
	memcpy(out->f.ack, buf + 46, 8);

	ext = get_u16(buf + 54);
	out->ext_len = ext;
	memcpy(out->mac, buf + len - DHAC_PULSE_MAC_LEN, DHAC_PULSE_MAC_LEN);

	/* total_len == 56 + ext_len + 16 is required by the spec */
	if ((size_t)ext + DHAC_PULSE_MIN_LEN != len) {
		return DHAC_PULSE_E_LEN;
	}

	return parse_tlv(out, buf + DHAC_PULSE_HDR_LEN, ext);
}

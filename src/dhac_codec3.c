/*
 * libdhac -- Deterministic High Availability Cluster
 * Copyright (C) 2026, Filippov Anatoliy <error.email@mail.ru>
 *
 * dhac_codec3.c -- the 0x30 codec adapter (see include/dhac_codec3.h).
 *
 * Thin wrapper that exposes the existing dhac_wire.c encoder/decoder through
 * the generic dhac_codec_ops_t interface. No wire logic lives here.
 *
 * Contributor(s):
 *   Filippov Anatoliy <error.email@mail.ru>
 *
 * SPDX-License-Identifier: MPL-2.0
 */

#include "dhac_codec3.h"

static int codec3_encode(const void *msg, uint8_t *buf, size_t cap,
						 size_t *out_len, const uint8_t *key, size_t key_len)
{
	const dhac_codec3_msg_t *m = (const dhac_codec3_msg_t *)msg;

	if (!m || !buf || !out_len) {
		return -1;
	}
	if (dhac_pulse_encode(buf, cap, &m->f, m->tlv, m->tlv_len,
						  key, key_len, out_len) != 0) {
		return -1;
	}
	return 0;
}

static int codec3_decode(const uint8_t *buf, size_t len, void *out_msg,
						 const uint8_t *key, size_t key_len)
{
	if (!out_msg) {
		return -1;
	}
	return (int)dhac_pulse_decode(buf, len, key, key_len, (dhac_pulse_t *)out_msg);
}

const dhac_codec_ops_t dhac_codec3_ops = {
	DHAC_PROTO_V3_0,
	DHAC_CODEC_F_NEEDS_ENVELOPE,
	0,                       /* no own auth trailer */
	DHAC_PULSE_MIN_LEN,
	DHAC_PULSE_MAX_LEN,
	codec3_decode,
	codec3_encode
};

/*
 * libdhac -- Deterministic High Availability Cluster
 * Copyright (C) 2026, Filippov Anatoliy <error.email@mail.ru>
 *
 * dhac_codec.c -- multi-codec registry and transport mux header helpers.
 *
 * Contributor(s):
 *   Filippov Anatoliy <error.email@mail.ru>
 *
 * SPDX-License-Identifier: MPL-2.0
 */

#include "dhac_codec.h"
#include "dhac_codec3.h"

#include <string.h>

#define DHAC_CODEC_MAX 8

static const dhac_codec_ops_t *g_codecs[DHAC_CODEC_MAX];
static int g_codec_count;
static int g_builtins_done;

/* ---- mux header -------------------------------------------------------- */

void dhac_mux_write(uint8_t hdr[DHAC_MUX_HDR_LEN], uint8_t proto_ver,
					uint8_t msg_type, uint16_t payload_len)
{
	hdr[0] = DHAC_MUX_MAGIC0;
	hdr[1] = DHAC_MUX_MAGIC1;
	hdr[2] = proto_ver;
	hdr[3] = msg_type;
	hdr[4] = (uint8_t)(payload_len >> 8);
	hdr[5] = (uint8_t)(payload_len & 0xFF);
}

int dhac_mux_parse(const uint8_t *buf, size_t len, uint8_t *proto_ver,
				   uint8_t *msg_type, uint16_t *payload_len)
{
	if (!buf || len < DHAC_MUX_HDR_LEN) {
		return DHAC_CODEC_E_MUX;
	}
	if (buf[0] != DHAC_MUX_MAGIC0 || buf[1] != DHAC_MUX_MAGIC1) {
		return DHAC_CODEC_E_MUX;
	}
	if (proto_ver) {
		*proto_ver = buf[2];
	}
	if (msg_type) {
		*msg_type = buf[3];
	}
	if (payload_len) {
		*payload_len = (uint16_t)(((uint16_t)buf[4] << 8) | (uint16_t)buf[5]);
	}
	return 0;
}

int dhac_codec_layer_known(uint8_t proto_ver)
{
	uint8_t layer = (uint8_t)(proto_ver & DHAC_PROTO_LAYER_MASK);

	return layer == DHAC_LAYER_SLOT || layer == DHAC_LAYER_AZ ||
		layer == DHAC_LAYER_REGION;
}

/* ---- registry ---------------------------------------------------------- */

static void register_builtins(void)
{
	if (g_builtins_done) {
		return;
	}
	g_builtins_done = 1;
	(void)dhac_codec_register(&dhac_codec3_ops);
}

int dhac_codec_register(const dhac_codec_ops_t *ops)
{
	int i;

	if (!ops) {
		return -1;
	}
	for (i = 0; i < g_codec_count; i++) {
		if (g_codecs[i] == ops) {
			return 0;   /* already registered */
		}
		if (g_codecs[i]->proto_ver == ops->proto_ver) {
			return -1;  /* a different codec already owns this version */
		}
	}
	if (g_codec_count >= DHAC_CODEC_MAX) {
		return -1;
	}
	g_codecs[g_codec_count++] = ops;
	return 0;
}

const dhac_codec_ops_t *dhac_codec_lookup(uint8_t proto_ver)
{
	int i;

	register_builtins();
	for (i = 0; i < g_codec_count; i++) {
		if (g_codecs[i]->proto_ver == proto_ver) {
			return g_codecs[i];
		}
	}
	return NULL;
}

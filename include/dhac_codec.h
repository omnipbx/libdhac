/*
 * libdhac -- Deterministic High Availability Cluster
 * Copyright (C) 2026, Filippov Anatoliy <error.email@mail.ru>
 *
 * dhac_codec.h -- multi-codec registry and the transport mux header.
 *
 * The wire is layered:
 *
 *   datagram = mux-header (6B) + [ optional AEAD section ] + codec payload
 *
 *   mux-header (big-endian, unencrypted, always present):
 *     [0..1] magic      = 0x44 0x48 ("DH")
 *     [2]    proto_ver  = 0x30 | 0x31 | 0x40 | 0x50   (selects the codec)
 *     [3]    msg_type   = message kind within the codec (informational)
 *     [4..5] payload_len= bytes that follow the mux header
 *
 * proto_ver's high nibble is the architectural layer (0x30 slot / 0x40 AZ /
 * 0x50 region), the low nibble the revision (spec 300). A codec declares via
 * `flags` whether it needs the shared AEAD envelope (0x30 today) or carries
 * its own authentication trailer (0x31/0x4x/0x5x, HMAC-SHA256).
 *
 * The registry lets a receiver pick the codec by proto_ver after a single
 * 6-byte header read (single-socket dispatch), and lets new layers plug in
 * without touching the engine.
 *
 * Contributor(s):
 *   Filippov Anatoliy <error.email@mail.ru>
 *
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _DHAC_CODEC_H_
#define _DHAC_CODEC_H_

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- protocol versions (layer<<4 | revision) --------------------------- */

#define DHAC_PROTO_V3_0        0x30u   /* slot layer, base encrypted v3 */
#define DHAC_PROTO_V3_1        0x31u   /* slot layer, deficit + EXT_TAKEOVER */
#define DHAC_PROTO_V4_0        0x40u   /* AZ layer (az-proxy) */
#define DHAC_PROTO_V5_0        0x50u   /* region layer (region-proxy) */

#define DHAC_PROTO_LAYER_MASK  0xF0u
#define DHAC_LAYER_SLOT        0x30u
#define DHAC_LAYER_AZ          0x40u
#define DHAC_LAYER_REGION      0x50u

/* ---- transport mux header ---------------------------------------------- */

#define DHAC_MUX_MAGIC0        0x44u   /* 'D' */
#define DHAC_MUX_MAGIC1        0x48u   /* 'H' */
#define DHAC_MUX_MAGIC         0x4448u
#define DHAC_MUX_HDR_LEN       6u      /* magic2|proto_ver|msg_type|len2 */

/* ---- codec capability flags -------------------------------------------- */

typedef enum {
	DHAC_CODEC_F_NONE           = 0,
	/* The shared AEAD envelope protects this codec (0x30 today). */
	DHAC_CODEC_F_NEEDS_ENVELOPE = (1u << 0),
	/* The codec carries its own authentication trailer (HMAC-SHA256). */
	DHAC_CODEC_F_HAS_OWN_AUTH   = (1u << 1)
} dhac_codec_flags_t;

/* ---- codec operations -------------------------------------------------- */

/*
 * A codec turns a structured message into codec bytes and back. `encode`/
 * `decode` operate on an opaque `msg` whose concrete type is codec-specific
 * (e.g. dhac_codec3_msg_t / dhac_pulse_t). `key`/`key_len` are passed through
 * for codecs that authenticate their own payload (HAS_OWN_AUTH); the envelope
 * passes NULL/0 for those and protects the datagram itself.
 *
 * encode returns 0 on success, -1 on bad arguments / insufficient buffer.
 * decode returns 0 on success, a negative codec error otherwise.
 */
typedef struct dhac_codec_ops {
	uint8_t  proto_ver;    /* DHAC_PROTO_* */
	uint32_t flags;        /* dhac_codec_flags_t bitmask */
	size_t   trailer_len;  /* own-auth trailer length (32 for HMAC-SHA256) */
	size_t   min_len;      /* smallest valid codec payload */
	size_t   max_len;      /* largest valid codec payload */
	int (*decode)(const uint8_t *buf, size_t len, void *out_msg,
				  const uint8_t *key, size_t key_len);
	int (*encode)(const void *msg, uint8_t *buf, size_t cap, size_t *out_len,
				  const uint8_t *key, size_t key_len);
} dhac_codec_ops_t;

/* ---- registry ---------------------------------------------------------- */

/*
 * Look up a codec by proto_ver. Built-in codecs are registered lazily on the
 * first call. Returns NULL for an unknown version.
 */
const dhac_codec_ops_t *dhac_codec_lookup(uint8_t proto_ver);

/*
 * Register an external codec (e.g. an az-proxy / region-proxy implementation
 * linked via cgo). Returns 0 on success, -1 on a full table or a NULL/duplicate
 * ops. Built-ins always win over a re-registration of the same proto_ver.
 */
int dhac_codec_register(const dhac_codec_ops_t *ops);

/* 1 if proto_ver belongs to a known architectural layer (0x30..0x5F). */
int dhac_codec_layer_known(uint8_t proto_ver);

/* ---- mux header helpers ------------------------------------------------ */

/* Write the 6-byte mux header (big-endian). */
void dhac_mux_write(uint8_t hdr[DHAC_MUX_HDR_LEN], uint8_t proto_ver,
					uint8_t msg_type, uint16_t payload_len);

/*
 * Parse a mux header. Returns 0 on success (all outputs set) or
 * DHAC_CODEC_E_MUX (-1) when the magic does not match or the buffer is short.
 */
int dhac_mux_parse(const uint8_t *buf, size_t len, uint8_t *proto_ver,
				   uint8_t *msg_type, uint16_t *payload_len);

#define DHAC_CODEC_E_MUX  (-1)

#ifdef __cplusplus
}
#endif

#endif /* _DHAC_CODEC_H_ */

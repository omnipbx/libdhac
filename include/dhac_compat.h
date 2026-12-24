/*
 * libdhac -- Deterministic High Availability Cluster
 * Copyright (C) 2026, Filippov Anatoliy <error.email@mail.ru>
 *
 * dhac_compat.h -- compatibility facade for the pre-registry callers.
 *
 * The codec is now selected through dhac_codec_lookup(proto_ver) and driven
 * via dhac_codec_ops_t. These static inline helpers let older code keep using
 * a "pulse pack/unpack" shape while it migrates to the generic interface; they
 * are marked deprecated so the remaining call sites show up at compile time.
 *
 * They are intentionally static inline (not typedefs): they adapt the message
 * type on the fly, so a future 0x31 struct that adds fields will not break a
 * v3.0 caller.
 *
 * Contributor(s):
 *   Filippov Anatoliy <error.email@mail.ru>
 *
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _DHAC_COMPAT_H_
#define _DHAC_COMPAT_H_

#include "dhac_codec3.h"

#if defined(__GNUC__) || defined(__clang__)
#define DHAC_DEPRECATED(msg) __attribute__((deprecated(msg)))
#else
#define DHAC_DEPRECATED(msg)
#endif

/* Encode a 0x30 pulse through the registry (codec3). */
DHAC_DEPRECATED("use dhac_codec_lookup(DHAC_PROTO_V3_0)->encode")
static inline int dhac_pulse_pack_v3(uint8_t *buf, size_t cap,
									 const dhac_codec3_msg_t *m,
									 const uint8_t *key, size_t key_len,
									 size_t *out_len)
{
	return dhac_codec3_ops.encode(m, buf, cap, out_len, key, key_len);
}

/* Decode a 0x30 pulse through the registry (codec3). */
DHAC_DEPRECATED("use dhac_codec_lookup(DHAC_PROTO_V3_0)->decode")
static inline int dhac_pulse_unpack_v3(const uint8_t *buf, size_t len,
									   dhac_pulse_t *out,
									   const uint8_t *key, size_t key_len)
{
	return dhac_codec3_ops.decode(buf, len, out, key, key_len);
}

#endif /* _DHAC_COMPAT_H_ */

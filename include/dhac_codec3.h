/*
 * libdhac -- Deterministic High Availability Cluster
 * Copyright (C) 2026, Filippov Anatoliy <error.email@mail.ru>
 *
 * dhac_codec3.h -- the 0x30 codec: the encrypted TLV cluster pulse.
 *
 * This is the "current v3" codec, now identified as proto_ver 0x30 (layer
 * 0x3, revision 0). It is implemented by dhac_wire.c (dhac_pulse_encode /
 * dhac_pulse_decode); this header exposes it through the generic
 * dhac_codec_ops_t so the engine can dispatch by proto_ver and future layers
 * (0x31/0x4x/0x5x) can be registered alongside it.
 *
 * Contributor(s):
 *   Filippov Anatoliy <error.email@mail.ru>
 *
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _DHAC_CODEC3_H_
#define _DHAC_CODEC3_H_

#include "dhac_codec.h"
#include "dhac_wire.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Structured message for the 0x30 codec: the fixed pulse fields plus an
 * already-built TLV block (the O-part). Mirrors the dhac_pulse_encode() inputs
 * so a caller can go through the generic codec interface.
 */
typedef struct dhac_codec3_msg {
	dhac_pulse_fields_t f;
	const uint8_t      *tlv;
	size_t              tlv_len;
} dhac_codec3_msg_t;

/* The 0x30 codec: NEEDS_ENVELOPE, no own auth trailer. */
extern const dhac_codec_ops_t dhac_codec3_ops;

#ifdef __cplusplus
}
#endif

#endif /* _DHAC_CODEC3_H_ */

/*
 * libdhac -- Deterministic High Availability Cluster
 * Copyright (C) 2026, Filippov Anatoliy <error.email@mail.ru>
 *
 * dhac_secure.h -- encrypted v3 pulse envelope (XChaCha20-Poly1305 [+ LZ4])
 *
 * The codec version stays 3: v3 IS the encrypted protocol (there is no
 * plaintext pulse). The envelope wraps the inner v3 TLV payload:
 *
 *   TX:  codec_encode -> [LZ4] -> XChaCha20-Poly1305
 *   RX:  XChaCha20-Poly1305 -> [LZ4] -> codec_decode
 *
 * Per-channel profiles keep the two sockets (cluster / observer) in separate
 * crypto domains: distinct keys, nonce spaces (boot + tx_seq), replay tables
 * and AAD (the channel byte is authenticated).
 *
 * AEAD is provided by libsodium when built with -DDHAC_HAVE_SODIUM; without it
 * the pack/unpack calls return DHAC_SEC_E_UNAVAILABLE (the library still
 * builds and links).
 *
 * Contributor(s):
 * Filippov Anatoliy <error.email@mail.ru>
 *
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _DHAC_SECURE_H_
#define _DHAC_SECURE_H_

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- channels (map 1:1 to dhac_engine_on_packet channel 0/1) ------------ */
#define DHAC_SEC_CHANNEL_CLUSTER   0
#define DHAC_SEC_CHANNEL_OBSERVER  1
#define DHAC_SEC_CHANNELS          2

/* ---- wire constants (mux-centric layout) ------------------------------- */
/*
 * Datagram = mux header (6B) + AEAD section + tag:
 *   mux   : magic(2)="DH" | proto_ver(1) | msg_type(1) | payload_len(2)
 *   aead  : key_id(1) | channel(1) | node_id(1)
 *   nonce : self_id(1) | boot(8) | seq(8) | reserved(7)          (24B, open)
 *   ct    : AEAD( [ts(8)][flags(1)][orig_len(2)][codec] )        + tag(16)
 * AAD = mux header + aead header (9 bytes), so proto_ver, msg_type, key_id
 * and channel are all authenticated (a swapped mux header breaks Poly1305).
 */
#define DHAC_SEC_FLAG_COMPRESSED 0x01

#define DHAC_SEC_KEY_LEN      32
#define DHAC_SEC_NONCE_LEN    24
#define DHAC_SEC_TAG_LEN      16
#define DHAC_SEC_MUX_LEN      6     /* magic(2)|proto_ver|msg_type|payload_len(2) */
#define DHAC_SEC_AEAD_HDR_LEN 3     /* key_id|channel|node_id */
#define DHAC_SEC_HDR_LEN      (DHAC_SEC_MUX_LEN + DHAC_SEC_AEAD_HDR_LEN)  /* 9 */
#define DHAC_SEC_PAYLOAD_PREFIX 11  /* ts(8)|flags(1)|orig_len(2) */

#define DHAC_SEC_MAX_PEERS    64    /* == DHAC_MAX_NODES */
#define DHAC_SEC_WINDOW       64    /* sliding replay window, bits */
/*
 * Largest inner (plaintext) payload, chosen to hold a full v3 pulse
 * (DHAC_PULSE_MAX_LEN == 1400) plus the 11-byte [ts|flags|orig_len] prefix,
 * with headroom for the LZ4 worst case. The same bound sizes the scratch
 * buffers in dhac_secure.c, so an inner payload that would overflow is
 * rejected with DHAC_SEC_E_OVERFLOW rather than truncated.
 */
#define DHAC_SEC_MAX_PLAIN    1600
/* Largest wire datagram produced/accepted by the envelope. */
#define DHAC_SEC_WIRE_MAX \
	(DHAC_SEC_HDR_LEN + DHAC_SEC_NONCE_LEN + DHAC_SEC_MAX_PLAIN + DHAC_SEC_TAG_LEN)
#define DHAC_SEC_MAX_JITTER_MS 5000

/* ---- errors ------------------------------------------------------------ */
typedef enum {
	DHAC_SEC_OK              = 0,
	DHAC_SEC_E_ARG           = -1,
	DHAC_SEC_E_SHORT         = -2,
	DHAC_SEC_E_MAGIC         = -3,
	DHAC_SEC_E_VER           = -4,
	DHAC_SEC_E_LEN           = -5,
	DHAC_SEC_E_KEYID         = -6,
	DHAC_SEC_E_AUTH          = -7,
	DHAC_SEC_E_REPLAY        = -8,
	DHAC_SEC_E_STALE         = -9,
	DHAC_SEC_E_NODE          = -10,
	DHAC_SEC_E_OVERFLOW      = -11,
	DHAC_SEC_E_DECOMPRESS    = -12,
	DHAC_SEC_E_UNAVAILABLE   = -13,
	DHAC_SEC_E_CHANNEL       = -14
} dhac_sec_err_t;

/* ---- per-sender replay state ------------------------------------------- */
typedef struct {
	uint64_t boot;       /* sender boot epoch of the last accepted packet */
	uint64_t last_seq;   /* highest accepted seq within that boot         */
	uint64_t bitmap;     /* 64-bit window, bit 0 == last_seq              */
	int      active;
} dhac_sec_peer_t;

/* ---- one crypto profile == one socket/channel -------------------------- */
typedef struct {
	uint8_t  proto_ver;    /* DHAC_PROTO_* ; authenticated in AAD       */
	uint8_t  channel;      /* DHAC_SEC_CHANNEL_* ; authenticated in AAD */
	uint8_t  key_id;       /* current key id (in AAD)                   */
	uint8_t  prev_key_id;  /* previous key id, accepted during rotation */
	uint8_t  has_prev;
	uint8_t  key[DHAC_SEC_KEY_LEN];
	uint8_t  prev_key[DHAC_SEC_KEY_LEN];
	uint64_t boot;         /* this node's boot epoch (random/persisted) */
	uint64_t tx_seq;       /* this node's tx counter (per profile)      */
	uint8_t  self_id;      /* this node's 1-byte id (0..63)             */
	dhac_sec_peer_t peers[DHAC_SEC_MAX_PEERS];
} dhac_sec_profile_t;

typedef struct {
	dhac_sec_profile_t prof[DHAC_SEC_CHANNELS];
} dhac_sec_ctx_t;

/* ---- lifecycle --------------------------------------------------------- */
void dhac_sec_ctx_init(dhac_sec_ctx_t *s);

/* Configure a profile: channel, current key id and key. */
int dhac_sec_profile_set_key(dhac_sec_profile_t *p, uint8_t channel,
							 uint8_t key_id, const uint8_t key[DHAC_SEC_KEY_LEN]);

/* Set the protocol version this profile serves (DHAC_PROTO_*, e.g. 0x30). */
int dhac_sec_profile_set_proto(dhac_sec_profile_t *p, uint8_t proto_ver);

/* Rotate: current becomes previous; the new key becomes current. */
int dhac_sec_profile_rotate(dhac_sec_profile_t *p, uint8_t new_key_id,
							const uint8_t new_key[DHAC_SEC_KEY_LEN]);

/*
 * Set this node's id and boot epoch.
 * INVARIANT: `boot` MUST be strictly increasing across restarts of the same
 * sender (persist a monotonic counter, or wall-clock-ms with a persisted
 * tie-breaker). It is part of the nonce, so it must never repeat for the same
 * key; being strictly greater lets a receiver tell a real restart from a
 * replayed packet of a previous incarnation.
 */
int dhac_sec_profile_set_boot(dhac_sec_profile_t *p, uint8_t self_id, uint64_t boot);

/* ---- codec ------------------------------------------------------------- */
/*
 * Encrypt (and optionally compress) a plaintext payload. `msg_type` is the
 * codec message kind, carried in the mux header (authenticated). The profile's
 * proto_ver selects the codec id on the wire. Returns DHAC_SEC_OK and sets
 * *out_len, or a negative dhac_sec_err_t.
 */
int dhac_sec_pack(dhac_sec_profile_t *p, uint8_t msg_type,
				  const uint8_t *plain, size_t plain_len,
				  uint64_t now_ms, uint8_t *out, size_t cap, size_t *out_len);

/*
 * Authenticate, decrypt (and decompress) an incoming datagram. The sender id
 * is the 1-byte node id from the aead header; its replay window is updated
 * only AFTER a successful Poly1305 check. *out_msg_type (optional) receives the
 * mux msg_type.
 */
int dhac_sec_unpack(dhac_sec_profile_t *p, const uint8_t *in, size_t in_len,
					uint64_t now_ms, uint8_t *out, size_t cap,
					size_t *out_len, uint8_t *out_sender_id,
					uint8_t *out_msg_type);

/* Diagnostics: 1 if the sliding replay window would accept (boot, seq). */
int dhac_sec_replay_check(const dhac_sec_peer_t *peer, uint64_t boot, uint64_t seq);

#ifdef __cplusplus
}
#endif

#endif /* _DHAC_SECURE_H_ */

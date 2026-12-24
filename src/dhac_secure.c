/*
 * libdhac -- Deterministic High Availability Cluster
 * Copyright (C) 2026, Filippov Anatoliy <error.email@mail.ru>
 *
 * dhac_secure.c -- encrypted envelope over the transport mux header (see
 * include/dhac_secure.h).
 *
 * Wire format (proto version in the mux header, e.g. 0x30):
 *   mux   (6B) : magic(2)="DH" | proto_ver(1) | msg_type(1) | payload_len(2)
 *   aead  (3B) : key_id(1) | channel(1) | node_id(1)
 *   nonce (24B, open): self_id(1) | boot(8 BE) | seq(8 BE) | reserved(7)
 *   ct    (N B): AEAD( [ts(8)][flags(1)][orig_len(2)][codec] )
 *   tag   (16B)
 *
 * AAD = mux header + aead header (9 bytes): proto_ver, msg_type, key_id and
 * channel are all authenticated.
 *
 * Order: TX codec -> [LZ4] -> AEAD ; RX AEAD -> [LZ4] -> codec. Only the codec
 * bytes are compressed; the [ts|flags|orig_len] prefix stays clear so the
 * COMPRESSED flag can be read after decryption.
 *
 * Contributor(s):
 *   Filippov Anatoliy <error.email@mail.ru>
 *
 * SPDX-License-Identifier: MPL-2.0
 */

#include "dhac_secure.h"
#include "dhac_codec.h"

#include <string.h>

#ifdef DHAC_HAVE_SODIUM
#include <sodium.h>
#endif
#ifdef DHAC_HAVE_LZ4
#include <lz4.h>
#endif

/* ---- big-endian helpers ------------------------------------------------ */

static void put_be16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)(v & 0xFF);
}

static uint16_t get_be16(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static void put_be64(uint8_t *p, uint64_t v)
{
	int i;

	for (i = 7; i >= 0; i--) {
		p[i] = (uint8_t)(v & 0xFF);
		v >>= 8;
	}
}

static uint64_t get_be64(const uint8_t *p)
{
	uint64_t v = 0;
	int i;

	for (i = 0; i < 8; i++) {
		v = (v << 8) | p[i];
	}
	return v;
}

/* ---- replay window ----------------------------------------------------- */

int dhac_sec_replay_check(const dhac_sec_peer_t *peer, uint64_t boot, uint64_t seq)
{
	uint64_t diff;

	if (!peer || !peer->active || boot > peer->boot) {
		return 1;   /* new session / sender rebooted */
	}
	if (boot < peer->boot) {
		return 0;   /* packet from a previous incarnation */
	}
	if (seq == 0) {
		return 0;
	}
	if (seq > peer->last_seq) {
		return 1;
	}
	diff = peer->last_seq - seq;
	if (diff >= DHAC_SEC_WINDOW) {
		return 0;   /* too old */
	}
	return ((peer->bitmap >> diff) & 1ULL) == 0;
}

static void replay_update(dhac_sec_peer_t *peer, uint64_t boot, uint64_t seq)
{
	uint64_t shift;

	if (!peer->active || boot > peer->boot) {
		peer->active = 1;
		peer->boot = boot;
		peer->last_seq = seq;
		peer->bitmap = 1ULL;
		return;
	}
	if (seq > peer->last_seq) {
		shift = seq - peer->last_seq;
		if (shift >= DHAC_SEC_WINDOW) {
			peer->bitmap = 1ULL;
		} else {
			peer->bitmap = (peer->bitmap << shift) | 1ULL;
		}
		peer->last_seq = seq;
	} else {
		peer->bitmap |= (1ULL << (peer->last_seq - seq));
	}
}

/* ---- lifecycle --------------------------------------------------------- */

void dhac_sec_ctx_init(dhac_sec_ctx_t *s)
{
	if (s) {
		memset(s, 0, sizeof(*s));
	}
}

int dhac_sec_profile_set_key(dhac_sec_profile_t *p, uint8_t channel,
							 uint8_t key_id, const uint8_t key[DHAC_SEC_KEY_LEN])
{
	if (!p || !key || channel >= DHAC_SEC_CHANNELS) {
		return DHAC_SEC_E_ARG;
	}
	p->channel = channel;
	p->key_id = key_id;
	memcpy(p->key, key, DHAC_SEC_KEY_LEN);
	return DHAC_SEC_OK;
}

int dhac_sec_profile_set_proto(dhac_sec_profile_t *p, uint8_t proto_ver)
{
	if (!p) {
		return DHAC_SEC_E_ARG;
	}
	p->proto_ver = proto_ver;
	return DHAC_SEC_OK;
}

int dhac_sec_profile_rotate(dhac_sec_profile_t *p, uint8_t new_key_id,
							const uint8_t new_key[DHAC_SEC_KEY_LEN])
{
	if (!p || !new_key) {
		return DHAC_SEC_E_ARG;
	}
	memcpy(p->prev_key, p->key, DHAC_SEC_KEY_LEN);
	p->prev_key_id = p->key_id;
	p->has_prev = 1;
	memcpy(p->key, new_key, DHAC_SEC_KEY_LEN);
	p->key_id = new_key_id;
	return DHAC_SEC_OK;
}

int dhac_sec_profile_set_boot(dhac_sec_profile_t *p, uint8_t self_id, uint64_t boot)
{
	if (!p || self_id >= DHAC_SEC_MAX_PEERS) {
		return DHAC_SEC_E_ARG;
	}
	p->self_id = self_id;
	p->boot = boot;
	return DHAC_SEC_OK;
}

/* ---- pack -------------------------------------------------------------- */

int dhac_sec_pack(dhac_sec_profile_t *p, uint8_t msg_type,
				  const uint8_t *plain, size_t plain_len,
				  uint64_t now_ms, uint8_t *out, size_t cap, size_t *out_len)
{
#ifdef DHAC_HAVE_SODIUM
	uint8_t buf[DHAC_SEC_MAX_PLAIN];
	uint8_t nonce[DHAC_SEC_NONCE_LEN];
	const size_t aead_off = DHAC_SEC_MUX_LEN;
	const size_t nonce_off = DHAC_SEC_MUX_LEN + DHAC_SEC_AEAD_HDR_LEN;
	const size_t ct_off = DHAC_SEC_MUX_LEN + DHAC_SEC_AEAD_HDR_LEN +
		DHAC_SEC_NONCE_LEN;
	size_t enc_len;
	uint8_t flags = 0;
	uint64_t seq;
	uint16_t payload_len;
	size_t total;
	unsigned long long clen = 0;

	if (!p || !plain || !out || !out_len || plain_len > 0xFFFFu) {
		return DHAC_SEC_E_ARG;
	}
	if ((size_t)DHAC_SEC_PAYLOAD_PREFIX + plain_len > sizeof(buf)) {
		return DHAC_SEC_E_OVERFLOW;
	}

	/* clear prefix: [ts(8)][flags(1)][orig_len(2)][codec] */
	put_be64(buf, now_ms);
	buf[8] = 0;
	put_be16(buf + 9, (uint16_t)plain_len);
	memcpy(buf + DHAC_SEC_PAYLOAD_PREFIX, plain, plain_len);
	enc_len = (size_t)DHAC_SEC_PAYLOAD_PREFIX + plain_len;

	/* compress only the codec bytes (ciphertext is incompressible) */
#ifdef DHAC_HAVE_LZ4
	if (plain_len >= 64) {
		int bound = LZ4_compressBound((int)plain_len);

		if (bound > 0 && (size_t)bound <= sizeof(buf) - DHAC_SEC_PAYLOAD_PREFIX) {
			uint8_t comp[DHAC_SEC_MAX_PLAIN];
			int cs = LZ4_compress_default((const char *)(buf + DHAC_SEC_PAYLOAD_PREFIX),
										  (char *)comp, (int)plain_len, bound);

			if (cs > 0 && (size_t)cs < plain_len) {
				memcpy(buf + DHAC_SEC_PAYLOAD_PREFIX, comp, (size_t)cs);
				enc_len = (size_t)DHAC_SEC_PAYLOAD_PREFIX + (size_t)cs;
				flags |= DHAC_SEC_FLAG_COMPRESSED;
			}
		}
	}
#endif
	buf[8] = flags;

	clen = enc_len + DHAC_SEC_TAG_LEN;
	total = ct_off + (size_t)clen;
	if (total > cap) {
		return DHAC_SEC_E_OVERFLOW;
	}

	payload_len = (uint16_t)(DHAC_SEC_AEAD_HDR_LEN + DHAC_SEC_NONCE_LEN + clen);
	dhac_mux_write(out, p->proto_ver, msg_type, payload_len);
	out[aead_off + 0] = p->key_id;
	out[aead_off + 1] = p->channel;
	out[aead_off + 2] = p->self_id;

	seq = ++p->tx_seq;
	memset(nonce, 0, sizeof(nonce));
	nonce[0] = p->self_id;
	put_be64(nonce + 1, p->boot);
	put_be64(nonce + 9, seq);
	memcpy(out + nonce_off, nonce, DHAC_SEC_NONCE_LEN);

	/* AAD = mux header + aead header (nonce_off bytes) */
	if (crypto_aead_xchacha20poly1305_ietf_encrypt(
			out + ct_off, &clen,
			buf, enc_len, out, (unsigned long long)nonce_off,
			NULL, nonce, p->key) != 0) {
		return DHAC_SEC_E_AUTH;
	}
	if (clen != enc_len + DHAC_SEC_TAG_LEN) {
		return DHAC_SEC_E_AUTH;
	}

	*out_len = ct_off + (size_t)clen;
	return DHAC_SEC_OK;
#else
	(void)p; (void)msg_type; (void)plain; (void)plain_len; (void)now_ms;
	(void)out; (void)cap; (void)out_len;
	return DHAC_SEC_E_UNAVAILABLE;
#endif
}

/* ---- unpack ------------------------------------------------------------ */

int dhac_sec_unpack(dhac_sec_profile_t *p, const uint8_t *in, size_t in_len,
					uint64_t now_ms, uint8_t *out, size_t cap,
					size_t *out_len, uint8_t *out_sender_id,
					uint8_t *out_msg_type)
{
#ifdef DHAC_HAVE_SODIUM
	const size_t nonce_off = DHAC_SEC_MUX_LEN + DHAC_SEC_AEAD_HDR_LEN;
	const size_t ct_off = DHAC_SEC_MUX_LEN + DHAC_SEC_AEAD_HDR_LEN +
		DHAC_SEC_NONCE_LEN;
	const uint8_t *nonce, *ct, *key, *finalp;
	size_t ct_len, finallen;
	uint8_t proto_ver, msg_type, flags, node;
	uint64_t boot, seq, ts;
	uint16_t orig, payload_len;
	uint8_t dec[DHAC_SEC_MAX_PLAIN];
	uint8_t dcomp[DHAC_SEC_MAX_PLAIN];
	unsigned long long dlen = 0;
	dhac_sec_peer_t *peer;
	int64_t diff;

	if (!p || !in || !out || !out_len) {
		return DHAC_SEC_E_ARG;
	}
	if (in_len < (size_t)DHAC_SEC_HDR_LEN + DHAC_SEC_NONCE_LEN +
		DHAC_SEC_TAG_LEN + DHAC_SEC_PAYLOAD_PREFIX) {
		return DHAC_SEC_E_SHORT;
	}
	if (dhac_mux_parse(in, in_len, &proto_ver, &msg_type, &payload_len) != 0) {
		return DHAC_SEC_E_MAGIC;
	}
	if (proto_ver != p->proto_ver) {
		return DHAC_SEC_E_VER;
	}
	/* domain separation: a packet from another channel is rejected outright */
	if (in[DHAC_SEC_MUX_LEN + 1] != p->channel) {
		return DHAC_SEC_E_CHANNEL;
	}

	node = in[DHAC_SEC_MUX_LEN + 2];
	if (node >= DHAC_SEC_MAX_PEERS) {
		return DHAC_SEC_E_NODE;
	}
	if (node == p->self_id) {
		return DHAC_SEC_E_NODE;
	}

	if (in[DHAC_SEC_MUX_LEN] == p->key_id) {
		key = p->key;
	} else if (p->has_prev && in[DHAC_SEC_MUX_LEN] == p->prev_key_id) {
		key = p->prev_key;
	} else {
		return DHAC_SEC_E_KEYID;
	}

	nonce = in + nonce_off;
	if (nonce[0] != node) {
		return DHAC_SEC_E_NODE;
	}
	boot = get_be64(nonce + 1);
	seq = get_be64(nonce + 9);

	peer = &p->peers[node];
	if (!dhac_sec_replay_check(peer, boot, seq)) {
		return DHAC_SEC_E_REPLAY;   /* advisory: cheap, before AEAD */
	}

	ct = in + ct_off;
	ct_len = in_len - ct_off;

	/* AAD = mux header + aead header (nonce_off bytes) */
	if (crypto_aead_xchacha20poly1305_ietf_decrypt(
			dec, &dlen, NULL, ct, ct_len, in, (unsigned long long)nonce_off,
			nonce, key) != 0) {
		return DHAC_SEC_E_AUTH;     /* forged/corrupt: no state change */
	}

	if (dlen < DHAC_SEC_PAYLOAD_PREFIX) {
		return DHAC_SEC_E_LEN;
	}
	finalp = dec;
	finallen = (size_t)dlen;
	flags = dec[8];

#ifdef DHAC_HAVE_LZ4
	if (flags & DHAC_SEC_FLAG_COMPRESSED) {
		int r;

		memcpy(dcomp, dec, DHAC_SEC_PAYLOAD_PREFIX);
		r = LZ4_decompress_safe((const char *)(dec + DHAC_SEC_PAYLOAD_PREFIX),
								(char *)(dcomp + DHAC_SEC_PAYLOAD_PREFIX),
								(int)(dlen - DHAC_SEC_PAYLOAD_PREFIX),
								(int)(sizeof(dcomp) - DHAC_SEC_PAYLOAD_PREFIX));
		if (r < 0) {
			return DHAC_SEC_E_DECOMPRESS;
		}
		finalp = dcomp;
		finallen = (size_t)DHAC_SEC_PAYLOAD_PREFIX + (size_t)r;
	}
#endif

	ts = get_be64(finalp);
	orig = get_be16(finalp + 9);
	if (finallen != (size_t)DHAC_SEC_PAYLOAD_PREFIX + (size_t)orig) {
		return DHAC_SEC_E_LEN;
	}
	if ((size_t)orig > cap) {
		return DHAC_SEC_E_OVERFLOW;
	}

	diff = (int64_t)now_ms - (int64_t)ts;
	if (diff > DHAC_SEC_MAX_JITTER_MS || diff < -DHAC_SEC_MAX_JITTER_MS) {
		return DHAC_SEC_E_STALE;
	}

	/* commit to the replay window only after authentication */
	replay_update(peer, boot, seq);

	memcpy(out, finalp + DHAC_SEC_PAYLOAD_PREFIX, orig);
	*out_len = orig;
	if (out_sender_id) {
		*out_sender_id = node;
	}
	if (out_msg_type) {
		*out_msg_type = msg_type;
	}
	return DHAC_SEC_OK;
#else
	(void)p; (void)in; (void)in_len; (void)now_ms;
	(void)out; (void)cap; (void)out_len; (void)out_sender_id; (void)out_msg_type;
	return DHAC_SEC_E_UNAVAILABLE;
#endif
}

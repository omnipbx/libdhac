/*
 * libdhac -- test_secure
 * Copyright (C) 2026, Filippov Anatoliy <error.email@mail.ru>
 *
 * Verifies the encrypted envelope over the mux header (dhac_secure):
 * round-trip, replay guard, key/channel domain separation, tamper detection,
 * boot restart, key rotation and the sliding window. Requires libsodium
 * (DHAC_HAVE_SODIUM); LZ4 optional.
 *
 * SPDX-License-Identifier: MPL-2.0
 */

#include "dhac_secure.h"
#include "dhac_codec.h"

#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
	if (!(cond)) { printf("FAIL: %s\n", msg); g_fail++; } \
	else { printf("ok:   %s\n", msg); } \
} while (0)

static void mkkey(uint8_t k[DHAC_SEC_KEY_LEN], uint8_t seed)
{
	int i;

	for (i = 0; i < DHAC_SEC_KEY_LEN; i++) {
		k[i] = (uint8_t)(seed + i);
	}
}

/* Configure a cluster profile: key, proto and boot. */
static void setup(dhac_sec_profile_t *p, uint8_t channel, uint8_t key_id,
				  const uint8_t *key, uint8_t self_id, uint64_t boot)
{
	memset(p, 0, sizeof(*p));
	dhac_sec_profile_set_key(p, channel, key_id, key);
	dhac_sec_profile_set_proto(p, DHAC_PROTO_V3_0);
	dhac_sec_profile_set_boot(p, self_id, boot);
}

int main(void)
{
	dhac_sec_profile_t A, B, C;
	uint8_t key1[DHAC_SEC_KEY_LEN], key2[DHAC_SEC_KEY_LEN];
	uint8_t pkt[DHAC_SEC_MAX_PLAIN], pkt2[DHAC_SEC_MAX_PLAIN];
	uint8_t out[DHAC_SEC_MAX_PLAIN];
	size_t len, olen;
	uint8_t sender = 0xFF, mtype = 0;
	const char *msg = "HELLO-CLUSTER-PULSE-PAYLOAD-1234567890";
	uint64_t now = 1700000000000ULL;

	mkkey(key1, 0x10);
	mkkey(key2, 0x99);

	setup(&A, DHAC_SEC_CHANNEL_CLUSTER, 1, key1, 1, 0x1122334455667788ULL);
	setup(&B, DHAC_SEC_CHANNEL_CLUSTER, 1, key1, 2, 0x8877665544332211ULL);
	setup(&C, DHAC_SEC_CHANNEL_CLUSTER, 1, key2, 3, 0xdeadbeefdeadbeefULL);
	CHECK(A.proto_ver == DHAC_PROTO_V3_0, "proto_ver set");

	/* ---- round-trip ---- */
	CHECK(dhac_sec_pack(&A, 0x01, (const uint8_t *)msg, strlen(msg) + 1, now,
						pkt, sizeof(pkt), &len) == DHAC_SEC_OK, "pack");
	CHECK(dhac_sec_unpack(&B, pkt, len, now, out, sizeof(out), &olen, &sender, &mtype) == DHAC_SEC_OK,
		  "unpack ok");
	CHECK(olen == strlen(msg) + 1 && memcmp(out, msg, olen) == 0, "payload round-trip");
	CHECK(sender == 1, "sender id decoded");
	CHECK(mtype == 0x01, "msg_type decoded");

	/* ---- replay of the very same datagram is rejected ---- */
	CHECK(dhac_sec_unpack(&B, pkt, len, now, out, sizeof(out), &olen, &sender, &mtype) == DHAC_SEC_E_REPLAY,
		  "exact replay rejected");

	/* ---- next seq accepted ---- */
	CHECK(dhac_sec_pack(&A, 0x01, (const uint8_t *)msg, strlen(msg) + 1, now,
						pkt, sizeof(pkt), &len) == DHAC_SEC_OK, "pack seq+1");
	CHECK(dhac_sec_unpack(&B, pkt, len, now, out, sizeof(out), &olen, &sender, &mtype) == DHAC_SEC_OK,
		  "seq+1 accepted");

	/* ---- wrong key ---- */
	CHECK(dhac_sec_pack(&A, 0x01, (const uint8_t *)msg, strlen(msg) + 1, now,
						pkt, sizeof(pkt), &len) == DHAC_SEC_OK, "pack for wrong-key test");
	CHECK(dhac_sec_unpack(&C, pkt, len, now, out, sizeof(out), &olen, &sender, &mtype) == DHAC_SEC_E_AUTH,
		  "wrong key -> AUTH");

	/* ---- wrong channel (domain separation) ---- */
	{
		dhac_sec_profile_t Bo;

		setup(&Bo, DHAC_SEC_CHANNEL_OBSERVER, 1, key1, 2, 0x8877665544332211ULL);
		CHECK(dhac_sec_unpack(&Bo, pkt, len, now, out, sizeof(out), &olen, &sender, &mtype)
			  == DHAC_SEC_E_CHANNEL, "wrong channel -> CHANNEL");
	}

	/* ---- wrong proto_ver (mux codec id) ---- */
	{
		dhac_sec_profile_t Bp;

		setup(&Bp, DHAC_SEC_CHANNEL_CLUSTER, 1, key1, 2, 0x8877665544332211ULL);
		dhac_sec_profile_set_proto(&Bp, DHAC_PROTO_V3_1);
		CHECK(dhac_sec_unpack(&Bp, pkt, len, now, out, sizeof(out), &olen, &sender, &mtype)
			  == DHAC_SEC_E_VER, "wrong proto_ver -> VER");
	}

	/* ---- tamper detection ---- */
	memcpy(pkt2, pkt, len);
	pkt2[DHAC_SEC_HDR_LEN + DHAC_SEC_NONCE_LEN + 2] ^= 0x40;
	CHECK(dhac_sec_unpack(&B, pkt2, len, now, out, sizeof(out), &olen, &sender, &mtype) == DHAC_SEC_E_AUTH,
		  "tampered ciphertext -> AUTH");

	/* ---- tamper the mux msg_type (authenticated via AAD) ---- */
	memcpy(pkt2, pkt, len);
	pkt2[3] ^= 0x01;
	CHECK(dhac_sec_unpack(&B, pkt2, len, now, out, sizeof(out), &olen, &sender, &mtype) == DHAC_SEC_E_AUTH,
		  "tampered mux header -> AUTH");

	/* ---- boot restart: a strictly larger boot epoch is a new session ---- */
	dhac_sec_profile_set_boot(&A, 1, 0x2200000000000000ULL);
	CHECK(dhac_sec_pack(&A, 0x01, (const uint8_t *)msg, strlen(msg) + 1, now,
						pkt, sizeof(pkt), &len) == DHAC_SEC_OK, "pack after restart");
	CHECK(dhac_sec_unpack(&B, pkt, len, now, out, sizeof(out), &olen, &sender, &mtype) == DHAC_SEC_OK,
		  "packet after sender restart accepted");

	/* ---- out-of-order within the window ---- */
	{
		uint8_t p1[DHAC_SEC_MAX_PLAIN], p2[DHAC_SEC_MAX_PLAIN], p3[DHAC_SEC_MAX_PLAIN];
		size_t l1, l2, l3;

		dhac_sec_profile_set_boot(&A, 1, 0x3300000000000000ULL);
		CHECK(dhac_sec_pack(&A, 0x01, (const uint8_t *)"x", 1, now, p1, sizeof(p1), &l1) == DHAC_SEC_OK, "oo pack 1");
		CHECK(dhac_sec_pack(&A, 0x01, (const uint8_t *)"y", 1, now, p2, sizeof(p2), &l2) == DHAC_SEC_OK, "oo pack 2");
		CHECK(dhac_sec_pack(&A, 0x01, (const uint8_t *)"z", 1, now, p3, sizeof(p3), &l3) == DHAC_SEC_OK, "oo pack 3");

		/* deliver 3, then 2, then 1 (reorder) */
		CHECK(dhac_sec_unpack(&B, p3, l3, now, out, sizeof(out), &olen, &sender, &mtype) == DHAC_SEC_OK, "deliver seq3");
		CHECK(dhac_sec_unpack(&B, p2, l2, now, out, sizeof(out), &olen, &sender, &mtype) == DHAC_SEC_OK, "deliver seq2 (older, in window)");
		CHECK(dhac_sec_unpack(&B, p1, l1, now, out, sizeof(out), &olen, &sender, &mtype) == DHAC_SEC_OK, "deliver seq1 (older, in window)");
		CHECK(dhac_sec_unpack(&B, p2, l2, now, out, sizeof(out), &olen, &sender, &mtype) == DHAC_SEC_E_REPLAY, "seq2 replay rejected");
	}

	/* ---- key rotation: previous key still accepted ---- */
	{
		dhac_sec_profile_t R;

		setup(&R, DHAC_SEC_CHANNEL_CLUSTER, 1, key1, 4, 0x0102030405060708ULL);
		CHECK(dhac_sec_profile_rotate(&R, 2, key2) == DHAC_SEC_OK, "rotate receiver to key2");

		/* sender still on key1 (key_id 1) */
		dhac_sec_profile_set_boot(&A, 1, 0x4400000000000000ULL);
		CHECK(dhac_sec_pack(&A, 0x01, (const uint8_t *)msg, strlen(msg) + 1, now,
							pkt, sizeof(pkt), &len) == DHAC_SEC_OK, "pack with prev key");
		CHECK(dhac_sec_unpack(&R, pkt, len, now, out, sizeof(out), &olen, &sender, &mtype) == DHAC_SEC_OK,
			  "prev key accepted during rotation");

		/* sender rotates to key2 -> current key */
		CHECK(dhac_sec_profile_rotate(&A, 2, key2) == DHAC_SEC_OK, "rotate sender to key2");
		CHECK(dhac_sec_pack(&A, 0x01, (const uint8_t *)msg, strlen(msg) + 1, now,
							pkt, sizeof(pkt), &len) == DHAC_SEC_OK, "pack with current key");
		CHECK(dhac_sec_unpack(&R, pkt, len, now, out, sizeof(out), &olen, &sender, &mtype) == DHAC_SEC_OK,
			  "current key accepted");
	}

	/* ---- staleness (fresh receiver on the current key) ---- */
	{
		dhac_sec_profile_t S;

		setup(&S, DHAC_SEC_CHANNEL_CLUSTER, 2, key2, 5, 0x0101010101010101ULL);
		dhac_sec_profile_set_boot(&A, 1, 0x5500000000000000ULL);
		CHECK(dhac_sec_pack(&A, 0x01, (const uint8_t *)msg, strlen(msg) + 1, now,
							pkt, sizeof(pkt), &len) == DHAC_SEC_OK, "pack for staleness");
		CHECK(dhac_sec_unpack(&S, pkt, len, now + DHAC_SEC_MAX_JITTER_MS + 1,
							  out, sizeof(out), &olen, &sender, &mtype) == DHAC_SEC_E_STALE,
			  "stale packet rejected");
	}

	printf("\n%s\n", g_fail ? "FAILURES" : "ALL PASSED");
	return g_fail ? 1 : 0;
}

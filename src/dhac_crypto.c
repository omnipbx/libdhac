/*
 * libdhac -- Deterministic High Availability Cluster
 * Copyright (C) 2026, Filippov Anatoliy <error.email@mail.ru>
 *
 * dhac_crypto.c -- self-contained SHA-256 / HMAC-SHA256
 *
 * Minimal, dependency-free implementation used for heartbeat authentication.
 * Based on the public-domain SHA-256 reference algorithm (FIPS 180-4).
 *
 * Contributor(s):
 * Filippov Anatoliy <error.email@mail.ru>
 *
 * SPDX-License-Identifier: MPL-2.0
 */

#include "dhac_crypto.h"

#include <string.h>

#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define CH(x, y, z) (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define BSIG0(x) (ROTR(x, 2) ^ ROTR(x, 13) ^ ROTR(x, 22))
#define BSIG1(x) (ROTR(x, 6) ^ ROTR(x, 11) ^ ROTR(x, 25))
#define SSIG0(x) (ROTR(x, 7) ^ ROTR(x, 18) ^ ((x) >> 3))
#define SSIG1(x) (ROTR(x, 17) ^ ROTR(x, 19) ^ ((x) >> 10))

static const uint32_t dhac_k[64] = {
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
	0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
	0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
	0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
	0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
	0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
	0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
	0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
	0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

typedef struct {
	uint32_t state[8];
	uint64_t bitlen;
	uint8_t data[64];
	size_t datalen;
} dhac_sha256_ctx;

static void dhac_sha256_transform(dhac_sha256_ctx *ctx, const uint8_t data[64])
{
	uint32_t m[64];
	uint32_t a, b, c, d, e, f, g, h;
	uint32_t t1, t2;
	int i;

	for (i = 0; i < 16; i++) {
		m[i] = ((uint32_t)data[i * 4] << 24) |
			((uint32_t)data[i * 4 + 1] << 16) |
			((uint32_t)data[i * 4 + 2] << 8) |
			((uint32_t)data[i * 4 + 3]);
	}
	for (i = 16; i < 64; i++) {
		m[i] = SSIG1(m[i - 2]) + m[i - 7] + SSIG0(m[i - 15]) + m[i - 16];
	}

	a = ctx->state[0];
	b = ctx->state[1];
	c = ctx->state[2];
	d = ctx->state[3];
	e = ctx->state[4];
	f = ctx->state[5];
	g = ctx->state[6];
	h = ctx->state[7];

	for (i = 0; i < 64; i++) {
		t1 = h + BSIG1(e) + CH(e, f, g) + dhac_k[i] + m[i];
		t2 = BSIG0(a) + MAJ(a, b, c);
		h = g;
		g = f;
		f = e;
		e = d + t1;
		d = c;
		c = b;
		b = a;
		a = t1 + t2;
	}

	ctx->state[0] += a;
	ctx->state[1] += b;
	ctx->state[2] += c;
	ctx->state[3] += d;
	ctx->state[4] += e;
	ctx->state[5] += f;
	ctx->state[6] += g;
	ctx->state[7] += h;
}

static void dhac_sha256_init(dhac_sha256_ctx *ctx)
{
	ctx->datalen = 0;
	ctx->bitlen = 0;
	ctx->state[0] = 0x6a09e667;
	ctx->state[1] = 0xbb67ae85;
	ctx->state[2] = 0x3c6ef372;
	ctx->state[3] = 0xa54ff53a;
	ctx->state[4] = 0x510e527f;
	ctx->state[5] = 0x9b05688c;
	ctx->state[6] = 0x1f83d9ab;
	ctx->state[7] = 0x5be0cd19;
}

static void dhac_sha256_update(dhac_sha256_ctx *ctx, const uint8_t *data, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++) {
		ctx->data[ctx->datalen++] = data[i];
		if (ctx->datalen == 64) {
			dhac_sha256_transform(ctx, ctx->data);
			ctx->bitlen += 512;
			ctx->datalen = 0;
		}
	}
}

static void dhac_sha256_final(dhac_sha256_ctx *ctx, uint8_t *hash)
{
	size_t i = ctx->datalen;

	/* pad to 56 mod 64 */
	ctx->data[i++] = 0x80;
	if (i > 56) {
		while (i < 64) {
			ctx->data[i++] = 0x00;
		}
		dhac_sha256_transform(ctx, ctx->data);
		i = 0;
	}
	while (i < 56) {
		ctx->data[i++] = 0x00;
	}

	ctx->bitlen += (uint64_t)ctx->datalen * 8;
	for (i = 0; i < 8; i++) {
		ctx->data[63 - i] = (uint8_t)(ctx->bitlen >> (i * 8));
	}
	dhac_sha256_transform(ctx, ctx->data);

	for (i = 0; i < 4; i++) {
		int j;
		for (j = 0; j < 8; j++) {
			hash[i + j * 4] = (uint8_t)(ctx->state[j] >> (24 - i * 8));
		}
	}
}

void dhac_sha256(const uint8_t *data, size_t len, uint8_t out[DHAC_SHA256_LEN])
{
	dhac_sha256_ctx ctx;
	dhac_sha256_init(&ctx);
	dhac_sha256_update(&ctx, data, len);
	dhac_sha256_final(&ctx, out);
}

void dhac_hmac_sha256(const uint8_t *key, size_t key_len,
					  const uint8_t *data, size_t data_len,
					  uint8_t out[DHAC_SHA256_LEN])
{
	uint8_t k[64];
	uint8_t ipad[64];
	uint8_t opad[64];
	uint8_t inner[DHAC_SHA256_LEN];
	dhac_sha256_ctx ctx;
	size_t i;

	memset(k, 0, sizeof(k));
	if (key_len > sizeof(k)) {
		dhac_sha256(key, key_len, k);
	} else {
		memcpy(k, key, key_len);
	}

	for (i = 0; i < sizeof(k); i++) {
		ipad[i] = k[i] ^ 0x36;
		opad[i] = k[i] ^ 0x5c;
	}

	dhac_sha256_init(&ctx);
	dhac_sha256_update(&ctx, ipad, sizeof(ipad));
	dhac_sha256_update(&ctx, data, data_len);
	dhac_sha256_final(&ctx, inner);

	dhac_sha256_init(&ctx);
	dhac_sha256_update(&ctx, opad, sizeof(opad));
	dhac_sha256_update(&ctx, inner, sizeof(inner));
	dhac_sha256_final(&ctx, out);

	/* wipe intermediate key material */
	memset(k, 0, sizeof(k));
	memset(ipad, 0, sizeof(ipad));
	memset(opad, 0, sizeof(opad));
	memset(inner, 0, sizeof(inner));
}

void dhac_hex_encode(const uint8_t *in, size_t len, char *out)
{
	static const char hex[] = "0123456789abcdef";
	size_t i;

	for (i = 0; i < len; i++) {
		out[i * 2] = hex[in[i] >> 4];
		out[i * 2 + 1] = hex[in[i] & 0x0f];
	}
	out[len * 2] = '\0';
}

static int dhac_hex_val(char c)
{
	if (c >= '0' && c <= '9') {
		return c - '0';
	}
	if (c >= 'a' && c <= 'f') {
		return c - 'a' + 10;
	}
	if (c >= 'A' && c <= 'F') {
		return c - 'A' + 10;
	}
	return -1;
}

int dhac_hex_decode(const char *in, uint8_t *out, size_t out_len)
{
	size_t len, i;

	if (!in || !out) {
		return -1;
	}
	len = strlen(in);
	if (len % 2 != 0 || len / 2 > out_len) {
		return -1;
	}
	for (i = 0; i < len / 2; i++) {
		int hi = dhac_hex_val(in[i * 2]);
		int lo = dhac_hex_val(in[i * 2 + 1]);
		if (hi < 0 || lo < 0) {
			return -1;
		}
		out[i] = (uint8_t)((hi << 4) | lo);
	}
	return (int)(len / 2);
}

int dhac_ct_memcmp(const void *a, const void *b, size_t len)
{
	const uint8_t *pa = (const uint8_t *)a;
	const uint8_t *pb = (const uint8_t *)b;
	uint8_t diff = 0;
	size_t i;

	for (i = 0; i < len; i++) {
		diff |= (uint8_t)(pa[i] ^ pb[i]);
	}
	return diff == 0 ? 0 : 1;
}

/*
 * libdhac -- Deterministic High Availability Cluster
 * Copyright (C) 2026, Filippov Anatoliy <error.email@mail.ru>
 *
 * dhac_crypto.h -- self-contained SHA-256 / HMAC-SHA256
 *
 * No external dependency (OpenSSL may not be available in every build):
 * used to authenticate heartbeat pulses and to derive the per-group key
 * from the security key + group name. Pure C99 + libc only.
 *
 * Contributor(s):
 * Filippov Anatoliy <error.email@mail.ru>
 *
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _DHAC_CRYPTO_H_
#define _DHAC_CRYPTO_H_

#include <stdint.h>
#include <stddef.h>

#define DHAC_SHA256_LEN 32
#define DHAC_SHA256_HEX_LEN (DHAC_SHA256_LEN * 2 + 1)

/* SHA-256 of arbitrary data */
void dhac_sha256(const uint8_t *data, size_t len, uint8_t out[DHAC_SHA256_LEN]);

/* HMAC-SHA256 */
void dhac_hmac_sha256(const uint8_t *key, size_t key_len,
					  const uint8_t *data, size_t data_len,
					  uint8_t out[DHAC_SHA256_LEN]);

/* lower-case hex helpers: out must be at least 2*len+1 bytes */
void dhac_hex_encode(const uint8_t *in, size_t len, char *out);
/* returns number of decoded bytes or -1 on bad input */
int dhac_hex_decode(const char *in, uint8_t *out, size_t out_len);

/* Constant-time comparison of two equal-length buffers (0 = equal) */
int dhac_ct_memcmp(const void *a, const void *b, size_t len);

#endif /* _DHAC_CRYPTO_H_ */

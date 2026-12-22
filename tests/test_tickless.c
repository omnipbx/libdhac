/*
 * libdhac -- test_tickless
 * Copyright (C) 2026, Filippov Anatoliy <error.email@mail.ru>
 *
 * Verifies the tickless scheduling API (dhac_engine_next_deadline /
 * dhac_engine_tick_until) and the edge-triggered observer telemetry:
 *   - an idle OBSERVER reports UINT64_MAX (the host may sleep);
 *   - after a packet the next deadline is last_seen + interval*dead_misses;
 *   - an idle tick before the deadline fires no telemetry;
 *   - reaching the deadline flips availability and fires exactly once;
 *   - MEMBER deadlines are capped at one tick_interval.
 *
 * Contributor(s):
 * Filippov Anatoliy <error.email@mail.ru>
 *
 * SPDX-License-Identifier: MPL-2.0
 */

#include "dhac.h"
#include "dhac_wire.h"
#include "dhac_crypto.h"

#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
	if (!(cond)) { printf("FAIL: %s\n", msg); g_fail++; } \
	else { printf("ok:   %s\n", msg); } \
} while (0)

static int g_calls = 0;
static int g_last_avail = -1;

static void on_telemetry(void *ud, const char *uuid, uint32_t id,
						 dhac_state_t role, int is_available, uint64_t age,
						 uint8_t flags, uint8_t setid, uint32_t interval,
						 const dhac_metrics_t *m, const dhac_endpoint_t *eps,
						 int ep_count)
{
	(void)ud; (void)uuid; (void)id; (void)role; (void)age; (void)flags;
	(void)setid; (void)interval; (void)m; (void)eps; (void)ep_count;
	g_calls++;
	g_last_avail = is_available ? 1 : 0;
}

/* A MEMBER needs a send_udp callback even though this test never sends. */
static int stub_send(void *ud, int channel, const char *dst_ip,
					 uint16_t dst_port, const uint8_t *buf, size_t len)
{
	(void)ud; (void)channel; (void)dst_ip; (void)dst_port; (void)buf; (void)len;
	return 0;
}

int main(void)
{
	dhac_config_t cfg;
	dhac_callbacks_t cbs;
	dhac_ctx_t *ctx;
	char err[256];
	uint8_t key[32];
	uint8_t pkt[DHAC_PULSE_MAX_LEN];
	dhac_pulse_fields_t f;
	size_t len;
	uint64_t dl;

	/* ---- OBSERVER: fully tickless ---- */
	dhac_config_init_defaults(&cfg);
	cfg.node_mode = DHAC_NODE_OBSERVER;
	strcpy(cfg.self_uuid, "01a06698-e948-7cae-a40c-7889ba0001ff");
	strcpy(cfg.group_name, "g");
	cfg.observer.enabled = 0;
	cfg.observer.listen_only = 1;
	cfg.observer.port = 4097;
	cfg.observer.dead_misses = 3;
	cfg.observer.recover_pulses = 1;
	cfg.observer.interval_ms = 1000;
	strcpy(cfg.observer.security_key, "k");
	cfg.member_count = 0;

	memset(&cbs, 0, sizeof(cbs));
	cbs.on_peer_telemetry = on_telemetry;

	ctx = dhac_ctx_create(&cfg, &cbs, NULL, err, sizeof(err));
	CHECK(ctx != NULL, "OBSERVER context created");
	if (!ctx) {
		printf("  err: %s\n", err);
		return 1;
	}

	CHECK(dhac_engine_next_deadline(ctx) == UINT64_MAX,
		  "idle OBSERVER deadline is UINT64_MAX");

	/* observer key = SHA256("k|g|observer") */
	{
		const char *mat = "k|g|observer";

		dhac_sha256((const uint8_t *)mat, strlen(mat), key);
	}

	memset(&f, 0, sizeof(f));
	f.msg_type = DHAC_MSG_OBSERVER_STATE;
	f.group_id = dhac_crc16_ccitt("g");
	f.node_id = 0x11223344u;
	f.boot_id = 1;
	f.seq = 1;
	f.ts = 1000;
	f.role = DHAC_STATE_MASTER;

	CHECK(dhac_pulse_encode(pkt, sizeof(pkt), &f, NULL, 0, key, sizeof(key),
							&len) == 0, "encode OBSERVER_STATE");

	g_calls = 0;
	CHECK(dhac_engine_on_packet(ctx, 1, pkt, len, "10.0.0.1", 4096, 1000, 1000)
		  == DHAC_PKT_ACCEPTED, "observer accepts packet");
	CHECK(g_calls == 1, "edge: packet fires telemetry exactly once");
	CHECK(g_last_avail == 1, "peer available after recover_pulses=1");

	dl = dhac_engine_next_deadline(ctx);
	CHECK(dl == 4000, "deadline = last_seen + interval*dead_misses");

	g_calls = 0;
	dl = dhac_engine_tick_until(ctx, 2500, 2500);
	CHECK(dl == 4000, "idle tick before deadline returns the same deadline");
	CHECK(g_calls == 0, "idle tick fires no telemetry");

	g_calls = 0;
	dl = dhac_engine_tick_until(ctx, 4000, 4000);
	CHECK(dl == UINT64_MAX, "after expiry with no available peers -> UINT64_MAX");
	CHECK(g_calls == 1, "expiry fires telemetry exactly once");
	CHECK(g_last_avail == 0, "peer marked unavailable at the deadline");

	dhac_ctx_destroy(ctx);

	/* ---- MEMBER: periodic behaviour preserved via the cap ---- */
	dhac_config_init_defaults(&cfg);
	cfg.node_mode = DHAC_NODE_MEMBER;
	strcpy(cfg.self_uuid, "01a06698-e948-7cae-a40c-7889ba000200");
	strcpy(cfg.group_name, "g");
	strcpy(cfg.self_ip, "10.0.0.9");
	cfg.tick_interval = 500;
	cfg.heartbeat_interval = 1000;
	strcpy(cfg.security_key, "k");
	cfg.member_count = 1;
	strcpy(cfg.members[0].node_uuid, cfg.self_uuid);
	strcpy(cfg.members[0].node_ip, "10.0.0.9");

	memset(&cbs, 0, sizeof(cbs));
	cbs.send_udp = stub_send;

	ctx = dhac_ctx_create(&cfg, &cbs, NULL, err, sizeof(err));
	CHECK(ctx != NULL, "MEMBER context created");
	if (!ctx) {
		printf("  err: %s\n", err);
		return 1;
	}

	dhac_engine_tick(ctx, 1000, 1000);
	dl = dhac_engine_next_deadline(ctx);
	CHECK(dl != UINT64_MAX, "MEMBER deadline is never idle");
	CHECK(dl <= 1500, "MEMBER deadline capped at now + tick_interval");
	dhac_ctx_destroy(ctx);

	printf("\n%s\n", g_fail ? "FAILURES" : "ALL PASSED");
	return g_fail ? 1 : 0;
}

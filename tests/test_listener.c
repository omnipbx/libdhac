/*
 * libdhac -- test_listener
 * Copyright (C) 2026, Filippov Anatoliy <error.email@mail.ru>
 *
 * Verifies the listen-only observer mode used by the Kamailio/balancer side
 * when FreeSWITCH enables its <proxy> profile:
 *   - a pure listener creates a context WITHOUT a send_udp callback;
 *   - it decodes OBSERVER_STATE and marks the peer available after
 *     recover_pulses;
 *   - a foreign group_id is dropped (pre-filter);
 *   - a MEMBER without send_udp is rejected.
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

static int g_seen, g_avail, g_last_avail = -1;

static void on_telemetry(void *ud, const char *uuid, uint32_t id,
						 dhac_state_t role, int is_available, uint64_t age,
						 uint8_t flags, uint8_t setid, uint32_t interval,
						 const dhac_metrics_t *m, const dhac_endpoint_t *eps,
						 int ep_count)
{
	(void)ud; (void)uuid; (void)id; (void)role; (void)age; (void)flags;
	(void)setid; (void)interval; (void)m; (void)eps; (void)ep_count;
	g_seen++;
	g_last_avail = is_available ? 1 : 0;
	if (is_available) {
		g_avail = 1;
	}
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
	int i;

	dhac_config_init_defaults(&cfg);
	cfg.node_mode = DHAC_NODE_OBSERVER;
	strcpy(cfg.self_uuid, "01a06698-e948-7cae-a40c-7889ba0001ff");
	strcpy(cfg.group_name, "g");
	cfg.observer.enabled = 0;
	cfg.observer.listen_only = 1;
	cfg.observer.port = 4097;
	cfg.observer.dead_misses = 3;
	cfg.observer.recover_pulses = 2;
	cfg.observer.interval_ms = 1000;
	strcpy(cfg.observer.security_key, "k");
	cfg.member_count = 0;

	memset(&cbs, 0, sizeof(cbs));
	cbs.on_peer_telemetry = on_telemetry;
	/* send_udp intentionally NULL: a pure listener does not send. */

	ctx = dhac_ctx_create(&cfg, &cbs, NULL, err, sizeof(err));
	CHECK(ctx != NULL, "OBSERVER context created without send_udp");
	if (!ctx) {
		printf("  err: %s\n", err);
		return 1;
	}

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

	/*
	 * Each pulse must carry a fresh seq: the listener applies a replay guard
	 * (boot_id, seq), so two distinct packets are needed to reach
	 * recover_pulses = 2. The packet ts tracks the local wall clock (NTP-synced
	 * peers), otherwise the skew guard would drop it.
	 */
	for (i = 0; i < 2; i++) {
		f.seq = (uint32_t)(i + 1);
		CHECK(dhac_pulse_encode(pkt, sizeof(pkt), &f, NULL, 0, key, sizeof(key),
								&len) == 0, "encode OBSERVER_STATE for the listener");
		CHECK(dhac_engine_on_packet(ctx, 1, pkt, len, "10.0.0.1", 4096,
									1000, 1000) == DHAC_PKT_ACCEPTED,
			  "listener accepts OBSERVER_STATE");
	}
	dhac_engine_tick(ctx, 1000, 1000);
	CHECK(g_seen >= 1, "listener emitted telemetry");
	CHECK(g_avail == 1, "peer marked available after recover_pulses");

	/* foreign group_id -> dropped by the pre-filter */
	{
		dhac_pulse_fields_t f2 = f;

		f2.group_id = (uint16_t)(f.group_id ^ 0x00FFu);
		f2.seq = 2;
		dhac_pulse_encode(pkt, sizeof(pkt), &f2, NULL, 0, key, sizeof(key), &len);
		CHECK(dhac_engine_on_packet(ctx, 1, pkt, len, "10.0.0.1", 4096,
									2000, 2000) == DHAC_PKT_DROP_GROUP,
			  "foreign group_id dropped (pre-filter)");
	}

	/*
	 * Hysteresis: after dead_misses intervals without a packet the subscriber
	 * must be reported unavailable; recovery then needs recover_pulses again
	 * (a single packet is not enough).
	 */
	{
		uint64_t t = 1000 + (uint64_t)cfg.observer.interval_ms * 3 + 100;

		dhac_engine_tick(ctx, t, t);
		CHECK(g_last_avail == 0,
			  "peer marked unavailable after dead_misses intervals");

		f.seq = 10;
		f.ts = t;
		dhac_pulse_encode(pkt, sizeof(pkt), &f, NULL, 0, key, sizeof(key), &len);
		dhac_engine_on_packet(ctx, 1, pkt, len, "10.0.0.1", 4096, t, t);
		dhac_engine_tick(ctx, t, t);
		CHECK(g_last_avail == 0,
			  "single packet does not restore availability (hysteresis)");

		f.seq = 11;
		f.ts = t;
		dhac_pulse_encode(pkt, sizeof(pkt), &f, NULL, 0, key, sizeof(key), &len);
		dhac_engine_on_packet(ctx, 1, pkt, len, "10.0.0.1", 4096, t, t);
		dhac_engine_tick(ctx, t, t);
		CHECK(g_last_avail == 1,
			  "availability restored after recover_pulses");
	}

	/* a MEMBER without send_udp must be rejected */
	{
		dhac_config_t c2 = cfg;

		c2.node_mode = DHAC_NODE_MEMBER;
		c2.observer.listen_only = 0;
		c2.member_count = 1;
		strcpy(c2.members[0].node_uuid, cfg.self_uuid);
		strcpy(c2.members[0].node_ip, "10.0.0.1");
		CHECK(dhac_ctx_create(&c2, &cbs, NULL, err, sizeof(err)) == NULL,
			  "MEMBER without send_udp is rejected");
	}

	dhac_ctx_destroy(ctx);

	printf("\n%s\n", g_fail ? "FAILURES" : "ALL PASSED");
	return g_fail ? 1 : 0;
}

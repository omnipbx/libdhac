/*
 * libdhac -- test_cluster_sim
 * Copyright (C) 2026, Filippov Anatoliy <error.email@mail.ru>
 *
 * In-memory cluster simulator: 8 MEMBER nodes + 1 OBSERVER node in a single
 * process, with a virtual network and a virtual clock. Exercises:
 *   - cold start -> 6 MASTER + 2 SLAVE
 *   - outgoing pulse stall on one node -> SUSPECT -> recovery (event A shape)
 *   - MASTER failure -> DEAD -> promotion (masters restored)
 *   - observer hysteresis (dead_misses / recover_pulses)
 *
 * White-box: includes the private header to inspect the peer tables.
 *
 * Contributor(s):
 * Filippov Anatoliy <error.email@mail.ru>
 *
 * SPDX-License-Identifier: MPL-2.0
 */

#include "dhac_internal.h"

#include <stdio.h>
#include <string.h>

#define NMEM 8
#define OBS  8
#define NTOT 9

static const char *g_uuid[NTOT] = {
	"01a06698-e948-7cae-a40c-7889ba000101",
	"01a06698-e948-7cae-a40c-7889ba000102",
	"01a06698-e948-7cae-a40c-7889ba000103",
	"01a06698-e948-7cae-a40c-7889ba000104",
	"01a06698-e948-7cae-a40c-7889ba000105",
	"01a06698-e948-7cae-a40c-7889ba000106",
	"01a06698-e948-7cae-a40c-7889ba000107",
	"01a06698-e948-7cae-a40c-7889ba000108",
	"01a06698-e948-7cae-a40c-7889ba0001ff"
};
static const char *g_ip[NTOT] = {
	"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4",
	"10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.8",
	"10.0.0.9"
};

struct node_info { int idx; };

static dhac_ctx_t *g_ctx[NTOT];
static struct node_info g_info[NTOT];
static int g_paused[NTOT];
static uint64_t g_now;
/* when set, deliver_all() reports this as the packet source address instead of
 * the sender's configured node-ip (to exercise the ip_mismatch path) */
static const char *g_src_override = NULL;

#define QCAP (NTOT * NTOT * 8)
/* the virtual wire carries sealed datagrams, larger than a plaintext pulse */
typedef struct { int src, dst, channel; size_t len; uint8_t buf[DHAC_SEC_WIRE_MAX]; } pkt_t;
static pkt_t g_q[QCAP];
static int g_qn;

static uint32_t g_node_id[NTOT];
static int g_obs_avail[NTOT];
static int g_obs_seen[NTOT];

/* failover (session-transfer) capture */
static int g_failover_seen = 0;
static int g_failover_single = 0;
static char g_failover_single_uuid[64];

static int g_fail = 0;
#define CHECK(cond, msg) do { \
	if (!(cond)) { printf("FAIL: %s\n", msg); g_fail++; } \
	else { printf("ok:   %s\n", msg); } \
} while (0)

/* ---- virtual network --------------------------------------------------- */

static int cb_send(void *ud, int channel, const char *ip, uint16_t port,
				   const uint8_t *buf, size_t len)
{
	struct node_info *ni = ud;
	int d = -1, i;

	(void)port;
	if (g_paused[ni->idx]) {
		return 0;   /* outgoing stall: nothing leaves the node */
	}
	for (i = 0; i < NTOT; i++) {
		if (!strcmp(g_ip[i], ip)) {
			d = i;
			break;
		}
	}
	if (d < 0 || g_qn >= QCAP) {
		return 0;
	}
	g_q[g_qn].src = ni->idx;
	g_q[g_qn].dst = d;
	g_q[g_qn].channel = channel;
	g_q[g_qn].len = len;
	memcpy(g_q[g_qn].buf, buf, len);
	g_qn++;
	return 0;
}

static void cb_log(void *ud, dhac_log_level_t level, const char *msg)
{
	(void)ud;
	if (level >= DHAC_LOG_WARNING) {
		/* keep the test output quiet unless something is wrong */
	}
	(void)msg;
}

static void cb_metrics(void *ud, dhac_metrics_t *m)
{
	(void)ud;
	m->cpu_idle_pct = 80;
	m->capacity_limit = 1000;
	m->load_units = 100;
	m->has_load_units = 1;
}

static int cb_endpoints(void *ud, dhac_endpoint_t *eps, int max)
{
	(void)ud;
	if (max < 1) {
		return 0;
	}
	strcpy(eps[0].name, "internal");
	strcpy(eps[0].uri, "sip:10.0.0.1:5060");
	strcpy(eps[0].bind_uri, "sip:mod_sofia@10.0.0.1:5060");
	strcpy(eps[0].ws_uri, "sip:mod_sofia@10.0.0.1:5066");
	strcpy(eps[0].wss_uri, "sips:mod_sofia@10.0.0.1:7443");
	return 1;
}

static void cb_event(void *ud, const dhac_event_t *ev)
{
	(void)ud;
	(void)ev;
}

static void cb_failover(void *ud, const char *dead_uuid,
						const dhac_redist_result_t *r)
{
	(void)ud;
	(void)dead_uuid;
	if (!r) {
		return;
	}
	g_failover_seen++;
	if (r->single) {
		g_failover_single++;
		if (r->single_uuid[0]) {
			strncpy(g_failover_single_uuid, r->single_uuid,
					sizeof(g_failover_single_uuid) - 1);
			g_failover_single_uuid[sizeof(g_failover_single_uuid) - 1] = '\0';
		}
	}
}

static void cb_telemetry(void *ud, const char *uuid, uint32_t peer_id,
						 dhac_state_t role, int is_available,
						 uint64_t age, uint8_t flags, uint8_t setid,
						 uint32_t interval, const dhac_metrics_t *m,
						 const dhac_endpoint_t *eps, int ep_count)
{
	int i;

	(void)ud; (void)uuid; (void)role; (void)age; (void)flags; (void)setid;
	(void)interval; (void)m; (void)eps; (void)ep_count;
	for (i = 0; i < NTOT; i++) {
		if (g_node_id[i] == peer_id) {
			g_obs_seen[i] = 1;
			g_obs_avail[i] = is_available;
			break;
		}
	}
}

/* ---- configuration ----------------------------------------------------- */

/*
 * Monotonic boot nonce: the encrypted envelope treats a strictly greater
 * sender boot as a real restart, so every (re)created context must get a
 * nonce larger than any previous one. A process-wide counter models the
 * persisted source a real host supplies.
 */
static uint64_t g_boot_nonce;

static void fill_member_cfg(dhac_config_t *c, int idx)
{
	int k;

	dhac_config_init_defaults(c);
	c->node_mode = DHAC_NODE_MEMBER;
	strcpy(c->self_uuid, g_uuid[idx]);
	strcpy(c->self_ip, g_ip[idx]);
	strcpy(c->group_name, "testgrp");
	strcpy(c->security_key, "seckey");
	c->boot_nonce = ++g_boot_nonce;

	c->desired_masters = 6;
	c->min_slaves = 2;
	c->heartbeat_interval = 1000;
	c->failure_threshold = 3000;
	c->probe_count = 3;
	c->probe_interval = 500;
	c->tick_interval = 500;
	c->session_interval = 5;

	c->observer.enabled = 1;
	c->observer.port = 4097;
	c->observer.interval_ms = 1000;
	c->observer.setid = 1;
	c->observer.dead_misses = 3;
	c->observer.recover_pulses = 2;
	strcpy(c->observer.security_key, "obskey");
	strcpy(c->observer.targets[0].node_ip, g_ip[OBS]);
	c->observer.targets[0].port = 4097;
	c->observer.target_count = 1;

	c->member_count = NMEM;
	for (k = 0; k < NMEM; k++) {
		strcpy(c->members[k].node_uuid, g_uuid[k]);
		strcpy(c->members[k].node_ip, g_ip[k]);
	}
}

static void fill_observer_cfg(dhac_config_t *c)
{
	dhac_config_init_defaults(c);
	c->node_mode = DHAC_NODE_OBSERVER;
	strcpy(c->self_uuid, g_uuid[OBS]);
	strcpy(c->self_ip, g_ip[OBS]);
	strcpy(c->group_name, "testgrp");
	c->boot_nonce = ++g_boot_nonce;
	c->observer.enabled = 1;
	c->observer.port = 4097;
	c->observer.interval_ms = 1000;
	c->observer.dead_misses = 3;
	c->observer.recover_pulses = 2;
	strcpy(c->observer.security_key, "obskey");
	c->member_count = 0;
}

/* ---- engine driving ---------------------------------------------------- */

static void deliver_all(void)
{
	int k;

	for (k = 0; k < g_qn; k++) {
		pkt_t *p = &g_q[k];

		dhac_engine_on_packet(g_ctx[p->dst], p->channel, p->buf, p->len,
							  g_src_override ? g_src_override : g_ip[p->src],
							  4096, g_now, g_now);
	}
	g_qn = 0;
}

static void step(uint64_t dt)
{
	int i;

	g_now += dt;
	for (i = 0; i < NTOT; i++) {
		if (g_ctx[i] && !g_paused[i]) {
			dhac_engine_tick(g_ctx[i], g_now, g_now);
		}
	}
	deliver_all();
}

static void run_ms(uint64_t ms)
{
	uint64_t end = g_now + ms;

	while (g_now < end) {
		step(50);
	}
}

static void count_roles(int *masters, int *slaves)
{
	int i;

	*masters = 0;
	*slaves = 0;
	for (i = 0; i < NMEM; i++) {
		dhac_state_t st = dhac_ctx_get_state(g_ctx[i]);

		if (st == DHAC_STATE_MASTER) {
			(*masters)++;
		} else if (st == DHAC_STATE_SLAVE) {
			(*slaves)++;
		}
	}
}

/* how many *other* nodes see node `idx` as SUSPECT (alive == 0, not dead) */
static int suspect_count(int idx)
{
	int i, n = 0;

	for (i = 0; i < NMEM; i++) {
		dhac_peer_t *p;

		if (i == idx || g_paused[i]) {
			continue;
		}
		p = dhac_peer_find(g_ctx[i], g_uuid[idx]);
		if (p && !p->alive && !p->dead_declared) {
			n++;
		}
	}
	return n;
}

static int dead_count(int idx)
{
	int i, n = 0;

	for (i = 0; i < NMEM; i++) {
		dhac_peer_t *p;

		if (i == idx) {
			continue;
		}
		p = dhac_peer_find(g_ctx[i], g_uuid[idx]);
		if (p && p->dead_declared) {
			n++;
		}
	}
	return n;
}

static int alive_seen(int idx)
{
	int i, n = 0;

	for (i = 0; i < NMEM; i++) {
		dhac_peer_t *p;

		if (i == idx) {
			continue;
		}
		p = dhac_peer_find(g_ctx[i], g_uuid[idx]);
		if (p && p->alive) {
			n++;
		}
	}
	return n;
}

/* ---- phased (staggered) start ------------------------------------------ */
/*
	* A subset of members starts first and commits a map (epoch > 0); the rest
	* join later (epoch == 0). Regression for the 5/3 split: a member without a
	* committed place (tenure == 0) must receive the SAME tail tenure at every
	* node, otherwise the view -- and the assignment hash, which folds in the
	* tenure -- diverges between the committed group and the joiners, and the
	* joiners can never reach majority ACK.
	*/
static void test_phased_start(void)
{
	dhac_config_t cfg;
	dhac_callbacks_t cbs;
	int i, masters = 0, slaves = 0, tries;
	uint32_t epoch_ref;
	char hash_ref[DHAC_HASH_HEX_LEN];
	int consistent = 1;

	/* tear down the previous scenario */
	for (i = 0; i < NTOT; i++) {
		if (g_ctx[i]) {
			dhac_ctx_destroy(g_ctx[i]);
			g_ctx[i] = NULL;
		}
	}
	memset(g_paused, 0, sizeof(g_paused));
	memset(g_obs_avail, 0, sizeof(g_obs_avail));
	memset(g_obs_seen, 0, sizeof(g_obs_seen));
	g_now = 0;
	g_qn = 0;

	memset(&cbs, 0, sizeof(cbs));
	cbs.send_udp = cb_send;
	cbs.log = cb_log;
	cbs.on_event = cb_event;
	cbs.get_local_metrics = cb_metrics;
	cbs.get_local_endpoints = cb_endpoints;
	cbs.on_peer_telemetry = cb_telemetry;

	/* phase 1: only 5 of the 8 members are up -> they commit a 5-node map */
	for (i = 0; i < 5; i++) {
		char err[256];

		fill_member_cfg(&cfg, i);
		g_ctx[i] = dhac_ctx_create(&cfg, &cbs, &g_info[i], err, sizeof(err));
		CHECK(g_ctx[i] != NULL, "phased: create early member context");
		if (!g_ctx[i]) {
			return;
		}
	}
	tries = 0;
	do {
		run_ms(500);
		count_roles(&masters, &slaves);
		tries++;
	} while (masters != 5 && tries < 40);
	printf("phased start (5 up): masters=%d slaves=%d (t=%llums)\n",
		   masters, slaves, (unsigned long long)g_now);
	CHECK(masters == 5, "phased: 5 early nodes all MASTER");

	/* phase 2: the remaining 3 members join -> map must grow and converge */
	for (i = 5; i < NMEM; i++) {
		char err[256];

		fill_member_cfg(&cfg, i);
		g_ctx[i] = dhac_ctx_create(&cfg, &cbs, &g_info[i], err, sizeof(err));
		CHECK(g_ctx[i] != NULL, "phased: create late member context");
		if (!g_ctx[i]) {
			return;
		}
	}
	{
		char err[256];

		fill_observer_cfg(&cfg);
		g_ctx[OBS] = dhac_ctx_create(&cfg, &cbs, &g_info[OBS], err, sizeof(err));
		CHECK(g_ctx[OBS] != NULL, "phased: create observer context");
	}

	tries = 0;
	do {
		run_ms(500);
		count_roles(&masters, &slaves);
		tries++;
	} while ((masters != 6 || slaves != 2) && tries < 60);
	printf("phased start (8 up): masters=%d slaves=%d (t=%llums)\n",
		   masters, slaves, (unsigned long long)g_now);
	CHECK(masters == 6 && slaves == 2, "phased: converged to 6 MASTER + 2 SLAVE");

	/*
	 * The role map converges first; the fencing epoch is reconciled one tick
	 * later (a joiner can commit the same map at a lower epoch before it sees
	 * a committed peer with that hash). Let the cluster settle before checking
	 * that every member shares one epoch.
	 */
	run_ms(2000);

	/* every member must share one epoch and one assignment hash */
	epoch_ref = dhac_ctx_get_epoch(g_ctx[0]);
	dhac_ctx_get_assignment_hash(g_ctx[0], hash_ref);
	for (i = 0; i < NMEM; i++) {
		char h[DHAC_HASH_HEX_LEN];
		dhac_state_t st = dhac_ctx_get_state(g_ctx[i]);

		dhac_ctx_get_assignment_hash(g_ctx[i], h);
		printf("  phased node%d: state=%d epoch=%u assignment=%s\n",
			   i + 1, (int)st, dhac_ctx_get_epoch(g_ctx[i]), h);
		if (dhac_ctx_get_epoch(g_ctx[i]) != epoch_ref ||
			strcmp(h, hash_ref) != 0 ||
			(st != DHAC_STATE_MASTER && st != DHAC_STATE_SLAVE)) {
			consistent = 0;
		}
	}
	printf("phased: epoch=%u assignment=%s consistent=%d\n",
		   epoch_ref, hash_ref, consistent);
	CHECK(consistent, "phased: single epoch + assignment across all 8 nodes");
}

/* ---- restart / reload: peers must revive a returning node -------------- */
/*
	* Regression for the duplicate-pulse trap: a reloaded node reuses its
	* switchs_uuid/node_id and restarts its seq at 1. If boot_id were deterministic
	* the peers would drop every returning pulse as a duplicate and the node would
	* never rejoin. Here the node is torn down, declared DEAD by its peers, then
	* recreated (a fresh boot_id) and must be revived and put back into the map.
	*/
static void test_restart(void)
{
	dhac_config_t cfg;
	dhac_callbacks_t cbs;
	char err[256];
	const int who = 6;              /* node07: a SLAVE in the phased map */
	int masters = 0, slaves = 0, tries, seen_alive = 0, dc;

	/* node07 leaves (unload) */
	dhac_ctx_destroy(g_ctx[who]);
	g_ctx[who] = NULL;
	run_ms(5000);
	dc = dead_count(who);
	printf("restart: node%d dead_seen=%d\n", who + 1, dc);
	CHECK(dc >= 1, "restart: peers declare the absent node DEAD");

	/* node07 comes back (load) with a fresh context */
	memset(&cbs, 0, sizeof(cbs));
	cbs.send_udp = cb_send;
	cbs.log = cb_log;
	cbs.on_event = cb_event;
	cbs.get_local_metrics = cb_metrics;
	cbs.get_local_endpoints = cb_endpoints;
	cbs.on_peer_telemetry = cb_telemetry;
	fill_member_cfg(&cfg, who);
	g_ctx[who] = dhac_ctx_create(&cfg, &cbs, &g_info[who], err, sizeof(err));
	CHECK(g_ctx[who] != NULL, "restart: recreate returning node context");
	if (!g_ctx[who]) {
		return;
	}

	tries = 0;
	do {
		run_ms(500);
		seen_alive = alive_seen(who);
		count_roles(&masters, &slaves);
		tries++;
	} while (seen_alive < 6 && tries < 60);
	printf("restart: node%d alive_seen=%d masters=%d slaves=%d (t=%llums)\n",
		   who + 1, seen_alive, masters, slaves, (unsigned long long)g_now);
	CHECK(seen_alive >= 6, "restart: peers revive the returning node");
	CHECK(masters == 6, "restart: map restored to 6 MASTER");
}

/* ---- maintenance return: no displacement of a working Master ----------- */
/*
	* Regression for the stand bug: a node parked in MAINTENANCE keeps its old
	* (low) tenure, so when it leaves maintenance it sorts ahead of the Master
	* that was promoted while it was parked and displaces a working Master
	* (node01 after `maintenance off` displaced node07). A returning node must
	* lose its place (spec 7.1 rule 3) and be re-admitted at the tail.
	*/
static void test_maintenance_return(void)
{
	dhac_config_t cfg;
	dhac_callbacks_t cbs;
	int i, masters = 0, slaves = 0, tries, changed = 0;
	int victim = -1;
	uint32_t victim_tenure = 0;
	int master_before[NTOT], master_after[NTOT];

	/* tear down the previous scenario */
	for (i = 0; i < NTOT; i++) {
		if (g_ctx[i]) {
			dhac_ctx_destroy(g_ctx[i]);
			g_ctx[i] = NULL;
		}
	}
	memset(g_paused, 0, sizeof(g_paused));
	memset(g_obs_avail, 0, sizeof(g_obs_avail));
	memset(g_obs_seen, 0, sizeof(g_obs_seen));
	g_now = 0;
	g_qn = 0;

	memset(&cbs, 0, sizeof(cbs));
	cbs.send_udp = cb_send;
	cbs.log = cb_log;
	cbs.on_event = cb_event;
	cbs.get_local_metrics = cb_metrics;
	cbs.get_local_endpoints = cb_endpoints;
	cbs.on_peer_telemetry = cb_telemetry;

	for (i = 0; i < NMEM; i++) {
		char err[256];

		fill_member_cfg(&cfg, i);
		g_ctx[i] = dhac_ctx_create(&cfg, &cbs, &g_info[i], err, sizeof(err));
		CHECK(g_ctx[i] != NULL, "maint: create member context");
		if (!g_ctx[i]) {
			return;
		}
	}

	/* cold start: 6 MASTER + 2 SLAVE */
	tries = 0;
	do {
		run_ms(500);
		count_roles(&masters, &slaves);
		tries++;
	} while ((masters != 6 || slaves != 2) && tries < 60);
	CHECK(masters == 6 && slaves == 2, "maint: cold start 6M+2S");

	/*
	 * Park the eldest MASTER (lowest tenure). On return it must NOT reclaim
	 * its old slot ahead of the node promoted while it was parked: the stale
	 * low tenure would sort it first and displace a working Master.
	 */
	for (i = 0; i < NMEM; i++) {
		if (dhac_ctx_get_state(g_ctx[i]) == DHAC_STATE_MASTER) {
			uint32_t t = dhac_ctx_get_tenure(g_ctx[i]);

			if (victim < 0 || t < victim_tenure) {
				victim = i;
				victim_tenure = t;
			}
		}
	}
	CHECK(victim >= 0, "maint: found an eldest MASTER to park");
	if (victim < 0) {
		return;
	}
	printf("maint: parking node%d tenure=%u\n", victim + 1, victim_tenure);

	/* a SLAVE is promoted: 6M+1S + 1 MAINTENANCE */
	dhac_ctx_set_maintenance(g_ctx[victim], 1);
	tries = 0;
	do {
		run_ms(500);
		count_roles(&masters, &slaves);
		tries++;
	} while ((masters != 6 || slaves != 1) && tries < 60);
	printf("maint: parked masters=%d slaves=%d (t=%llums)\n",
		   masters, slaves, (unsigned long long)g_now);
	CHECK(masters == 6 && slaves == 1, "maint: 6M+1S after parking a MASTER");
	CHECK(dhac_ctx_get_state(g_ctx[victim]) == DHAC_STATE_MAINTENANCE,
		  "maint: parked node stays in MAINTENANCE");

	for (i = 0; i < NMEM; i++) {
		master_before[i] =
			(dhac_ctx_get_state(g_ctx[i]) == DHAC_STATE_MASTER);
	}

	/*
	 * Return to service. The node must DROP its tenure at the moment it
	 * leaves MAINTENANCE: otherwise a tenure frozen while parked sorts ahead
	 * of a Master that was admitted later, and the returning node displaces a
	 * working Master (the stand bug). While parked the node was re-admitted at
	 * the tail, so the frozen tenure is non-zero -- a direct check of the drop
	 * catches the regression deterministically.
	 */
	dhac_ctx_set_maintenance(g_ctx[victim], 0);
	CHECK(dhac_ctx_get_tenure(g_ctx[victim]) == 0,
		  "maint: returning node drops its stale tenure (return to tail)");
	run_ms(3000);

	count_roles(&masters, &slaves);
	printf("maint: after return masters=%d slaves=%d state=%d\n",
		   masters, slaves, (int)dhac_ctx_get_state(g_ctx[victim]));
	CHECK(dhac_ctx_get_state(g_ctx[victim]) == DHAC_STATE_SLAVE,
		  "maint: returning node joins at the tail (SLAVE)");

	for (i = 0; i < NMEM; i++) {
		if (i == victim) {
			continue;
		}
		master_after[i] =
			(dhac_ctx_get_state(g_ctx[i]) == DHAC_STATE_MASTER);
		if (master_before[i] != master_after[i]) {
			changed++;
		}
	}
	printf("maint: master_set_changed=%d\n", changed);
	CHECK(changed == 0, "maint: returning node does not displace a working Master");
}

/* ---- quarantine: visible in the map, never votes, no slot -------------- */
static void test_quarantine_no_vote(void)
{
	dhac_config_t cfg;
	dhac_callbacks_t cbs;
	int i, masters = 0, slaves = 0, tries;
	int victim = -1;
	dhac_peer_view_t pv[DHAC_MAX_NODES];
	int n, k, seen_quar = 0;

	for (i = 0; i < NTOT; i++) {
		if (g_ctx[i]) {
			dhac_ctx_destroy(g_ctx[i]);
			g_ctx[i] = NULL;
		}
	}
	memset(g_paused, 0, sizeof(g_paused));
	memset(g_obs_avail, 0, sizeof(g_obs_avail));
	memset(g_obs_seen, 0, sizeof(g_obs_seen));
	g_now = 0;
	g_qn = 0;

	memset(&cbs, 0, sizeof(cbs));
	cbs.send_udp = cb_send;
	cbs.log = cb_log;
	cbs.on_event = cb_event;
	cbs.get_local_metrics = cb_metrics;
	cbs.get_local_endpoints = cb_endpoints;
	cbs.on_peer_telemetry = cb_telemetry;

	for (i = 0; i < NMEM; i++) {
		char err[256];

		fill_member_cfg(&cfg, i);
		g_ctx[i] = dhac_ctx_create(&cfg, &cbs, &g_info[i], err, sizeof(err));
		CHECK(g_ctx[i] != NULL, "quar: create member context");
		if (!g_ctx[i]) {
			return;
		}
	}

	tries = 0;
	do {
		run_ms(500);
		count_roles(&masters, &slaves);
		tries++;
	} while ((masters != 6 || slaves != 2) && tries < 60);
	CHECK(masters == 6 && slaves == 2, "quar: cold start 6M+2S");

	/* quarantine a SLAVE so the MASTER count is not disturbed */
	for (i = 0; i < NMEM; i++) {
		if (dhac_ctx_get_state(g_ctx[i]) == DHAC_STATE_SLAVE) {
			victim = i;
			break;
		}
	}
	CHECK(victim >= 0, "quar: found a SLAVE to quarantine");
	if (victim < 0) {
		return;
	}

	dhac_ctx_set_quarantine(g_ctx[victim], 1, "test");
	tries = 0;
	do {
		run_ms(500);
		count_roles(&masters, &slaves);
		tries++;
	} while (dhac_ctx_get_state(g_ctx[victim]) != DHAC_STATE_QUARANTINE &&
			 tries < 60);

	CHECK(dhac_ctx_get_state(g_ctx[victim]) == DHAC_STATE_QUARANTINE,
		  "quar: node enters QUARANTINE");
	/* the quarantined node takes no slot: 6 MASTER + 1 SLAVE remain */
	CHECK(masters == 6 && slaves == 1, "quar: quarantined node occupies no slot");

	/* peers still SEE it in the map, with role QUARANTINE */
	{
		int watcher = (victim == 0) ? 1 : 0;

		n = dhac_ctx_get_peers(g_ctx[watcher], pv, DHAC_MAX_NODES);
		for (k = 0; k < n; k++) {
			if (!strcmp(pv[k].node_uuid, g_uuid[victim]) &&
				pv[k].role == DHAC_STATE_QUARANTINE) {
				seen_quar = 1;
			}
		}
	}
	CHECK(seen_quar, "quar: peers see role=QUARANTINE in the map");

	/* release: back into service */
	dhac_ctx_set_quarantine(g_ctx[victim], 0, NULL);
	tries = 0;
	do {
		run_ms(500);
		count_roles(&masters, &slaves);
		tries++;
	} while (dhac_ctx_get_state(g_ctx[victim]) == DHAC_STATE_QUARANTINE &&
			 tries < 60);
	CHECK(dhac_ctx_get_state(g_ctx[victim]) != DHAC_STATE_QUARANTINE,
		  "quar: node leaves QUARANTINE after off");
	CHECK(masters == 6 && slaves == 2, "quar: back to 6M+2S after release");
}

int main(void)
{
	dhac_config_t cfg;
	dhac_callbacks_t cbs;
	int i, masters, slaves;

	memset(g_paused, 0, sizeof(g_paused));
	memset(g_obs_avail, 0, sizeof(g_obs_avail));
	memset(g_obs_seen, 0, sizeof(g_obs_seen));
	g_now = 0;
	g_qn = 0;

	memset(&cbs, 0, sizeof(cbs));
	cbs.send_udp = cb_send;
	cbs.log = cb_log;
	cbs.on_event = cb_event;
	cbs.get_local_metrics = cb_metrics;
	cbs.get_local_endpoints = cb_endpoints;
	cbs.on_peer_telemetry = cb_telemetry;
	cbs.on_failover_consider = cb_failover;

	for (i = 0; i < NTOT; i++) {
		char norm[65];

		dhac_identity_derive(g_uuid[i], norm, sizeof(norm), &g_node_id[i]);
		g_info[i].idx = i;
	}

	for (i = 0; i < NMEM; i++) {
		char err[256];

		fill_member_cfg(&cfg, i);
		g_ctx[i] = dhac_ctx_create(&cfg, &cbs, &g_info[i], err, sizeof(err));
		CHECK(g_ctx[i] != NULL, "create member context");
		if (!g_ctx[i]) {
			printf("  err: %s\n", err);
			return 1;
		}
	}
	{
		char err[256];

		fill_observer_cfg(&cfg);
		g_ctx[OBS] = dhac_ctx_create(&cfg, &cbs, &g_info[OBS], err, sizeof(err));
		CHECK(g_ctx[OBS] != NULL, "create observer context");
		if (!g_ctx[OBS]) {
			printf("  err: %s\n", err);
			return 1;
		}
	}

	/* ---- cold start --------------------------------------------------- */
	{
		int tries = 0;

		do {
			run_ms(500);
			count_roles(&masters, &slaves);
			tries++;
		} while (masters != 6 && tries < 40);
	}
	printf("after cold start: masters=%d slaves=%d (t=%llums)\n",
		   masters, slaves, (unsigned long long)g_now);
	CHECK(masters == 6, "cold start: 6 MASTER");
	CHECK(slaves == 2, "cold start: 2 SLAVE");

	/* ---- peer view getter --------------------------------------------- */
	{
		dhac_peer_view_t pv[DHAC_MAX_NODES];
		int n, a = 0;

		n = dhac_ctx_get_peers(g_ctx[0], pv, DHAC_MAX_NODES);
		for (i = 0; i < n; i++) {
			if (pv[i].alive) a++;
		}
		printf("peer view (node0): n=%d alive=%d\n", n, a);
		CHECK(n == NMEM - 1, "dhac_ctx_get_peers returns one entry per other member");
		CHECK(a == NMEM - 1, "dhac_ctx_get_peers: all peers alive after cold start");
		CHECK(pv[0].node_uuid[0] != '\0' && pv[0].node_id != 0,
			  "dhac_ctx_get_peers: uuid and node_id populated");
	}

	/* ---- node_ip comes from config, not the packet source -------------- */
	{
		dhac_stats_t st;
		dhac_peer_view_t pv[DHAC_MAX_NODES];
		uint64_t mism_before, mism_after;
		int n, k, found = 0;

		run_ms(200);
		dhac_ctx_get_stats(g_ctx[0], &st);
		mism_before = st.ip_mismatch;

		/* deliver pulses to node0 with a bogus source address */
		g_src_override = "10.99.99.99";
		run_ms(1500);
		g_src_override = NULL;

		dhac_ctx_get_stats(g_ctx[0], &st);
		mism_after = st.ip_mismatch;

		n = dhac_ctx_get_peers(g_ctx[0], pv, DHAC_MAX_NODES);
		for (k = 0; k < n; k++) {
			if (!strcmp(pv[k].node_uuid, g_uuid[1])) {
				found = 1;
				CHECK(!strcmp(pv[k].node_ip, g_ip[1]),
					  "node_ip kept from config (not the packet source)");
			}
		}
		CHECK(found, "peer node1 present in node0 view");
		printf("ip_mismatch: before=%llu after=%llu\n",
			   (unsigned long long)mism_before, (unsigned long long)mism_after);
		CHECK(mism_after > mism_before,
			  "ip_mismatch incremented on source mismatch");
	}

	/* ---- observer hysteresis ------------------------------------------ */
	run_ms(2000);
	{
		int avail = 0, seen = 0;

		for (i = 0; i < NMEM; i++) {
			if (g_obs_seen[i]) seen++;
			if (g_obs_avail[i]) avail++;
		}
		printf("observer: seen=%d available=%d\n", seen, avail);
		CHECK(seen >= 6, "observer received telemetry from members");
		CHECK(avail >= 6, "observer marks members available after recover_pulses");
	}

	/* ---- outgoing pulse stall on node04 (index 3) --------------------- */
	g_paused[3] = 1;
	run_ms(3300);
	{
		int sc = suspect_count(3);

		printf("node04 stall: suspects=%d\n", sc);
		CHECK(sc >= 1, "node04 becomes SUSPECT at other nodes during the stall");
	}
	g_paused[3] = 0;
	run_ms(2500);
	{
		int as = alive_seen(3);

		printf("node04 resumed: alive_seen=%d\n", as);
		CHECK(as >= 6, "node04 is alive again after the stall");
	}

	/* ---- MASTER failure -> DEAD -> promotion -------------------------- */
	{
		int victim = -1;

		g_failover_seen = 0;
		g_failover_single = 0;
		g_failover_single_uuid[0] = '\0';

		for (i = 0; i < NMEM; i++) {
			if (dhac_ctx_get_state(g_ctx[i]) == DHAC_STATE_MASTER && i != 3) {
				victim = i;
				break;
			}
		}
		CHECK(victim >= 0, "found a MASTER victim");
		if (victim >= 0) {
			int dc, mm = 0, ss = 0;

			g_paused[victim] = 1;
			run_ms(8000);
			dc = dead_count(victim);
			/* count roles among the 7 SERVING nodes (exclude the frozen victim) */
			for (i = 0; i < NMEM; i++) {
				dhac_state_t st;

				if (i == victim) {
					continue;
				}
				st = dhac_ctx_get_state(g_ctx[i]);
				if (st == DHAC_STATE_MASTER) {
					mm++;
				} else if (st == DHAC_STATE_SLAVE) {
					ss++;
				}
			}
			printf("victim=%d dead_seen=%d serving: masters=%d slaves=%d\n",
				   victim, dc, mm, ss);
			CHECK(dc >= 1, "failed MASTER is declared DEAD by peers");
			/* 7 serving nodes -> 6 MASTER + 1 SLAVE */
			CHECK(mm == 6 && ss == 1, "promotion restores 6 MASTER + 1 SLAVE over 7 nodes");
			printf("failover: seen=%d single=%d owner=%s\n",
				   g_failover_seen, g_failover_single,
				   g_failover_single_uuid[0] ? g_failover_single_uuid : "-");
			/* Case A: the refilled slot is taken by ONE node (the promoted
			 * MASTER); every node computes single=1 with the same owner. */
			CHECK(g_failover_single >= 1,
				  "Case A: refilled slot -> single owner (promoted MASTER)");
		}
	}

	/* ---- phased (staggered) start ------------------------------------- */
	test_phased_start();

	/* ---- restart / reload --------------------------------------------- */
	test_restart();

	/* ---- maintenance return ------------------------------------------- */
	test_maintenance_return();

	/* ---- quarantine: visible, no vote, no slot ------------------------- */
	test_quarantine_no_vote();

	for (i = 0; i < NTOT; i++) {
		dhac_ctx_destroy(g_ctx[i]);
	}

	printf("\n%s\n", g_fail ? "FAILURES" : "ALL PASSED");
	return g_fail ? 1 : 0;
}

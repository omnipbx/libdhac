/*
 * libdhac -- test_waterfill
 * Copyright (C) 2026, Filippov Anatoliy <error.email@mail.ru>
 *
 * Unit tests for the pure integer weighted water-filling (formulaV2).
 *
 * Contributor(s):
 * Filippov Anatoliy <error.email@mail.ru>
 *
 * SPDX-License-Identifier: MPL-2.0
 */

#include "dhac_waterfill.h"

#include <stdio.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, msg) do { \
	if (!(cond)) { printf("FAIL: %s\n", msg); g_fail++; } \
	else { printf("ok:   %s\n", msg); } \
} while (0)

static void test_single(void)
{
	dhac_wf_node_t n[1];
	uint32_t a[1];

	n[0].node_id = 1; n[0].weight = 100; n[0].safe_capacity = 1000;
	CHECK(dhac_waterfill(n, 1, 100, a) == 0, "single node fits");
	CHECK(a[0] == 100, "single node gets the whole total");
}

static void test_even_split(void)
{
	dhac_wf_node_t n[2];
	uint32_t a[2];

	n[0].node_id = 1; n[0].weight = 100; n[0].safe_capacity = 1000;
	n[1].node_id = 2; n[1].weight = 100; n[1].safe_capacity = 1000;
	CHECK(dhac_waterfill(n, 2, 100, a) == 0, "two equal nodes fit");
	CHECK(a[0] == 50 && a[1] == 50, "equal weight -> even split");
}

static void test_overflow_spill(void)
{
	dhac_wf_node_t n[2];
	uint32_t a[2];

	n[0].node_id = 1; n[0].weight = 100; n[0].safe_capacity = 10;
	n[1].node_id = 2; n[1].weight = 100; n[1].safe_capacity = 1000;
	CHECK(dhac_waterfill(n, 2, 100, a) == 0, "spill fits overall");
	CHECK(a[0] == 10, "capped node gets exactly its capacity");
	CHECK(a[1] == 90, "surplus spills to the other node");
}

static void test_insufficient(void)
{
	dhac_wf_node_t n[1];
	uint32_t a[1];

	n[0].node_id = 1; n[0].weight = 100; n[0].safe_capacity = 10;
	CHECK(dhac_waterfill(n, 1, 100, a) == 90, "unallocated tail reported");
	CHECK(a[0] == 10, "node filled to capacity");
}

static void test_deterministic_tiebreak(void)
{
	dhac_wf_node_t n[2];
	uint32_t a[2];

	n[0].node_id = 2; n[0].weight = 100; n[0].safe_capacity = 1000;
	n[1].node_id = 1; n[1].weight = 100; n[1].safe_capacity = 1000;
	CHECK(dhac_waterfill(n, 2, 1, a) == 0, "remainder of 1 fits");
	CHECK(a[0] + a[1] == 1, "exactly one unit allocated");
	CHECK(a[1] == 1 && a[0] == 0, "smaller node_id wins the remainder");
}

static void test_zero_weight_excluded(void)
{
	dhac_wf_node_t n[2];
	uint32_t a[2];

	n[0].node_id = 1; n[0].weight = 0; n[0].safe_capacity = 1000;
	n[1].node_id = 2; n[1].weight = 100; n[1].safe_capacity = 1000;
	CHECK(dhac_waterfill(n, 2, 100, a) == 0, "zero-weight node skipped");
	CHECK(a[0] == 0 && a[1] == 100, "all goes to the weighted node");
}

static void test_no_capacity(void)
{
	dhac_wf_node_t n[2];
	uint32_t a[2];

	n[0].node_id = 1; n[0].weight = 100; n[0].safe_capacity = 0;
	n[1].node_id = 2; n[1].weight = 100; n[1].safe_capacity = 0;
	CHECK(dhac_waterfill(n, 2, 50, a) == 50, "no capacity -> everything unallocated");
	CHECK(a[0] == 0 && a[1] == 0, "nothing allocated");
}

int main(void)
{
	test_single();
	test_even_split();
	test_overflow_spill();
	test_insufficient();
	test_deterministic_tiebreak();
	test_zero_weight_excluded();
	test_no_capacity();

	printf("\n%s\n", g_fail ? "FAILURES" : "ALL PASSED");
	return g_fail ? 1 : 0;
}

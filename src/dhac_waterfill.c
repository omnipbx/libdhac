/*
 * libdhac -- Deterministic High Availability Cluster
 * Copyright (C) 2026, Filippov Anatoliy <error.email@mail.ru>
 *
 * dhac_waterfill.c -- pure integer weighted water-filling (formulaV2)
 *
 * Deterministic on any node: same inputs -> same allocation map. The caller
 * pre-sorts nodes[] by node_id so the remainder tie-break is stable.
 *
 * Contributor(s):
 * Filippov Anatoliy <error.email@mail.ru>
 *
 * SPDX-License-Identifier: MPL-2.0
 */

#include "dhac_waterfill.h"

uint32_t dhac_waterfill(const dhac_wf_node_t *nodes, int n, uint32_t total,
						uint32_t alloc[])
{
	uint32_t remaining = total;
	int i, guard = 0;

	for (i = 0; i < n; i++) {
		alloc[i] = 0;
	}
	if (n <= 0) {
		return total;
	}

	while (remaining > 0 && ++guard < 100000) {
		uint64_t total_w = 0;
		int active_n = 0, overflow = 0;

		for (i = 0; i < n; i++) {
			if (alloc[i] < nodes[i].safe_capacity && nodes[i].weight > 0) {
				total_w += nodes[i].weight;
				active_n++;
			}
		}
		if (total_w == 0 || active_n == 0) {
			break;
		}

		/* pass 1: fix the nodes that would exceed their capacity */
		for (i = 0; i < n; i++) {
			uint32_t share;

			if (!(alloc[i] < nodes[i].safe_capacity && nodes[i].weight > 0)) {
				continue;
			}
			share = (uint32_t)(((uint64_t)remaining * nodes[i].weight) /
							   total_w);
			if ((uint64_t)alloc[i] + share >= nodes[i].safe_capacity) {
				remaining -= nodes[i].safe_capacity - alloc[i];
				alloc[i] = nodes[i].safe_capacity;
				overflow = 1;
			}
		}

		if (!overflow) {
			uint32_t sum = 0, leftover;

			/* pass 2: nobody hit the cap -> split the remainder exactly */
			for (i = 0; i < n; i++) {
				uint32_t add;

				if (!(alloc[i] < nodes[i].safe_capacity &&
					  nodes[i].weight > 0)) {
					continue;
				}
				add = (uint32_t)(((uint64_t)remaining * nodes[i].weight) /
								 total_w);
				alloc[i] += add;
				sum += add;
			}

			/* rounding remainder: by weight desc, tie node_id asc */
			leftover = remaining - sum;
			while (leftover > 0) {
				int best = -1;

				for (i = 0; i < n; i++) {
					if (alloc[i] >= nodes[i].safe_capacity ||
						nodes[i].weight == 0) {
						continue;
					}
					if (best < 0 || nodes[i].weight > nodes[best].weight ||
						(nodes[i].weight == nodes[best].weight &&
						 nodes[i].node_id < nodes[best].node_id)) {
						best = i;
					}
				}
				if (best < 0) {
					break;
				}
				alloc[best]++;
				leftover--;
			}

			remaining = 0;
		}
	}

	return remaining;
}

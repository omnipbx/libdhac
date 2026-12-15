/*
 * libdhac -- Deterministic High Availability Cluster
 * Copyright (C) 2026, Filippov Anatoliy <error.email@mail.ru>
 *
 * dhac_waterfill.h -- pure integer weighted water-filling (formulaV2)
 *
 * No dependency on any host framework on purpose: the allocation core is a
 * plain integer function so it can be unit-tested standalone. Deterministic
 * on any node: same inputs -> same allocation map.
 *
 * Contributor(s):
 * Filippov Anatoliy <error.email@mail.ru>
 *
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _DHAC_WATERFILL_H_
#define _DHAC_WATERFILL_H_

#include <stdint.h>

/*
 * One candidate node.
 *   weight         = (cpu_idle_x100)^2 * safe_capacity
 *   safe_capacity  = floor(limit*0.95) - sessions, in load units
 */
typedef struct dhac_wf_node {
	uint32_t node_id;
	uint64_t weight;
	uint32_t safe_capacity;
} dhac_wf_node_t;

/*
 * Distribute `total` load units over `nodes` proportionally to their weight,
 * spilling the surplus of any node that hits its safe_capacity to the others
 * (iterative water-filling). alloc[] receives the per-node share in the SAME
 * order as nodes[].
 *
 * nodes[] MUST be pre-sorted by node_id ascending: it is the deterministic
 * tie-break for the rounding remainder. Returns the unallocated tail (0 when
 * the whole total fits; > 0 means the fleet's capacity is insufficient).
 */
uint32_t dhac_waterfill(const dhac_wf_node_t *nodes, int n, uint32_t total,
						uint32_t alloc[]);

#endif /* _DHAC_WATERFILL_H_ */

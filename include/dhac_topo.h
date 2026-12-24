/*
 * libdhac -- Deterministic High Availability Cluster
 * Copyright (C) 2026, Filippov Anatoliy <error.email@mail.ru>
 *
 * dhac_topo.h -- the 16-bit topology identity (TopoID).
 *
 * A node is named FS<Region:0-F><AZ:0-F><Slot:00-3F> and the three fields are
 * packed into a single uint16_t (spec 300):
 *
 *   [15..12] Region (4b, 0x0..0xF)
 *   [11..8]  AZ     (4b, 0x0..0xF)
 *   [7..0]   Slot   (8b, 0x00..0x3F for FS; 0xF0..0xF4 for a proxy daemon)
 *
 * The value is carried in every codec-0x30 pulse as the TOPO TLV
 * (DHAC_TLV_TOPO, 0x0D) and is used by the geo-DR layers to address slots,
 * whole AZs (slot mask 0xFF) or whole regions.
 *
 * Contributor(s):
 *   Filippov Anatoliy <error.email@mail.ru>
 *
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _DHAC_TOPO_H_
#define _DHAC_TOPO_H_

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef uint16_t dhac_topo_t;

#define DHAC_TOPO_INVALID       0xFFFFu   /* "not configured" */
#define DHAC_MAX_SLOTS_PER_AZ   64u       /* Slot 0x00..0x3F  */
#define DHAC_PROXY_SLOT_BASE    0xF0u     /* proxy daemons    */

/*
 * Node kind (the type byte of the TOPO TLV, spec 300). Orthogonal to
 * region/az/slot: it tells the geo-DR layers what the TopoID names. A
 * FreeSWITCH slot node is DHAC_TOPO_TYPE_SLOT; an availability-zone daemon
 * and a region daemon use the proxy kinds (their slot lives in
 * DHAC_PROXY_SLOT_BASE..). A receiver that gets a TOPO TLV without the type
 * byte MUST treat it as DHAC_TOPO_TYPE_SLOT (backward compatible, len == 2).
 */
#define DHAC_TOPO_TYPE_SLOT          0u   /* FreeSWITCH slot node      */
#define DHAC_TOPO_TYPE_AZ_PROXY      1u   /* availability-zone proxy   */
#define DHAC_TOPO_TYPE_REGION_PROXY  2u   /* region proxy              */

#define DHAC_TOPO_PACK(reg, az, slot) \
	((dhac_topo_t)((((uint16_t)(reg)  & 0x0Fu) << 12) | \
				   (((uint16_t)(az)   & 0x0Fu) << 8)  | \
				    ((uint16_t)(slot) & 0xFFu)))

#define DHAC_TOPO_REGION(t)  ((uint8_t)(((dhac_topo_t)(t) >> 12) & 0x0Fu))
#define DHAC_TOPO_AZ(t)      ((uint8_t)(((dhac_topo_t)(t) >> 8)  & 0x0Fu))
#define DHAC_TOPO_SLOT(t)    ((uint8_t)((dhac_topo_t)(t) & 0xFFu))

#define DHAC_TOPO_IS_VALID(t) ((dhac_topo_t)(t) != DHAC_TOPO_INVALID)

#ifdef __cplusplus
}
#endif

#endif /* _DHAC_TOPO_H_ */

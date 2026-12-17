/*
 * libdhac -- Go proxy example: C -> Go callback bridge
 * Copyright (C) 2026, Filippov Anatoliy <error.email@mail.ru>
 *
 * SPDX-License-Identifier: MPL-2.0
 *
 * This file lives in a package that also contains //export directives, so it
 * MUST stay free of any cgo preamble and only provides the thin C shims that
 * libdhac calls; each shim forwards to an exported Go function declared in
 * _cgo_export.h.
 */

#include "dhac.h"
#include "_cgo_export.h"

#include <string.h>

static void bridge_telemetry(void *ud, const char *peer_uuid, uint32_t peer_id,
							 dhac_state_t role, int is_available,
							 uint64_t last_seen_age_ms, uint8_t flags,
							 uint8_t setid, uint32_t interval_ms,
							 const dhac_metrics_t *metrics,
							 const dhac_endpoint_t *endpoints,
							 int endpoint_count)
{
	goTelemetry((uintptr_t)ud, (char *)peer_uuid, peer_id, (int)role,
				is_available, (unsigned long long)last_seen_age_ms,
				flags, setid, interval_ms, (void *)metrics,
				(void *)endpoints, endpoint_count);
}

static void bridge_log(void *ud, dhac_log_level_t level, const char *msg)
{
	goLog((uintptr_t)ud, (int)level, (char *)msg);
}

/*
 * Fill the callbacks struct from C: Go cannot take the address of a C function
 * to store it in a function-pointer field, so the assignment happens here.
 * Only the callbacks a listen-only observer needs are wired; the rest stay
 * NULL and the engine skips them.
 */
void dhac_proxy_fill_callbacks(dhac_callbacks_t *cbs)
{
	memset(cbs, 0, sizeof(*cbs));
	cbs->on_peer_telemetry = bridge_telemetry;
	cbs->log = bridge_log;
	/* send_udp stays NULL: a pure listener never emits OBSERVER_STATE. */
}

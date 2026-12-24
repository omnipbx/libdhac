/*
 * libdhac -- test_crypto_wire
 * Copyright (C) 2026, Filippov Anatoliy <error.email@mail.ru>
 *
 * Golden-vector regression for the wire codec v3 (DEST v2) and HMAC, plus
 * identity/CRC checks. Byte-for-byte fixed so any accidental change of the
 * wire format breaks the build.
 *
 * Contributor(s):
 * Filippov Anatoliy <error.email@mail.ru>
 *
 * SPDX-License-Identifier: MPL-2.0
 */

#include "dhac_wire.h"
#include "dhac_crypto.h"
#include "dhac_topo.h"

#include <stdio.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, msg) do { \
	if (!(cond)) { \
		printf("FAIL: %s\n", msg); \
		g_fail++; \
	} else { \
		printf("ok:   %s\n", msg); \
	} \
} while (0)

static const uint8_t KEY[32] = {
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
	0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
	0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
	0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
};

static const char GOLDEN_HEX[] =
	"48430301013f1234aabbccdd010203040000002a0000018bcfe5687b00000007"
	"030100000002112233445566778899aabbccddeeff0000f705000725002a000a"
	"007b0600d8020105006400c807000003e8011000c80108696e7465726e616c02"
	"257369703a3139322e3136382e39322e3130333a353036303b7472616e73706f"
	"72743d74637003337369703a6d6f645f736f666961403139322e3136382e3932"
	"2e3130333a353036303b7472616e73706f72743d7564702c746370042e736970"
	"3a6d6f645f736f666961403139322e3136382e39322e3130333a353036363b74"
	"72616e73706f72743d77730530736970733a6d6f645f736f666961403139322e"
	"3136382e39322e3130333a373434333b7472616e73706f72743d777373070008"
	"deadbeef01020304080004000000076aa5dccf30942f7329e1a27ba291c8dd";

static void fill_fields(dhac_pulse_fields_t *f, uint8_t type)
{
	memset(f, 0, sizeof(*f));
	f->msg_type = type;
	f->group_id = 0x1234;
	f->node_id = 0xAABBCCDDu;
	f->boot_id = 0x01020304u;
	f->seq = 42;
	f->ts = 1700000000123ull;
	f->epoch = 7;
	f->hs_state = 3;
	f->role = 1;
	f->tenure = 2;
	memcpy(f->assignment_hash, "\x11\x22\x33\x44\x55\x66\x77\x88", 8);
	memcpy(f->ack, "\x99\xaa\xbb\xcc\xdd\xee\xff\x00", 8);
}

static int build_common_tlv(uint8_t *tlv, size_t cap, size_t *out_len)
{
	dhac_tlv_builder_t b;
	dhac_load_t l;
	dhac_dest_t d;
	uint8_t cfg[8] = { 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04 };

	dhac_tlv_builder_init(&b, tlv, cap);

	memset(&l, 0, sizeof(l));
	l.cpu_idle_pct = 37;
	l.session_limit = 42;
	l.calls = 10;
	l.loadavg_x100 = 123;
	l.has_calls = 1;
	l.has_loadavg = 1;
	if (dhac_tlv_add_load(&b, &l) != 0) {
		return -1;
	}

	memset(&d, 0, sizeof(d));
	d.ver = 2;
	d.flags = DHAC_DEST_F_DRAIN;
	d.priority = 5;
	d.weight = 100;
	d.maxload = 200;
	d.setid = 7;
	d.interval = 1000;
	d.sub_count = 1;
	strcpy(d.sub[0].profile, "internal");
	strcpy(d.sub[0].uri, "sip:192.168.92.103:5060;transport=tcp");
	strcpy(d.sub[0].bind_uri, "sip:mod_sofia@192.168.92.103:5060;transport=udp,tcp");
	strcpy(d.sub[0].ws_bind_uri, "sip:mod_sofia@192.168.92.103:5066;transport=ws");
	strcpy(d.sub[0].wss_bind_uri, "sips:mod_sofia@192.168.92.103:7443;transport=wss");
	if (dhac_tlv_add_dest(&b, &d) != 0) {
		return -1;
	}

	if (dhac_tlv_add_cfg_hash(&b, cfg) != 0) {
		return -1;
	}
	if (dhac_tlv_add_caps(&b, DHAC_CAP_LOAD | DHAC_CAP_DEST | DHAC_CAP_CFG_HASH) != 0) {
		return -1;
	}

	*out_len = b.used;
	return b.err ? -1 : 0;
}

static void test_identity(void)
{
	char norm[33];
	uint32_t id1 = 0, id2 = 0, id3 = 0;

	CHECK(dhac_crc16_ccitt("123456789") == 0x29B1, "crc16 CCITT-FALSE check vector");

	CHECK(dhac_uuid_normalize("01A06698-E948-7CAE-A40C-7889BA000101", norm) == 1,
		  "uuid normalize accepts uppercase+dashes");
	CHECK(!strcmp(norm, "01a06698e9487caea40c7889ba000101"),
		  "uuid normalized to 32 lowercase hex");
	CHECK(dhac_uuid_normalize("zz", norm) == 0, "uuid normalize rejects non-hex");
	CHECK(dhac_uuid_normalize("01a06698-e948-7cae-a40c-7889ba0001", norm) == 0,
		  "uuid normalize rejects short uuid");

	CHECK(dhac_uuid_node_id("01a06698-e948-7cae-a40c-7889ba000101", &id1) == 1,
		  "node_id from dashed uuid");
	CHECK(dhac_uuid_node_id("01A06698E9487CAEA40C7889BA000101", &id2) == 1,
		  "node_id from uppercase no-dash uuid");
	CHECK(dhac_uuid_node_id("01a06698-e948-7cae-a40c-7889ba000102", &id3) == 1,
		  "node_id from another uuid");
	CHECK(id1 == id2, "node_id is case/dash insensitive");
	CHECK(id1 != id3, "different uuid -> different node_id");
}

static void test_roundtrip(void)
{
	uint8_t tlv[512], pkt[DHAC_PULSE_MAX_LEN];
	dhac_pulse_fields_t f;
	dhac_pulse_t d;
	size_t tlv_len = 0, pkt_len = 0;
	dhac_pulse_err_t e;

	fill_fields(&f, DHAC_MSG_PULSE);
	CHECK(build_common_tlv(tlv, sizeof(tlv), &tlv_len) == 0, "build common TLV");
	CHECK(dhac_pulse_encode(pkt, sizeof(pkt), &f, tlv, tlv_len, KEY, sizeof(KEY),
							&pkt_len) == 0, "encode PULSE");
	CHECK(pkt_len == (size_t)DHAC_PULSE_MIN_LEN + tlv_len, "encoded size = 72 + TLV");
	CHECK(pkt[0] == 'H' && pkt[1] == 'C' && pkt[2] == 3, "magic/ver on the wire");
	CHECK(((size_t)pkt[4] << 8 | pkt[5]) == pkt_len, "total_len field");
	{
		uint8_t golden[DHAC_PULSE_MAX_LEN];
		int glen = dhac_hex_decode(GOLDEN_HEX, golden, sizeof(golden));

		CHECK(glen == (int)pkt_len && !memcmp(pkt, golden, pkt_len),
			  "golden vector matches byte-for-byte");
	}

	e = dhac_pulse_verify(pkt, pkt_len, KEY, sizeof(KEY));
	CHECK(e == DHAC_PULSE_OK, "verify MAC");
	CHECK(dhac_pulse_verify(pkt, pkt_len, KEY, sizeof(KEY) - 1) == DHAC_PULSE_E_MAC,
		  "verify with wrong key length");

	e = dhac_pulse_decode(pkt, pkt_len, KEY, sizeof(KEY), &d);
	CHECK(e == DHAC_PULSE_OK, "decode PULSE");
	CHECK(d.f.msg_type == DHAC_MSG_PULSE, "msg_type decoded");
	CHECK(d.f.group_id == 0x1234, "group_id decoded");
	CHECK(d.f.node_id == 0xAABBCCDDu, "node_id decoded");
	CHECK(d.f.ts == 1700000000123ull, "ts decoded");
	CHECK(d.has_load && d.load.cpu_idle_pct == 37 && d.load.session_limit == 42,
		  "LOAD cpu_idle/session_limit");
	CHECK(d.load.has_calls && d.load.calls == 10, "LOAD calls (optional)");
	CHECK(d.load.has_loadavg && d.load.loadavg_x100 == 123, "LOAD loadavg (optional)");
	CHECK(d.has_dest && d.dest.ver == 2, "DEST ver=2 decoded");
	CHECK(d.dest.sub_count == 1, "DEST one sub descriptor");
	CHECK(!strcmp(d.dest.sub[0].profile, "internal"), "DEST sub profile");
	CHECK(!strcmp(d.dest.sub[0].uri, "sip:192.168.92.103:5060;transport=tcp"),
		  "DEST sub uri");
	CHECK(d.has_caps && d.caps == (DHAC_CAP_LOAD | DHAC_CAP_DEST | DHAC_CAP_CFG_HASH),
		  "CAPS decoded");
}

static void test_dest_subs(void)
{
	uint8_t tlv[1024];
	dhac_tlv_builder_t b;
	dhac_dest_t d, out;
	dhac_pulse_t p;
	dhac_pulse_fields_t f;
	uint8_t pkt[DHAC_PULSE_MAX_LEN];
	size_t tlv_len, pkt_len;
	int i;

	dhac_tlv_builder_init(&b, tlv, sizeof(tlv));
	memset(&d, 0, sizeof(d));
	d.ver = 2;
	d.sub_count = DHAC_DEST_MAX_SUB;
	for (i = 0; i < DHAC_DEST_MAX_SUB; i++) {
		snprintf(d.sub[i].profile, sizeof(d.sub[i].profile), "p%d", i);
		snprintf(d.sub[i].uri, sizeof(d.sub[i].uri), "sip:10.0.0.%d:5060", i);
	}
	CHECK(dhac_tlv_add_dest(&b, &d) == 0, "DEST with 4 sub descriptors");
	tlv_len = b.used;

	fill_fields(&f, DHAC_MSG_OBSERVER_STATE);
	CHECK(dhac_pulse_encode(pkt, sizeof(pkt), &f, tlv, tlv_len, KEY, sizeof(KEY),
							&pkt_len) == 0, "encode OBSERVER_STATE");
	CHECK(dhac_pulse_decode(pkt, pkt_len, KEY, sizeof(KEY), &p) == DHAC_PULSE_OK,
		  "decode OBSERVER_STATE");
	memcpy(&out, &p.dest, sizeof(out));
	CHECK(out.sub_count == DHAC_DEST_MAX_SUB, "DEST sub_count round-trips");
	CHECK(!strcmp(out.sub[3].profile, "p3"), "DEST last profile round-trips");
	CHECK(!strcmp(out.sub[2].uri, "sip:10.0.0.2:5060"), "DEST mid uri round-trips");
	CHECK(p.dest_raw && p.dest_raw_len >= 13, "DEST raw payload captured for ver=2");
}

/*
	* A DEST whose version byte is not 2 is not the canonical layout: the decoder
	* must leave has_dest=0 and expose the raw tag payload so the core can hand it
	* to an on_dest override (or drop it as a malformed TLV when there is none).
	*/
static void test_dest_unknown_ver(void)
{
	uint8_t tlv[256];
	uint8_t raw[13];
	dhac_tlv_builder_t b;
	dhac_pulse_t p;
	dhac_pulse_fields_t f;
	uint8_t pkt[DHAC_PULSE_MAX_LEN];
	size_t tlv_len, pkt_len;

	memset(raw, 0, sizeof(raw));
	raw[0] = 3;					/* unknown DEST version */
	raw[1] = DHAC_DEST_F_DRAIN;

	dhac_tlv_builder_init(&b, tlv, sizeof(tlv));
	CHECK(dhac_tlv_add(&b, DHAC_TLV_DEST, raw, (uint16_t)sizeof(raw)) == 0,
		  "add DEST ver=3 TLV");
	tlv_len = b.used;

	fill_fields(&f, DHAC_MSG_OBSERVER_STATE);
	CHECK(dhac_pulse_encode(pkt, sizeof(pkt), &f, tlv, tlv_len, KEY, sizeof(KEY),
							&pkt_len) == 0, "encode OBSERVER_STATE (ver=3)");
	CHECK(dhac_pulse_decode(pkt, pkt_len, KEY, sizeof(KEY), &p) == DHAC_PULSE_OK,
		  "decode OBSERVER_STATE (ver=3)");
	CHECK(!p.has_dest, "unknown DEST ver is not parsed as v2");
	CHECK(p.dest_raw && p.dest_raw_len == sizeof(raw), "raw DEST payload exposed");
	CHECK(p.dest_raw && p.dest_raw[0] == 3, "raw DEST payload contents");
}

static void test_topo(void)
{
	uint8_t tlv[64];
	uint8_t pkt[DHAC_PULSE_MAX_LEN];
	dhac_tlv_builder_t b;
	dhac_pulse_t p;
	dhac_pulse_fields_t f;
	size_t tlv_len, pkt_len;
	dhac_topo_t id = DHAC_TOPO_PACK(3, 5, 62);

	CHECK(DHAC_TOPO_REGION(id) == 3 && DHAC_TOPO_AZ(id) == 5 &&
		  DHAC_TOPO_SLOT(id) == 62, "topo pack/unpack fields");
	CHECK(id == (dhac_topo_t)((3u << 12) | (5u << 8) | 62u), "topo packed value");
	CHECK(DHAC_TOPO_IS_VALID(id) && !DHAC_TOPO_IS_VALID(DHAC_TOPO_INVALID),
		  "topo validity macro");

	dhac_tlv_builder_init(&b, tlv, sizeof(tlv));
	CHECK(dhac_tlv_add_topo(&b, id, DHAC_TOPO_TYPE_SLOT) == 0, "add TOPO TLV");
	tlv_len = b.used;

	fill_fields(&f, DHAC_MSG_PULSE);
	CHECK(dhac_pulse_encode(pkt, sizeof(pkt), &f, tlv, tlv_len, KEY, sizeof(KEY),
							&pkt_len) == 0, "encode PULSE with TOPO");
	CHECK(dhac_pulse_decode(pkt, pkt_len, KEY, sizeof(KEY), &p) == DHAC_PULSE_OK,
		  "decode PULSE with TOPO");
	CHECK(p.has_topo, "TOPO TLV parsed");
	CHECK(p.topo_id == id, "topo_id round-trip");
	CHECK(p.topo_type == DHAC_TOPO_TYPE_SLOT, "topo_type round-trip");

	/* proxy kind round-trip */
	dhac_tlv_builder_init(&b, tlv, sizeof(tlv));
	CHECK(dhac_tlv_add_topo(&b, DHAC_TOPO_PACK(0, 0, DHAC_PROXY_SLOT_BASE),
							DHAC_TOPO_TYPE_AZ_PROXY) == 0,
		  "add TOPO TLV (az-proxy)");
	tlv_len = b.used;
	CHECK(dhac_pulse_encode(pkt, sizeof(pkt), &f, tlv, tlv_len, KEY, sizeof(KEY),
							&pkt_len) == 0, "encode PULSE with proxy TOPO");
	CHECK(dhac_pulse_decode(pkt, pkt_len, KEY, sizeof(KEY), &p) == DHAC_PULSE_OK,
		  "decode PULSE with proxy TOPO");
	CHECK(p.topo_type == DHAC_TOPO_TYPE_AZ_PROXY, "az-proxy topo_type round-trip");

	/* backward compat: a legacy 2-byte TOPO (no type) reads as SLOT */
	dhac_tlv_builder_init(&b, tlv, sizeof(tlv));
	CHECK(dhac_tlv_add_u16(&b, DHAC_TLV_TOPO, id) == 0, "add legacy 2-byte TOPO");
	tlv_len = b.used;
	CHECK(dhac_pulse_encode(pkt, sizeof(pkt), &f, tlv, tlv_len, KEY, sizeof(KEY),
							&pkt_len) == 0, "encode PULSE with legacy TOPO");
	CHECK(dhac_pulse_decode(pkt, pkt_len, KEY, sizeof(KEY), &p) == DHAC_PULSE_OK,
		  "decode PULSE with legacy TOPO");
	CHECK(p.topo_id == id && p.topo_type == DHAC_TOPO_TYPE_SLOT,
		  "legacy TOPO defaults to slot kind");
}

static void test_node(void)
{
	uint8_t tlv[64];
	uint8_t pkt[DHAC_PULSE_MAX_LEN];
	dhac_tlv_builder_t b;
	dhac_pulse_t p;
	dhac_pulse_fields_t f;
	size_t tlv_len, pkt_len;
	const char *uuid = "01a06698e9487caea40c7889ba000101";

	dhac_tlv_builder_init(&b, tlv, sizeof(tlv));
	CHECK(dhac_tlv_add_node(&b, 0xAABBCCDDu, uuid, "192.168.92.101") == 0,
		  "add NODE TLV");
	CHECK(dhac_tlv_add_node(&b, 1, "short", "10.0.0.1") == -1,
		  "NODE TLV rejects a short uuid");
	tlv_len = b.used;

	fill_fields(&f, DHAC_MSG_PULSE);
	CHECK(dhac_pulse_encode(pkt, sizeof(pkt), &f, tlv, tlv_len, KEY, sizeof(KEY),
							&pkt_len) == 0, "encode PULSE with NODE");
	CHECK(dhac_pulse_decode(pkt, pkt_len, KEY, sizeof(KEY), &p) == DHAC_PULSE_OK,
		  "decode PULSE with NODE");
	CHECK(p.has_node, "NODE TLV parsed");
	CHECK(p.node_claimed_id == 0xAABBCCDDu, "node_id round-trip");
	CHECK(!strcmp(p.node_uuid, uuid), "node uuid round-trip");
	CHECK(!strcmp(p.node_ip, "192.168.92.101"), "node ip round-trip");
}

static void test_legacy_detect(void)
{
	uint8_t legacy[16];

	memcpy(legacy, "HAC3\n12345", 10);
	CHECK(dhac_pulse_verify(legacy, 10, NULL, 0) == DHAC_PULSE_E_LEGACY,
		  "textual v2 is reported as legacy, not as short");
}

int main(void)
{
	test_identity();
	test_roundtrip();
	test_dest_subs();
	test_dest_unknown_ver();
	test_topo();
	test_node();
	test_legacy_detect();

	printf("\n%s\n", g_fail ? "FAILURES" : "ALL PASSED");
	return g_fail ? 1 : 0;
}

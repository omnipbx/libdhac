// Command dhac-proxy is a minimal SIP-proxy-side listener for a libdhac
// cluster. It is the Go counterpart of tests/test_listener.c: it creates a
// listen-only OBSERVER context, receives OBSERVER_STATE pulses emitted by the
// FreeSWITCH nodes (the <proxy> profile) and keeps an in-memory view of node
// availability, role, DEST flags and SIP endpoints.
//
// A real Kamailio/balancer would rebuild its dispatcher set from the reported
// endpoints whenever a node becomes available/unavailable; here we only print
// a periodic summary.
//
// Build (the shared library must be built first):
//
//	cd tmp/libdhac && make
//	cd examples/go-proxy && go build -o dhac-proxy .
//
// Run:
//
//	./dhac-proxy -listen 0.0.0.0:4097 -group omnipbx-prod-1 -key "$HANDOFF_PROXY_KEY"
package main

/*
#cgo CFLAGS: -I${SRCDIR}/../../include
#cgo LDFLAGS: -L${SRCDIR}/../.. -ldhac -Wl,-rpath,${SRCDIR}/../..

#include <dhac.h>
#include <dhac_wire.h>
#include <stdlib.h>
#include <string.h>

// Defined in bridge.c. The preamble contains declarations only, because this
// file uses //export (cgo copies the preamble into two translation units).
void dhac_proxy_fill_callbacks(dhac_callbacks_t *cbs);
*/
import "C"

import (
	"flag"
	"fmt"
	"log"
	"net"
	"sort"
	"sync"
	"time"
	"unsafe"
)

// ---------------------------------------------------------------------------
// Local view of the cluster (fed by the telemetry callback)
// ---------------------------------------------------------------------------

type endpoint struct {
	Name    string
	URI     string
	BindURI string
	WSURI   string
	WSSURI  string
}

type peerView struct {
	UUID      string
	NodeID    uint32
	Role      int
	Available bool
	Flags     uint8
	SetID     uint8
	Interval  uint32
	CPUIdle   uint8
	LoadUnits uint16
	Limit     uint16
	Endpoints []endpoint
	LastSeen  time.Time
}

type proxy struct {
	mu    sync.Mutex
	peers map[uint32]*peerView
}

// gProxy is a process-wide sink. For several contexts in one process, pass a
// distinct handle as user_data and look it up here instead.
var gProxy = &proxy{peers: make(map[uint32]*peerView)}

func (p *proxy) update(uuid string, id uint32, role int, avail bool,
	flags, setid uint8, interval uint32, cpuIdle uint8,
	loadUnits, limit uint16, eps []endpoint) {

	p.mu.Lock()
	defer p.mu.Unlock()

	v := p.peers[id]
	if v == nil {
		v = &peerView{NodeID: id}
		p.peers[id] = v
	}
	v.UUID = uuid
	v.Role = role
	v.Available = avail
	v.Flags = flags
	v.SetID = setid
	v.Interval = interval
	v.CPUIdle = cpuIdle
	v.LoadUnits = loadUnits
	v.Limit = limit
	v.Endpoints = eps
	v.LastSeen = time.Now()
}

func (p *proxy) snapshot() []peerView {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]peerView, 0, len(p.peers))
	for _, v := range p.peers {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out
}

// ---------------------------------------------------------------------------
// Exported callbacks (called from C, see bridge.c)
// ---------------------------------------------------------------------------

//export goTelemetry
func goTelemetry(ud C.uintptr_t, uuid *C.char, id C.uint32_t, role C.int,
	isAvailable C.int, age C.ulonglong, flags C.uint8_t, setid C.uint8_t,
	interval C.uint32_t, metrics unsafe.Pointer, eps unsafe.Pointer,
	epCount C.int) {

	var cpuIdle C.uint8_t
	var loadUnits, limit C.uint16_t
	if metrics != nil {
		m := (*C.dhac_metrics_t)(metrics)
		cpuIdle = m.cpu_idle_pct
		loadUnits = m.load_units
		limit = m.capacity_limit
	}

	var endpoints []endpoint
	if eps != nil && epCount > 0 {
		arr := unsafe.Slice((*C.dhac_endpoint_t)(eps), int(epCount))
		endpoints = make([]endpoint, 0, len(arr))
		for i := range arr {
			endpoints = append(endpoints, endpoint{
				Name:    C.GoString(&arr[i].name[0]),
				URI:     C.GoString(&arr[i].uri[0]),
				BindURI: C.GoString(&arr[i].bind_uri[0]),
				WSURI:   C.GoString(&arr[i].ws_uri[0]),
				WSSURI:  C.GoString(&arr[i].wss_uri[0]),
			})
		}
	}

	name := ""
	if uuid != nil {
		name = C.GoString(uuid)
	}
	gProxy.update(name, uint32(id), int(role), isAvailable != 0,
		uint8(flags), uint8(setid), uint32(interval), uint8(cpuIdle),
		uint16(loadUnits), uint16(limit), endpoints)
}

//export goLog
func goLog(ud C.uintptr_t, level C.int, msg *C.char) {
	if msg == nil {
		return
	}
	log.Printf("[libdhac %s] %s", logLevelName(int(level)), C.GoString(msg))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func logLevelName(l int) string {
	switch l {
	case int(C.DHAC_LOG_DEBUG):
		return "DEBUG"
	case int(C.DHAC_LOG_INFO):
		return "INFO"
	case int(C.DHAC_LOG_NOTICE):
		return "NOTICE"
	case int(C.DHAC_LOG_WARNING):
		return "WARNING"
	case int(C.DHAC_LOG_ERROR):
		return "ERROR"
	case int(C.DHAC_LOG_CRIT):
		return "CRIT"
	default:
		return fmt.Sprintf("L%d", l)
	}
}

func stateName(s int) string {
	switch s {
	case int(C.DHAC_STATE_MASTER):
		return "MASTER"
	case int(C.DHAC_STATE_SLAVE):
		return "SLAVE"
	case int(C.DHAC_STATE_MAINTENANCE):
		return "MAINTENANCE"
	case int(C.DHAC_STATE_QUARANTINE):
		return "QUARANTINE"
	case int(C.DHAC_STATE_SAFE_MODE):
		return "SAFE_MODE"
	case int(C.DHAC_STATE_DECLARED_HUNG):
		return "DECLARED_HUNG"
	default:
		return fmt.Sprintf("STATE_%d", s)
	}
}

func destFlagsName(f uint8) string {
	names := []struct {
		bit  uint8
		name string
	}{
		{uint8(C.DHAC_DEST_F_DRAIN), "DRAIN"},
		{uint8(C.DHAC_DEST_F_MAINTENANCE), "MAINTENANCE"},
		{uint8(C.DHAC_DEST_F_QUARANTINE), "QUARANTINE"},
		{uint8(C.DHAC_DEST_F_BACKUP), "BACKUP"},
		{uint8(C.DHAC_DEST_F_FAILOVER), "FAILOVER"},
	}
	out := ""
	for _, n := range names {
		if f&n.bit != 0 {
			if out != "" {
				out += "|"
			}
			out += n.name
		}
	}
	if out == "" {
		return "-"
	}
	return out
}

func copyCStr(dst []C.char, s string) {
	if len(dst) == 0 {
		return
	}
	cs := C.CString(s)
	defer C.free(unsafe.Pointer(cs))
	C.strncpy(&dst[0], cs, C.size_t(len(dst)-1))
}

func udpPort(addr string) uint16 {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		log.Fatalf("bad -listen %q: %v", addr, err)
	}
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil {
		log.Fatalf("bad port in %q: %v", addr, err)
	}
	return uint16(port)
}

func monoMs(start time.Time) C.uint64_t {
	return C.uint64_t(time.Since(start).Milliseconds())
}

func wallMs() C.uint64_t {
	return C.uint64_t(time.Now().UnixMilli())
}

// ---------------------------------------------------------------------------

func main() {
	var (
		listenAddr = flag.String("listen", "0.0.0.0:4097", "UDP address to receive OBSERVER_STATE")
		group      = flag.String("group", "omnipbx-prod-1", "cluster group name")
		key        = flag.String("key", "", "observer HMAC key (proxy key from <proxy key=...>)")
		selfUUID   = flag.String("self-uuid", "00000000-0000-0000-0000-00000000ffff", "this listener identity")
		interval   = flag.Int("interval-ms", 1000, "expected OBSERVER_STATE cadence (ms)")
		deadMisses = flag.Int("dead-misses", 3, "missed intervals before a peer is unavailable")
		recover    = flag.Int("recover-pulses", 2, "pulses before a peer is available again")
		dumpEvery  = flag.Duration("dump", 5*time.Second, "state summary period (0 = off)")
	)
	flag.Parse()

	// 1. Engine context: a listen-only OBSERVER (no send_udp, no member table).
	var cfg C.dhac_config_t
	C.dhac_config_init_defaults(&cfg)
	cfg.node_mode = C.DHAC_NODE_OBSERVER
	copyCStr(cfg.self_uuid[:], *selfUUID)
	copyCStr(cfg.group_name[:], *group)
	cfg.observer.enabled = 0
	cfg.observer.listen_only = 1
	cfg.observer.port = C.uint16_t(udpPort(*listenAddr))
	cfg.observer.interval_ms = C.int(*interval)
	cfg.observer.dead_misses = C.int(*deadMisses)
	cfg.observer.recover_pulses = C.int(*recover)
	copyCStr(cfg.observer.security_key[:], *key)
	cfg.member_count = 0

	var cbs C.dhac_callbacks_t
	C.dhac_proxy_fill_callbacks(&cbs)

	var errBuf [256]C.char
	ctx := C.dhac_ctx_create(&cfg, &cbs, nil, &errBuf[0], C.size_t(len(errBuf)))
	if ctx == nil {
		log.Fatalf("dhac_ctx_create: %s", C.GoString(&errBuf[0]))
	}
	defer C.dhac_ctx_destroy(ctx)

	// 2. UDP listener. OBSERVER_STATE is sent by FreeSWITCH to the <proxy>
	//    multicast group/port (or unicast); for multicast join use
	//    golang.org/x/net/ipv4 on a bound socket, or configure the <proxy>
	//    profile as unicast on the FreeSWITCH side.
	laddr, err := net.ResolveUDPAddr("udp", *listenAddr)
	if err != nil {
		log.Fatalf("resolve %q: %v", *listenAddr, err)
	}
	conn, err := net.ListenUDP("udp", laddr)
	if err != nil {
		log.Fatalf("listen %q: %v", *listenAddr, err)
	}
	defer conn.Close()

	start := time.Now()

	// 3. Tickless scheduler. Instead of a fixed 50 ms ticker, ask the engine
	//    when it next needs a tick and sleep until then. A listen-only observer
	//    is fully tickless: the deadline is the availability expiry of the
	//    nearest peer, or UINT64_MAX when there is nothing to watch (the
	//    scheduler then blocks until the receive loop re-arms it). engMu
	//    serializes all engine calls (single-threaded contract per ctx).
	var engMu sync.Mutex
	rearm := make(chan struct{}, 1)

	go func() {
		timer := time.NewTimer(time.Hour)
		defer timer.Stop()
		for {
			engMu.Lock()
			dl := uint64(C.dhac_engine_next_deadline(ctx))
			engMu.Unlock()

			if dl == ^uint64(0) {
				/* idle: wait for a packet or an external state change */
				<-rearm
				continue
			}
			now := uint64(monoMs(start))
			var wait time.Duration
			if dl > now {
				wait = time.Duration(dl-now) * time.Millisecond
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(wait)
			select {
			case <-timer.C:
				engMu.Lock()
				C.dhac_engine_tick_until(ctx, monoMs(start), wallMs())
				engMu.Unlock()
			case <-rearm:
				/* deadlines changed: recompute */
			}
		}
	}()

	// 4. Periodic summary.
	if *dumpEvery > 0 {
		go func() {
			t := time.NewTicker(*dumpEvery)
			defer t.Stop()
			for range t.C {
				dumpPeers()
			}
		}()
	}

	log.Printf("dhac-proxy listening on %s (group=%q)", *listenAddr, *group)

	// 5. Receive loop.
	buf := make([]byte, 65535)
	for {
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			log.Printf("read: %v", err)
			continue
		}
		if n == 0 {
			continue
		}
		cip := C.CString(src.IP.String())
		engMu.Lock()
		rc := C.dhac_engine_on_packet(ctx, 1,
			(*C.uchar)(unsafe.Pointer(&buf[0])), C.size_t(n),
			cip, C.uint16_t(src.Port), monoMs(start), wallMs())
		engMu.Unlock()
		C.free(unsafe.Pointer(cip))

		/* a packet may have changed the next deadline: re-arm the scheduler */
		select {
		case rearm <- struct{}{}:
		default:
		}

		if rc != C.DHAC_PKT_ACCEPTED {
			log.Printf("packet from %s dropped (status=%d)", src.IP, int(rc))
		}
	}
}

func dumpPeers() {
	peers := gProxy.snapshot()
	if len(peers) == 0 {
		log.Printf("cluster: no peers seen yet")
		return
	}
	for _, v := range peers {
		avail := "down"
		if v.Available {
			avail = "up"
		}
		eps := ""
		for _, e := range v.Endpoints {
			if eps != "" {
				eps += ","
			}
			eps += e.Name + "=" + e.URI
		}
		log.Printf("peer id=%08x uuid=%s role=%s %s flags=%s setid=%d "+
			"load=%d/%d cpu_idle=%d eps=[%s]",
			v.NodeID, v.UUID, stateName(v.Role), avail,
			destFlagsName(v.Flags), v.SetID, v.LoadUnits, v.Limit,
			v.CPUIdle, eps)
	}
}
